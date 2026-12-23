"""A number is left as sent only at a place a request format defines as a setting or a schema.

The place is the full path from the real request body, never the name of the key. A tool call's
input, a tool result, metadata, message content and an object that only looks like a body are data:
a card number sent there as an integer is replaced.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any, Callable, Dict, Iterator, Tuple
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import DEFAULT_PROTECTED_PAYLOAD_KEYS, settings
from llm_shield_proxy.engines import request_walk
from llm_shield_proxy.engines.pii_engine import NO_NUMBER_SCAN_KEYS, pii_engine
from llm_shield_proxy.engines.stateless_mutation_engine.ast_mutator import StatelessASTVisitor
from llm_shield_proxy.engines.vault import Vault

OPENAI = "https://api.openai.com"
CARD = 4111111111111111
client = TestClient(app)


def _message(**fields: Any) -> Dict[str, Any]:
    return {"model": "m", "messages": [{"role": "assistant", "content": "ok", **fields}]}


def _block(**fields: Any) -> Dict[str, Any]:
    return {"model": "m", "messages": [{"role": "user", "content": [fields]}]}


def _item(**fields: Any) -> Dict[str, Any]:
    return {"model": "m", "input": [fields]}


def _part(**fields: Any) -> Dict[str, Any]:
    return {"contents": [{"role": "model", "parts": [fields]}]}


# Where a request carries data of the caller or of a tool. Each takes the data.
DATA_PLACES: Dict[str, Callable[[Any], Dict[str, Any]]] = {
    "metadata": lambda data: {**_message(), "metadata": data},
    "metadata, deeper": lambda data: {**_message(), "metadata": {"order": [{"generationConfig": data}]}},
    "unknown field": lambda data: {**_message(), "vendor_note": data},
    "extra_body of extra_body": lambda data: {**_message(), "extra_body": {"extra_body": data}},
    "extra_body metadata": lambda data: {**_message(), "extra_body": {"metadata": data}},
    "message field": lambda data: _message(note=data),
    "chat tool call": lambda data: _message(
        tool_calls=[{"id": "c", "type": "function", "function": {"name": "f", "arguments": data}}]),
    "chat custom call": lambda data: _message(tool_calls=[{"id": "c", "type": "custom", "custom": {"input": data}}]),
    "function_call": lambda data: _message(function_call={"name": "f", "arguments": data}),
    "anthropic tool_use": lambda data: _block(type="tool_use", id="t", name="f", input=data),
    "anthropic nested tool_use": lambda data: _block(
        type="tool_result", tool_use_id="t", content=[{"type": "tool_use", "id": "t", "name": "f", "input": data}]),
    "anthropic tool_result": lambda data: _block(
        type="tool_result", tool_use_id="t", content=[{"type": "json", "json": data}]),
    "converse toolUse": lambda data: _block(toolUse={"toolUseId": "t", "name": "f", "input": data}),
    "converse toolResult": lambda data: _block(toolResult={"toolUseId": "t", "content": [{"json": data}]}),
    "gemini functionCall": lambda data: _part(functionCall={"name": "f", "args": data}),
    "gemini functionResponse": lambda data: _part(functionResponse={"name": "f", "response": data}),
    "cohere call": lambda data: {
        "message": "x", "tool_results": [{"call": {"name": "f", "parameters": data}, "outputs": []}]},
    "cohere output": lambda data: {"message": "x", "tool_results": [{"call": {"name": "f"}, "outputs": [data]}]},
    "cohere history call": lambda data: {
        "message": "x", "chat_history": [{"role": "CHATBOT", "tool_calls": [{"name": "f", "parameters": data}]}]},
    "cohere document": lambda data: {"message": "x", "documents": [{"id": "1", "data": data}]},
    "responses call": lambda data: _item(type="function_call", call_id="c", name="f", arguments=data),
    "responses output": lambda data: _item(type="function_call_output", call_id="c", output=data),
    "responses item field": lambda data: _item(type="mcp_call", id="m", note=data),
    "a conversation in metadata": lambda data: {**_message(), "metadata": {"messages": [{"role": "user"}], **data}},
    "a message holding messages": lambda data: _message(messages=[{"role": "user", "content": "x"}], **data),
    "tools of a message holding messages": lambda data: _message(messages=[], tools=[data], functions=[data]),
    "prompt variable": lambda data: {"prompt": {"id": "pmpt_1", "variables": {"order": data}}},
}

# Structural keys, numeric settings, schema containers and schema keywords.
KEYS = sorted(NO_NUMBER_SCAN_KEYS | request_walk.NUMERIC_SETTING_KEYS | DEFAULT_PROTECTED_PAYLOAD_KEYS)

SCHEMA = {
    "type": "object",
    "properties": {
        "code": {"type": "integer", "minimum": 0, "maximum": CARD, "default": CARD, "enum": [CARD], "examples": [CARD]},
        "seed": {"type": "integer", "const": CARD},
    },
}
SETTINGS = {
    "seed": CARD, "max_tokens": 4096, "temperature": 0.7, "top_k": 40, "n": 2, "logprobs": True, "top_logprobs": 3,
    "logit_bias": {"50256": -100, "15043": 2.5},
}

ORDINARY: Dict[str, Dict[str, Any]] = {
    "chat": {
        "model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], **SETTINGS, "max_completion_tokens": 9000,
        "response_format": {"type": "json_schema", "json_schema": {"name": "a", "schema": SCHEMA}},
        "tools": [{"type": "function", "function": {"name": "f", "parameters": SCHEMA}}],
        "functions": [{"name": "f", "parameters": SCHEMA}],
        "extra_body": {"seed": CARD, "top_k": 40, "guided_json": SCHEMA},
    },
    "responses": {
        "model": "gpt-4.1", "max_output_tokens": 256, "reasoning": {"effort": "low", "max_tokens": CARD},
        "input": [
            {"type": "mcp_list_tools", "id": "m", "server_label": "s", "tools": [{"name": "f", "input_schema": SCHEMA}]},
            {"type": "tool_search_output", "tools": [
                {"type": "function", "name": "f", "parameters": SCHEMA},
                {"type": "namespace", "name": "n", "tools": [{"type": "function", "name": "f", "parameters": SCHEMA}]},
            ]},
        ],
        "text": {"format": {"type": "json_schema", "name": "a", "schema": SCHEMA}},
    },
    "embeddings": {"model": "e", "input": "hi", "dimensions": 256},
    "token ids": {"model": "e", "input": [CARD, 15043]},
    "lists of token ids": {"model": "e", "prompt": [[CARD, 15043]], "input": [[CARD]]},
    "anthropic": {
        "model": "c", "max_tokens": 1024, "messages": [{"role": "user", "content": "hi"}],
        "thinking": {"type": "enabled", "budget_tokens": 2048}, "tools": [{"name": "f", "input_schema": SCHEMA}],
        "output_config": {"format": {"type": "json_schema", "schema": SCHEMA}},
    },
    "gemini": {
        "contents": [{"parts": [{"text": "hi"}]}],
        "generationConfig": {"seed": CARD, "topK": 40, "responseSchema": SCHEMA, "thinkingConfig": {"thinkingBudget": 1}},
        "tools": [{"functionDeclarations": [{"name": "f", "parameters": SCHEMA}]}],
    },
    "gemini batch": {"batch": {"input_config": {"requests": {"requests": [{"request": {
        "contents": [{"parts": [{"text": "hi"}]}], "generationConfig": {"seed": CARD, "responseSchema": SCHEMA},
        "tools": [{"functionDeclarations": [{"name": "f", "parameters": SCHEMA}]}]}}]}}}},
    "anthropic batch": {"requests": [{"custom_id": "a", "params": {
        "model": "c", "max_tokens": 9, "seed": CARD, "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"name": "f", "input_schema": SCHEMA}]}}]},
    "converse": {
        "messages": [{"role": "user", "content": [{"text": "hi"}]}],
        "inferenceConfig": {"maxTokens": 2048, "temperature": 0.5},
        "additionalModelRequestFields": {"seed": CARD, "top_k": 200, "tools": [{"name": "f", "input_schema": SCHEMA}]},
        "toolConfig": {"tools": [{"toolSpec": {"name": "f", "inputSchema": {"json": SCHEMA}}}]},
    },
    "cohere": {
        "message": "hi", "seed": CARD, "max_tokens": 100,
        "tools": [{"name": "f", "parameter_definitions": {"code": {"type": "int", "default": CARD}}}],
        "response_format": {"type": "json_object", "schema": SCHEMA},
    },
    "ollama": {
        "model": "l", "messages": [{"role": "user", "content": "hi"}], "format": SCHEMA,
        "options": {"seed": CARD, "num_ctx": 4096, "top_k": 40},
    },
    "vertex predict": {"instances": [{"prompt": "hi"}], "parameters": {"seed": CARD, "sampleCount": 1}},
}


@pytest.fixture(autouse=True)
def vk(monkeypatch):
    key = "vk-numbers"
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    for name, value in (
        ("VALID_VIRTUAL_KEYS", key), ("UPSTREAM_BASE_URL", OPENAI), ("UPSTREAM_API_KEY", "sk-proxy-global-key"),
        ("OPENAI_API_KEY", None), ("SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG"),
        ("SHIELD_FAILURE_MODE", "FAIL_CLOSED"), ("ENABLE_DEEP_PAYLOAD_REDACTION", True),
        ("PAYLOAD_PROTECTED_KEYS", ""), ("ENABLE_FINOPS_METERING", False), ("ENABLE_RETRY_FAILOVER", False),
        ("ENABLE_BLAST_RADIUS_LIMITS", False), ("ENABLE_CANARY_TRIPWIRE", False), ("ENABLE_WATERMARKING", False),
        ("ENABLE_AGENT_BREAKER", False),
    ):
        monkeypatch.setattr(settings, name, value)
    return {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}


def _sent(httpx_mock, vk, body: Any) -> str:
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    response = client.post("/v1/chat/completions", headers=vk, content=json.dumps(body))
    assert response.status_code == 200, response.text
    return httpx_mock.get_requests()[-1].content.decode()


FORMS: Dict[str, Any] = {
    "directly": CARD, "below": {"card": CARD}, "in a list": [{"card": CARD}],
    "below a schema": {"type": "object", "card": CARD},
}


def _paths(value: Any, path: str = "") -> list[str]:
    """Where the card number is still in a body."""
    if isinstance(value, dict):
        return [found for key, item in value.items() for found in _paths(item, f"{path}.{key}")]
    if isinstance(value, list):
        return [found for item in value for found in _paths(item, path)]
    return [path] if str(CARD) in str(value) else []


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("place", DATA_PLACES)
def test_a_card_number_under_any_key_name_in_data_is_replaced(httpx_mock, vk, place, form):
    sent = _sent(httpx_mock, vk, DATA_PLACES[place]({key: FORMS[form] for key in KEYS}))
    assert _paths(json.loads(sent)) == []
    assert "[CREDIT_CARD_1]" in sent


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize(
    "place", [name for name in DATA_PLACES if name != "chat custom call"]
)
def test_the_same_in_a_json_rpc_body(httpx_mock, vk, place, form):
    # "jsonrpc": "2.0" selects the stateless scan, which has its own walk.
    data = {key: FORMS[form] for key in KEYS}
    assert _paths(json.loads(_sent(httpx_mock, vk, {**DATA_PLACES[place](data), "jsonrpc": "2.0"}))) == []


@pytest.mark.parametrize("form", FORMS)
def test_a_json_rpc_tool_call(httpx_mock, vk, form):
    call = {"name": "f", "arguments": {key: FORMS[form] for key in KEYS}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize("name", ORDINARY)
def test_settings_and_schemas_are_forwarded_as_sent(httpx_mock, vk, monkeypatch, name, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    assert json.loads(_sent(httpx_mock, vk, ORDINARY[name])) == ORDINARY[name]


@pytest.mark.parametrize(
    "body",
    [
        {**_message(), "parameters": {"card": CARD}},
        {"instances": [{"prompt": "hi"}], "parameters": {"order": {"seed": CARD}}},
        _message(function_call={"name": "f", "arguments": {"tools": {"parameters": {"card": CARD}}}}),
        {**_message(), "metadata": {"tools": [{"parameters": {"card": CARD}}]}},
        {**_message(), "generationConfig": {"labels": {"seed": CARD}}},
        {**_message(), "generationConfig": [{"seed": CARD}]},
        {**_message(), "seed": {"seed": CARD}},
    ],
    ids=["parameters", "data in parameters", "tools in an argument", "tools in metadata", "data in a settings object",
         "a list of settings", "an object under seed"],
)
def test_a_name_is_not_enough(httpx_mock, vk, body):
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


def test_schema_bounds_in_a_json_rpc_body_are_forwarded_as_sent(httpx_mock, vk):
    bounds = {"type": "integer", "maximum": CARD, "default": CARD}
    tools = [{"name": "f", "inputSchema": {"type": "object", "properties": {"code": bounds}}}]
    body = {"jsonrpc": "2.0", "id": 1, "method": "sampling/createMessage", "params": {"tools": tools}}
    assert json.loads(_sent(httpx_mock, vk, body))["params"]["tools"] == tools


@pytest.mark.parametrize("field", ["text", "title", "context", "name", "id"])
def test_a_number_where_a_block_holds_text_is_replaced(httpx_mock, vk, field):
    for kind in ("text", "document"):
        assert str(CARD) not in _sent(httpx_mock, vk, _block(type=kind, **{field: CARD}))


def test_a_structural_key_an_operator_listed_is_still_skipped(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_PROTECTED_KEYS", "index")
    data = {"index": CARD, "object": CARD}
    sent = json.loads(_sent(httpx_mock, vk, {**_message(**data), **data, "metadata": data}))
    for holder in (sent, sent["messages"][0], sent["metadata"]):
        assert (holder["index"], holder["object"]) == (CARD, "[CREDIT_CARD_1]")


def test_a_structural_key_of_the_body_is_not_scanned_with_the_deep_walk_off(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    body = {**_message(), "index": CARD, "vendor": CARD}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


def test_a_structural_key_holds_no_card_number_in_the_body_either(httpx_mock, vk):
    body = {**_message(), "index": CARD, "generationConfig": {"type": CARD, "seed": CARD}}
    sent = json.loads(_sent(httpx_mock, vk, body))
    assert (sent["index"], sent["generationConfig"]) == ("[CREDIT_CARD_1]", {"type": "[CREDIT_CARD_1]", "seed": CARD})


def test_ordinary_numbers_under_structural_keys_are_forwarded_as_sent(httpx_mock, vk):
    data = {"index": 7, "type": 3, "object": 12345678901, "role": 1.5, "format": True}
    body = {**_message(note=data), "metadata": data}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


BOUNDS = {"properties": {"code": {"maximum": CARD, "default": CARD, "enum": [CARD]}}}

# Every place the walk may trust, written out by hand from the providers' API references, `[]` for an
# item of a list. A new one has to be added here too.
_GEMINI_SETTINGS = [
    f"{config}{path}" for config in ("generationConfig", "generation_config")
    for path in ("", ".thinkingConfig", ".thinking_config")
]
_GEMINI_SCHEMAS = [
    f"{config}.{path}" for config in ("generationConfig", "generation_config")
    for path in (
        "responseSchema", "response_schema", "responseJsonSchema", "response_json_schema", "_responseJsonSchema",
        "responseFormat.text.schema", "response_format.text.schema",
    )
]
_GEMINI_TOOL_SCHEMAS = [
    f"tools[].{declarations}[].{schema}" for declarations in ("functionDeclarations", "function_declarations")
    for schema in (
        "parameters", "response", "parametersJsonSchema", "parameters_json_schema", "responseJsonSchema",
        "response_json_schema",
    )
]
_IN_BODY = {
    "settings": [
        "", "reasoning", "thinking", *_GEMINI_SETTINGS, "inferenceConfig", "textGenerationConfig",
        "imageGenerationConfig", "additionalModelRequestFields", "additionalModelRequestFields.thinking",
        "additionalModelRequestFields.reasoning_config", "additionalModelRequestFields.inferenceConfig", "options",
        "parameters",
    ],
    "schema": [
        "response_format.json_schema", "response_format.schema", "response_format.value", "text.format.schema",
        "input[mcp_list_tools].tools[].input_schema",
        "input[tool_search_output].tools[].parameters", "input[tool_search_output].tools[].tools[].parameters",
        "input[additional_tools].tools[].parameters", "input[additional_tools].tools[].tools[].parameters",
        "output_config.format.schema", "output_format.schema", *_GEMINI_SCHEMAS,
        "toolConfig.tools[].toolSpec.inputSchema.json", "additionalModelRequestFields.tools[].input_schema",
        "additionalModelRequestFields.output_config.format.schema", "format", "structured_outputs.json",
        "guided_json", "json_schema", "parameters.grammar.value",
    ],
    "tools": ["tools", "functions"],
    "tokens": ["prompt", "prompt[]", "prompt[][]", "input", "input[]", "input[][]"],
}
_GEMINI_BODIES = (
    "generateContentRequest", "batch.input_config.requests.requests[].request",
    "batch.inputConfig.requests.requests[].request",
)
TRUSTED_PLACES = {
    *((kind, path) for kind, paths in _IN_BODY.items() for path in paths),
    *((kind, f"extra_body.{path}".rstrip(".")) for kind, paths in _IN_BODY.items() for path in paths),
    ("settings", "requests[].params"), ("settings", "requests[].params.thinking"),
    ("schema", "requests[].params.output_config.format.schema"), ("schema", "requests[].params.output_format.schema"),
    ("schema", "requests[].params.tools[].input_schema"),
    *(("settings", f"{body}.{path}") for body in _GEMINI_BODIES for path in _GEMINI_SETTINGS),
    *(("schema", f"{body}.{path}") for body in _GEMINI_BODIES for path in _GEMINI_SCHEMAS + _GEMINI_TOOL_SCHEMAS),
}
TRUSTED_RPC_PLACES = {
    (None, "schema", "result.tools[].inputSchema"), (None, "schema", "result.tools[].outputSchema"),
    ("sampling/createMessage", "schema", "params.tools[].inputSchema"),
    ("sampling/createMessage", "schema", "params.tools[].outputSchema"),
    ("elicitation/create", "schema", "params.requestedSchema"),
}


def _trusted(place: Any, path: str = "") -> Iterator[Tuple[str, str]]:
    """(kind, path) of every place in the walk's table at or below `place`."""
    if place.kind is not None:
        yield place.kind, path
    for key, below in place.fields.items():
        yield from _trusted(below, f"{path}.{key}" if path else key)
    if place.items is not None:
        yield from _trusted(place.items, f"{path}[]")
    for kind, below in place.typed_items.items():
        yield from _trusted(below, f"{path}[{kind}]")


def _at(path: str, value: Any) -> Any:
    """A body with `value` at the place `path`."""
    for segment in reversed(re.findall(r"\[[^\]]*\]|[^.\[\]]+", path)):
        if not segment.startswith("["):
            value = {segment: value}
        else:
            value = [value if segment == "[]" else {"type": segment[1:-1], **value}]
    return value


# What each kind of place leaves as sent.
LEFT_AS_SENT = {
    "settings": {"seed": CARD, "top_k": 4}, "schema": BOUNDS, "tools": [{"name": "f", "parameters": BOUNDS}],
    "tokens": CARD,
}
PLACES = sorted(TRUSTED_PLACES)


def _walked(body: Any) -> Any:
    return pii_engine.redact_payload(copy.deepcopy(body), Vault(synthetic=False), max_depth=80)


def test_the_walk_trusts_the_places_written_here_and_no_other():
    assert sorted(_trusted(request_walk.BODY)) == PLACES
    assert {
        (method, *found) for method, place in request_walk.RPC_PLACES.items() for found in _trusted(place)
    } == TRUSTED_RPC_PLACES


@pytest.mark.parametrize(("kind", "path"), PLACES)
def test_a_trusted_place_is_forwarded_as_sent(httpx_mock, vk, kind, path):
    body = _at(path, LEFT_AS_SENT[kind])
    assert json.loads(_sent(httpx_mock, vk, body)) == body


@pytest.mark.parametrize("place", DATA_PLACES)
def test_no_trusted_place_is_one_inside_data(vk, place):
    """The same paths below an object that is data: every number is replaced."""
    for kind, path in PLACES:
        inner = _at(path, LEFT_AS_SENT[kind])
        if isinstance(inner, dict):
            assert _paths(_walked(DATA_PLACES[place]({"x": inner, **inner}))) == [], (kind, path)


def test_no_trusted_place_is_one_below_another(vk):
    """Settings and schema names chained in an order no format defines."""
    known = {path for _, path in PLACES}
    for outer_kind, outer in PLACES:
        if outer_kind != "settings" or not outer:
            continue
        for kind, inner in PLACES:
            if kind in ("settings", "schema") and inner and f"{outer}.{inner}" not in known:
                assert _paths(_walked(_at(f"{outer}.{inner}", LEFT_AS_SENT[kind]))) == [], f"{outer}.{inner}"


def _objects(value: Any, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[Any, ...]]:
    if isinstance(value, dict):
        yield path
    if isinstance(value, (dict, list)):
        for key, item in value.items() if isinstance(value, dict) else enumerate(value):
            yield from _objects(item, (*path, key))


@pytest.mark.parametrize("name", ORDINARY)
def test_a_card_number_under_every_name_in_every_object_of_a_request(vk, name):
    """Planted in each object of the body in turn. What is left as sent is a setting or in a schema."""
    schemas = [path for kind, path in PLACES if kind in ("schema", "tools")]
    settings_places = {path for kind, path in PLACES if kind == "settings"}
    for path in _objects(ORDINARY[name]):
        body = copy.deepcopy(ORDINARY[name])
        node = body
        for key in path:
            node = node[key]
        planted = {key: CARD for key in KEYS if key not in node}
        node.update(planted)
        sent = _walked(body)
        for key in path:
            sent = sent[key]
        left = {key for key in planted if sent.get(key) == CARD}
        where = ""
        node = ORDINARY[name]
        for key in path:
            if isinstance(key, int):
                kind = node[key].get("type") if where == "input" or where.endswith("extra_body.input") else None
                where += f"[{kind}]" if kind else "[]"
            else:
                where += f".{key}" if where else key
            node = node[key]
        if any(where == place or where.startswith((f"{place}.", f"{place}[")) for place in schemas):
            continue
        allowed = request_walk.NUMERIC_SETTING_KEYS if where in settings_places else frozenset()
        assert left <= allowed, where


# The five ways in which the name of a key alone was enough in an earlier version of this rule.
A_NAME_ALONE: Dict[str, Dict[str, Any]] = {
    "tools of a message": {"model": "m", "messages": [{"role": "user", "content": "hi", "tools": {"enum": CARD}}]},
    "tools of a tool result": _block(type="tool_result", tool_use_id="t", tools={"enum": CARD}),
    "tools of an ordinary input item": _item(type="mcp_call", id="m", tools=[{"input_schema": {"default": CARD}}]),
    "tools in Ollama options": {**_message(), "options": {"tools": {"enum": CARD}}},
    "functions in text": {**_message(), "text": {"functions": {"enum": CARD}}},
    "a body field called schema": {**_message(), "schema": {"type": "object", "default": CARD}},
    "a body field called input_schema": {**_message(), "input_schema": {"type": "object", "enum": [CARD]}},
    "settings names in any order": {**_message(), "reasoning": {"options": {"parameters": {"text": {"seed": CARD}}}}},
    "settings of a message holding messages": _message(messages=[], seed=CARD, options={"seed": CARD}),
    "settings of a conversation in metadata": {
        **_message(), "metadata": {"messages": [{"role": "user", "content": "x"}], "seed": CARD, "tools": {"enum": CARD}}},
}


# Unrecognised fields of the body are not scanned at all with the deep walk off.
_IN_MESSAGES = (
    "tools of a message", "tools of a tool result", "tools of an ordinary input item",
    "settings of a message holding messages",
)


@pytest.mark.parametrize(
    ("name", "deep"), [*((name, True) for name in A_NAME_ALONE), *((name, False) for name in _IN_MESSAGES)]
)
def test_the_name_of_a_key_alone_is_never_enough(httpx_mock, vk, monkeypatch, name, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    assert _paths(json.loads(_sent(httpx_mock, vk, A_NAME_ALONE[name]))) == []


def test_a_number_that_is_a_whole_content_is_replaced(httpx_mock, vk):
    nested = {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "text", "content": CARD}]}
    source = {"type": "document", "source": {"type": "content", "content": CARD}}
    for body in (_item(role="user", content=CARD), {"instructions": [CARD]}, _block(**nested), _block(**source)):
        sent = _sent(httpx_mock, vk, body)
        assert _paths(json.loads(sent)) == [] and "[CREDIT_CARD_1]" in sent


def test_a_number_that_is_the_whole_input_or_prompt_is_not_read(httpx_mock, vk):
    # Documented in LIMITATIONS.md: numbers there are token ids. In data they are not.
    for body in ({"input": CARD}, {"prompt": CARD}, {"input": [[CARD]]}):
        assert json.loads(_sent(httpx_mock, vk, body)) == body
    for data in ({"input": CARD}, {"prompt": CARD}, {"input": [[CARD]]}):
        assert _paths(json.loads(_sent(httpx_mock, vk, _message(messages=[], **data)))) == []


def test_a_property_named_like_a_setting_is_not_one(httpx_mock, vk):
    body = {**_message(), "generationConfig": {"properties": {"seed": CARD}}}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


def test_tools_in_the_data_of_a_json_rpc_body_are_data(httpx_mock, vk):
    data = {"tools": [{"parameters": {"card": CARD}}]}
    body = {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": data}, "params": {"arguments": data}}
    assert str(CARD) not in _sent(httpx_mock, vk, body)


@pytest.mark.parametrize("batch", [False, True])
def test_a_json_rpc_tools_list_answer_is_forwarded_as_sent(httpx_mock, vk, batch):
    tools = [{"name": "f", "inputSchema": {"type": "object", **BOUNDS}}]
    answer = {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools, "structuredContent": {"parameters": {"card": CARD}}}}
    if batch:  # a list is not a JSON-RPC body on the provider routes: read by the walk itself
        sent = json.loads(StatelessASTVisitor(MagicMock(encrypt=lambda *_: "x"))._mutate_sync(json.dumps([answer]).encode()))[0]
    else:
        sent = json.loads(_sent(httpx_mock, vk, answer))
    assert sent["result"]["tools"] == tools
    assert str(CARD) not in json.dumps(sent["result"]["structuredContent"])


@pytest.mark.parametrize("params", [{"tools": [{"inputSchema": BOUNDS}]}, {"requestedSchema": BOUNDS}])
def test_a_json_rpc_schema_counts_only_for_the_method_that_defines_it(httpx_mock, vk, params):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


def test_an_elicitation_schema_is_forwarded_as_sent(httpx_mock, vk):
    body = {"jsonrpc": "2.0", "id": 1, "method": "elicitation/create", "params": {"requestedSchema": BOUNDS}}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


@pytest.mark.parametrize("keyword", ["anyOf", "oneOf", "allOf", "prefixItems"])
def test_a_schema_goes_on_below_a_list(httpx_mock, vk, keyword):
    schema = {keyword: [{"const": CARD}, {"properties": {"a": {"maximum": CARD}}}]}
    body = {"contents": [], "generationConfig": {"responseSchema": schema}}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


def test_an_input_item_whose_type_is_not_a_word_is_data(httpx_mock, vk):
    sent = _sent(httpx_mock, vk, _item(type=["mcp_list_tools"], tools=[{"input_schema": BOUNDS}]))
    assert _paths(json.loads(sent)) == []


def test_only_the_numbers_of_a_keyword_are_left_in_a_schema(httpx_mock, vk):
    schema = {"note": CARD, "parameters": {"card": CARD}, "schema": {"seed": CARD}, "properties": {"enum": CARD}}
    for body in ({"contents": [], "generationConfig": {"responseSchema": schema}}, {**_message(), "format": schema}):
        assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


@pytest.mark.parametrize("value", [{"card": CARD}, [CARD], [{"seed": CARD}]])
def test_a_setting_is_a_number_and_not_what_holds_one(httpx_mock, vk, value):
    body = {**_message(), "seed": value, "generationConfig": {"seed": value}, "options": {"top_k": value}}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


def test_a_conversation_in_data_is_no_body_with_the_deep_walk_off(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    inner = {"messages": [{"role": "user", "content": "x"}], "tools": [{"enum": CARD}], "input": [CARD], "prompt": CARD}
    assert _paths(json.loads(_sent(httpx_mock, vk, {**_message(), "metadata": inner}))) == []


def test_an_object_as_a_schema_default_is_forwarded_as_sent(httpx_mock, vk):
    schema = {"type": "object", "default": {"seed": CARD, "index": CARD, "card": CARD}}
    body = {**_message(), "format": schema, "tools": [{"name": "f", "input_schema": schema}]}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


def test_a_property_name_is_not_a_listed_key(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_PROTECTED_KEYS", "index")
    sent = json.loads(_sent(httpx_mock, vk, {**_message(), "metadata": {"properties": {"index": CARD}}}))
    assert sent["metadata"] == {"properties": {"index": "[CREDIT_CARD_1]"}}


@pytest.mark.parametrize("value", [CARD, [CARD], [{"seed": CARD}]])
def test_an_extra_body_that_is_no_object_is_data(httpx_mock, vk, value):
    assert _paths(json.loads(_sent(httpx_mock, vk, {**_message(), "extra_body": value}))) == []


@pytest.mark.parametrize("deep", [True, False])
def test_only_the_schemas_are_trusted_in_the_tools_of_a_token_count(httpx_mock, vk, monkeypatch, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    tools = [{"functionDeclarations": [{"name": "f", "parameters": BOUNDS}], "note": CARD}]
    body = {"generateContentRequest": {"contents": [{"parts": [{"text": "hi"}]}], "tools": tools}}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == [
        f".generateContentRequest.tools.functionDeclarations.parameters.properties.code.{keyword}"
        for keyword in ("maximum", "default", "enum")
    ]


def test_the_stand_in_of_a_nested_content_is_not_scanned_again(vk):
    block = {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "text", "content": CARD}]}
    vault = Vault(synthetic=True)
    pii_engine.redact_payload(_block(**block), vault)
    assert list(vault.dump_state()["token_to_original"].values()) == [str(CARD)]


def test_a_json_rpc_method_that_is_not_text_defines_no_place(httpx_mock, vk):
    body = {"jsonrpc": "2.0", "id": 1, "method": ["elicitation/create"], "params": {"requestedSchema": BOUNDS}}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


@pytest.mark.parametrize("member", ["id", "method"])
@pytest.mark.parametrize("value", [
    {"card": CARD}, {"a": {"id": CARD, "method": CARD}}, [CARD], {"a": "marta.kowalczyk@example.org", "b": "219-09-9999"}])
def test_an_object_in_the_envelope_of_a_json_rpc_message_is_data(httpx_mock, vk, member, value):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}, member: value}
    sent = _sent(httpx_mock, vk, body)
    # The values are in ciphertext beside their stand-ins, and nowhere else.
    assert _paths(json.loads(sent)) == [] and "marta.kowalczyk" not in sent and "219-09-9999" not in sent


@pytest.mark.parametrize("identifier", [CARD, "req-7", "marta.kowalczyk@example.org", None])
def test_the_plain_id_and_method_of_a_json_rpc_message_are_forwarded_as_sent(httpx_mock, vk, identifier):
    # Documented: the reply has to carry the same id.
    body = {"jsonrpc": "2.0", "id": identifier, "method": "tools/call", "params": {"a": "b"}}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


def test_a_number_as_a_json_rpc_method_is_data(httpx_mock, vk):
    body = {"jsonrpc": "2.0", "id": 1, "method": CARD, "params": {}}
    assert _paths({"method": json.loads(_sent(httpx_mock, vk, body))["method"]}) == []


@pytest.mark.parametrize("method", ["tools/call", "samplingParams", 7])
def test_a_tool_list_in_the_result_of_another_method_is_data(httpx_mock, vk, method):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "result": {"tools": [{"inputSchema": BOUNDS}]}}
    assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []


@pytest.mark.parametrize("name", ["samplingParams", "zq_unlisted", "Seed", "seeds", "toolset"])
def test_a_name_in_no_list_gives_no_trust(httpx_mock, vk, name):
    data = {name: CARD, "x": {name: {"card": CARD, "seed": CARD, **BOUNDS}}}
    for body in (
        {**_message(**data), "metadata": data, "generationConfig": data, name: {"seed": CARD, "schema": BOUNDS}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": data},
    ):
        assert _paths(json.loads(_sent(httpx_mock, vk, body))) == []
