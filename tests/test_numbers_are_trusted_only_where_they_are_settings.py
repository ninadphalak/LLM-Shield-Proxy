"""A number is left as sent for the name of its key only where that key is a setting or a schema.

Settings live in the request body and in the provider's settings objects; schema numbers live in
tool definitions and response schemas. A tool call's input, a tool result, metadata and message
content are the caller's data: a card number sent there as an integer is replaced.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import DEFAULT_PROTECTED_PAYLOAD_KEYS, settings
from llm_shield_proxy.engines import request_walk
from llm_shield_proxy.engines.pii_engine import NO_NUMBER_SCAN_KEYS
from llm_shield_proxy.engines.stateless_mutation_engine.ast_mutator import StatelessASTVisitor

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
        "input": [{"type": "mcp_list_tools", "id": "m", "server_label": "s", "tools": [{"name": "f", "input_schema": SCHEMA}]}],
        "text": {"format": {"type": "json_schema", "name": "a", "schema": SCHEMA}},
    },
    "embeddings": {"model": "e", "input": "hi", "dimensions": 256},
    "token ids": {"model": "e", "input": [CARD, 15043]},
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
    "gemini batch": {"requests": [{"contents": [{"parts": [{"text": "hi"}]}], "generationConfig": {"seed": CARD}}]},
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
    "place", [name for name in DATA_PLACES if name not in ("extra_body metadata", "chat custom call")]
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
    ],
    ids=["parameters", "data in parameters", "tools in an argument", "tools in metadata", "data in a settings object"],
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
    sent = json.loads(_sent(httpx_mock, vk, {**_message(), "metadata": {"index": CARD, "object": CARD}}))
    assert sent["metadata"] == {"index": CARD, "object": "[CREDIT_CARD_1]"}


def test_a_structural_key_in_a_settings_object_is_not_data(httpx_mock, vk):
    tools = [{"name": "f", "index": CARD, "parameters": {"type": "object", "format": CARD}}]
    body = {**_message(), "generationConfig": {"index": CARD, "seed": CARD}, "tools": tools}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


def test_ordinary_numbers_under_structural_keys_are_forwarded_as_sent(httpx_mock, vk):
    data = {"index": 7, "type": 3, "object": 12345678901, "role": 1.5, "format": True}
    body = {**_message(note=data), "metadata": data}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


BOUNDS = {"properties": {"code": {"maximum": CARD, "default": CARD, "enum": [CARD]}}}

# Every place that holds settings, written out: a seed there is forwarded as sent.
SETTINGS_PLACES: Dict[str, Callable[[Any], Dict[str, Any]]] = {
    **{
        name: lambda value, name=name: {**_message(), name: value}
        for name in (
            "generationConfig", "generation_config", "inferenceConfig", "additionalModelRequestFields",
            "textGenerationConfig", "imageGenerationConfig", "options", "parameters", "thinking", "reasoning", "text",
            "session", "request", "params", "extra_body",
        )
    },
    "thinkingConfig": lambda value: {"contents": [], "generationConfig": {"thinkingConfig": value}},
    "gemini token count": lambda value: {"generateContentRequest": {"contents": [], "generationConfig": value}},
    "gemini batch": lambda value: {
        "batch": {"input_config": {"requests": {"requests": [{"request": {"contents": [], "generation_config": value}}]}}}},
    "gemini batch, camel case": lambda value: {
        "batch": {"inputConfig": {"requests": {"requests": [{"request": {"contents": [], "generationConfig": value}}]}}}},
    "anthropic batch": lambda value: {"requests": [{"custom_id": "a", "params": value}]},
}

# Every place that holds a response schema or tool definitions, written out.
SCHEMA_PLACES: Dict[str, Callable[[Any], Dict[str, Any]]] = {
    **{
        name: lambda schema, name=name: {**_message(), name: schema}
        for name in ("format", "guided_json", "schema", "json_schema", "output_format", "parameters")
    },
    "tools": lambda schema: {**_message(), "tools": [{"name": "f", "input_schema": schema}]},
    "functions": lambda schema: {**_message(), "functions": [{"name": "f", "parameters": schema}]},
    "functions in settings": lambda schema: {
        **_message(), "additionalModelRequestFields": {"functions": [{"name": "f", "parameters": schema}]}},
    "toolConfig": lambda schema: {**_message(), "toolConfig": {"tools": [{"toolSpec": {"inputSchema": {"json": schema}}}]}},
    "tool_config": lambda schema: {**_message(), "tool_config": {"tools": [{"parameters": schema}]}},
    "response_format": lambda schema: {**_message(), "response_format": {"json_schema": {"schema": schema}}},
    "output_config": lambda schema: {**_message(), "output_config": {"format": {"schema": schema}}},
    "outputConfig": lambda schema: {**_message(), "outputConfig": {"textFormat": {"structure": {"jsonSchema": schema}}}},
    "vllm structured_outputs": lambda schema: {**_message(), "structured_outputs": {"json": schema}},
    "vllm extra_body": lambda schema: {**_message(), "extra_body": {"structured_outputs": {"json": schema}}},
    "tgi grammar": lambda schema: {"inputs": "x", "parameters": {"grammar": {"type": "json", "value": schema}}},
    **{
        f"gemini {name}": lambda schema, name=name: {"contents": [], "generationConfig": {name: schema}}
        for name in (
            "responseSchema", "response_schema", "responseJsonSchema", "_responseJsonSchema", "response_json_schema")
    },
    "gemini responseFormat": lambda schema: {
        "contents": [], "generationConfig": {"responseFormat": {"text": {"mimeType": "APPLICATION_JSON", "schema": schema}}}},
}


@pytest.mark.parametrize("place", SETTINGS_PLACES)
def test_a_seed_in_a_settings_object_is_forwarded_as_sent(httpx_mock, vk, place):
    body = SETTINGS_PLACES[place]({"seed": CARD, "top_k": 4})
    assert json.loads(_sent(httpx_mock, vk, body)) == body


@pytest.mark.parametrize("place", SCHEMA_PLACES)
def test_schema_bounds_are_forwarded_as_sent(httpx_mock, vk, place):
    body = SCHEMA_PLACES[place](BOUNDS)
    assert json.loads(_sent(httpx_mock, vk, body)) == body


@pytest.mark.parametrize(
    "schema",
    [
        {"properties": {"a": {"const": CARD}}}, {"items": {"const": CARD}}, {"enum": [CARD]},
        {"$ref": "#/a", "default": CARD}, {"$defs": {"a": {"const": CARD}}}, {"anyOf": [{"const": CARD}]},
        {"oneOf": [{"const": CARD}]}, {"allOf": [{"const": CARD}]}, {"schema": {"const": CARD}},
        {"type": "OBJECT", "default": CARD},
    ],
    ids=lambda schema: next(iter(schema)),
)
def test_a_schema_is_told_by_any_of_its_keywords(httpx_mock, vk, schema):
    body = {"contents": [], "generationConfig": {"responseSchema": schema}}
    assert json.loads(_sent(httpx_mock, vk, body)) == body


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
