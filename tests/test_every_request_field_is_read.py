"""A request field is left as sent only when its value has the shape the provider's API defines.

`logit_bias` is a flat map of token ids to weights and a numeric setting is a number. Text under
such a key, at any depth, is scanned like text in any other field. The same holds for the fields
of a prompt object, an `extra_body` that is not an object, and a document source's `media_type`.
With ENABLE_DEEP_PAYLOAD_REDACTION=false a conversation is scanned wherever it is in the body.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import request_walk

OPENAI = "https://api.openai.com"
EMAIL = "marta.kowalczyk@example.org"
CHAT = "/v1/chat/completions"
client = TestClient(app)


@pytest.fixture
def vk(monkeypatch):
    key = "vk-every-request-field"
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    for name in ("ENABLE_FINOPS_METERING", "ENABLE_RETRY_FAILOVER", "ENABLE_BLAST_RADIUS_LIMITS",
                 "ENABLE_CANARY_TRIPWIRE", "ENABLE_WATERMARKING", "ENABLE_AGENT_BREAKER"):
        monkeypatch.setattr(settings, name, False)
    return {"Authorization": f"Bearer {key}"}


def _sent(httpx_mock, vk, body: Any, path: str = CHAT) -> str:
    """The body the stub provider receives, as text."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}{path}", json={"choices": []})
    response = client.post(path, headers={**vk, "Content-Type": "application/json"}, content=json.dumps(body))
    assert response.status_code == 200, response.text
    return httpx_mock.get_requests()[-1].content.decode()


def _chat(**fields: Any) -> Dict[str, Any]:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], **fields}


def _levels(value: Any, count: int) -> Any:
    for _ in range(count):
        value = {"note": value}
    return value


VALUES = {
    "text": EMAIL,
    "one level": _levels(EMAIL, 1),
    "three levels": _levels(EMAIL, 3),
    "list": [EMAIL],
    "list of pairs": [[EMAIL, 1.0]],
}

# Every key a key set of the walk names: a string under any of them must be replaced.
NAMED_KEYS = sorted(
    set().union(
        *(value for name, value in vars(request_walk).items() if name.isupper() and isinstance(value, frozenset))
    )
)

PLACES: Dict[str, Callable[[str, Any], Dict[str, Any]]] = {
    "request": lambda key, value: _chat(**{key: value}),
    "metadata": lambda key, value: _chat(metadata={key: value}),
    "message": lambda key, value: {"messages": [{"role": "user", "content": "hi", "extra": {key: value}}]},
    "tool input": lambda key, value: {
        "messages": [
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "n", "input": {key: value}}]}
        ]
    },
    "tool definition": lambda key, value: _chat(
        tools=[{"type": "function", "function": {"name": "f", "parameters": {"type": "object", key: value}}}]
    ),
    "gemini config": lambda key, value: {"contents": [{"parts": [{"text": "hi"}]}], "generationConfig": {key: value}},
    "prompt object": lambda key, value: {"prompt": {"id": "pmpt_1", key: value}},
    "document source": lambda key, value: {
        "messages": [
            {"role": "user", "content": [{"type": "document", "source": {"type": "text", "data": "hi", key: value}}]}
        ]
    },
}


@pytest.mark.parametrize("value", VALUES.values(), ids=VALUES.keys())
@pytest.mark.parametrize("place", PLACES.values(), ids=PLACES.keys())
def test_text_under_logit_bias_is_replaced(httpx_mock, vk, place, value):
    assert EMAIL not in _sent(httpx_mock, vk, place("logit_bias", value))


@pytest.mark.parametrize("key", sorted(request_walk.NUMERIC_SETTING_KEYS))
def test_text_under_a_numeric_setting_is_replaced(httpx_mock, vk, key):
    for count in (0, 1, 3):
        assert EMAIL not in _sent(httpx_mock, vk, _chat(metadata={key: _levels(EMAIL, count)}))


@pytest.mark.parametrize("place", PLACES.values(), ids=PLACES.keys())
def test_text_under_every_key_the_walk_names_is_replaced(place):
    from llm_shield_proxy.engines.pii_engine import pii_engine
    from llm_shield_proxy.engines.vault import Vault

    assert len(NAMED_KEYS) > 60
    missed = [
        (key, name)
        for key in NAMED_KEYS
        for name, value in VALUES.items()
        if EMAIL in json.dumps(pii_engine.redact_payload(place(key, value), Vault(synthetic=False)))
    ]
    assert missed == []


@pytest.mark.parametrize("value", VALUES.values(), ids=VALUES.keys())
def test_text_under_a_document_source_media_type_is_replaced(httpx_mock, vk, value):
    source = {"type": "text", "data": "hi", "media_type": value}
    body = {"messages": [{"role": "user", "content": [{"type": "document", "source": source}]}]}
    assert EMAIL not in _sent(httpx_mock, vk, body)


CARD = "4111" + "1111" + "1111" + "1111"


@pytest.mark.parametrize("bias", [{"50256": int(CARD)}, {CARD: 1}], ids=["weight out of range", "token id too long"])
def test_a_card_number_in_logit_bias_is_replaced(httpx_mock, vk, bias):
    assert CARD not in _sent(httpx_mock, vk, _chat(metadata={"logit_bias": bias}))


@pytest.mark.parametrize("value", VALUES.values(), ids=VALUES.keys())
def test_an_extra_body_that_is_not_an_object_is_scanned(httpx_mock, vk, value):
    assert EMAIL not in _sent(httpx_mock, vk, _chat(extra_body=value))


@pytest.mark.parametrize("field", ["version", "note", "messages"])
def test_the_other_fields_of_a_prompt_object_are_scanned(httpx_mock, vk, field):
    for count in (0, 1, 3):
        body = {"model": "gpt-4.1", "prompt": {"id": "pmpt_1", "variables": {"a": "b"}, field: _levels(EMAIL, count)}}
        assert EMAIL not in _sent(httpx_mock, vk, body, "/v1/responses")


ORDINARY_CHAT = _chat(
    logit_bias={"50256": -100, "15043": 2.5, "9906": 0},
    temperature=0.7, top_p=0.95, max_tokens=4096, max_completion_tokens=8192, seed=4155551234, n=1,
    logprobs=True, top_logprobs=5, stop=["\n\n"], user="tenant-42",
    response_format={
        "type": "json_schema",
        "json_schema": {
            "name": "answer", "strict": True,
            "schema": {"type": "object", "properties": {"total": {"type": "number", "maximum": 9999999999}}},
        },
    },
    tools=[
        {
            "type": "function",
            "function": {
                "name": "lookup", "description": "Find an order",
                "parameters": {"type": "object", "properties": {"order": {"type": "string"}}, "required": ["order"]},
            },
        }
    ],
    extra_body={"logit_bias": {"50256": -100}, "seed": 4155551234, "top_k": 40},
    metadata={"defaults": {"logit_bias": {"50256": -100, "100257": 100}, "seed": 4155551234}},
)
ORDINARY_RESPONSE = {
    "model": "gpt-4.1",
    "prompt": {"id": "pmpt_68a1b2c3d4e5f60718293a4b", "version": "12", "variables": {"city": "Paris"}},
    "input": "hi", "max_output_tokens": 256, "temperature": 0.2,
}


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize(
    ("path", "body"), [(CHAT, ORDINARY_CHAT), ("/v1/responses", ORDINARY_RESPONSE)], ids=["chat", "responses"]
)
def test_an_ordinary_request_is_forwarded_as_sent(httpx_mock, vk, monkeypatch, path, body, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    sent = _sent(httpx_mock, vk, body, path)

    # Key order and number spelling included.
    assert json.dumps(json.loads(sent)) == json.dumps(body)


# With the deep walk off, a conversation is scanned wherever it is.

CONVERSATION = {"messages": [{"role": "user", "content": f"Mail {EMAIL}"}]}
NESTED = {
    "in a field": _chat(vendor=CONVERSATION),
    "in a list": _chat(batch=[CONVERSATION, CONVERSATION]),
    "three levels down": _chat(vendor=_levels(CONVERSATION, 3)),
    "in a list of lists": _chat(vendor=[[{"items": [CONVERSATION]}]]),
    "with no top-level messages": {"instances": [CONVERSATION]},
    "in a field of extra_body": _chat(extra_body={"vendor": CONVERSATION}),
    "in a field of a prompt object": {"prompt": {"id": "p", **CONVERSATION}},
    "content parts": _chat(vendor={"messages": [{"role": "user", "content": [{"type": "text", "text": EMAIL}]}]}),
    "gemini": _chat(vendor={"contents": [{"parts": [{"text": EMAIL}]}]}),
    "cohere": _chat(vendor={"chat_history": [{"role": "USER", "message": EMAIL}]}),
    "system text beside it": _chat(vendor={"system": EMAIL, "messages": [{"role": "user", "content": "hi"}]}),
    "beside other items": _chat(vendor={"messages": ["note", {"role": "user", "content": EMAIL}]}),
    "in a field named like a schema container": _chat(vendor={"parameters": CONVERSATION}),
    "a message's name": {"messages": [{"role": "user", "name": EMAIL, "messages": []}]},
    "a message's reasoning": {"messages": [{"role": "assistant", "reasoning_content": EMAIL, "messages": []}]},
    "a message's tool calls": {
        "messages": [
            {
                "role": "assistant",
                "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": EMAIL}}],
                "messages": [],
            }
        ]
    },
}


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize("body", NESTED.values(), ids=NESTED.keys())
def test_a_nested_conversation_is_scanned(httpx_mock, vk, monkeypatch, body, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    assert EMAIL not in _sent(httpx_mock, vk, body)


def test_with_the_deep_walk_off_the_rest_of_an_unrecognised_field_goes_out_as_sent(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    vendor = {"note": EMAIL, "runs": [{"owner": EMAIL, "messages": [{"role": "user", "content": "hi"}]}]}
    body = _chat(vendor=vendor, metadata=_levels({"note": EMAIL}, 40))

    assert json.loads(_sent(httpx_mock, vk, body)) == body


SCHEMA = {
    "type": "object",
    "properties": {
        "messages": {
            "type": "array",
            "items": {"type": "string", "example": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
            "examples": [{"messages": [{"role": "user", "content": EMAIL}]}],
        },
        "contents": {"type": "string", "example": EMAIL},
    },
}


@pytest.mark.parametrize(
    "fields",
    [
        {"response_format": {"type": "json_schema", "json_schema": {"name": "a", "strict": True, "schema": SCHEMA}}},
        {"vendor": {"response_format": {"type": "json_schema", "json_schema": {"name": "a", "schema": SCHEMA}}}},
        {"vendor": {"tools": [{"name": "f", "input_schema": SCHEMA}, {"name": "g", "parameters": SCHEMA}]}},
        {"vendor": {"properties": {"messages": {"type": "array", "example": EMAIL}}}},
        {"vendor": {"messages": EMAIL, "contents": {"note": EMAIL}, "chat_history": [EMAIL, {"id": EMAIL}]}},
    ],
    ids=["response_format", "nested response_format", "tool schemas", "a schema fragment", "no message in the list"],
)
def test_with_the_deep_walk_off_a_field_named_messages_is_not_always_a_conversation(httpx_mock, vk, monkeypatch, fields):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    body = _chat(**fields)

    assert json.loads(_sent(httpx_mock, vk, body)) == body


def test_with_the_deep_walk_off_a_conversation_below_the_nesting_limit_is_refused(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    response = client.post(CHAT, headers=vk, json=_chat(vendor=_levels(CONVERSATION, 40)))

    assert response.status_code >= 400
    assert httpx_mock.get_requests() == []


def test_with_the_deep_walk_off_a_protected_field_is_left_alone(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    monkeypatch.setattr(settings, "PAYLOAD_PROTECTED_KEYS", "archive")
    body = _chat(vendor={"archive": CONVERSATION}, archive=CONVERSATION)

    assert json.loads(_sent(httpx_mock, vk, body)) == body
