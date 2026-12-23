"""ENABLE_DEEP_PAYLOAD_REDACTION=false leaves out unrecognised fields, not tool definitions and results.

Bedrock Converse sends its tool definitions in `toolConfig`, Cohere v1 its tool results in
`tool_results`. Both are scanned with the setting off exactly as with it on.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI = "https://api.openai.com"
CARD = 4111111111111111
EMAIL = "marta.kowalczyk@example.org"
client = TestClient(app)


@pytest.fixture
def vk(monkeypatch):
    key = "vk-tool-fields"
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


def _converse(text: str) -> Any:
    schema = {
        "type": "object",
        "properties": {"to": {"type": "string", "description": f"Default {text}", "enum": [text], "maxLength": CARD}},
    }
    spec = {"name": "send_mail", "description": f"Ask {text}", "inputSchema": {"json": schema}}
    return {
        "messages": [{"role": "user", "content": [{"text": "hi"}]}],
        "toolConfig": {"tools": [{"toolSpec": spec}, {"cachePoint": {"type": "default"}}], "toolChoice": {"tool": {"name": "send_mail"}}},
    }


def _cohere(text: str) -> Any:
    call = {"name": "send_mail", "parameters": {"to": text}}
    return {"message": "hi", "tool_results": [{"call": call, "outputs": [{"status": f"sent to {text}"}, {"to": [text]}]}]}


def _gemini(text: str) -> Any:
    calling = {"mode": "ANY", "allowedFunctionNames": ["send_mail"]}
    return {"contents": [{"parts": [{"text": "hi"}]}], "tool_config": {"functionCallingConfig": calling, "note": text}}


BODIES = {"converse toolConfig": _converse, "cohere tool_results": _cohere, "gemini tool_config": _gemini}
CHAT = "/v1/chat/completions"
# Every form of the route a client of the provider calls.
ROUTES = {
    "converse toolConfig": [
        "/model/us.anthropic.claude-sonnet-4-v1:0/converse", "/model/us.anthropic.claude-sonnet-4-v1%3A0/converse-stream",
        "/model/arn:aws:bedrock:us-east-1:123456789012:inference-profile%2Fus.anthropic.claude-v1:0/converse",
        "/bedrock/model/amazon.nova-pro-v1:0/converse",
    ],
    "cohere tool_results": ["/v1/chat"],
    "gemini tool_config": ["/v1beta/models/gemini-2.5-flash:generateContent", "/v1/models/g:streamGenerateContent"],
}
OWN_ROUTES = [(name, route) for name, routes in ROUTES.items() for route in routes]


def _sent(httpx_mock, headers, body: Any, route: str = CHAT) -> Any:
    httpx_mock.add_response(method="POST", json={"choices": []})
    response = client.post(route, headers=headers, content=json.dumps(body))
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


@pytest.mark.parametrize(("name", "route"), [*OWN_ROUTES, *((name, CHAT) for name in BODIES)])
def test_values_are_replaced_with_the_deep_walk_off(httpx_mock, vk, monkeypatch, name, route):
    with_it_on = _sent(httpx_mock, vk, BODIES[name](EMAIL), route)
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    sent = _sent(httpx_mock, vk, BODIES[name](EMAIL), route)
    assert EMAIL not in json.dumps(sent)
    assert sent == with_it_on


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize(("name", "route"), OWN_ROUTES)
def test_a_body_with_nothing_to_replace_arrives_as_sent(httpx_mock, vk, monkeypatch, name, route, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    assert _sent(httpx_mock, vk, BODIES[name]("the depot"), route) == BODIES[name]("the depot")


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize("route", [CHAT, "/v1/messages", "/v1/chat", "/model/x/unknown"])
def test_a_converse_schema_bound_on_another_route_is_a_number_like_any_other(httpx_mock, vk, monkeypatch, route, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    sent = _sent(httpx_mock, vk, _converse("the depot"), route)
    expected = _converse("the depot")
    expected["toolConfig"]["tools"][0]["toolSpec"]["inputSchema"]["json"]["properties"]["to"]["maxLength"] = "[CREDIT_CARD_1]"
    assert sent == expected


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize(("name", "route"), OWN_ROUTES)
def test_a_card_number_outside_a_schema_is_replaced_on_the_own_route(httpx_mock, vk, monkeypatch, name, route, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    body = BODIES[name]("the depot")
    data = {"seed": CARD, "maximum": CARD, "parameters": {"card": CARD}}
    if name == "converse toolConfig":
        body["toolConfig"]["note"] = body["toolConfig"]["tools"][0]["toolSpec"]["note"] = data
    elif name == "cohere tool_results":
        body["tool_results"][0]["call"]["parameters"] = body["tool_results"][0]["outputs"][0] = data
    else:
        body["tool_config"]["note"] = data
    sent = json.dumps(_sent(httpx_mock, vk, body, route))
    assert sent.count(str(CARD)) == (1 if name == "converse toolConfig" else 0)  # the bound in its schema
    assert "[CREDIT_CARD_1]" in sent
