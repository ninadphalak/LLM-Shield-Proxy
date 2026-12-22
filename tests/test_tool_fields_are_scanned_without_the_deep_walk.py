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


def _sent(httpx_mock, headers, body: Any) -> Any:
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    response = client.post("/v1/chat/completions", headers=headers, content=json.dumps(body))
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


@pytest.mark.parametrize("name", BODIES)
def test_values_are_replaced_with_the_deep_walk_off(httpx_mock, vk, monkeypatch, name):
    with_it_on = _sent(httpx_mock, vk, BODIES[name](EMAIL))
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    sent = _sent(httpx_mock, vk, BODIES[name](EMAIL))
    assert EMAIL not in json.dumps(sent)
    assert sent == with_it_on


@pytest.mark.parametrize("name", BODIES)
def test_a_body_with_nothing_to_replace_arrives_as_sent(httpx_mock, vk, monkeypatch, name):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    assert _sent(httpx_mock, vk, BODIES[name]("the depot")) == BODIES[name]("the depot")
