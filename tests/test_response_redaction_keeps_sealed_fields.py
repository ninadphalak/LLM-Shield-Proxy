"""Response redaction leaves sealed reasoning fields byte for byte.

With ENABLE_RESPONSE_PII_REDACTION on, every string in a reply was scanned except a few
structural keys. A thinking `signature`, a `redacted_thinking` block's `data`, a Responses
reasoning item's `encrypted_content` and a Gemini `thoughtSignature` are long base64, which
the entropy tier reads as a secret, so they were rewritten to `[SECRET_KEY_REDACTED]...` and
the provider rejected the turn when the client replayed it. They are opaque provider blobs,
not model text, and are now skipped by name (or, for `signature` and `data`, by the type of
the object they sit in, so a tool argument the model happens to call `signature` is still
scanned).
"""

from __future__ import annotations

import base64
import json
import random

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

GATEWAY = "https://llm-gateway.example.net"
EMAIL = "marta.kowalczyk@example.org"
SIG = base64.b64encode(random.Random(1).randbytes(384)).decode()
ENC = "gAAAAAB" + base64.urlsafe_b64encode(random.Random(2).randbytes(600)).decode()
DATA = base64.b64encode(random.Random(3).randbytes(512)).decode()

client = TestClient(app)


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-sealed-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GATEWAY)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "DEFAULT_UPSTREAM_PROVIDER", "openai")
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", False)
    return {"Authorization": f"Bearer {key}"}


ANTHROPIC_REPLY = {
    "id": "msg_1",
    "type": "message",
    "role": "assistant",
    "content": [
        {"type": "thinking", "thinking": f"The user is {EMAIL}.", "signature": SIG},
        {"type": "redacted_thinking", "data": DATA},
        {"type": "tool_use", "id": "toolu_1", "name": "send_mail", "input": {"signature": f"Regards, {EMAIL}"}},
        {"type": "text", "text": "Done."},
    ],
}
RESPONSES_REPLY = {
    "id": "resp_1",
    "object": "response",
    "output": [
        {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": f"mail {EMAIL}"}], "encrypted_content": ENC},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]},
    ],
}
CHAT_REPLY = {
    "id": "chatcmpl-1",
    "object": "chat.completion",
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "ok",
                "reasoning_details": [
                    {"type": "reasoning.text", "text": f"user {EMAIL}", "signature": SIG},
                    {"type": "reasoning.encrypted", "data": DATA},
                ],
            },
            "finish_reason": "stop",
        }
    ],
}
GEMINI_REPLY = {
    "candidates": [{"content": {"role": "model", "parts": [{"text": f"For {EMAIL}", "thoughtSignature": SIG}]}}]
}


def _post(httpx_mock, vk, path: str, reply: dict, body: dict) -> dict:
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}{path}", json=reply)
    response = client.post(path, headers=vk, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def test_anthropic_thinking_signature_and_redacted_thinking_are_kept(httpx_mock, vk):
    reply = _post(httpx_mock, vk, "/v1/messages", ANTHROPIC_REPLY, {"model": "claude-x", "messages": [{"role": "user", "content": "hi"}]})

    blocks = reply["content"]
    assert blocks[0]["signature"] == SIG
    assert blocks[1]["data"] == DATA
    # Model text is still scanned, a tool argument named `signature` included.
    assert EMAIL not in blocks[0]["thinking"]
    assert EMAIL not in blocks[2]["input"]["signature"]


def test_responses_encrypted_reasoning_is_kept(httpx_mock, vk):
    reply = _post(httpx_mock, vk, "/v1/responses", RESPONSES_REPLY, {"model": "o4-mini", "input": "hi"})

    assert reply["output"][0]["encrypted_content"] == ENC
    assert EMAIL not in json.dumps(reply)


def test_chat_reasoning_details_signature_and_encrypted_data_are_kept(httpx_mock, vk):
    reply = _post(httpx_mock, vk, "/v1/chat/completions", CHAT_REPLY, {"model": "m", "messages": [{"role": "user", "content": "hi"}]})

    details = reply["choices"][0]["message"]["reasoning_details"]
    assert details[0]["signature"] == SIG
    assert details[1]["data"] == DATA
    assert EMAIL not in details[0]["text"]


def test_gemini_thought_signature_is_kept(httpx_mock, vk):
    path = "/v1beta/models/gemini-2.5-pro:generateContent"
    reply = _post(httpx_mock, vk, path, GEMINI_REPLY, {"contents": [{"parts": [{"text": "hi"}]}]})

    part = reply["candidates"][0]["content"]["parts"][0]
    assert part["thoughtSignature"] == SIG
    assert EMAIL not in part["text"]


def test_a_retrieved_response_keeps_encrypted_reasoning(httpx_mock, vk):
    """GET /v1/responses/{id} goes through the pass-through reply path."""
    httpx_mock.add_response(method="GET", url=f"{GATEWAY}/v1/responses/resp_1", json=RESPONSES_REPLY)

    reply = client.get("/v1/responses/resp_1", headers=vk).json()

    assert reply["output"][0]["encrypted_content"] == ENC


def _sse(*events: dict) -> bytes:
    return b"".join(
        f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode() for event in events
    )


def test_a_streamed_signature_and_redacted_thinking_are_kept(httpx_mock, vk):
    stream = _sse(
        {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "content": []}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "thinking it over"}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": SIG}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "redacted_thinking", "data": DATA}},
        {"type": "content_block_stop", "index": 1},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    )
    httpx_mock.add_response(
        method="POST", url=f"{GATEWAY}/v1/messages", content=stream, headers={"content-type": "text/event-stream"}
    )

    response = client.post(
        "/v1/messages", headers=vk, json={"model": "claude-x", "stream": True, "messages": [{"role": "user", "content": "hi"}]}
    )

    events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
    signatures = [e["delta"]["signature"] for e in events if e.get("delta", {}).get("type") == "signature_delta"]
    blocks = [e["content_block"] for e in events if e.get("type") == "content_block_start"]
    assert "".join(signatures) == SIG
    assert [b.get("data") for b in blocks if b["type"] == "redacted_thinking"] == [DATA]


def test_a_replayed_turn_carries_the_signature_byte_for_byte(httpx_mock, vk):
    """The reply's signature, sent back on the next turn, reaches the provider unchanged."""
    first = _post(httpx_mock, vk, "/v1/messages", ANTHROPIC_REPLY, {"model": "claude-x", "messages": [{"role": "user", "content": "hi"}]})
    replay = {
        "model": "claude-x",
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": first["content"][:2]},
            {"role": "user", "content": "go on"},
        ],
    }
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}/v1/messages", json={"content": []})

    client.post("/v1/messages", headers=vk, json=replay)

    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["content"]
    assert sent[0]["signature"] == SIG
    assert sent[1]["data"] == DATA


def test_the_stateless_branch_keeps_sealed_fields(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)

    reply = _post(
        httpx_mock,
        vk,
        "/v1/messages",
        ANTHROPIC_REPLY,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "model": "claude-x", "params": {"arguments": {"q": "hi"}}},
    )

    assert reply["content"][0]["signature"] == SIG
    assert reply["content"][1]["data"] == DATA
