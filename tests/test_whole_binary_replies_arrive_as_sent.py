"""A whole reply that is not text reaches the client byte for byte, whatever type it names.

Text is valid UTF-8 without a NUL byte. It is restored, and scanned where replies are scanned.
"""

from __future__ import annotations

import json
import random

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import PROFILES, settings

client = TestClient(app)
UPSTREAM = "https://api.openai.com"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "binary-reply-test"}
EMAIL = "maria.keller@example.com"
OWN = "kim4821@northwind.io"  # written by the model, not by the caller
ASK = {"model": "m", "messages": [{"role": "user", "content": EMAIL}]}
EVERY_BYTE = bytes(range(256))
BODIES = {
    "empty": b"",
    "every byte": EVERY_BYTE,
    "an address between": EVERY_BYTE + OWN.encode() + EVERY_BYTE,
    "silence": bytes(4800),
    "3 MB": EVERY_BYTE + random.Random(5).randbytes(3_000_000),
}
TYPES = ["audio/mpeg", "audio/wav", "image/png", "application/pdf", "application/octet-stream", None, "text/plain", "image/svg+xml"]


@pytest.fixture(autouse=True, params=["balanced", "strict", "permissive"])
def profile(request, monkeypatch):
    for name, value in PROFILES[request.param].items():
        monkeypatch.setattr(settings, name, value)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    return request.param


def _head(kind: str | None) -> dict:
    return {"content-type": kind} if kind else {}


def _is_as_sent(reply: httpx.Response, kind: str | None, body: bytes) -> None:
    assert reply.status_code == 200
    assert reply.content == body
    assert reply.headers.get("content-type") == kind
    assert reply.headers["content-length"] == str(len(body))


@pytest.mark.parametrize("kind", TYPES)
@pytest.mark.parametrize("name", BODIES)
@pytest.mark.parametrize("method", ["POST", "GET", "PUT", "PATCH", "DELETE"])
def test_a_binary_reply_arrives_as_sent(httpx_mock, method, name, kind):
    if method != "POST" and name == "3 MB":
        pytest.skip("one method is enough for the size")
    httpx_mock.add_response(headers=_head(kind), content=BODIES[name])
    asked = {} if method in ("GET", "DELETE") else {"json": ASK}
    _is_as_sent(client.request(method, "/v1/audio/speech", headers=BYOK, **asked), kind, BODIES[name])


@pytest.mark.parametrize("failover", [False, True])
def test_a_binary_reply_after_a_failed_attempt(httpx_mock, monkeypatch, failover):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0 if failover else 1)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", "https://fallback.example.com" if failover else None)
    monkeypatch.setattr("llm_shield_proxy.api.main._retry_delay", lambda _err, attempt, limit: 0 if attempt < limit else None)
    httpx_mock.add_response(status_code=503)
    httpx_mock.add_response(headers=_head("audio/mpeg"), content=EVERY_BYTE)
    _is_as_sent(client.post("/v1/audio/speech", headers=BYOK, json=ASK), "audio/mpeg", EVERY_BYTE)
    assert httpx_mock.get_requests()[1].url.host == ("fallback.example.com" if failover else "api.openai.com")


@pytest.mark.parametrize("kind", [*TYPES, "application/json"])
@pytest.mark.parametrize("method", ["POST", "PUT"])
@pytest.mark.parametrize("shape", ["text", "JSON"])
def test_text_of_any_type_is_restored_and_scanned(httpx_mock, profile, method, kind, shape):
    def answer(request: httpx.Request) -> httpx.Response:
        text = f"<svg><text>caf\u00e9 {json.loads(request.content)['messages'][0]['content']} or {OWN} .</text></svg>"
        body = json.dumps({"choices": [{"message": {"content": text}}]}) if shape == "JSON" else text
        return httpx.Response(200, headers=_head(kind), content=body.encode())

    httpx_mock.add_callback(answer)
    reply = client.request(method, "/v1/chat/completions", headers=BYOK, json=ASK)
    got = reply.json()["choices"][0]["message"]["content"] if shape == "JSON" else reply.content.decode()
    assert EMAIL in got and "caf\u00e9" in got
    assert (OWN in got) is (profile != "strict")


@pytest.mark.parametrize("kind", ["application/json", "application/problem+json; charset=utf-8"])
@pytest.mark.parametrize("method", ["POST", "GET"])
def test_json_that_is_not_text_is_refused_where_replies_are_scanned(httpx_mock, caplog, profile, method, kind):
    body = b'{"a": "caf\xe9 ' + OWN.encode() + b'"}'
    httpx_mock.add_response(headers=_head(kind), content=body)
    reply = client.request(method, "/v1/chat/completions", headers=BYOK, **({"json": ASK} if method == "POST" else {}))
    if profile != "strict":
        return _is_as_sent(reply, kind, body)
    assert reply.status_code == 502
    assert reply.json()["error"]["code"] == "reply_json_not_text"
    assert "labelled JSON" in reply.json()["error"]["message"]
    assert OWN not in reply.text + caplog.text


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_json_that_is_not_text_is_passed_on_under_fail_open(httpx_mock, monkeypatch, caplog, method):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    body = b'{"a": "caf\xe9 ' + OWN.encode() + b'"}'
    httpx_mock.add_response(status_code=201, headers=_head("application/json"), content=body)
    reply = client.request(method, "/v1/chat/completions", headers=BYOK, **({"json": ASK} if method == "POST" else {}))
    assert (reply.status_code, reply.content) == (201, body)
    assert "forwarding it unscanned" in caplog.text and OWN not in caplog.text


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_utf8_with_a_nul_byte(httpx_mock, profile, method):
    """No text on POST. The other methods scan it as text."""
    body = f"a\0b {OWN} .".encode()
    httpx_mock.add_response(headers=_head("text/plain"), content=body)
    reply = client.request(method, "/v1/chat/completions", headers=BYOK, **({"json": ASK} if method == "POST" else {}))
    if method == "GET" and profile == "strict":
        assert OWN.encode() not in reply.content and reply.content.startswith(b"a\0b ")
    else:
        _is_as_sent(reply, "text/plain", body)
