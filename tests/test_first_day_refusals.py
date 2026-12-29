"""Uploads and websockets are refused with what to do, and Anthropic's address gets Anthropic's headers.

Requests go in over HTTP (or as a websocket handshake) and a stub transport records what goes out.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from starlette.testclient import WebSocketDenialResponse

from llm_shield_proxy.api import main
from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import settings

CLIENT, HELD, OWN = "sk-first-day-client", "held-first-day-0001", "sk-ant-first-day-own"
EMAIL = "maria.lopez@example.org"
AUTH = {"Authorization": f"Bearer {CLIENT}"}
UPLOAD = {"files": {"file": ("notes.txt", f"write to {EMAIL}".encode())}, "data": {"purpose": "assistants"}}
UPLOAD_PATHS = ["/v1/files", "/v1/audio/transcriptions", "/v1/images/edits", "/v1/uploads/upload_1/parts"]
MULTIPART = "Call the provider directly for uploads, or send the content as JSON."
REALTIME = "Connect this client to the provider directly, or use the provider's HTTP API through the proxy."
HANDSHAKE = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "eA=="}
ANTHROPIC = "https://api.anthropic.com"

client = TestClient(main.app)


@pytest.fixture(autouse=True)
def provider(monkeypatch, httpx_mock):
    values = {
        "UPSTREAM_API_KEY": HELD,
        "_valid_virtual_keys_set": frozenset({CLIENT}),
        "OVERRIDE_CLIENT_AUTH": False,
        "ENABLE_OPEN_BYOK_PASSTHROUGH": False,
        "_flattened_policies": {},
        "_policies_loaded": False,
    }
    for name, value in values.items():
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(json={"id": "x", "choices": [], "content": []}, is_reusable=True, is_optional=True)
    return httpx_mock


def _refused(response, status, code, advice):
    error = response.json()["error"]
    assert (response.status_code, error["code"], error["type"]) == (status, code, "invalid_request_error")
    assert "so nothing was sent" in error["message"] and advice in error["message"]


@pytest.mark.parametrize("path", UPLOAD_PATHS)
def test_a_multipart_upload_is_refused_with_what_to_do(path, provider):
    response = client.post(path, headers=AUTH, **UPLOAD)
    _refused(response, 400, "multipart_not_supported", MULTIPART)
    assert EMAIL not in response.text
    assert client.post(path, headers={"Authorization": "Bearer wrong"}, **UPLOAD).status_code == 401
    assert not provider.get_requests()


def test_an_upload_over_the_size_limit_gets_the_same_answer(provider, monkeypatch):
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 50)
    _refused(client.post("/v1/files", headers=AUTH, **UPLOAD), 400, "multipart_not_supported", MULTIPART)
    assert not provider.get_requests()


def test_another_body_that_is_not_json_keeps_its_message(provider):
    response = client.post("/v1/files", headers={**AUTH, "Content-Type": "text/plain"}, content=b"--x\r\nmultipart/form-data")
    assert (response.status_code, response.json()["error"]["message"]) == (400, "Invalid JSON body")
    assert not provider.get_requests()


def test_the_envoy_listener_refuses_a_multipart_upload_the_same_way():
    pytest.importorskip("betterproto")
    from llm_shield_proxy.api import ext_proc_pb as pb
    from llm_shield_proxy.api.grpc_service import _request_headers_response

    entries = [pb.HeaderValue(key=":path", value="/v1/files"), pb.HeaderValue(key="content-type", value="multipart/form-data; boundary=x")]
    answer = _request_headers_response(pb.HttpHeaders(headers=pb.HeaderMap(headers=entries))).immediate_response
    error = json.loads(answer.body)["error"]
    assert (int(answer.status.code), error["code"]) == (400, "multipart_not_supported") and MULTIPART in error["message"]


@pytest.mark.parametrize("path", ["/v1/realtime?model=gpt-realtime", "/v1/responses"])
def test_a_websocket_handshake_over_plain_http_is_refused(path, provider):
    """What the proxy gets from a server without a websocket package, as in the Docker image."""
    response = client.get(path, headers={**AUTH, **HANDSHAKE})
    _refused(response, 426, "websocket_not_supported", REALTIME)
    assert response.headers["upgrade"] == "HTTP/1.1"
    assert client.get(path, headers={"Authorization": "Bearer wrong", **HANDSHAKE}).status_code == 401
    assert not provider.get_requests()


@pytest.mark.parametrize("key, status", [(CLIENT, 426), ("wrong", 401)])
def test_a_websocket_from_the_server_is_refused_the_same_way(key, status, provider):
    with pytest.raises(WebSocketDenialResponse) as refused:
        with client.websocket_connect("/v1/realtime?model=gpt-realtime", headers={"Authorization": f"Bearer {key}"}):
            pass
    assert refused.value.status_code == status
    if status == 426:
        _refused(refused.value, 426, "websocket_not_supported", REALTIME)
    assert not provider.get_requests()


@pytest.mark.parametrize("path, extensions", [("/v1/realtime", {}), ("/v1/mcp", {"websocket.http.response": {}})])
def test_a_websocket_that_cannot_get_an_http_answer_is_closed_with_a_reason(path, extensions, provider):
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "websocket.connect"}

    scope = {"type": "websocket", "path": path, "raw_path": path.encode(), "query_string": b"", "headers": [],
             "extensions": extensions, "subprotocols": [], "scheme": "ws"}  # fmt: skip
    asyncio.run(main.app(scope, receive, send))
    assert [(message["type"], message["code"]) for message in sent] == [("websocket.close", 1008)]
    assert "no websocket support" in sent[0]["reason"]
    assert not provider.get_requests()


def _sent(provider):
    request = provider.get_requests()[-1]
    assert CLIENT not in str(request.headers.raw)
    return {name: request.headers[name] for name in (*KEY_HEADERS, "anthropic-version") if name in request.headers}


CALLS = {
    "a model list": ("GET", "/v1/models", None),
    "a batch deleted": ("DELETE", "/v1/messages/batches/b1", None),
    "a message for another model name": ("POST", "/v1/messages", {"model": "my-alias", "messages": [], "max_tokens": 5}),
    "a message for claude": ("POST", "/v1/messages", {"model": "claude-x", "messages": [], "max_tokens": 5}),
}
CLAUDE_CHAT = {"model": "claude-x", "messages": [{"role": "user", "content": "hi"}]}


@pytest.fixture(params=["", "/team-claude"], ids=["UPSTREAM_BASE_URL", "a named provider"])
def at_anthropic(request, monkeypatch):
    """The start of the path that leads to Anthropic's address, which the operator set in one of two ways."""
    if request.param:
        monkeypatch.setattr(settings, "EXTRA_PROVIDERS", f"team-claude={ANTHROPIC} TEAM_KEY")
        monkeypatch.setenv("TEAM_KEY", HELD)
    else:
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    return request.param


@pytest.mark.parametrize("name", CALLS)
def test_anthropics_own_paths_get_its_key_and_version_headers(name, at_anthropic, provider):
    method, path, body = CALLS[name]
    client.request(method, at_anthropic + path, json=body, headers=AUTH)
    assert _sent(provider) == {"x-api-key": HELD, "anthropic-version": settings.ANTHROPIC_API_VERSION}
    assert str(provider.get_requests()[-1].url) == ANTHROPIC + path
    client.request(method, at_anthropic + path, json=body, headers={**AUTH, "anthropic-version": "2099-01-01"})
    assert _sent(provider)["anthropic-version"] == "2099-01-01"


def test_a_converted_chat_gets_anthropics_headers(at_anthropic, provider):
    client.post(f"{at_anthropic}/v1/chat/completions", json=CLAUDE_CHAT, headers=AUTH)
    assert _sent(provider) == {"x-api-key": HELD, "anthropic-version": settings.ANTHROPIC_API_VERSION}
    assert str(provider.get_requests()[-1].url) == f"{ANTHROPIC}/v1/messages"


@pytest.mark.parametrize(
    "body, extra",
    [({**CLAUDE_CHAT, "model": "my-alias"}, {}), ({"messages": []}, {}), (CLAUDE_CHAT, {"X-Shield-Provider": "openai"})],
    ids=["another model name", "no model", "X-Shield-Provider"],
)
def test_a_chat_that_is_not_converted_keeps_its_bearer_key(body, extra, at_anthropic, provider):
    path = f"{at_anthropic}/v1/chat/completions"
    client.post(path, json=body, headers={**AUTH, **extra})
    assert _sent(provider) == {"authorization": f"Bearer {HELD}"}
    assert str(provider.get_requests()[-1].url) == f"{ANTHROPIC}/v1/chat/completions"
    client.post(path, json=body, headers={**AUTH, **extra, "anthropic-version": "2099-01-01"})
    assert _sent(provider) == {"authorization": f"Bearer {HELD}", "anthropic-version": "2099-01-01"}


def test_a_callers_own_key_goes_to_anthropic_in_x_api_key(provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    for headers in ({"x-api-key": OWN}, {"Authorization": f"Bearer {OWN}"}):
        client.get("/v1/models", headers=headers)
        assert _sent(provider) == {"x-api-key": OWN, "anthropic-version": settings.ANTHROPIC_API_VERSION}


@pytest.mark.parametrize("address", ["https://api.openai.com", "https://api.anthropic.com.example", "https://gateway.example/anthropic"])
def test_another_address_keeps_the_bearer_key(address, provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", address)
    client.get("/v1/models", headers=AUTH)
    assert _sent(provider) == {"authorization": f"Bearer {HELD}"}
