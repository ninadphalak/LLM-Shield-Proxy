"""What the proxy does when the client fails: disconnects, slow bodies, bodies at the limit.

A client that goes away must not leave a provider connection or a task behind. A client
that sends its body slowly must not hold a worker past REQUEST_BODY_TIMEOUT_SECONDS, on
every route that reads a request body. A body at the size limit is handled the same way
whatever its content type, and never reaches the provider unscanned.
"""

from __future__ import annotations

import asyncio
import json
import socket
import time
from typing import Iterator

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.metrics import llm_shield_sse_active_streams
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, chat_chunk, chat_reply, wait_until

EMAIL = "jane.doe@example.com"
BYOK = "sk-proj-reliability-test-key"
VIRTUAL_KEY = "vk-reliability-client-test"


@pytest.fixture(scope="module")
def stub() -> Iterator[StubProvider]:
    server = StubProvider()
    yield server
    server.close()


@pytest.fixture(scope="module")
def proxy() -> Iterator[ProxyServer]:
    settings.ENABLE_EXT_PROC = False
    server = ProxyServer(app)
    yield server
    server.stop()


@pytest.fixture(autouse=True)
def configured(monkeypatch, stub):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 20.0)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))


def _post_raw(
    port: int, path: str, headers: dict, body: bytes, pause: float, piece: int, method: str = "POST"
) -> socket.socket:
    """Sends the request head, then the body `piece` bytes at a time, `pause` seconds apart.

    Returns the socket with whatever the proxy answered still unread. Stops sending as
    soon as the proxy answers or closes.
    """
    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    head = [f"{method} {path} HTTP/1.1", "Host: 127.0.0.1", f"Content-Length: {len(body)}"]
    head += [f"{k}: {v}" for k, v in headers.items()]
    sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode())
    sock.setblocking(False)
    for start in range(0, len(body), piece):
        try:
            if sock.recv(1, socket.MSG_PEEK):
                break
        except BlockingIOError:
            pass
        except OSError:
            break
        try:
            sock.sendall(body[start : start + piece])
        except OSError:
            break
        time.sleep(pause)
    sock.setblocking(True)
    return sock


def _status(sock: socket.socket) -> int:
    data = b""
    while b"\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    return int(data.split(b" ", 2)[1]) if data else 0


# --- disconnects --------------------------------------------------------------------


def test_client_that_leaves_mid_request_releases_the_provider_connection(proxy, stub):
    async def slow(conn: StubConnection) -> None:
        await asyncio.sleep(15)
        await conn.json_reply(chat_reply("late"))

    stub.reset(slow)
    tasks_before = proxy.tasks()
    with pytest.raises(httpx.ReadTimeout):
        httpx.post(
            proxy.url + "/v1/chat/completions",
            headers={"Authorization": f"Bearer {BYOK}"},
            json={"model": "m", "messages": [{"role": "user", "content": "hello"}]},
            timeout=1.0,
        )
    assert wait_until(lambda: len(stub.connections) == 1, 5)
    # The provider connection is closed soon after the client left, not when the
    # provider finally answers 15 s later.
    assert wait_until(stub.all_closed, 5)
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)


def test_client_that_leaves_mid_stream_releases_the_provider_connection(proxy, stub):
    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        while True:
            await conn.chunk(chat_chunk("more "))
            await asyncio.sleep(0.05)

    stub.reset(forever)
    tasks_before = proxy.tasks()
    streams_before = llm_shield_sse_active_streams._value.get()
    with httpx.stream(
        "POST",
        proxy.url + "/v1/chat/completions",
        headers={"Authorization": f"Bearer {BYOK}"},
        json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "hello"}]},
        timeout=10.0,
    ) as response:
        for _ in response.iter_bytes():
            break
    assert wait_until(stub.all_closed, 5)
    assert wait_until(lambda: llm_shield_sse_active_streams._value.get() == streams_before, 5)
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)


# --- slow bodies --------------------------------------------------------------------

_ROUTES = {
    "chat": ("POST", "/v1/chat/completions", {"Authorization": f"Bearer {BYOK}"}),
    "non-post": ("PUT", "/v1/files/f1", {"Authorization": f"Bearer {BYOK}"}),
    "guard": ("POST", "/v1/guard/redact", {"Authorization": f"Bearer {VIRTUAL_KEY}"}),
    "guard-rehydrate": ("POST", "/v1/guard/rehydrate", {"Authorization": f"Bearer {VIRTUAL_KEY}"}),
    "guard-rehydrate-stream": ("POST", "/v1/guard/rehydrate/stream", {"Authorization": f"Bearer {VIRTUAL_KEY}"}),
    "mcp": ("POST", "/v1/mcp", {"X-Shield-Virtual-Key": VIRTUAL_KEY}),
}


@pytest.mark.parametrize("route", sorted(_ROUTES))
def test_slow_body_is_cut_at_the_total_body_deadline(proxy, stub, monkeypatch, route):
    """Each piece arrives well inside the per-piece timeout; only a total deadline stops it."""
    monkeypatch.setattr(settings, "REQUEST_BODY_TIMEOUT_SECONDS", 2.0, raising=False)
    stub.reset(lambda conn: conn.json_reply(chat_reply("ok")))
    method, path, headers = _ROUTES[route]
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": "x" * 200}]}).encode()
    headers = {**headers, "Content-Type": "application/json"}
    started = time.monotonic()
    sock = _post_raw(proxy.port, path, headers, body, pause=0.5, piece=10, method=method)
    status = _status(sock)
    elapsed = time.monotonic() - started
    assert status == 408, status
    assert elapsed < 6.0, elapsed
    assert stub.requests == []


def test_a_body_sent_at_normal_speed_is_unaffected(proxy, stub, monkeypatch):
    """Control: a body that arrives in pieces within the deadline goes through."""
    monkeypatch.setattr(settings, "REQUEST_BODY_TIMEOUT_SECONDS", 5.0, raising=False)

    async def reply(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply(conn.json["messages"][0]["content"]))

    stub.reset(reply)
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}).encode()
    sock = _post_raw(
        proxy.port,
        "/v1/chat/completions",
        {"Authorization": f"Bearer {BYOK}", "Content-Type": "application/json"},
        body,
        pause=0.05,
        piece=20,
    )
    assert _status(sock) == 200
    assert EMAIL not in stub.all_received()


@pytest.fixture(scope="module")
def webhook_server() -> Iterator[ProxyServer]:
    """The Kubernetes admission webhook, mounted only with ENABLE_K8S_WEBHOOK."""
    from fastapi import FastAPI

    from llm_shield_proxy.api.webhook import webhook_router

    webhook_app = FastAPI()
    webhook_app.include_router(webhook_router)
    server = ProxyServer(webhook_app)
    yield server
    server.stop()


def _admission_review() -> bytes:
    return json.dumps({"request": {"uid": "u-1", "object": {
        "metadata": {"labels": {"llm-shield.io/inject": "true"}, "annotations": {"pad": "p" * 400}},
        "spec": {"containers": [{"name": "app"}]},
    }}}).encode()


def test_slow_body_on_the_admission_webhook_is_cut_at_the_body_deadline(webhook_server, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_BODY_TIMEOUT_SECONDS", 2.0, raising=False)
    monkeypatch.setattr(settings, "K8S_WEBHOOK_AUTH_TOKEN", None)
    started = time.monotonic()
    sock = _post_raw(webhook_server.port, "/v1/k8s/mutate", {"Content-Type": "application/json"},
                     _admission_review(), pause=0.5, piece=10)
    assert _status(sock) == 408
    assert time.monotonic() - started < 6.0


def test_admission_webhook_body_has_a_size_limit(webhook_server, monkeypatch):
    monkeypatch.setattr(settings, "K8S_WEBHOOK_AUTH_TOKEN", None)
    response = httpx.post(webhook_server.url + "/v1/k8s/mutate", content=b"{" + b" " * (17 * 1024 * 1024) + b"}",
                          headers={"Content-Type": "application/json"}, timeout=30)
    assert response.status_code == 413


def test_admission_webhook_at_normal_speed_is_unchanged(webhook_server, monkeypatch):
    """Control: a review sent in pieces within the deadline still gets its patch."""
    monkeypatch.setattr(settings, "REQUEST_BODY_TIMEOUT_SECONDS", 5.0, raising=False)
    monkeypatch.setattr(settings, "K8S_WEBHOOK_AUTH_TOKEN", None)
    response = httpx.post(webhook_server.url + "/v1/k8s/mutate", content=_admission_review(),
                          headers={"Content-Type": "application/json"}, timeout=30)
    assert response.status_code == 200
    assert response.json()["response"]["patchType"] == "JSONPatch"


# --- bodies at the size limit -------------------------------------------------------

_CONTENT_TYPES = [
    "application/json",
    "text/plain",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=xyz",
    "application/octet-stream",
]


def _json_body_of_size(size: int) -> bytes:
    """A chat body of exactly `size` bytes that carries EMAIL."""
    shell = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"{EMAIL} "}]})
    pad = size - len(shell.encode())
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"{EMAIL} " + "a" * pad}]}).encode()
    assert len(body) == size
    return body


@pytest.mark.parametrize("content_type", _CONTENT_TYPES)
@pytest.mark.parametrize("extra", [0, 1], ids=["at-limit", "one-over"])
def test_body_at_the_size_limit_is_handled_alike_for_every_content_type(proxy, stub, monkeypatch, content_type, extra):
    limit = 64 * 1024
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", limit)

    async def echo(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply("ok"))

    stub.reset(echo)
    body = _json_body_of_size(limit + extra)
    response = httpx.post(
        proxy.url + "/v1/chat/completions",
        headers={"Authorization": f"Bearer {BYOK}", "Content-Type": content_type},
        content=body,
        timeout=30,
    )
    if content_type.startswith("multipart/"):
        # An upload is refused by this header, whatever its size.
        assert (response.status_code, response.json()["error"]["code"]) == (400, "multipart_not_supported")
        assert stub.requests == []
    elif extra:
        assert response.status_code == 413
        assert stub.requests == []
    else:
        # The proxy parses any other body as JSON whatever the header says.
        assert response.status_code == 200, response.text
        assert len(stub.requests) == 1
    assert EMAIL not in stub.all_received()
