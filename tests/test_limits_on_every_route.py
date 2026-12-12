"""The provider time and size limits hold on every route that reads from a provider.

`/v1/mcp` forwards tool calls to an MCP server and reads its reply; a streamed request
reads the provider's error body before the stream starts; a Gemini stream without
`alt=sse` (one JSON array) carries no `"stream"` field, so the proxy reads it as one reply. Each of these reads is
bounded like a non-streamed provider reply, and each is stopped when the proxy drains.
A `/v1/mcp` call is also stopped when its client disconnects, as on the provider routes.
Over real sockets: the app under uvicorn, a localhost stub for the provider and the
MCP server.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
import time
from typing import Any, Iterator, List, Tuple

import httpx
import pytest

from llm_shield_proxy.api import mcp_router as mcp_router_module
from llm_shield_proxy.api import upstream_io
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.egress_guard import PinnedTarget
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver
from tests.fault_harness import (
    ProxyServer,
    StalledTLSServer,
    StubConnection,
    StubProvider,
    chat_chunk,
    chat_reply,
    sse_events,
    wait_until,
)

EMAIL = "jane.doe@example.com"
KEY = "sk-proj-reliability-test-key"
VIRTUAL_KEY = "vk-reliability-limits-test"
TIMEOUT = 1.0  # HTTP_TIMEOUT_SECONDS in these tests
SLACK = 2.5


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
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(settings, "HTTP_CONNECT_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))


# --- /v1/mcp: the MCP server's reply -------------------------------------------------


class _AllowAll(BasePolicyResolver):
    async def resolve_policy(self, virtual_key: str) -> dict:
        return {"allowed_tools": ["lookup"], "blocked_tools": []}


def _route_mcp_to(monkeypatch, base_url: str) -> None:
    """Routes /v1/mcp to `base_url`. The egress gate refuses loopback by design, so the
    check is replaced by one that pins that local address."""

    async def pinned(url: str, policy: Any = None, **_: Any) -> PinnedTarget:
        return PinnedTarget(url=base_url + "/mcp", headers={}, extensions={}, host="127.0.0.1", ip="127.0.0.1")

    monkeypatch.setattr(mcp_router_module, "resolve_pinned_target", pinned)
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _AllowAll()


@pytest.fixture
def mcp_to_stub(monkeypatch, stub) -> Iterator[None]:
    _route_mcp_to(monkeypatch, stub.url)
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _mcp_call(proxy: ProxyServer, timeout: float = 30.0) -> httpx.Response:
    return httpx.post(
        proxy.url + "/v1/mcp",
        headers={"X-Shield-Virtual-Key": VIRTUAL_KEY, "X-Shield-Upstream-URL": "https://mcp.example.com/mcp"},
        json={"jsonrpc": "2.0", "id": 7, "method": "tools/call",
              "params": {"name": "lookup", "arguments": {"q": "status"}}},
        timeout=timeout,
    )


def _mcp_result(text: str) -> dict:
    return {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": text}]}}


def test_mcp_reply_larger_than_the_cap_is_refused(proxy, stub, monkeypatch, mcp_to_stub):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1024 * 1024)
    total = 32 * 1024 * 1024
    sent = {"bytes": 0}

    async def huge_reply(conn: StubConnection) -> None:
        await conn.head(200, {"content-type": "application/json", "content-length": str(total)})
        await conn.send(b'{"jsonrpc": "2.0", "id": 7, "result": {"pad": "')
        block = b"p" * 65536
        while sent["bytes"] < total:
            await conn.send(block)
            sent["bytes"] += len(block)

    stub.reset(huge_reply)
    response = _mcp_call(proxy)
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 7 and "result" not in body
    assert body["error"]["message"]
    assert wait_until(stub.all_closed, 10)
    # The proxy stopped reading at the cap; the socket buffers hold the rest.
    assert sent["bytes"] < total // 4, sent["bytes"]


def test_mcp_reply_trickled_past_the_total_timeout_is_cut(proxy, stub, mcp_to_stub):
    """Each byte arrives inside the read timeout, so only a total deadline stops it."""

    async def trickle(conn: StubConnection) -> None:
        body = json.dumps(_mcp_result("x" * 200)).encode()
        await conn.head(200, {"content-type": "application/json", "content-length": str(len(body))})
        for i in range(len(body)):
            await conn.send(body[i : i + 1])
            await asyncio.sleep(TIMEOUT / 3)

    stub.reset(trickle)
    started = time.monotonic()
    response = _mcp_call(proxy)
    assert time.monotonic() - started < TIMEOUT + SLACK
    body = response.json()
    assert "result" not in body and body["error"]["message"]
    assert wait_until(stub.all_closed, 5)


def test_mcp_reply_under_the_limits_is_unchanged(proxy, stub, monkeypatch, mcp_to_stub):
    """Control: an ordinary MCP reply, scrubbed as before."""
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1024 * 1024)

    async def reply(conn: StubConnection) -> None:
        await conn.json_reply(_mcp_result(f"Owner: {EMAIL}"))

    stub.reset(reply)
    response = _mcp_call(proxy)
    assert response.status_code == 200
    text = response.json()["result"]["content"][0]["text"]
    assert text.startswith("Owner: ")
    assert EMAIL not in text  # tool output is scrubbed one way, as before
    assert stub.requests[0]["path"] == "/mcp"


def test_mcp_call_waiting_at_drain_is_stopped(proxy, stub, monkeypatch, mcp_to_stub):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)

    async def never(conn: StubConnection) -> None:
        await asyncio.sleep(60)

    stub.reset(never)
    started = time.monotonic()
    results: dict = {}

    async def call() -> None:
        async with httpx.AsyncClient() as client:
            results["response"] = await client.post(
                proxy.url + "/v1/mcp",
                headers={"X-Shield-Virtual-Key": VIRTUAL_KEY, "X-Shield-Upstream-URL": "https://mcp.example.com/mcp"},
                json={"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                      "params": {"name": "lookup", "arguments": {}}},
                timeout=30,
            )

    async def scenario() -> None:
        task = asyncio.ensure_future(call())
        while not stub.requests:
            await asyncio.sleep(0.05)
        proxy.loop.call_soon_threadsafe(upstream_io.stop_all_exchanges)
        await task

    asyncio.run(scenario())
    assert time.monotonic() - started < 5.0
    body = results["response"].json()
    assert "result" not in body and body["error"]["message"]


class _Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: List[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def proxy_logs() -> Iterator[_Lines]:
    """Audit records and the proxy's and uvicorn's own log lines, as they are written."""
    lines = _Lines()
    names = ("llm_shield.audit", "llm_shield_proxy", "uvicorn.error", "")
    for name in names:
        logging.getLogger(name).addHandler(lines)
    # Their INFO lines say that a request was stopped because its client left.
    route_loggers = [logging.getLogger(name) for name in (mcp_router_module.__name__, "llm_shield_proxy.api.main")]
    levels = [route_logger.level for route_logger in route_loggers]
    for route_logger in route_loggers:
        route_logger.setLevel(logging.INFO)
    yield lines
    for route_logger, level in zip(route_loggers, levels):
        route_logger.setLevel(level)
    for name in names:
        logging.getLogger(name).removeHandler(lines)


def _mcp_client_leaves(proxy: ProxyServer, body: Any) -> None:
    with pytest.raises(httpx.ReadTimeout):
        httpx.post(
            proxy.url + "/v1/mcp",
            headers={"X-Shield-Virtual-Key": VIRTUAL_KEY, "X-Shield-Upstream-URL": "https://mcp.example.com/mcp"},
            json=body,
            timeout=1.0,
        )


def _no_failure_logged(lines: _Lines) -> None:
    errors = [r.getMessage() for r in lines.records if r.levelno >= logging.ERROR]
    assert not errors, errors
    # Nothing failed upstream: the proxy ended the call itself, as a provider route does.
    assert not [r for r in lines.records if "mcp_upstream_failure" in r.getMessage()]


def test_mcp_call_is_stopped_when_the_client_leaves(proxy, stub, monkeypatch, mcp_to_stub, proxy_logs):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)
    answered = {"n": 0}

    async def slow(conn: StubConnection) -> None:
        await asyncio.sleep(15)
        answered["n"] += 1
        await conn.json_reply(_mcp_result("late"))

    stub.reset(slow)
    tasks_before = proxy.tasks()
    _mcp_client_leaves(proxy, {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                               "params": {"name": "lookup", "arguments": {}}})
    assert wait_until(lambda: len(stub.requests) == 1, 5)
    # The MCP server's connection is closed soon after the client left, not 15 s later.
    assert wait_until(stub.all_closed, 5)
    assert answered["n"] == 0
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)
    assert wait_until(lambda: any("MCP request was stopped" in r.getMessage() for r in proxy_logs.records), 5)
    _no_failure_logged(proxy_logs)


def test_mcp_batch_sends_no_more_calls_after_the_client_leaves(proxy, stub, monkeypatch, mcp_to_stub, proxy_logs):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)
    answered = {"n": 0}

    async def first_slow(conn: StubConnection) -> None:
        if conn.json["id"] == 1:
            await asyncio.sleep(3)
        answered["n"] += 1
        await conn.json_reply({"jsonrpc": "2.0", "id": conn.json["id"], "result": {}})

    stub.reset(first_slow)
    calls = [{"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}}
             for n in (1, 2, 3)]
    started = time.monotonic()
    _mcp_client_leaves(proxy, calls)
    assert wait_until(stub.all_closed, 5)
    # Past the time the first call would have been answered and the next one sent.
    time.sleep(max(0.0, 4.5 - (time.monotonic() - started)))
    assert len(stub.requests) == 1, [r["body"] for r in stub.requests]
    assert answered["n"] == 0
    _no_failure_logged(proxy_logs)


def test_mcp_batch_with_the_client_present_is_unchanged(proxy, stub, mcp_to_stub):
    """Control: every call of a batch is forwarded and answered, in order."""

    async def reply(conn: StubConnection) -> None:
        await asyncio.sleep(0.2)
        await conn.json_reply({"jsonrpc": "2.0", "id": conn.json["id"], "result": {"n": conn.json["id"]}})

    stub.reset(reply)
    calls = [{"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}}
             for n in (1, 2, 3)]
    response = httpx.post(
        proxy.url + "/v1/mcp",
        headers={"X-Shield-Virtual-Key": VIRTUAL_KEY, "X-Shield-Upstream-URL": "https://mcp.example.com/mcp"},
        json=calls,
        timeout=30,
    )
    assert response.status_code == 200
    assert [item["result"]["n"] for item in response.json()] == [1, 2, 3]
    assert len(stub.requests) == 3


def _watch_the_disconnect(monkeypatch) -> Tuple[threading.Event, List[bool]]:
    """Set when the proxy has seen its client disconnect, with whether a TLS handshake
    was in progress at that moment.

    Closing the client's socket ends the client's side only. The proxy's loop sees the
    disconnect a little later, and on a loaded machine later still. A handshake that
    fails before that fails while the proxy still serves a client, so the proxy reports
    a failed upstream (mcp_upstream_failure on /v1/mcp, a 503 on the chat routes), which
    is right for that order but is not the path under test.
    """
    seen = threading.Event()
    in_handshake: List[bool] = []
    until_disconnect = upstream_io._ClientWatch.until_disconnect

    async def noting_the_disconnect(self: Any, receive: Any) -> None:
        await until_disconnect(self, receive)
        in_handshake.append(self.in_handshake)
        seen.set()

    monkeypatch.setattr(upstream_io._ClientWatch, "until_disconnect", noting_the_disconnect)
    return seen, in_handshake


def _leave_during_the_handshake(proxy: ProxyServer, tls: StalledTLSServer, path: str, headers: dict, body: Any) -> None:
    """Sends the request over a plain socket and closes it once the proxy's TLS
    ClientHello has reached `tls`, so the client leaves inside the handshake."""
    payload = json.dumps(body).encode()
    head = f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\nContent-Type: application/json\r\n"
    head += f"Content-Length: {len(payload)}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as client:
        client.sendall(head.encode() + b"\r\n" + payload)
        assert wait_until(tls.handshake_started, 10), "the proxy never started a TLS handshake to the upstream"


@pytest.mark.parametrize("route", ["mcp", "chat", "chat-stream"])
def test_client_that_leaves_during_the_tls_handshake_lets_the_socket_close(proxy, monkeypatch, proxy_logs, route):
    """The upstream accepts TCP and has not finished the TLS handshake when the client
    leaves. A handshake cancelled from outside leaves its socket open for good (httpcore
    closes it only on an error), so the proxy lets the handshake end. Here it fails on
    bytes that are not TLS, and the socket must then be closed at once."""
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setattr(settings, "HTTP_CONNECT_TIMEOUT_SECONDS", 30.0)
    disconnect_seen, in_handshake = _watch_the_disconnect(monkeypatch)
    tls = StalledTLSServer()
    try:
        if route == "mcp":
            _route_mcp_to(monkeypatch, tls.url)
            _leave_during_the_handshake(
                proxy, tls, "/v1/mcp",
                {"X-Shield-Virtual-Key": VIRTUAL_KEY, "X-Shield-Upstream-URL": "https://mcp.example.com/mcp"},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}},
            )
        else:
            monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", tls.url)
            _leave_during_the_handshake(
                proxy, tls, "/v1/chat/completions", {"Authorization": f"Bearer {KEY}"},
                {"model": "gpt-test", "stream": route == "chat-stream",
                 "messages": [{"role": "user", "content": f"Write to {EMAIL} please"}]},
            )
        assert len(tls.connections) == 1
        # The handshake may end only once the proxy knows its client is gone.
        assert disconnect_seen.wait(10), "the proxy never saw its client disconnect"
        assert in_handshake == [True], "the proxy saw the disconnect outside the TLS handshake"
        tls.send_garbage()
        assert wait_until(tls.all_closed, 5), "the proxy's socket to the upstream was left open"
        # Ended as a client that left, not as a failed upstream.
        assert wait_until(lambda: any("request was stopped" in r.getMessage() for r in proxy_logs.records), 5)
        _no_failure_logged(proxy_logs)
    finally:
        app.dependency_overrides.pop(get_mcp_policy_resolver, None)
        tls.close()


# --- a streamed request whose provider answers with an error ------------------------


def _chat(proxy: ProxyServer, stream: bool, timeout: float = 30.0) -> httpx.Response:
    body = {"model": "gpt-test", "stream": stream,
            "messages": [{"role": "user", "content": f"Write to {EMAIL} please"}]}
    return httpx.post(proxy.url + "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"},
                      json=body, timeout=timeout)


def test_stream_error_body_trickled_past_the_total_timeout_is_cut(proxy, stub):
    """The error body of a streamed request is read before the stream starts. Each byte
    arrives inside the read timeout, so only the attempt's total deadline stops it."""

    async def trickle(conn: StubConnection) -> None:
        body = json.dumps({"error": {"message": "overloaded " + "x" * 200}}).encode()
        await conn.head(500, {"content-type": "application/json", "content-length": str(len(body))})
        for i in range(len(body)):
            await conn.send(body[i : i + 1])
            await asyncio.sleep(TIMEOUT / 3)

    stub.reset(trickle)
    started = time.monotonic()
    response = _chat(proxy, stream=True)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 503
    assert "HTTP_TIMEOUT_SECONDS" in response.json()["error"]["message"]
    assert wait_until(stub.all_closed, 5)


def test_stream_error_body_sent_at_once_is_still_relayed(proxy, stub):
    """Control: the provider's reason still reaches the client, with its status."""

    async def overloaded(conn: StubConnection) -> None:
        await conn.json_reply({"error": {"message": "model overloaded, retry"}}, status=529)

    stub.reset(overloaded)
    response = _chat(proxy, stream=True)
    assert response.status_code == 529
    assert "model overloaded" in response.json()["error"]["message"]


def test_stream_waiting_for_headers_at_drain_is_stopped(proxy, stub, monkeypatch):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)

    async def never(conn: StubConnection) -> None:
        await asyncio.sleep(60)

    stub.reset(never)
    results: dict = {}

    async def scenario() -> None:
        async def call() -> None:
            async with httpx.AsyncClient() as client:
                body = {"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}
                results["response"] = await client.post(
                    proxy.url + "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"},
                    json=body, timeout=30,
                )

        task = asyncio.ensure_future(call())
        while not stub.requests:
            await asyncio.sleep(0.05)
        proxy.loop.call_soon_threadsafe(upstream_io.stop_all_exchanges)
        await task

    started = time.monotonic()
    asyncio.run(scenario())
    assert time.monotonic() - started < 5.0
    response = results["response"]
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "proxy_shutting_down"
    assert wait_until(stub.all_closed, 5)


def test_client_that_leaves_before_the_stream_starts_releases_the_provider(proxy, stub, monkeypatch):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)

    async def slow(conn: StubConnection) -> None:
        await asyncio.sleep(15)

    stub.reset(slow)
    with pytest.raises(httpx.ReadTimeout):
        body = {"model": "gpt-test", "stream": True, "messages": [{"role": "user", "content": "hi"}]}
        httpx.post(proxy.url + "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"},
                   json=body, timeout=1.0)
    assert wait_until(lambda: len(stub.connections) == 1, 5)
    # Closed soon after the client left, not when the provider answers 15 s later.
    assert wait_until(stub.all_closed, 5)


def test_non_streamed_request_and_open_stream_at_drain_are_stopped(proxy, stub, monkeypatch):
    """The drain stop on the paths the SIGTERM test covers on Linux, without a signal."""
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)

    async def behave(conn: StubConnection) -> None:
        if conn.json.get("stream"):
            await conn.sse_head()
            await conn.chunk(chat_chunk(conn.json["messages"][-1]["content"]))
        await asyncio.sleep(60)

    stub.reset(behave)
    results: dict = {}

    async def scenario() -> None:
        async def call(stream: bool) -> None:
            async with httpx.AsyncClient() as client:
                body = {"model": "gpt-test", "stream": stream,
                        "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
                results[stream] = await client.post(
                    proxy.url + "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"},
                    json=body, timeout=30,
                )

        tasks = [asyncio.ensure_future(call(flag)) for flag in (True, False)]
        while len(stub.requests) < 2:
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.3)
        proxy.loop.call_soon_threadsafe(upstream_io.stop_all_exchanges)
        await asyncio.gather(*tasks)

    started = time.monotonic()
    asyncio.run(scenario())
    assert time.monotonic() - started < 5.0
    assert results[False].status_code == 503
    assert results[False].json()["error"]["code"] == "proxy_shutting_down"
    events = sse_events(results[True].text)
    assert EMAIL in results[True].text
    assert [e["error"]["code"] for e in events if isinstance(e, dict) and "error" in e] == ["proxy_shutting_down"]
    assert events[-1] == "[DONE]"


# --- Gemini streams without alt=sse (one JSON array), which the proxy reads as one reply ---

GEMINI_STREAM = "/v1beta/models/gemini-test:streamGenerateContent"


def _gemini_stream(proxy: ProxyServer) -> httpx.Response:
    body = {"contents": [{"role": "user", "parts": [{"text": f"Write to {EMAIL} please"}]}]}
    return httpx.post(proxy.url + GEMINI_STREAM, headers={"Authorization": f"Bearer {KEY}"}, json=body, timeout=30)


async def _slow_gemini_stream(conn: StubConnection) -> None:
    """Four array elements, TIMEOUT / 2 apart: each gap is inside the read timeout, the
    whole stream is not inside one HTTP_TIMEOUT_SECONDS."""
    echoed = conn.json["contents"][0]["parts"][0]["text"]
    await conn.head(200, {"content-type": "application/json", "transfer-encoding": "chunked"})
    for position, text in enumerate(("Sure. ", echoed, " Done", ".")):
        event = {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}}]}
        await conn.chunk(("[" if position == 0 else ",").encode() + json.dumps(event).encode())
        await asyncio.sleep(TIMEOUT / 2)
    await conn.chunk(b"]")
    await conn.end_chunks()


def test_gemini_stream_longer_than_the_attempt_limit_is_cut_by_default(proxy, stub):
    stub.reset(_slow_gemini_stream)
    started = time.monotonic()
    response = _gemini_stream(proxy)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 503
    assert "HTTP_TIMEOUT_SECONDS" in response.json()["error"]["message"]


@pytest.mark.parametrize("limit", [0.0, 10.0], ids=["no-total-limit", "own-limit"])
def test_upstream_attempt_timeout_lets_a_long_gemini_stream_finish(proxy, stub, monkeypatch, limit):
    """UPSTREAM_ATTEMPT_TIMEOUT_SECONDS=0 is the 1.8.0 behaviour: only the read timeout
    (HTTP_TIMEOUT_SECONDS between two pieces) applies. A positive value is its own limit."""
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", limit, raising=False)
    stub.reset(_slow_gemini_stream)
    response = _gemini_stream(proxy)
    assert response.status_code == 200, response.text
    assert EMAIL in response.text
    assert EMAIL not in stub.all_received()


def test_upstream_attempt_timeout_names_itself_when_it_cuts(proxy, stub, monkeypatch):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 10.0)
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", TIMEOUT, raising=False)
    stub.reset(_slow_gemini_stream)
    started = time.monotonic()
    response = _gemini_stream(proxy)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 503
    assert "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS" in response.json()["error"]["message"]


def test_upstream_attempt_timeout_zero_still_has_the_read_timeout(proxy, stub, monkeypatch):
    """With no total limit a provider that stops sending is still cut by the read timeout."""
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", 0.0, raising=False)

    async def stall(conn: StubConnection) -> None:
        await conn.head(200, {"content-type": "application/json", "transfer-encoding": "chunked"})
        await conn.chunk(b'[{"candidates": []}')
        await asyncio.sleep(60)

    stub.reset(stall)
    started = time.monotonic()
    response = _gemini_stream(proxy)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 503


def test_ordinary_reply_is_unchanged_with_any_attempt_limit(proxy, stub, monkeypatch):
    """Control."""
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", 0.0, raising=False)

    async def reply(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply(f"Sure, {conn.json['messages'][-1]['content']}"))

    stub.reset(reply)
    response = _chat(proxy, stream=False)
    assert response.status_code == 200
    assert EMAIL in response.json()["choices"][0]["message"]["content"]
