"""Gemini (alt=sse) and Ollama native streams stream, fail and end as a chat stream does.

Over real sockets: the first chunk reaches the client before the provider sends its last
one; a provider that hangs, resets or runs past STREAM_MAX_DURATION_SECONDS gets what was
received delivered restored and then one error event the client's SDK parses; a client that
leaves releases the provider connection, the stream counter, its tasks and its session.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Callable, Iterator, List

import httpx
import pytest

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.metrics import llm_shield_sse_active_streams
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, wait_until

EMAIL = "jane.doe@example.com"
# Built at run time: a key-shaped literal is not written into the repository.
KEY = "sk-" + "proj-" + "native-stream-test-key"
TIMEOUT = 1.0
SLACK = 2.5
FORMATS = ["gemini", "ollama"]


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
def fast_timeouts(monkeypatch, stub):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(settings, "HTTP_CONNECT_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


def _event(fmt: str, text: str) -> bytes:
    if fmt == "gemini":
        chunk = {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "index": 0}]}
        return f"data: {json.dumps(chunk)}\r\n\r\n".encode()
    line = {"model": "llama3.2", "created_at": "2025-01-01T00:00:00Z",
            "message": {"role": "assistant", "content": text}, "done": False}
    return (json.dumps(line) + "\n").encode()


async def _head(conn: StubConnection, fmt: str) -> None:
    kind = "text/event-stream" if fmt == "gemini" else "application/x-ndjson"
    await conn.head(200, {"content-type": kind, "transfer-encoding": "chunked"})


def _echoed(conn: StubConnection) -> str:
    body: Any = conn.json
    return body["contents"][0]["parts"][0]["text"] if "contents" in body else body["messages"][0]["content"]


def _split(fmt: str, conn: StubConnection) -> List[bytes]:
    """The echoed prompt in two events, cut inside the stand-in, so a tail is held."""
    text = f"Sure, {_echoed(conn)}"
    cut = text.index("@") if "@" in text else len(text) // 2
    return [_event(fmt, text[:cut]), _event(fmt, text[cut:])]


def _call(proxy: ProxyServer, fmt: str, headers: Any = None) -> httpx.Request:
    prompt = f"Write to {EMAIL} please"
    if fmt == "gemini":
        path, body = "/v1beta/models/gemini-test:streamGenerateContent?alt=sse", {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}]}
    else:
        path, body = "/api/chat", {"model": "llama3.2", "messages": [{"role": "user", "content": prompt}]}
    return httpx.Request("POST", proxy.url + path, json=body,
                         headers={"Authorization": f"Bearer {KEY}", **(headers or {})})


def _events(fmt: str, text: str) -> List[Any]:
    lines = [line[6:] if fmt == "gemini" else line for line in text.splitlines()]
    return [json.loads(line) for line in lines if line.strip() and (fmt != "gemini" or line != "")]


def _text(fmt: str, events: List[Any]) -> str:
    if fmt == "gemini":
        return "".join(p.get("text", "") for e in events for c in e.get("candidates", []) for p in c["content"]["parts"])
    return "".join(e.get("message", {}).get("content", "") for e in events)


def _assert_ended_with_one_error(fmt: str, text: str) -> None:
    events = _events(fmt, "\n".join(line for line in text.splitlines() if fmt != "gemini" or line.startswith("data: ")))
    errors = [i for i, e in enumerate(events) if "error" in e]
    assert errors == [len(events) - 1], events
    if fmt == "gemini":
        assert events[-1]["error"]["code"] == 503 and events[-1]["error"]["status"] == "UNAVAILABLE"
    else:
        assert isinstance(events[-1]["error"], str)


def _send(request: httpx.Request) -> httpx.Response:
    with httpx.Client(timeout=30.0) as client:
        return client.send(request)


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_first_chunk_reaches_the_client_before_the_last_is_sent(proxy, stub, fmt):
    async def slow(conn: StubConnection) -> None:
        await _head(conn, fmt)
        for event in _split(fmt, conn):
            await conn.chunk(event)
        await asyncio.sleep(0.8)
        await conn.chunk(_event(fmt, " Done."))
        await conn.end_chunks()

    stub.reset(slow)
    started = time.monotonic()
    first_at = None
    received = b""
    with httpx.Client(timeout=30.0) as client:
        response = client.send(_call(proxy, fmt), stream=True)
        try:
            for piece in response.iter_raw():
                first_at = first_at or time.monotonic() - started
                received += piece
        finally:
            response.close()
    total = time.monotonic() - started
    assert first_at is not None and first_at < 0.6 < 0.8 <= total, (first_at, total)
    assert _text(fmt, _events(fmt, received.decode())) == f"Sure, Write to {EMAIL} please Done."


@pytest.mark.parametrize("failure", ["hang", "reset"])
@pytest.mark.parametrize("fmt", FORMATS)
def test_a_stream_that_fails_midway_ends_with_one_error_event(proxy, stub, fmt, failure):
    async def behave(conn: StubConnection) -> None:
        await _head(conn, fmt)
        for event in _split(fmt, conn):
            await conn.chunk(event)
        if failure == "hang":
            await asyncio.sleep(60)
        else:
            await asyncio.sleep(0.1)
            conn.reset()

    stub.reset(behave)
    started = time.monotonic()
    response = _send(_call(proxy, fmt))
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 200
    # The held part of the value is delivered, restored, before the error event.
    assert EMAIL in _text(fmt, _events(fmt, response.text)[:-1])
    _assert_ended_with_one_error(fmt, response.text)
    assert wait_until(stub.all_closed, 5)


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_stream_that_never_ends_is_stopped_at_the_stream_deadline(proxy, stub, monkeypatch, fmt):
    monkeypatch.setattr(settings, "STREAM_MAX_DURATION_SECONDS", 2.0, raising=False)

    async def forever(conn: StubConnection) -> None:
        await _head(conn, fmt)
        while True:
            await conn.chunk(_event(fmt, "more "))
            await asyncio.sleep(0.1)

    stub.reset(forever)
    started = time.monotonic()
    response = _send(_call(proxy, fmt))
    assert 1.5 < time.monotonic() - started < 2.0 + SLACK
    _assert_ended_with_one_error(fmt, response.text)
    assert "STREAM_MAX_DURATION_SECONDS" in response.text
    assert wait_until(stub.all_closed, 5)


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_client_that_leaves_releases_everything(proxy, stub, monkeypatch, fmt):
    cleared: List[str] = []
    store = proxy_main.vault_store
    original: Callable[..., Any] = getattr(store, "clear_session_async", None) or store.clear_session

    async def recording(session_id: str, virtual_key_id: str = "default") -> None:
        cleared.append(session_id)
        result = original(session_id, virtual_key_id)
        if asyncio.iscoroutine(result):
            await result

    monkeypatch.setattr(store, "clear_session_async", recording, raising=False)

    async def forever(conn: StubConnection) -> None:
        await _head(conn, fmt)
        while True:
            await conn.chunk(_event(fmt, "more "))
            await asyncio.sleep(0.05)

    stub.reset(forever)
    tasks_before = proxy.tasks()
    streams_before = llm_shield_sse_active_streams._value.get()
    with httpx.Client(timeout=10.0) as client:
        response = client.send(_call(proxy, fmt, {"X-Session-ID": f"{fmt}-leaver"}), stream=True)
        try:
            for _ in response.iter_bytes():
                break
        finally:
            response.close()
    assert wait_until(stub.all_closed, 5)
    assert wait_until(lambda: llm_shield_sse_active_streams._value.get() == streams_before, 5)
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)
    assert wait_until(lambda: cleared == [f"{fmt}-leaver"], 5), cleared
