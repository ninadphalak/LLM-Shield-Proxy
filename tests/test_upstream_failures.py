"""What a client sees when the provider fails, measured over real sockets.

The provider is a localhost stub that can refuse, stall, reset, send garbage or never
finish. For every failure the client must get, within a bounded time, an error in the
API shape it spoke (OpenAI, or Anthropic on `/v1/messages`), and the proxy must let go
of the provider connection. On a stream, text already restored before the failure is
delivered, then one error event, then the end of the stream. Nothing restored is sent
after the error event.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Iterator

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.fault_harness import (
    ProxyServer,
    StubConnection,
    StubProvider,
    chat_chunk,
    chat_reply,
    free_port,
    sse_events,
    wait_until,
)

EMAIL = "jane.doe@example.com"
KEY = "sk-proj-reliability-test-key"
TIMEOUT = 1.0  # HTTP_TIMEOUT_SECONDS in these tests
SLACK = 2.5  # scheduling slack on a shared two-core machine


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
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)


def _chat(proxy: ProxyServer, stream: bool, path: str = "/v1/chat/completions", timeout: float = 30.0) -> httpx.Response:
    if path.endswith("v1/messages"):
        body = {"model": "claude-test", "max_tokens": 50, "stream": stream,
                "messages": [{"role": "user", "content": f"Write to {EMAIL} please"}]}
    else:
        body = {"model": "gpt-test", "stream": stream,
                "messages": [{"role": "user", "content": f"Write to {EMAIL} please"}]}
    return httpx.post(
        proxy.url + path,
        headers={"Authorization": f"Bearer {KEY}"},
        json=body,
        timeout=timeout,
    )


def _echoed(conn: StubConnection) -> str:
    """The user text the provider received, which carries the stand-in for EMAIL."""
    return conn.json["messages"][-1]["content"]


def _assert_openai_error(response: httpx.Response) -> dict:
    body = response.json()
    assert set(body) >= {"error"}, body
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    assert "type" in body["error"]
    return body


def _assert_anthropic_error(response: httpx.Response) -> dict:
    body = response.json()
    assert body.get("type") == "error", body
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    assert "type" in body["error"]
    return body


# --- before any response: refused, DNS, TLS, hang before headers --------------------


def _refused_url() -> str:
    return f"http://127.0.0.1:{free_port()}"


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize(
    "target",
    ["refused", "dns", "tls"],
)
def test_unreachable_provider_is_a_prompt_clear_error(proxy, stub, monkeypatch, target, stream):
    url = {
        "refused": _refused_url(),
        # .invalid never resolves (RFC 6761); http keeps it off the machine's https proxy.
        "dns": "http://provider.invalid",
        # The stub speaks plain HTTP, so a TLS handshake with it fails.
        "tls": f"https://127.0.0.1:{stub.port}",
    }[target]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", url)
    stub.reset(lambda conn: asyncio.sleep(0))
    started = time.monotonic()
    response = _chat(proxy, stream)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code in (502, 503, 504)
    _assert_openai_error(response)
    # A failed TLS handshake leaves no connection open.
    assert wait_until(stub.all_closed, 5)


def test_unreachable_provider_error_has_the_anthropic_shape_on_messages(proxy, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", _refused_url())
    response = _chat(proxy, stream=False, path="/v1/messages")
    assert response.status_code in (502, 503, 504)
    _assert_anthropic_error(response)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
def test_provider_that_never_answers_times_out(proxy, stub, stream):
    async def hang(conn: StubConnection) -> None:
        await asyncio.sleep(60)

    stub.reset(hang)
    started = time.monotonic()
    response = _chat(proxy, stream)
    elapsed = time.monotonic() - started
    assert elapsed < TIMEOUT + SLACK, elapsed
    assert response.status_code == 503
    body = _assert_openai_error(response)
    assert "did not answer" in body["error"]["message"]
    assert wait_until(stub.all_closed, 5)


# --- non-streamed reply bodies ------------------------------------------------------


def test_provider_that_stalls_mid_body_times_out(proxy, stub):
    async def stall(conn: StubConnection) -> None:
        await conn.head(200, {"content-type": "application/json", "content-length": "1000"})
        await conn.send(b'{"id": "x", ')
        await asyncio.sleep(60)

    stub.reset(stall)
    started = time.monotonic()
    response = _chat(proxy, stream=False)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 503
    _assert_openai_error(response)


def test_provider_that_trickles_a_body_is_cut_at_the_total_timeout(proxy, stub):
    """Each byte arrives inside the read timeout, so only a total deadline stops it."""

    async def trickle(conn: StubConnection) -> None:
        body = json.dumps(chat_reply("x" * 200)).encode()
        await conn.head(200, {"content-type": "application/json", "content-length": str(len(body))})
        for i in range(len(body)):
            await conn.send(body[i : i + 1])
            await asyncio.sleep(TIMEOUT / 3)

    stub.reset(trickle)
    started = time.monotonic()
    response = _chat(proxy, stream=False)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 503
    _assert_openai_error(response)


def test_non_json_reply_with_a_json_content_type_is_restored_as_text(proxy, stub):
    async def garbage(conn: StubConnection) -> None:
        body = f"<html>oops {_echoed(conn)}</html>".encode()
        await conn.head(200, {"content-type": "application/json", "content-length": str(len(body))})
        await conn.send(body)

    stub.reset(garbage)
    response = _chat(proxy, stream=False)
    assert response.status_code == 200
    assert EMAIL in response.text
    assert EMAIL not in stub.all_received()


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
def test_huge_error_body_is_not_read_whole(proxy, stub, stream):
    total = 64 * 1024 * 1024
    sent = {"bytes": 0}

    async def huge_error(conn: StubConnection) -> None:
        await conn.head(500, {"content-type": "text/plain", "content-length": str(total)})
        block = b"e" * 65536
        while sent["bytes"] < total:
            await conn.send(block)
            sent["bytes"] += len(block)

    stub.reset(huge_error)
    response = _chat(proxy, stream)
    assert response.status_code == 500
    body = _assert_openai_error(response)
    assert len(json.dumps(body)) < 2048
    assert wait_until(stub.all_closed, 10)
    # The proxy stopped reading near the 64 KiB cap; the socket buffers hold the rest.
    assert sent["bytes"] < total // 4, sent["bytes"]


def test_successful_reply_larger_than_the_cap_is_refused(proxy, stub, monkeypatch):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1024 * 1024, raising=False)
    total = 32 * 1024 * 1024
    sent = {"bytes": 0}

    async def huge_reply(conn: StubConnection) -> None:
        await conn.head(200, {"content-type": "application/json", "content-length": str(total)})
        await conn.send(b'{"id": "x", "pad": "')
        block = b"p" * 65536
        while sent["bytes"] < total:
            await conn.send(block)
            sent["bytes"] += len(block)

    stub.reset(huge_reply)
    response = _chat(proxy, stream=False)
    assert response.status_code == 502
    body = _assert_openai_error(response)
    assert "MAX_UPSTREAM_RESPONSE_BYTES" in body["error"]["message"]
    assert wait_until(stub.all_closed, 10)
    assert sent["bytes"] < total // 4, sent["bytes"]


def test_reply_under_the_cap_is_unchanged(proxy, stub, monkeypatch):
    """Control: the cap does not touch an ordinary reply."""
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1024 * 1024, raising=False)

    async def reply(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply(f"Sure, {_echoed(conn)}"))

    stub.reset(reply)
    response = _chat(proxy, stream=False)
    assert response.status_code == 200
    assert EMAIL in response.json()["choices"][0]["message"]["content"]


# --- streams ------------------------------------------------------------------------


def _split_stream(conn: StubConnection) -> list:
    """The echoed text in two events, split inside the stand-in, so the restore buffer
    holds a tail when the second event arrives."""
    text = f"Sure, {_echoed(conn)}"
    cut = text.index("@") if "@" in text else len(text) // 2
    return [chat_chunk(text[:cut]), chat_chunk(text[cut:])]


def _assert_stream_ended_with_one_error(text: str) -> None:
    events = sse_events(text)
    errors = [i for i, e in enumerate(events) if isinstance(e, dict) and "error" in e]
    assert len(errors) == 1, events
    # After the error: only the terminator.
    assert events[errors[0] + 1 :] == ["[DONE]"], events


@pytest.mark.parametrize("failure", ["hang", "reset"])
def test_stream_failure_after_some_events_ends_with_an_error_event(proxy, stub, failure):
    async def behave(conn: StubConnection) -> None:
        await conn.sse_head()
        for event in _split_stream(conn):
            await conn.chunk(event)
        if failure == "hang":
            await asyncio.sleep(60)
        else:
            await asyncio.sleep(0.1)
            conn.reset()

    stub.reset(behave)
    started = time.monotonic()
    response = _chat(proxy, stream=True)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 200
    # What was received before the failure is restored and delivered.
    content = "".join(
        e["choices"][0]["delta"].get("content", "")
        for e in sse_events(response.text)
        if isinstance(e, dict) and e.get("choices")
    )
    assert EMAIL in content
    _assert_stream_ended_with_one_error(response.text)
    assert wait_until(stub.all_closed, 5)


def test_stream_failure_on_messages_ends_with_an_anthropic_error_event(proxy, stub):
    async def behave(conn: StubConnection) -> None:
        await conn.sse_head()
        start = {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant",
                                                       "content": [], "model": "claude-test"}}
        await conn.chunk(f"event: message_start\ndata: {json.dumps(start)}\n\n".encode())
        delta = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hello"}}
        await conn.chunk(f"event: content_block_delta\ndata: {json.dumps(delta)}\n\n".encode())
        await asyncio.sleep(0.1)
        conn.reset()

    stub.reset(behave)
    response = _chat(proxy, stream=True, path="/v1/messages")
    assert response.status_code == 200
    assert "event: error" in response.text
    error = [e for e in sse_events(response.text) if isinstance(e, dict) and e.get("type") == "error"]
    assert len(error) == 1 and error[0]["error"]["message"]
    assert "[DONE]" not in response.text


def test_stream_that_never_ends_is_stopped_at_the_stream_deadline(proxy, stub, monkeypatch):
    monkeypatch.setattr(settings, "STREAM_MAX_DURATION_SECONDS", 2.0, raising=False)

    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        while True:
            await conn.chunk(chat_chunk("more "))
            await asyncio.sleep(0.1)

    stub.reset(forever)
    started = time.monotonic()
    response = _chat(proxy, stream=True)
    elapsed = time.monotonic() - started
    assert 1.5 < elapsed < 2.0 + SLACK, elapsed
    _assert_stream_ended_with_one_error(response.text)
    assert "STREAM_MAX_DURATION_SECONDS" in json.dumps(sse_events(response.text))
    assert wait_until(stub.all_closed, 5)


def test_a_complete_stream_carries_no_error_event(proxy, stub):
    """Control: the error event is never manufactured on the normal path."""

    async def behave(conn: StubConnection) -> None:
        await conn.sse_head()
        for event in _split_stream(conn):
            await conn.chunk(event)
        await conn.chunk(b"data: [DONE]\n\n")
        await conn.end_chunks()

    stub.reset(behave)
    response = _chat(proxy, stream=True)
    events = sse_events(response.text)
    assert not [e for e in events if isinstance(e, dict) and "error" in e]
    assert events[-1] == "[DONE]"
    assert EMAIL in response.text


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_unreachable_provider_on_other_methods_is_a_clear_error(proxy, monkeypatch, method):
    """The route for methods other than POST had no error handling: a bare 500."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", _refused_url())
    response = httpx.request(method, proxy.url + "/v1/models", headers={"Authorization": f"Bearer {KEY}"}, timeout=30)
    assert response.status_code == 503
    assert "Could not connect" in _assert_openai_error(response)["error"]["message"]
