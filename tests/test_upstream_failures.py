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
    chat_reply,
    free_port,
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
