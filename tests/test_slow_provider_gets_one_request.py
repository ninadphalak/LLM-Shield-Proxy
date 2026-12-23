"""A provider call that times out after it was sent is not sent again to the same provider.

A retry repeats the whole wait, and the provider may run and bill the request each time.
A call that never left the proxy (refused, connect timeout, no free connection) is still
retried, and so is a connection that breaks early. A configured fallback provider still
gets the request once. The first half uses real sockets, the second half pytest-httpx.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Iterator, List

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.metrics import llm_shield_requests_total
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, chat_chunk, chat_reply, sse_events

KEY = "sk-proj-" + "slow-provider-test-key"
TIMEOUT = 0.5
UPSTREAM = "https://api.openai.com/v1/chat/completions"
STREAMS = pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])


@pytest.fixture(scope="module")
def stub() -> Iterator[StubProvider]:
    server = StubProvider()
    yield server
    server.close()


@pytest.fixture(scope="module")
def second() -> Iterator[StubProvider]:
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
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 3)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", None)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)


@pytest.fixture
def slow(monkeypatch, stub):
    """The stub is the provider, and one attempt may take TIMEOUT."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", TIMEOUT)
    return stub


@pytest.fixture
def sleeps(monkeypatch):
    """Records the proxy's backoff waits without waiting."""
    seen: List[float] = []
    real_sleep = asyncio.sleep

    async def _sleep(delay, *args, **kwargs):
        seen.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    return seen


def _body(path: str, stream: bool) -> dict:
    messages = [{"role": "user", "content": "hello"}]
    if path == "/v1/responses":
        return {"model": "m", "stream": stream, "input": "hello"}
    if path == "/v1/messages":
        return {"model": "m", "max_tokens": 9, "stream": stream, "messages": messages}
    return {"model": "m", "stream": stream, "messages": messages}


def _post(proxy: ProxyServer, stream: bool, path: str = "/v1/chat/completions") -> httpx.Response:
    return httpx.post(
        proxy.url + path, headers={"Authorization": f"Bearer {KEY}"}, json=_body(path, stream), timeout=30.0
    )


async def _never(conn: StubConnection) -> None:
    await asyncio.sleep(60)


def _events(caplog, name: str) -> List[dict]:
    found = []
    for record in caplog.records:
        try:
            event = json.loads(record.getMessage())
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("event") == name:
            found.append(event)
    return found


@STREAMS
@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages", "/v1/responses"])
def test_a_slow_provider_gets_one_request_and_the_client_one_timeout_error(proxy, slow, stream, path):
    slow.reset(_never)
    response = _post(proxy, stream, path)

    assert response.status_code == 503
    assert response.json()["error"]["message"].startswith(
        "The upstream provider did not answer within HTTP_TIMEOUT_SECONDS (0.5 s)."
    )
    assert (response.json().get("type") == "error") is (path == "/v1/messages")
    assert len(slow.requests) == 1


def test_a_reply_that_stalls_after_its_headers_is_not_asked_for_again(proxy, slow):
    async def stall(conn: StubConnection) -> None:
        await conn.head(200, {"content-type": "application/json", "content-length": "1000"})
        await conn.send(b'{"id": "x", ')
        await asyncio.sleep(60)

    slow.reset(stall)
    assert _post(proxy, False).status_code == 503
    assert len(slow.requests) == 1


def test_a_stream_that_stalls_between_chunks_is_not_asked_for_again(proxy, slow):
    async def stall(conn: StubConnection) -> None:
        await conn.sse_head()
        await conn.chunk(chat_chunk("first words"))
        await asyncio.sleep(60)

    slow.reset(stall)
    response = _post(proxy, True)
    events = sse_events(response.text)

    assert response.status_code == 200
    assert "first words" in response.text
    assert [e["error"]["code"] for e in events if isinstance(e, dict) and "error" in e] == ["upstream_timeout"]
    assert len(slow.requests) == 1


@STREAMS
def test_the_own_total_limit_is_not_retried_either(proxy, slow, monkeypatch, stream):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", TIMEOUT)
    slow.reset(_never)
    response = _post(proxy, stream)

    assert response.status_code == 503
    assert "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS" in response.json()["error"]["message"]
    assert len(slow.requests) == 1


@STREAMS
def test_a_timeout_goes_to_the_fallback_provider_once(proxy, slow, second, monkeypatch, stream):
    async def answer(conn: StubConnection) -> None:
        if stream:
            await conn.sse_head()
            await conn.chunk(chat_chunk("from the second"))
            await conn.chunk(b"data: [DONE]\n\n")
            await conn.end_chunks()
        else:
            await conn.json_reply(chat_reply("from the second"))

    slow.reset(_never)
    second.reset(answer)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", second.url)
    response = _post(proxy, stream)

    assert response.status_code == 200
    assert "from the second" in response.text
    assert (len(slow.requests), len(second.requests)) == (1, 1)


@STREAMS
def test_a_slow_fallback_provider_gets_one_request_too(proxy, slow, second, monkeypatch, stream):
    slow.reset(_never)
    second.reset(_never)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", second.url)

    assert _post(proxy, stream).status_code == 503
    assert (len(slow.requests), len(second.requests)) == (1, 1)


@STREAMS
def test_a_timeout_is_counted_and_recorded_once(httpx_mock, sleeps, caplog, stream):
    httpx_mock.add_exception(httpx.ReadTimeout("slow"), url=UPSTREAM, is_reusable=True)
    counter = llm_shield_requests_total.labels(status_code=503)
    before = counter._value.get()
    with caplog.at_level(logging.INFO):
        assert _chat(stream).status_code == 503

    assert counter._value.get() - before == 1
    assert [e["status_code"] for e in _events(caplog, "PII_REDACTION_EVENT")] == [503]
    assert _events(caplog, "UPSTREAM_RETRY_ATTEMPT") == []


# --- which failures are retried -------------------------------------------------------


def _chat(stream: bool) -> httpx.Response:
    return TestClient(app).post(
        "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"}, json=_body("", stream)
    )


@STREAMS
@pytest.mark.parametrize("error", [httpx.ReadTimeout, httpx.WriteTimeout])
def test_a_timeout_after_sending_started_is_not_retried(httpx_mock, sleeps, stream, error):
    httpx_mock.add_exception(error("t"), url=UPSTREAM, is_reusable=True)
    response = _chat(stream)

    assert response.status_code == 503
    assert "HTTP_TIMEOUT_SECONDS" in response.json()["error"]["message"]
    assert len(httpx_mock.get_requests()) == 1


@STREAMS
@pytest.mark.parametrize(
    "error",
    [
        # Nothing was sent.
        httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ProxyError,
        # The connection broke: a kept-alive connection the provider had closed, an HTTP/2
        # GOAWAY or refused stream, a restart. The error does not say how much was read.
        httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError,
    ],
)
def test_a_connection_that_fails_is_retried_max_retries_times(httpx_mock, sleeps, stream, error):
    httpx_mock.add_exception(error("t"), url=UPSTREAM, is_reusable=True)

    assert _chat(stream).status_code == 503
    assert len(httpx_mock.get_requests()) == 4


@STREAMS
def test_a_refused_connection_then_a_reply_reaches_the_client(httpx_mock, sleeps, stream):
    httpx_mock.add_exception(httpx.ConnectError("refused"), url=UPSTREAM)
    if stream:
        httpx_mock.add_response(
            url=UPSTREAM, headers={"content-type": "text/event-stream"}, content=chat_chunk("ok") + b"data: [DONE]\n\n"
        )
    else:
        httpx_mock.add_response(url=UPSTREAM, json=chat_reply("ok"))
    response = _chat(stream)

    assert response.status_code == 200
    assert "ok" in response.text
    assert len(httpx_mock.get_requests()) == 2
