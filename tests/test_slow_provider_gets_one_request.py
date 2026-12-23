"""A provider call that times out after it was sent is not sent again to the same provider.

A retry repeats the whole wait, and the provider may run and bill the request each time.
A call that never left the proxy (refused, connect timeout, no free connection) is still
retried, and so is a connection that breaks early, also when another request's timeout ends
an HTTP/2 connection. A configured fallback provider is tried after a timeout. The first
half uses real sockets, the second half pytest-httpx.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from typing import Any, Dict, Iterator, List, Tuple

import anyio
import h2.config
import h2.connection
import h2.events
import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.metrics import llm_shield_requests_total
from tests.fault_harness import (
    ProxyServer,
    StubConnection,
    StubProvider,
    _close_server,
    _LoopThread,
    chat_chunk,
    chat_reply,
    sse_events,
    wait_until,
)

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


# --- HTTP/2: one connection carries several requests ----------------------------------

H2_LIMIT = 1.5


class H2Provider:
    """An HTTP/2 server without TLS. The model name "silent" gets one chunk (or, not streamed,
    nothing) and then no byte; "long" gets its reply in pieces over two limits; any other
    model is answered after one second."""

    def __init__(self) -> None:
        self._loop = _LoopThread()
        self.calls: List[Tuple[int, str]] = []  # (connection number, model)
        self._connections = 0
        self._tasks: set = set()
        self._server = self._loop.run(asyncio.start_server(self._serve, "127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._connections += 1
        number = self._connections
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
        conn.initiate_connection()
        bodies: Dict[int, bytes] = {}

        async def answer(stream_id: int) -> None:
            body = json.loads(bodies[stream_id])
            self.calls.append((number, body["model"]))
            kind = "text/event-stream" if body.get("stream") else "application/json"
            head = [(":status", "200"), ("content-type", kind)]
            if body["model"] == "silent":
                if body.get("stream"):
                    conn.send_headers(stream_id, head)
                    conn.send_data(stream_id, chat_chunk("first words"))
                    writer.write(conn.data_to_send())
                return
            if body["model"] == "long":
                conn.send_headers(stream_id, head)
                for _ in range(8):
                    conn.send_data(stream_id, b" ")
                    writer.write(conn.data_to_send())
                    await asyncio.sleep(H2_LIMIT / 4)
                conn.send_data(stream_id, json.dumps(chat_reply("fine")).encode(), end_stream=True)
                writer.write(conn.data_to_send())
                return
            await asyncio.sleep(1.0)
            whole = chat_chunk("fine") + b"data: [DONE]\n\n" if body.get("stream") else json.dumps(chat_reply("fine")).encode()
            conn.send_headers(stream_id, head)
            conn.send_data(stream_id, whole, end_stream=True)
            writer.write(conn.data_to_send())

        try:
            writer.write(conn.data_to_send())
            while data := await reader.read(65536):
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        bodies[event.stream_id] = b""
                    elif isinstance(event, h2.events.DataReceived):
                        bodies[event.stream_id] += event.data
                    elif isinstance(event, h2.events.StreamEnded):
                        task = asyncio.ensure_future(answer(event.stream_id))
                        self._tasks.add(task)
                        task.add_done_callback(lambda t: (self._tasks.discard(t), t.exception()))
                writer.write(conn.data_to_send())
        except OSError:
            pass
        finally:
            with contextlib.suppress(RuntimeError):  # the server's loop has ended
                writer.close()

    def close(self) -> None:
        self._loop.run(_close_server(self._server))
        self._loop.stop()


@pytest.fixture
def h2_provider(monkeypatch, proxy) -> Iterator[H2Provider]:
    server = H2Provider()
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", server.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", H2_LIMIT)
    client = httpx.AsyncClient(http1=False, http2=True, timeout=httpx.Timeout(H2_LIMIT, connect=5))
    monkeypatch.setattr(app.state, "http_client", client, raising=False)
    yield server
    server.close()


def _ask(proxy: ProxyServer, model: str, stream: bool) -> httpx.Response:
    return httpx.post(
        proxy.url + "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"}, timeout=30.0,
        json={"model": model, "stream": stream, "messages": [{"role": "user", "content": "hello"}]},
    )


def _healthy_beside_a_silent_one(
    proxy: ProxyServer, provider: H2Provider, stream: bool
) -> Tuple[httpx.Response, httpx.Response]:
    """A healthy request sent one second after a stream that then stays silent."""
    silent: List[httpx.Response] = []
    thread = threading.Thread(target=lambda: silent.append(_ask(proxy, "silent", True)))
    thread.start()
    assert wait_until(lambda: bool(provider.calls), 10, 0.01)
    time.sleep(1.0)
    healthy = _ask(proxy, "healthy", stream)
    thread.join(30)
    return healthy, silent[0]


@STREAMS
def test_another_requests_timeout_does_not_fail_a_healthy_one(proxy, h2_provider, stream):
    healthy, silent = _healthy_beside_a_silent_one(proxy, h2_provider, stream)

    assert healthy.status_code == 200, healthy.text
    assert "fine" in healthy.text
    # They shared the first connection; the healthy one was sent again on a new one.
    assert h2_provider.calls == [(1, "silent"), (1, "healthy"), (2, "healthy")]
    errors = [e["error"]["code"] for e in sse_events(silent.text) if isinstance(e, dict) and "error" in e]
    assert errors == ["upstream_timeout"]


def test_a_long_reply_beside_a_silent_request_arrives(proxy, h2_provider, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", 0)
    thread = threading.Thread(target=lambda: _ask(proxy, "silent", True))
    thread.start()
    assert wait_until(lambda: bool(h2_provider.calls), 10, 0.01)
    response = _ask(proxy, "long", False)
    thread.join(30)

    assert response.status_code == 200, response.text
    assert "fine" in response.text


def test_a_lost_shared_connection_is_not_called_a_timeout(proxy, h2_provider, monkeypatch):
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    healthy, _ = _healthy_beside_a_silent_one(proxy, h2_provider, False)

    assert healthy.status_code == 503
    assert healthy.json()["error"]["message"] == (
        "The connection to the upstream provider was lost before the reply was complete."
    )


@pytest.mark.parametrize("total_limit", [None, 0], ids=["total-limit", "read-limit-only"])
def test_a_slow_request_on_http2_is_sent_once(proxy, h2_provider, monkeypatch, total_limit):
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", total_limit)
    response = _ask(proxy, "silent", False)

    assert response.status_code == 503
    assert "did not answer within HTTP_TIMEOUT_SECONDS (1.5 s)" in response.json()["error"]["message"]
    assert h2_provider.calls == [(1, "silent")]


@STREAMS
@pytest.mark.parametrize("total_limit", [None, 0], ids=["total-limit", "read-limit-only"])
def test_a_company_proxy_that_never_answers_is_a_failed_connect(proxy, slow, monkeypatch, stream, total_limit):
    """The provider got nothing, so the call is tried again, as after a refused connection."""
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", total_limit)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://provider.invalid")
    client = httpx.AsyncClient(proxy=slow.url, timeout=TIMEOUT)
    monkeypatch.setattr(app.state, "http_client", client, raising=False)
    slow.reset(_never)
    response = _post(proxy, stream)

    assert response.status_code == 503
    assert response.json()["error"]["message"] == "Could not connect to the upstream provider."
    assert [r["method"] for r in slow.requests] == ["CONNECT", "CONNECT"]


@STREAMS
def test_a_timeout_is_counted_and_recorded_once(httpx_mock, sleeps, caplog, monkeypatch, stream):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", SHORT)
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", 0)
    httpx_mock.add_callback(_times_out(httpx.ReadTimeout, SHORT), url=UPSTREAM, is_reusable=True)
    counter = llm_shield_requests_total.labels(status_code=503)
    before = counter._value.get()
    with caplog.at_level(logging.INFO):
        assert _chat(stream).status_code == 503

    assert counter._value.get() - before == 1
    assert [e["status_code"] for e in _events(caplog, "PII_REDACTION_EVENT")] == [503]
    assert _events(caplog, "UPSTREAM_RETRY_ATTEMPT") == []


# --- which failures are retried -------------------------------------------------------

SHORT = 0.1  # HTTP_TIMEOUT_SECONDS where a mocked provider uses it up


def _sent(method: bytes) -> Tuple[str, Dict[str, Any]]:
    """What httpcore's trace says when a request begins to go out."""
    return "http11.send_request_headers.started", {"request": httpcore.Request(method, "https://provider.test/")}


def _times_out(error: type, after: float):
    """A provider call that goes out and fails with `error` after that many seconds."""

    async def call(request: httpx.Request) -> httpx.Response:
        await request.extensions["trace"](*_sent(b"POST"))
        await anyio.sleep(0)
        time.sleep(after)
        raise error("t", request=request)

    return call


def _chat(stream: bool) -> httpx.Response:
    return TestClient(app).post(
        "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"}, json=_body("", stream)
    )


@STREAMS
@pytest.mark.parametrize("error", [httpx.ReadTimeout, httpx.WriteTimeout])
def test_a_timeout_after_sending_started_is_not_retried(httpx_mock, sleeps, monkeypatch, stream, error):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", SHORT)
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", 0)
    httpx_mock.add_callback(_times_out(error, SHORT), url=UPSTREAM, is_reusable=True)
    response = _chat(stream)

    assert response.status_code == 503
    assert "HTTP_TIMEOUT_SECONDS" in response.json()["error"]["message"]
    assert len(httpx_mock.get_requests()) == 1


@STREAMS
@pytest.mark.parametrize("error", [httpx.ReadTimeout, httpx.WriteTimeout])
def test_a_timeout_before_the_requests_own_limit_is_a_lost_connection(httpx_mock, sleeps, stream, error):
    httpx_mock.add_callback(_times_out(error, 0), url=UPSTREAM, is_reusable=True)
    response = _chat(stream)

    assert response.status_code == 503
    assert "connection to the upstream provider was lost" in response.json()["error"]["message"]
    assert len(httpx_mock.get_requests()) == 4


@STREAMS
@pytest.mark.parametrize("error", [httpx.ReadTimeout, httpx.WriteTimeout])
def test_a_timeout_before_anything_was_sent_is_a_failed_connect(httpx_mock, sleeps, stream, error):
    httpx_mock.add_exception(error("t"), url=UPSTREAM, is_reusable=True)
    response = _chat(stream)

    assert response.json()["error"]["message"] == "Could not connect to the upstream provider."
    assert len(httpx_mock.get_requests()) == 4


class _Body(httpx.AsyncByteStream):
    """Three pieces, together longer than the read limit, then a read timeout after `silence`."""

    def __init__(self, silence: float) -> None:
        self.silence = silence

    async def __aiter__(self):
        for _ in range(3):
            time.sleep(SHORT * 0.6)
            yield b" "
        time.sleep(self.silence)
        raise httpx.ReadTimeout("t")


@pytest.mark.parametrize("silence, calls", [(0, 2), (SHORT, 1)], ids=["pieces-still-arriving", "silent"])
def test_a_long_reply_is_judged_by_its_last_piece_not_its_age(httpx_mock, sleeps, monkeypatch, silence, calls):
    """A long reply read whole, which another request's timeout ends, is asked for again."""
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", SHORT)
    monkeypatch.setattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", 0)

    async def call(request: httpx.Request) -> httpx.Response:
        await request.extensions["trace"](*_sent(b"POST"))
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=_Body(silence))

    httpx_mock.add_callback(call, url=UPSTREAM)
    httpx_mock.add_response(url=UPSTREAM, json=chat_reply("ok"), is_optional=True)
    response = _chat(False)

    assert len(httpx_mock.get_requests()) == calls
    assert response.status_code == (200 if calls == 2 else 503), response.text


def test_a_slow_connect_through_a_company_proxy_does_not_use_up_the_providers_time(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 1.0)

    async def call(request: httpx.Request) -> httpx.Response:
        for method in (b"CONNECT", b"POST"):
            await request.extensions["trace"](*_sent(method))
            await anyio.sleep(0.7)
        return httpx.Response(200, json=chat_reply("ok"))

    httpx_mock.add_callback(call, url=UPSTREAM)
    assert _chat(False).status_code == 200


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
