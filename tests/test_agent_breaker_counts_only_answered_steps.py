"""What the agent loop breaker counts: one agent step the provider answered, sent again.

Never counted: a retry after a provider error, a timeout or a cut reply, a plain chat turn
sent again, and identical calls in flight together. A refused step passes again after the
time `Retry-After` names. Every test sends real HTTP to the proxy, with a provider on
localhost, and runs with the state in memory and in Redis where the store matters.
"""

from __future__ import annotations

import asyncio
import json
import threading
import types
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterator, List, Optional

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import RedisVaultStore
from llm_shield_proxy.security import circuit_breaker
from tests.fake_redis import FakeRedisServer
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, chat_chunk, chat_reply, wait_until

CHAT = "/v1/chat/completions"


class Clock:
    """The breaker's clock, moved by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


class ExpiringRedis(FakeRedisServer):
    """The fake server, with string keys that expire by the clock."""

    def __init__(self, clock: Clock) -> None:
        super().__init__()
        self.clock = clock
        self.ends: Dict[str, float] = {}

    def _expire_due(self) -> None:
        for key in [k for k, end in self.ends.items() if end <= self.clock.now]:
            self.strings.pop(key, None)
            del self.ends[key]

    def get(self, key: str) -> Optional[str]:
        self._expire_due()
        return super().get(key)

    def setex(self, key: str, ttl: int, value: Any) -> bool:
        self.ends[key] = self.clock.now + ttl
        return super().setex(key, ttl, value)

    def expire(self, key: str, ttl: int) -> bool:
        self.ends[key] = self.clock.now + ttl
        return super().expire(key, ttl)

    def ttl(self, key: str) -> int:
        self._expire_due()
        return int(self.ends[key] - self.clock.now) if key in self.ends else -2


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
def _settings(monkeypatch, stub):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 20.0)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", True)
    monkeypatch.setattr(settings, "AGENT_BREAKER_THRESHOLD", 3)
    circuit_breaker.circuit_breaker_cache.clear()
    stub.reset(_answer)


@pytest.fixture
def clock(monkeypatch) -> Clock:
    fake = Clock()
    monkeypatch.setattr(circuit_breaker, "time", fake, raising=False)
    return fake


@pytest.fixture(params=["memory", "redis"])
def store(request, monkeypatch, clock) -> Optional[ExpiringRedis]:
    if request.param == "memory":
        return None
    server = ExpiringRedis(clock)
    shared = RedisVaultStore("redis://fake")
    shared._sync_client = server.sync_client()  # type: ignore[assignment]
    shared._async_client = server.async_client()  # type: ignore[assignment]
    monkeypatch.setattr(circuit_breaker, "vault_store", shared)
    monkeypatch.setattr(circuit_breaker, "_redis_digest_key", None)
    return server


def _plain(text: str = "Please summarise the text above in one line.") -> dict:
    return {"model": "m", "messages": [{"role": "user", "content": text}]}


def _call(arguments: str = '{"q": "select 1"}') -> dict:
    return {
        "role": "assistant",
        "content": None,
        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "run_sql", "arguments": arguments}}],
    }


def _tool_step(arguments: str = '{"q": "select 1"}', result: str = "error: no such table") -> dict:
    return {
        "model": "m",
        "messages": [
            {"role": "user", "content": "How many orders are open?"},
            _call(arguments),
            {"role": "tool", "tool_call_id": "call_1", "content": result},
        ],
    }


async def _answer(conn: StubConnection) -> None:
    if conn.json.get("stream"):
        await _stream(conn, chat_chunk("ok"), b"data: [DONE]\n\n")
    else:
        await conn.json_reply(chat_reply("ok"))


async def _stream(conn: StubConnection, *pieces: bytes, whole: bool = True) -> None:
    """Without `whole` the connection closes with no end marker of its own."""
    headers = {"content-type": "text/event-stream"}
    if whole:
        headers["transfer-encoding"] = "chunked"
    await conn.head(200, headers)
    for piece in pieces:
        await (conn.chunk(piece) if whole else conn.send(piece))
    if whole:
        await conn.end_chunks()


def _in_turn(*behaviours: Any) -> Any:
    """Each request gets the next behaviour; the last one stays."""
    left = list(behaviours)

    async def act(conn: StubConnection) -> None:
        await (left.pop(0) if len(left) > 1 else left[0])(conn)

    return act


def _error(status: int) -> Any:
    async def act(conn: StubConnection) -> None:
        await conn.json_reply({"error": {"message": "try later", "type": "overloaded"}}, status=status)

    return act


async def _cut(conn: StubConnection) -> None:
    conn.reset()


def _send(proxy: ProxyServer, body: dict, session: str = "s", path: str = CHAT, **headers: str) -> httpx.Response:
    return httpx.post(
        proxy.url + path,
        headers={"Authorization": "Bearer sk-proj-breaker-test-key", "X-Session-ID": session, **headers},
        json=body,
        timeout=30,
    )


def _statuses(proxy: ProxyServer, bodies: List[dict], **kwargs: Any) -> List[int]:
    return [_send(proxy, body, **kwargs).status_code for body in bodies]


# --- never counted -------------------------------------------------------------------


@pytest.mark.parametrize("body", [_plain(), _tool_step()], ids=["chat", "tool-step"])
@pytest.mark.parametrize("failure", [_error(429), _error(500), _error(503), _cut], ids=["429", "500", "503", "cut"])
def test_a_retry_after_a_provider_failure_reaches_the_provider(proxy, stub, store, body, failure):
    stub.reset(_in_turn(failure, failure, failure, failure, _answer))
    statuses = _statuses(proxy, [body] * 5)
    assert len(stub.requests) == 5
    assert statuses[-1] == 200


def test_a_retry_after_a_provider_timeout_reaches_the_provider(proxy, stub, store, monkeypatch):
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 0.3)

    async def stall(conn: StubConnection) -> None:
        await asyncio.sleep(3)

    stub.reset(_in_turn(stall, stall, stall, _answer))
    statuses = _statuses(proxy, [_tool_step()] * 4)
    assert statuses[-1] == 200 and 200 not in statuses[:3]
    assert len(stub.requests) == 4


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("times", [3, 5])
def test_a_plain_chat_turn_can_be_sent_again_any_number_of_times(proxy, stub, store, times, stream):
    assert _statuses(proxy, [{**_plain(), "stream": stream}] * times) == [200] * times


def test_the_answer_after_a_finished_tool_call_can_be_asked_for_again(proxy, stub, store):
    """A tool call earlier in the conversation does not make a plain turn an agent step."""
    body = _tool_step()
    body["messages"] += [
        {"role": "assistant", "content": "The table does not exist."},
        {"role": "user", "content": "Explain that again."},
    ]
    assert _statuses(proxy, [body] * 5) == [200] * 5


def test_identical_requests_without_a_conversation_are_not_counted(proxy, stub, store):
    body = {"model": "m", "input": "The same sentence, embedded again and again by a batch job."}
    assert _statuses(proxy, [body] * 5, path="/v1/embeddings") == [200] * 5


@pytest.mark.parametrize("body", [_plain(), _tool_step()], ids=["chat", "tool-step"])
def test_identical_calls_in_flight_together_count_once(proxy, stub, store, body):
    """All five are at the provider before the first answer goes out."""

    async def together(conn: StubConnection) -> None:
        for _ in range(200):
            if len(stub.requests) >= 5:
                break
            await asyncio.sleep(0.05)
        await conn.json_reply(chat_reply("ok"))

    stub.reset(together)
    with ThreadPoolExecutor(5) as pool:
        statuses = list(pool.map(lambda _: _send(proxy, body).status_code, range(5)))
    assert statuses == [200] * 5
    # Together they are one answered step, so the next one passes as well.
    assert _send(proxy, body).status_code == 200


@pytest.mark.parametrize(
    "error",
    [
        b'data: {"error": {"message": "overloaded", "code": 503}}\n\n',
        b'data: {"id": "c", "error": {"code": 502}, "choices": [{"index": 0, "delta": {}, "finish_reason": "error"}]}\n\n',
        b'event: error\ndata: {"type": "error", "error": {"type": "overloaded_error", "message": "x"}}\n\n',
    ],
)
def test_a_stream_that_ends_in_an_error_is_not_an_answer(proxy, stub, store, error):
    async def fail(conn: StubConnection) -> None:
        await _stream(conn, chat_chunk("par"), error, b"data: [DONE]\n\n")

    stub.reset(fail)
    assert _statuses(proxy, [{**_tool_step(), "stream": True}] * 5) == [200] * 5
    assert len(stub.requests) == 5


@pytest.mark.parametrize("path", [CHAT, "/v1/messages"])
def test_a_stream_that_is_cut_off_is_not_an_answer(proxy, stub, store, path):
    async def fail(conn: StubConnection) -> None:
        await _stream(conn, chat_chunk("par"), whole=False)

    stub.reset(fail)
    body = {**_tool_step(), "stream": True, "max_tokens": 5}
    assert _statuses(proxy, [body] * 5, path=path) == [200] * 5
    assert len(stub.requests) == 5


def test_a_reply_that_holds_an_error_is_not_an_answer(proxy, stub, store):
    stub.reset(_error(200))
    assert _statuses(proxy, [_tool_step()] * 5) == [200] * 5


def test_a_polling_client_that_leaves_early_is_not_counted(proxy, stub, store):
    async def slow(conn: StubConnection) -> None:
        await asyncio.sleep(5)

    stub.reset(slow)
    for _ in range(3):
        with pytest.raises(httpx.ReadTimeout):
            httpx.post(proxy.url + CHAT, headers={"Authorization": "Bearer sk-proj-breaker-test-key", "X-Session-ID": "s"},
                       json=_tool_step(), timeout=0.5)
    assert wait_until(stub.all_closed)
    stub.reset(_answer)
    assert _send(proxy, _tool_step()).status_code == 200


# --- still refused -------------------------------------------------------------------


@pytest.mark.parametrize("stream", [False, True])
def test_an_answered_tool_step_sent_again_is_refused_at_the_threshold(proxy, stub, store, stream):
    body = {**_tool_step(), "stream": stream}
    assert _statuses(proxy, [body] * 2) == [200, 200]
    refused = _send(proxy, body)
    assert refused.status_code == 429
    assert refused.json() == {
        "error": "circuit_breaker_tripped",
        "reason": "agent_loop_detected",
        "consecutive_turns": 3,
    }
    assert refused.headers["X-Shield-Circuit-Breaker"] == "TRIPPED"
    assert refused.headers["Retry-After"] == "60"
    # The OpenAI and Anthropic SDKs do not send the step again by themselves.
    assert refused.headers["X-Should-Retry"] == "false"
    assert len(stub.requests) == 2


def test_a_conversation_that_grows_by_the_same_tool_call_is_refused(proxy, stub, store):
    body = _tool_step()
    statuses = []
    for _ in range(3):
        statuses.append(_send(proxy, body).status_code)
        body = {**body, "messages": body["messages"] + _tool_step()["messages"][1:]}
    assert statuses == [200, 200, 429]


AGENT_STEPS = {
    "messages-api": ("/v1/messages", {"model": "m", "max_tokens": 5, "messages": [
        {"role": "user", "content": "How many orders are open?"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "run_sql", "input": {"q": "select 1"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "error"}]},
    ]}),
    "responses-api": ("/v1/responses", {"model": "m", "previous_response_id": "resp_1", "input": [
        {"type": "function_call_output", "call_id": "c1", "output": "error: no such table"}]}),
    "gemini": ("/v1beta/models/g:generateContent", {"contents": [
        {"role": "user", "parts": [{"text": "How many orders are open?"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "run_sql", "args": {"q": "select 1"}}}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "run_sql", "response": {"error": "no table"}}}]},
    ]}),
    "bedrock-converse": ("/model/m/converse", {"messages": [
        {"role": "user", "content": [{"text": "How many orders are open?"}]},
        {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "run_sql", "input": {"q": "1"}}}]},
        {"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "content": [{"text": "error"}]}}]},
    ]}),
}


@pytest.mark.parametrize("shape", list(AGENT_STEPS))
def test_an_identical_tool_step_is_refused_in_every_api_shape(proxy, stub, shape):
    path, body = AGENT_STEPS[shape]
    stub.reset(_in_turn(_error(429), _error(429), _answer))
    assert _statuses(proxy, [body] * 4, path=path) == [429, 429, 200, 200]
    refused = _send(proxy, body, path=path)
    assert refused.status_code == 429
    assert refused.headers["X-Shield-Circuit-Breaker"] == "TRIPPED"
    assert refused.headers["X-Should-Retry"] == "false"
    assert len(stub.requests) == 4


MESSAGES_STREAM = [
    {"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "content": []}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
    {"type": "content_block_stop", "index": 0},
    {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}},
    {"type": "message_stop"},
]
OVERLOADED = {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}


@pytest.mark.parametrize("converted", [False, True], ids=["native", "converted"])
@pytest.mark.parametrize(
    "events, last",
    [(MESSAGES_STREAM, 429), ([*MESSAGES_STREAM[:3], OVERLOADED], 200), (MESSAGES_STREAM[:3], 200)],
    ids=["complete", "error", "cut"],
)
def test_a_stream_in_the_messages_format_counts_when_it_is_complete(proxy, stub, events, last, converted):
    """Read as Messages events, and as chat chunks when the proxy converts the request."""
    frames = [f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode() for e in events]

    async def reply(conn: StubConnection) -> None:
        await _stream(conn, *frames, whole=False)

    stub.reset(reply)
    path, body = (CHAT, _tool_step()) if converted else AGENT_STEPS["messages-api"]
    headers = {"X-Shield-Provider": "anthropic"} if converted else {}
    assert _statuses(proxy, [{**body, "stream": True}] * 3, path=path, **headers) == [200, 200, last]


def test_a_client_that_leaves_at_the_end_marker_is_still_counted(proxy, stub, store):
    """Some clients close the connection as soon as they read `[DONE]`."""

    async def lingering(conn: StubConnection) -> None:
        await conn.sse_head()
        await conn.chunk(chat_chunk("ok") + b"data: [DONE]\n\n")
        await asyncio.sleep(5)

    stub.reset(lingering)
    body = {**_tool_step(), "stream": True}
    for _ in range(2):
        with httpx.stream("POST", proxy.url + CHAT, json=body, timeout=30, headers={
            "Authorization": "Bearer sk-proj-breaker-test-key", "X-Session-ID": "s"}) as reply:
            for line in reply.iter_lines():
                if line == "data: [DONE]":
                    break
    assert _send(proxy, body).status_code == 429


# --- in a row ------------------------------------------------------------------------


def test_another_request_in_between_starts_the_count_again(proxy, stub, store):
    step, other = _tool_step(), _tool_step('{"q": "select 2"}')
    assert _statuses(proxy, [step, step, _plain(), step, step]) == [200] * 5
    assert _statuses(proxy, [other, other, step, step], session="t") == [200] * 4
    # Another request counts as such also when the provider refuses it.
    stub.reset(_in_turn(_answer, _answer, _error(429), _answer))
    assert _statuses(proxy, [step, step, other, step, step], session="u") == [200, 200, 429, 200, 200]


def test_a_late_answer_to_an_earlier_run_is_not_added_to_a_later_one(proxy, stub, store):
    step, release = _tool_step(), threading.Event()

    async def held(conn: StubConnection) -> None:
        while not release.is_set():
            await asyncio.sleep(0.02)
        await conn.json_reply(chat_reply("late"))

    stub.reset(_in_turn(_answer, held, _answer))
    assert _send(proxy, step).status_code == 200
    with ThreadPoolExecutor(1) as pool:
        late = pool.submit(_send, proxy, step)
        assert wait_until(lambda: len(stub.requests) == 2)
        assert _statuses(proxy, [_plain(), step]) == [200, 200]
        release.set()
        assert late.result(20).status_code == 200
    assert _send(proxy, step).status_code == 200
    assert _send(proxy, step).status_code == 429


# --- opening again -------------------------------------------------------------------


def test_a_refused_step_passes_again_after_the_announced_time(proxy, stub, store, clock):
    step = _tool_step()
    assert _statuses(proxy, [step] * 3) == [200, 200, 429]
    # Asking again while refused does not push the time back.
    for _ in range(5):
        clock.now += 10
        refused = _send(proxy, step)
        assert refused.status_code == 429
        assert refused.json()["consecutive_turns"] == 3
    clock.now += 11
    assert _statuses(proxy, [step] * 3) == [200, 200, 429]


@pytest.mark.parametrize("store", ["redis"], indirect=True)
def test_a_refused_step_saves_nothing(proxy, stub, store):
    step = _tool_step()
    assert _statuses(proxy, [step] * 3) == [200, 200, 429]
    writes = len(store.writes)
    assert _statuses(proxy, [step] * 3) == [429] * 3
    assert len(store.writes) == writes


def test_a_slow_loop_is_still_seen(proxy, stub, store, clock):
    """Steps five minutes apart: the state lives ten minutes from the last answer."""
    step = _tool_step()
    statuses = []
    for _ in range(3):
        statuses.append(_send(proxy, step).status_code)
        clock.now += 300
    assert statuses == [200, 200, 429]


def test_a_threshold_of_one_lets_every_step_through_once(proxy, stub, store, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_BREAKER_THRESHOLD", 1)
    assert _statuses(proxy, [_tool_step()] * 2) == [200, 429]


# --- state ---------------------------------------------------------------------------


def test_one_bounded_expiring_record_per_session(proxy, stub, store):
    bodies = [_tool_step(json.dumps({"q": n})) for n in range(20)]
    assert _statuses(proxy, bodies) == [200] * 20
    if store is None:
        cache = circuit_breaker.circuit_breaker_cache
        assert len(cache) == 1 and cache.maxsize == 10000 and cache.ttl == 600
    else:
        records = [k for k in store.keys() if k.startswith(circuit_breaker.REDIS_KEY_PREFIX)]
        assert len(records) == 1 and store.ttls[records[0]] == 600 and len(store.strings[records[0]]) < 200
    # A plain turn leaves nothing behind.
    assert _send(proxy, _plain()).status_code == 200
    if store is None:
        assert not circuit_breaker.circuit_breaker_cache
    else:
        assert not [k for k in store.keys() if k.startswith(circuit_breaker.REDIS_KEY_PREFIX)]


def test_a_store_lost_after_the_answer_does_not_lose_the_answer(proxy, stub, monkeypatch, clock):
    server = ExpiringRedis(clock)
    shared = RedisVaultStore("redis://fake")
    shared._sync_client = server.sync_client()  # type: ignore[assignment]
    shared._async_client = server.async_client()  # type: ignore[assignment]
    monkeypatch.setattr(circuit_breaker, "vault_store", shared)
    monkeypatch.setattr(circuit_breaker, "_redis_digest_key", None)

    async def answer_then_lose_the_store(conn: StubConnection) -> None:
        def lost(self, key):
            raise ConnectionError("store lost")

        server.get = types.MethodType(lost, server)  # type: ignore[method-assign]
        await conn.json_reply(chat_reply("ok"))

    stub.reset(answer_then_lose_the_store)
    reply = _send(proxy, _tool_step())
    assert reply.status_code == 200
    assert reply.json()["choices"][0]["message"]["content"] == "ok"
