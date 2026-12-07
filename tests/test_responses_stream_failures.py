"""A Responses API stream that fails, or whose client leaves, ends as a chat stream does.

The stream bounds (STREAM_MAX_DURATION_SECONDS, the read timeout) and the client-disconnect
clean-up apply to `/v1/responses` as to `/v1/chat/completions`: what was received before a
failure is restored and delivered, then one error event and the end of the stream.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Iterator, List

import httpx
import pytest

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.metrics import llm_shield_sse_active_streams
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, sse_events, wait_until

EMAIL = "jane.doe@example.com"
# Built at run time: a key-shaped literal is not written into the repository.
KEY = "sk-" + "proj-" + "reliability-test-key"
TIMEOUT = 1.0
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
def fast_timeouts(monkeypatch, stub):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(settings, "HTTP_CONNECT_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)


def _delta(text: str, number: int) -> bytes:
    event = {"type": "response.output_text.delta", "sequence_number": number, "item_id": "msg_1",
             "output_index": 0, "content_index": 0, "delta": text}
    return f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()


def _split_stream(conn: StubConnection) -> List[bytes]:
    """The echoed input in two deltas, cut inside the stand-in, so a tail is held."""
    text = f"Sure, {conn.json['input']}"
    cut = text.index("@") if "@" in text else len(text) // 2
    return [_delta(text[:cut], 0), _delta(text[cut:], 1)]


def _responses(proxy: ProxyServer, headers: dict | None = None) -> httpx.Response:
    return httpx.post(
        proxy.url + "/v1/responses",
        headers={"Authorization": f"Bearer {KEY}", **(headers or {})},
        json={"model": "gpt-test", "stream": True, "input": f"Write to {EMAIL} please"},
        timeout=30.0,
    )


def _assert_ended_with_one_error(text: str) -> None:
    events = sse_events(text)
    errors = [i for i, e in enumerate(events) if isinstance(e, dict) and "error" in e]
    assert len(errors) == 1, events
    assert events[errors[0] + 1 :] == ["[DONE]"], events


def _restored_text(text: str) -> str:
    return "".join(e.get("delta", "") for e in sse_events(text) if isinstance(e, dict) and e.get("type", "").endswith(".delta"))


@pytest.mark.parametrize("failure", ["hang", "reset"])
def test_a_responses_stream_that_fails_midway_ends_with_an_error_event(proxy, stub, failure):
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
    response = _responses(proxy)
    assert time.monotonic() - started < TIMEOUT + SLACK
    assert response.status_code == 200
    # The held part of the value is delivered, restored, before the error event.
    assert EMAIL in _restored_text(response.text)
    _assert_ended_with_one_error(response.text)
    assert wait_until(stub.all_closed, 5)


def test_a_responses_stream_that_never_ends_is_stopped_at_the_stream_deadline(proxy, stub, monkeypatch):
    monkeypatch.setattr(settings, "STREAM_MAX_DURATION_SECONDS", 2.0, raising=False)

    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        number = 0
        while True:
            await conn.chunk(_delta("more ", number))
            number += 1
            await asyncio.sleep(0.1)

    stub.reset(forever)
    started = time.monotonic()
    response = _responses(proxy)
    assert 1.5 < time.monotonic() - started < 2.0 + SLACK
    _assert_ended_with_one_error(response.text)
    assert "STREAM_MAX_DURATION_SECONDS" in json.dumps(sse_events(response.text))
    assert wait_until(stub.all_closed, 5)


def test_a_client_that_leaves_a_responses_stream_releases_everything(proxy, stub, monkeypatch):
    cleared: List[str] = []
    store = proxy_main.vault_store
    original = getattr(store, "clear_session_async", None) or store.clear_session

    async def recording(session_id: str, virtual_key_id: str = "default") -> None:
        cleared.append(session_id)
        result = original(session_id, virtual_key_id)
        if asyncio.iscoroutine(result):
            await result

    monkeypatch.setattr(store, "clear_session_async", recording, raising=False)

    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        number = 0
        while True:
            await conn.chunk(_delta("more ", number))
            number += 1
            await asyncio.sleep(0.05)

    stub.reset(forever)
    tasks_before = proxy.tasks()
    streams_before = llm_shield_sse_active_streams._value.get()
    with httpx.stream(
        "POST",
        proxy.url + "/v1/responses",
        headers={"Authorization": f"Bearer {KEY}", "X-Session-ID": "responses-leaver"},
        json={"model": "gpt-test", "stream": True, "input": f"Write to {EMAIL} please"},
        timeout=10.0,
    ) as response:
        for _ in response.iter_bytes():
            break
    assert wait_until(stub.all_closed, 5)
    assert wait_until(lambda: llm_shield_sse_active_streams._value.get() == streams_before, 5)
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)
    assert wait_until(lambda: cleared == ["responses-leaver"], 5), cleared
