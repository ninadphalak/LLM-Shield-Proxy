"""One process works on at most GUARD_MAX_CONCURRENT_BATCHES guard batches at a time.

Batch work runs in worker threads that share the interpreter lock with the event loop.
With no bound, many maximum-size batches at once left the loop too little time: health
checks stalled for seconds and bodies still uploading were refused with 408. Now the
extra batches wait their turn. 0 keeps the 1.8.0 behaviour (no bound).

Only large batches wait. A batch of at most GUARD_SMALL_BATCH_MAX_CHARS characters (the
1.8.0 size limit by default) never takes a slot, so an ordinary call is not held behind
queued large ones. A gateway waits a fixed time for each call (LiteLLM: 10 s), so a small
call held in the queue failed there although it worked on 1.8.0.

A stream step follows the same rule, sized by its carry plus its text, which is what the
step scans. Before, a stream step was never counted, so several stream steps near
GUARD_MAX_TOTAL_TEXT_CHARS ran at once and caused the stall the slots prevent.

The engine calls are replaced by slow stand-ins that record how many run at once.
"""
from __future__ import annotations

import asyncio
import os
import threading
import time
import uuid

import httpx
import pytest

from llm_shield_proxy.api import guard_router as module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.engines.pii_engine import pii_engine

EMAIL = "batch.slots" + "@" + "example.com"
HEADERS = {"X-Session-ID": "guard-batch-slots"}


@pytest.fixture(autouse=True)
def open_auth(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", False)
    # The tests below that check the queue send tiny batches: count every batch.
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 0, raising=False)


class Meter:
    """Counts the stand-in calls running at the same moment."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.now = 0
        self.peak = 0

    def run(self, seconds: float) -> None:
        with self.lock:
            self.now += 1
            self.peak = max(self.peak, self.now)
        time.sleep(seconds)
        with self.lock:
            self.now -= 1


@pytest.fixture
def meter(monkeypatch):
    meter = Meter()
    real_redact = pii_engine.redact_text
    real_rehydrate = module._rehydrate_bounded

    def slow_redact(text, vault, active_profile=None):
        meter.run(0.15)
        return real_redact(text, vault, active_profile=active_profile)

    def slow_rehydrate(vault, texts, budget):
        meter.run(0.15)
        return real_rehydrate(vault, texts, budget)

    monkeypatch.setattr(pii_engine, "redact_text", slow_redact)
    monkeypatch.setattr(module, "_rehydrate_bounded", slow_rehydrate)
    return meter


async def _post_many(route: str, count: int) -> list[httpx.Response]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        calls = [
            client.post(route, headers={**HEADERS, "X-Session-ID": f"slots-{i}"}, json={"texts": [f"mail {EMAIL}"]})
            for i in range(count)
        ]
        return await asyncio.gather(*calls)


def test_the_default_bound_is_two():
    assert Settings(_env_file=None).GUARD_MAX_CONCURRENT_BATCHES == 2


def test_batches_up_to_the_old_size_limit_never_wait_by_default():
    assert Settings(_env_file=None).GUARD_SMALL_BATCH_MAX_CHARS == 1_000_000


@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate"])
async def test_batches_over_the_bound_wait_their_turn(monkeypatch, meter, route):
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 2)
    responses = await _post_many(route, 6)
    # Every call is answered; none is refused for waiting.
    assert [r.status_code for r in responses] == [200] * 6
    assert meter.peak == 2


async def test_zero_keeps_the_old_unbounded_behaviour(monkeypatch, meter):
    """The negative case: without the bound the six batches overlap, as on 1.8.0."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 0)
    responses = await _post_many("/v1/guard/redact", 6)
    assert [r.status_code for r in responses] == [200] * 6
    assert meter.peak > 2


async def test_redacted_text_is_the_same_with_and_without_the_bound(monkeypatch):
    outputs = []
    for bound in (0, 1):
        monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", bound)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://shield.test") as client:
            session = {"X-Session-ID": f"slots-same-{bound}"}
            texts = ["hello", f"write to {EMAIL}"]
            redacted = await client.post("/v1/guard/redact", headers=session, json={"texts": texts})
            assert redacted.status_code == 200
            assert redacted.json()["texts"][0] == "hello"
            assert EMAIL not in redacted.json()["texts"][1]
            restored = await client.post("/v1/guard/rehydrate", headers=session, json=redacted.json())
            outputs.append(restored.json())
    assert outputs[0] == outputs[1] == {"texts": ["hello", f"write to {EMAIL}"]}


@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate"])
async def test_a_small_call_does_not_wait_behind_large_batches(monkeypatch, route):
    """Both slots are held by slow large batches and more are queued; a one-text call
    is still answered at once. Before, it waited for every queued batch."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 2)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 1000, raising=False)
    meter = Meter()
    real_redact = pii_engine.redact_text
    real_rehydrate = module._rehydrate_bounded

    def slow_redact(text, vault, active_profile=None):
        if len(text) > 500:
            meter.run(0.4)
        return real_redact(text, vault, active_profile=active_profile)

    def slow_rehydrate(vault, texts, budget):
        if sum(len(t) for t in texts) > 1000:
            meter.run(0.8)
        return real_rehydrate(vault, texts, budget)

    monkeypatch.setattr(pii_engine, "redact_text", slow_redact)
    monkeypatch.setattr(module, "_rehydrate_bounded", slow_rehydrate)
    large = ["x" * 600, "y" * 600]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        batches = [
            asyncio.create_task(client.post(route, headers={"X-Session-ID": f"large-{i}"}, json={"texts": large}))
            for i in range(8)
        ]
        await asyncio.sleep(0.1)
        started = time.perf_counter()
        small = await client.post(route, headers=HEADERS, json={"texts": [f"mail {EMAIL}"]})
        waited = time.perf_counter() - started
        assert small.status_code == 200
        # Eight large batches of 0.8 s each, two at a time, hold the slots for about 3.2 s.
        assert waited < 1.5
        assert not all(task.done() for task in batches)
        assert [r.status_code for r in await asyncio.gather(*batches)] == [200] * 8
    # The large batches still queue.
    assert meter.peak == 2


async def test_a_batch_just_over_the_size_waits_for_a_slot(monkeypatch, meter):
    """The size is the batch's total characters: one character over and it is counted."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 1)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 10, raising=False)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        calls = [
            client.post("/v1/guard/redact", headers={"X-Session-ID": f"edge-{i}"}, json={"texts": ["abcde", "fghijk"]})
            for i in range(3)
        ]
        responses = await asyncio.gather(*calls)
    assert [r.status_code for r in responses] == [200] * 3
    assert meter.peak == 1


class Hold:
    """Holds the stand-in calls whose text contains a marker until released."""

    def __init__(self, marker: str) -> None:
        self.marker = marker
        self.release = threading.Event()
        self.lock = threading.Lock()
        self.held = 0

    def install(self, monkeypatch) -> None:
        real_redact = pii_engine.redact_text

        def held_redact(text, vault, active_profile=None):
            if self.marker in text:
                with self.lock:
                    self.held += 1
                # Bounded, so a failing test cannot hang the run.
                self.release.wait(20)
            return real_redact(text, vault, active_profile=active_profile)

        monkeypatch.setattr(pii_engine, "redact_text", held_redact)

    async def until_held(self, count: int) -> None:
        for _ in range(500):
            with self.lock:
                if self.held >= count:
                    return
            await asyncio.sleep(0.01)
        raise AssertionError(f"only {self.held} of {count} calls reached the engine")


async def test_a_batch_of_exactly_the_size_does_not_wait_for_a_slot(monkeypatch):
    """The only slot is held by a batch one character over the size; a batch of exactly
    the size is still answered while it is held. The size check is "at most"."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 1)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 11, raising=False)
    hold = Hold("fghijkl")
    hold.install(monkeypatch)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        large = asyncio.create_task(
            client.post("/v1/guard/redact", headers={"X-Session-ID": "edge-held"}, json={"texts": ["abcde", "fghijkl"]})
        )
        try:
            await hold.until_held(1)
            at_size = await asyncio.wait_for(
                client.post("/v1/guard/redact", headers={"X-Session-ID": "edge-at"}, json={"texts": ["abcde", "fghijk"]}),
                timeout=10,
            )
            assert at_size.status_code == 200
            assert at_size.json() == {"texts": ["abcde", "fghijk"]}
            assert not large.done()
        finally:
            hold.release.set()
        assert (await large).status_code == 200


async def test_a_small_redact_does_not_wait_for_redacts_on_the_same_session(monkeypatch):
    """A caller may use one session id for a whole conversation. Several redacts on that
    session are held inside the engine; a one-text redact on the same session is still
    answered while they are held. Before, redacts on one session ran one after the other,
    so the small call waited for every one of them and passed a gateway's 10 s limit."""
    # Defaults: the held batches are under the size, so no batch slot is involved.
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 2)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 1_000_000, raising=False)
    # Each held call keeps a worker thread; leave room for the small call and its audit write.
    held_calls = max(2, min(8, (os.cpu_count() or 1) + 4 - 2))
    hold = Hold("held-batch")
    hold.install(monkeypatch)
    session = {"X-Session-ID": "one-conversation-" + uuid.uuid4().hex}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        batches = [
            asyncio.create_task(
                client.post(
                    "/v1/guard/redact",
                    headers=session,
                    json={"texts": [f"first {i}.{EMAIL}", f"held-batch {i} second.{EMAIL}"]},
                )
            )
            for i in range(held_calls)
        ]
        try:
            await hold.until_held(held_calls)
            small = await asyncio.wait_for(
                client.post("/v1/guard/redact", headers=session, json={"texts": [f"mail {EMAIL}"]}),
                timeout=10,
            )
            assert small.status_code == 200
            assert EMAIL not in small.text
            assert not any(task.done() for task in batches)
        finally:
            hold.release.set()
        assert [r.status_code for r in await asyncio.gather(*batches)] == [200] * held_calls


async def test_batches_at_the_size_run_side_by_side_as_on_1_8_0(monkeypatch, meter):
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 1)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 1_000_000, raising=False)
    responses = await _post_many("/v1/guard/redact", 4)
    assert [r.status_code for r in responses] == [200] * 4
    assert meter.peak > 1


class StreamMeter:
    """Records the stream steps that reached the rehydration buffer."""

    def __init__(self, monkeypatch) -> None:
        self.calls: list[str] = []
        real = module.SSERehydrationBuffer.process_delta_text

        def recorded(buffer, delta_text, is_final=False):
            self.calls.append(delta_text)
            return real(buffer, delta_text, is_final)

        monkeypatch.setattr(module.SSERehydrationBuffer, "process_delta_text", recorded)


def _step(client: httpx.AsyncClient, carry: str, text: str):
    return client.post(
        "/v1/guard/rehydrate/stream",
        headers={"X-Session-ID": "stream-slot"},
        json={"text": text, "carry": carry, "final": True},
    )


async def _hold_the_only_slot(monkeypatch, client: httpx.AsyncClient) -> tuple[Hold, asyncio.Task]:
    """One slot, size 11; a redact of 12 characters takes the slot and is held in the engine."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 1)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 11, raising=False)
    hold = Hold("fghijkl")
    hold.install(monkeypatch)
    large = asyncio.create_task(
        client.post("/v1/guard/redact", headers={"X-Session-ID": "stream-held"}, json={"texts": ["abcde", "fghijkl"]})
    )
    await hold.until_held(1)
    return hold, large


@pytest.mark.parametrize(
    ("carry", "text"),
    [("", "plain text"), ("abcde", "fghijk")],
    ids=["small-step", "exactly-the-size-with-carry"],
)
async def test_a_stream_step_up_to_the_size_does_not_wait_for_a_slot(monkeypatch, carry, text):
    """The only slot is held by a large batch; a stream step whose carry plus text is at
    most the size is still answered while it is held. Streamed chunks are tiny, and a
    gateway must never see one delayed."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        hold, large = await _hold_the_only_slot(monkeypatch, client)
        try:
            step = await asyncio.wait_for(_step(client, carry, text), timeout=10)
            assert step.status_code == 200
            assert step.json() == {"text": carry + text, "carry": ""}
            assert not large.done()
        finally:
            hold.release.set()
        assert (await large).status_code == 200


@pytest.mark.parametrize(
    ("carry", "text"),
    [("", "plain text!!"), ("abcdef", "ghijkl")],
    ids=["text-over-the-size", "carry-plus-text-over-the-size"],
)
async def test_a_stream_step_over_the_size_waits_for_a_slot(monkeypatch, carry, text):
    """The only slot is held by a large batch; a stream step one character over the size
    (counting the carry it rescans) does not reach the buffer until the slot frees, and
    is then answered. Before, it ran at once beside every large batch."""
    meter = StreamMeter(monkeypatch)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        hold, large = await _hold_the_only_slot(monkeypatch, client)
        step = asyncio.create_task(_step(client, carry, text))
        try:
            # Give the step every chance to run; it must still be waiting for the slot.
            for _ in range(30):
                if step.done() or meter.calls:
                    break
                await asyncio.sleep(0.01)
            assert not step.done()
            assert meter.calls == []
        finally:
            hold.release.set()
        assert (await large).status_code == 200
        answered = await asyncio.wait_for(step, timeout=10)
        assert answered.status_code == 200
        assert answered.json() == {"text": carry + text, "carry": ""}
        assert meter.calls == [text]


async def test_with_zero_no_stream_step_or_batch_waits(monkeypatch):
    """GUARD_MAX_CONCURRENT_BATCHES=0 keeps 1.8.0: two large batches are inside the engine
    at once, and a large stream step is answered while they are held."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 0)
    monkeypatch.setattr(module, "SMALL_BATCH_MAX_CHARS", 0, raising=False)
    hold = Hold("held-large")
    hold.install(monkeypatch)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        batches = [
            asyncio.create_task(
                client.post("/v1/guard/redact", headers={"X-Session-ID": f"zero-{i}"}, json={"texts": [f"held-large {i}"]})
            )
            for i in range(2)
        ]
        try:
            await hold.until_held(2)
            step = await asyncio.wait_for(_step(client, "abcdef", "ghijkl"), timeout=10)
            assert step.status_code == 200
            assert step.json() == {"text": "abcdefghijkl", "carry": ""}
            assert not any(task.done() for task in batches)
        finally:
            hold.release.set()
        assert [r.status_code for r in await asyncio.gather(*batches)] == [200] * 2
