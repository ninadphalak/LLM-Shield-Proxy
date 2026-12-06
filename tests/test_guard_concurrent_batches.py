"""One process works on at most GUARD_MAX_CONCURRENT_BATCHES guard batches at a time.

Batch work runs in worker threads that share the interpreter lock with the event loop.
With no bound, many maximum-size batches at once left the loop too little time: health
checks stalled for seconds and bodies still uploading were refused with 408. Now the
extra batches wait their turn. Stream steps are not counted, so a stream does not wait
behind a large batch. 0 keeps the 1.8.0 behaviour (no bound).

The engine calls are replaced by slow stand-ins that record how many run at once.
"""
from __future__ import annotations

import asyncio
import threading
import time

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


async def test_a_stream_step_does_not_wait_behind_a_batch(monkeypatch, meter):
    """The only slot is busy with a slow batch; a stream step is still answered at once."""
    monkeypatch.setattr(module, "MAX_CONCURRENT_BATCHES", 1)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as client:
        batches = [
            asyncio.create_task(
                client.post("/v1/guard/redact", headers={"X-Session-ID": f"busy-{i}"}, json={"texts": ["a", "b", "c", "d"]})
            )
            for i in range(3)
        ]
        await asyncio.sleep(0.05)
        started = time.perf_counter()
        step = await client.post(
            "/v1/guard/rehydrate/stream", headers=HEADERS, json={"text": "plain text", "carry": "", "final": True}
        )
        waited = time.perf_counter() - started
        assert step.status_code == 200
        assert step.json() == {"text": "plain text", "carry": ""}
        # Three batches of four slow texts hold the slot for about 1.8 s.
        assert waited < 1.0
        assert not all(task.done() for task in batches)
        assert [r.status_code for r in await asyncio.gather(*batches)] == [200] * 3
