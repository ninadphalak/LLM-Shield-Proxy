"""Stream steps of /v1/guard/rehydrate/stream have their own rate limit.

A gateway makes one /v1/guard/rehydrate/stream call per streamed chunk. With
ENABLE_RATE_LIMITING=true each step took a token from the key's request bucket
(RATE_LIMIT_BURST, 200 by default), so a long stream was cut part-way after HTTP 200.
Steps now take tokens from a separate bucket, ten times the request limit unless
GUARD_STREAM_RATE_LIMIT_RPM / GUARD_STREAM_RATE_LIMIT_BURST say otherwise. That bucket
is still bounded.

The bucket clock is frozen in these tests, so no token comes back while they run and
the counts are exact.
"""
from __future__ import annotations

import time
import types

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.security import rate_limit

EMAIL = "stream.limit" + "@" + "example.com"
SESSION = {"X-Session-ID": "guard-stream-rate"}
client = TestClient(app)


@pytest.fixture(autouse=True)
def limited(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    monkeypatch.setattr(settings, "REDIS_URL", None)
    # The code defaults, whatever an earlier test left in the shared settings object.
    for name in ("RATE_LIMIT_RPM", "RATE_LIMIT_BURST", "GUARD_STREAM_RATE_LIMIT_RPM", "GUARD_STREAM_RATE_LIMIT_BURST"):
        monkeypatch.setattr(settings, name, Settings.model_fields[name].default)
    frozen = types.SimpleNamespace(monotonic=lambda: 1000.0, time=time.time)
    monkeypatch.setattr(rate_limit, "time", frozen)
    rate_limit.rate_limiter._in_memory_buckets.clear()
    yield
    rate_limit.rate_limiter._in_memory_buckets.clear()


def _step(text: str, carry: str, final: bool = False):
    return client.post(
        "/v1/guard/rehydrate/stream", headers=SESSION, json={"text": text, "carry": carry, "final": final}
    )


def _stream(chunks: list[str]) -> tuple[list[int], str]:
    statuses: list[int] = []
    out: list[str] = []
    carry = ""
    for index, chunk in enumerate(chunks):
        response = _step(chunk, carry, final=index == len(chunks) - 1)
        statuses.append(response.status_code)
        if response.status_code != 200:
            break
        body = response.json()
        out.append(body["text"])
        carry = body["carry"]
    return statuses, "".join(out)


def test_a_500_chunk_stream_completes_at_the_default_rate():
    masked = client.post("/v1/guard/redact", headers=SESSION, json={"texts": [f"write to {EMAIL} today"]})
    assert masked.status_code == 200
    stand_in = masked.json()["texts"][0]
    reply = (stand_in + " ") * 10 + "word " * 470
    # 500 chunks, the stand-ins split across chunk boundaries.
    size = -(-len(reply) // 500)
    chunks = [reply[i : i + size] for i in range(0, len(reply), size)]
    chunks += [""] * (500 - len(chunks))
    assert len(chunks) == 500
    statuses, text = _stream(chunks)
    assert statuses == [200] * 500
    restored = (f"write to {EMAIL} today" + " ") * 10 + "word " * 470
    assert text == restored


def test_stream_steps_do_not_use_up_the_request_limit(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 3)
    statuses, _ = _stream(["x"] * 20)
    assert statuses == [200] * 20
    # The three request tokens are all still there, and the fourth request is refused.
    for _ in range(3):
        assert client.post("/v1/guard/redact", headers=SESSION, json={"texts": ["hi"]}).status_code == 200
    refused = client.post("/v1/guard/redact", headers=SESSION, json={"texts": ["hi"]})
    assert refused.status_code == 429


def test_a_flood_of_stream_steps_past_the_default_bound_is_refused(monkeypatch):
    # The default stream burst is ten times RATE_LIMIT_BURST.
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 5)
    statuses, _ = _stream(["x"] * 60)
    assert statuses == [200] * 50 + [429]


def test_the_stream_bound_has_its_own_setting(monkeypatch):
    monkeypatch.setattr(settings, "GUARD_STREAM_RATE_LIMIT_BURST", 7)
    statuses, _ = _stream(["x"] * 20)
    assert statuses == [200] * 7 + [429]
    response = _step("x", "")
    assert response.status_code == 429
    assert response.json()["error"]["type"] == "rate_limit_error"
    assert response.headers["retry-after"] == "1"


def test_redact_and_rehydrate_still_take_request_tokens(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 2)
    assert client.post("/v1/guard/redact", headers=SESSION, json={"texts": ["a"]}).status_code == 200
    assert client.post("/v1/guard/rehydrate", headers=SESSION, json={"texts": ["a"]}).status_code == 200
    assert client.post("/v1/guard/rehydrate", headers=SESSION, json={"texts": ["a"]}).status_code == 429


def test_without_rate_limiting_nothing_is_refused(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", False)
    monkeypatch.setattr(settings, "GUARD_STREAM_RATE_LIMIT_BURST", 1)
    statuses, _ = _stream(["x"] * 5)
    assert statuses == [200] * 5
