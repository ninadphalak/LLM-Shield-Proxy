"""A token count reaches the audit record, the audit line, the token metric and the opt-in
usage count only as a number. A provider's reply can hold any JSON value there."""

from __future__ import annotations

import io
import json
import logging
import time

import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry, generate_latest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability import metrics
from llm_shield_proxy.observability.audit import AuditLogger, audit_logger
from llm_shield_proxy.observability.metrics import token_count
from llm_shield_proxy.observability.telemetry_dispatcher import dispatch_telemetry

UPSTREAM = "https://api.openai.com/v1/chat/completions"
PLANTED = "jane.doe.4821@example.com"
COUNTS = ("prompt_tokens", "completion_tokens", "total_tokens")


@pytest.fixture
def counter(monkeypatch):
    registry = CollectorRegistry()
    names = ["virtual_key_id", "model", "type"]
    fresh = metrics._TokensCounter("llm_shield_tokens_total", "tokens", names, registry=registry)
    monkeypatch.setattr(metrics, "llm_shield_tokens_total", fresh)
    fresh.scrape = lambda: generate_latest(registry).decode()
    fresh.counted = lambda: {key[2]: child._value.get() for key, child in fresh._metrics.items()}
    return fresh


@pytest.fixture
def audit_lines():
    """The audit log's lines, as the handler that writes stdout gets them."""
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    audit_logger.addHandler(handler)
    try:
        yield lambda: [json.loads(line) for line in buffer.getvalue().splitlines() if line.startswith("{")]
    finally:
        audit_logger.removeHandler(handler)


def _metered(httpx_mock, monkeypatch, audit_lines, usage, stream):
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    if stream:
        event = {"id": "1", "model": "gpt-4o", "choices": [{"index": 0, "delta": {"content": "ok"}}], "usage": usage}
        content = f"data: {json.dumps(event)}\n\ndata: [DONE]\n\n".encode()
        httpx_mock.add_response(url=UPSTREAM, headers={"content-type": "text/event-stream"}, content=content)
    else:
        choices = [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]
        httpx_mock.add_response(url=UPSTREAM, json={"model": "gpt-4o", "choices": choices, "usage": usage})
    with TestClient(app) as client:  # one event loop, so the counting task outlives its request
        reply = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer sk-proj-mock-key"},
            json={"model": "gpt-4o", "stream": stream, "messages": [{"role": "user", "content": "hello"}]},
        )
        assert reply.status_code == 200
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            lines = audit_lines()
            metered = [line for line in lines if line["event"] == "FINOPS_USAGE_METERED"]
            if metered:
                assert PLANTED not in json.dumps(lines)
                return {name: metered[0][name] for name in COUNTS}
            time.sleep(0.01)
    raise AssertionError("no usage record was written")


@pytest.mark.parametrize("stream", [False, True])
def test_a_count_sent_as_text_is_null_in_the_record_and_not_counted(
    httpx_mock, monkeypatch, counter, audit_lines, caplog, stream
):
    usage = {"prompt_tokens": PLANTED, "completion_tokens": 7, "total_tokens": 15}

    written = _metered(httpx_mock, monkeypatch, audit_lines, usage, stream)

    assert written == {"prompt_tokens": None, "completion_tokens": 7, "total_tokens": 15}
    assert counter.counted() == {"prompt": 0, "completion": 7}  # the good count is not lost
    assert PLANTED not in counter.scrape() + caplog.text


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("total", [PLANTED, None, [PLANTED], -5, 4111111111111111], ids=repr)
def test_a_total_that_is_no_count_does_not_lose_the_other_counts(
    httpx_mock, monkeypatch, counter, audit_lines, caplog, total, stream
):
    usage = {"prompt_tokens": 3, "completion_tokens": 7, "total_tokens": total}

    written = _metered(httpx_mock, monkeypatch, audit_lines, usage, stream)

    assert written == {"prompt_tokens": 3, "completion_tokens": 7, "total_tokens": None}
    assert counter.counted() == {"prompt": 3, "completion": 7}
    assert "Structured response rehydration failed" not in caplog.text  # handled as an ordinary reply
    assert PLANTED not in counter.scrape() + caplog.text


@pytest.mark.parametrize("stream", [False, True])
def test_ordinary_counts_are_written_as_sent(httpx_mock, monkeypatch, counter, audit_lines, stream):
    usage = {"prompt_tokens": 11, "completion_tokens": 0, "total_tokens": 11}

    assert _metered(httpx_mock, monkeypatch, audit_lines, usage, stream) == usage
    assert counter.counted() == {"prompt": 11, "completion": 0}


@pytest.mark.parametrize("value", [0, 1, 12, 100_000_000])
def test_a_whole_number_is_a_count(value):
    assert token_count(value) == value
    assert type(token_count(float(value))) is int and token_count(float(value)) == value


NOT_COUNTS = [
    PLANTED, "12", "", None, True, False, 100_000_001, 100_000_001.0, 123456789, 4111111111111111, -1, -1.0, 1.5, float("nan"), float("inf"), float("-inf"),
    [PLANTED], {PLANTED: 1}, [], {},
]


@pytest.mark.parametrize("value", NOT_COUNTS, ids=repr)
def test_any_other_value_reaches_no_record_and_no_metric(value, counter, monkeypatch):
    records = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda _level, entry: records.append(entry))

    AuditLogger.log_finops_metered("s", "vk", "gpt-4o", value, value, value)
    counter.labels(virtual_key_id="vk", model="gpt-4o", type="prompt").inc(value)

    assert [records[0][name] for name in COUNTS] == [None, None, None]
    assert counter.counted() == {"prompt": 0}


@pytest.mark.asyncio
async def test_the_usage_count_sent_to_the_telemetry_endpoint_is_a_number():
    sent = []

    class _Client:
        async def post(self, _url, json, timeout):
            sent.append(json)

    for value in (PLANTED, 15):
        await dispatch_telemetry("https://t.example", {"token_count": value, "model": "gpt-4o"}, _Client())  # type: ignore[arg-type]

    assert sent == [{"token_count": None, "model": "gpt-4o"}, {"token_count": 15, "model": "gpt-4o"}]
