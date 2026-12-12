"""/v1/guard/redact writes a redaction audit record and counts the redaction metric.

The provider routes write one PII_REDACTION_EVENT per request and count
llm_shield_pii_redacted_total. The guard route wrote neither. Each completed redact now
writes one record with counts by entity type, never a value: the values this call stored
as new in the session, as the session store itself answered. Vaults that store nothing
(SCRUB, HMAC, STATELESS_CRYPTO) count the distinct values of the call.
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import uuid
from typing import Any, Dict, Iterator, List

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

# Built at run time: values the proxy redacts, which must never reach the audit stream.
EMAIL = "audit.guard" + "@" + "example.com"
OTHER = "second.guard" + "@" + "example.org"
client = TestClient(app)


class _Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())

    def events(self, session: str) -> List[Dict[str, Any]]:
        found = []
        for line in list(self.lines):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("event") == "PII_REDACTION_EVENT" and record.get("session_id") == session:
                found.append(record)
        return found

    def wait_for(self, session: str, count: int) -> List[Dict[str, Any]]:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and len(self.events(session)) < count:
            time.sleep(0.02)
        # A little longer, so a record too many would be seen as well.
        time.sleep(0.1)
        return self.events(session)


@pytest.fixture
def records(monkeypatch) -> Iterator[_Records]:
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", False)
    handler = _Records()
    audit = logging.getLogger("llm_shield.audit")
    audit.addHandler(handler)
    try:
        yield handler
    finally:
        audit.removeHandler(handler)


def _counted(entity_type: str = "EMAIL") -> float:
    return REGISTRY.get_sample_value("llm_shield_pii_redacted_total", {"entity_type": entity_type}) or 0.0


def _session() -> str:
    return "audit-" + uuid.uuid4().hex


def test_a_redaction_writes_one_record_with_counts_only(records):
    session = _session()
    before = _counted()
    response = client.post(
        "/v1/guard/redact",
        headers={"X-Session-ID": session, "X-Request-ID": "guard-audit-1"},
        json={"texts": [f"write to {EMAIL}", f"and {OTHER} and {EMAIL}"]},
    )
    assert response.status_code == 200
    events = records.wait_for(session, 1)
    assert len(events) == 1, events
    event = events[0]
    assert event["path"] == "v1/guard/redact"
    assert event["status_code"] == 200
    assert event["request_id"] == "guard-audit-1"
    # Two distinct emails, one of them sent twice: two values stored.
    assert event["entity_breakdown"] == {"EMAIL": 2}
    assert event["total_entities_redacted"] == 2
    assert _counted() - before == 2
    joined = "\n".join(records.lines)
    assert EMAIL not in joined and OTHER not in joined
    assert "write to" not in joined


def test_a_value_stored_by_an_earlier_call_counts_zero(records):
    session = _session()
    headers = {"X-Session-ID": session}
    client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL}"]})
    before = _counted()
    client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL} and {OTHER}"]})
    client.post("/v1/guard/redact", headers=headers, json={"texts": [f"again {EMAIL}, {OTHER}"]})
    events = records.wait_for(session, 3)
    assert [e["entity_breakdown"] for e in events] == [{"EMAIL": 1}, {"EMAIL": 1}, {}]
    assert _counted() - before == 1


def test_a_session_id_with_personal_data_is_recorded_as_a_digest(records):
    from llm_shield_proxy.engines.request_scan import session_ref

    raw = "user-" + EMAIL
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": raw}, json={"texts": [f"to {OTHER}"]})
    assert response.status_code == 200
    ref = session_ref(raw)
    assert ref is not None and ref.startswith("sid-")
    assert [e["entity_breakdown"] for e in records.wait_for(ref, 1)] == [{"EMAIL": 1}]
    assert EMAIL not in "\n".join(records.lines)


def test_text_without_personal_data_is_recorded_with_zero_counts(records):
    """A record is written for every completed redact, so the operator can see it ran."""
    session = _session()
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": session}, json={"texts": ["hello"]})
    assert response.json() == {"texts": ["hello"]}
    events = records.wait_for(session, 1)
    assert [(e["entity_breakdown"], e["total_entities_redacted"]) for e in events] == [({}, 0)]


def test_a_refused_redact_writes_no_record(records, monkeypatch):
    from llm_shield_proxy.api import guard_router as module

    monkeypatch.setattr(module, "MAX_TEXTS_PER_REQUEST", 1)
    session = _session()
    before = _counted()
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": session}, json={"texts": [EMAIL, OTHER]})
    assert response.status_code == 413
    assert records.wait_for(session, 1) == []
    assert _counted() == before


def test_a_redact_that_fails_half_way_writes_no_record(records, monkeypatch):
    """The call stored a value and then failed: no record, no metric. The value stays in
    the session, so the next call that sends it again does not count it either."""
    real_redact = pii_engine.redact_text

    def failing_redact(text, vault, active_profile=None):
        if "fail-here" in text:
            raise RuntimeError("engine stopped")
        return real_redact(text, vault, active_profile=active_profile)

    monkeypatch.setattr(pii_engine, "redact_text", failing_redact)
    session = _session()
    headers = {"X-Session-ID": session}
    before = _counted()
    failed = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL}", "fail-here"]})
    assert failed.status_code == 500
    assert failed.json()["error"]["type"] == "redaction_error"
    assert records.wait_for(session, 1) == []
    assert _counted() == before
    response = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL} and {OTHER}"]})
    assert response.status_code == 200
    assert [e["entity_breakdown"] for e in records.wait_for(session, 1)] == [{"EMAIL": 1}]
    assert _counted() - before == 1


@pytest.fixture
def durable_audit(tmp_path):
    from llm_shield_proxy.observability.audit import AuditLogger

    saved = (AuditLogger._durability, AuditLogger._durable_sink, AuditLogger._last_hash,
             AuditLogger._sequence, AuditLogger._chain_id, AuditLogger._recovered)
    AuditLogger.configure_durability("required", str(tmp_path / "audit.jsonl"), fsync=False)
    try:
        yield AuditLogger._durable_sink
    finally:
        deadline = time.time() + 3
        while not AuditLogger._log_queue.empty() and time.time() < deadline:
            time.sleep(0.01)
        (AuditLogger._durability, AuditLogger._durable_sink, AuditLogger._last_hash,
         AuditLogger._sequence, AuditLogger._chain_id, AuditLogger._recovered) = saved


def test_a_durable_audit_write_failure_refuses_the_redact(records, monkeypatch, durable_audit, caplog):
    """AUDIT_DURABILITY=required and the record cannot be written: no redacted text."""
    from llm_shield_proxy.observability.audit_sink import AuditPersistenceError

    def broken(_line):
        raise AuditPersistenceError("Unable to persist audit record: disk full")

    monkeypatch.setattr(durable_audit, "append", broken)
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": _session()}, json={"texts": [f"to {EMAIL}"]})
    assert response.status_code == 500
    assert response.json()["error"]["type"] == "audit_error"
    assert "texts" not in response.json()
    assert EMAIL not in response.text
    assert EMAIL not in caplog.text


def test_a_durable_audit_write_that_works_answers_200(records, durable_audit):
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": _session()}, json={"texts": [f"to {EMAIL}"]})
    assert response.status_code == 200
    assert EMAIL not in response.text


@pytest.mark.parametrize("mode", ["SCRUB", "STATELESS_CRYPTO", "HMAC"])
def test_vaults_that_store_nothing_count_distinct_values_per_call(records, monkeypatch, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "hmac-" + "test-secret")
    session = _session()
    headers = {"X-Session-ID": session, "X-Shield-Masking-Mode": mode}
    before = _counted()
    for _ in range(2):
        response = client.post(
            "/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL}", f"{EMAIL} and {OTHER}"]}
        )
        assert response.status_code == 200, response.text
        assert EMAIL not in response.text
    # Nothing is kept between calls, so each call counts its own distinct values.
    assert [e["entity_breakdown"] for e in records.wait_for(session, 2)] == [{"EMAIL": 2}, {"EMAIL": 2}]
    assert _counted() - before == 4
    assert EMAIL not in "\n".join(records.lines)


async def test_overlapping_redacts_on_one_session_count_only_their_own_new_values(records, monkeypatch):
    """Four redacts on one session each store one value, pause inside the engine, and store
    a second one after a fifth redact on the same session has finished; the fifth also sends
    a value one of the four already stored. Each record holds only its own call's new
    values, and the fifth is answered while the four are paused (no call waits for another)."""
    real_redact = pii_engine.redact_text
    release = threading.Event()
    paused: List[str] = []
    paused_lock = threading.Lock()

    def pausing_redact(text, vault, active_profile=None):
        if "pause-here" in text:
            with paused_lock:
                paused.append(text)
            release.wait(20)
        return real_redact(text, vault, active_profile=active_profile)

    monkeypatch.setattr(pii_engine, "redact_text", pausing_redact)
    session = _session()
    headers = {"X-Session-ID": session}
    before = _counted()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as http:
        calls = [
            asyncio.create_task(
                http.post(
                    "/v1/guard/redact",
                    headers=headers,
                    json={"texts": [f"mail p{i}.{EMAIL}", f"pause-here then mail q{i}.{EMAIL}"]},
                )
            )
            for i in range(4)
        ]
        try:
            for _ in range(500):
                with paused_lock:
                    if len(paused) == 4:
                        break
                await asyncio.sleep(0.01)
            assert len(paused) == 4
            started = time.perf_counter()
            fifth = await asyncio.wait_for(
                http.post("/v1/guard/redact", headers=headers, json={"texts": [f"p0.{EMAIL} and r.{EMAIL}"]}),
                timeout=10,
            )
            assert time.perf_counter() - started < 3
            assert fifth.status_code == 200
        finally:
            release.set()
        assert [r.status_code for r in await asyncio.gather(*calls)] == [200] * 4
    events = records.wait_for(session, 5)
    assert sorted(e["total_entities_redacted"] for e in events) == [1, 2, 2, 2, 2]
    assert all(set(e["entity_breakdown"]) == {"EMAIL"} for e in events)
    assert _counted() - before == 9


async def test_a_slow_durable_audit_write_does_not_hold_up_other_requests(records, durable_audit):
    """A durable mode waits for the record to be written. That wait runs off the event
    loop: while one redact waits for a slow disk, another request is answered at once."""
    real_append = durable_audit.append
    writing = threading.Event()

    def slow_append(line):
        writing.set()
        time.sleep(3)
        real_append(line)

    durable_audit.append = slow_append
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as http:
        redact = asyncio.create_task(
            http.post("/v1/guard/redact", headers={"X-Session-ID": _session()}, json={"texts": [f"to {EMAIL}"]})
        )
        for _ in range(500):
            if writing.is_set():
                break
            await asyncio.sleep(0.01)
        assert writing.is_set()
        started = time.perf_counter()
        live = await http.get("/livez")
        assert live.status_code == 200
        assert time.perf_counter() - started < 1.0
        assert not redact.done()
        assert (await redact).status_code == 200
