"""/v1/guard/redact writes a redaction audit record and counts the redaction metric.

The provider routes write one PII_REDACTION_EVENT per request and count
llm_shield_pii_redacted_total. The guard route wrote neither, so a gateway's operator
could not see or prove what was redacted. The record holds counts by entity type only.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any, Dict, Iterator, List

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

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


@pytest.fixture
def records(monkeypatch) -> Iterator[_Records]:
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    handler = _Records()
    audit = logging.getLogger("llm_shield.audit")
    audit.addHandler(handler)
    try:
        yield handler
    finally:
        audit.removeHandler(handler)


def _wait_for(records: _Records, session: str, count: int) -> List[Dict[str, Any]]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        found = records.events(session)
        if len(found) >= count:
            return found
        time.sleep(0.02)
    return records.events(session)


def _emails_counted() -> float:
    return REGISTRY.get_sample_value("llm_shield_pii_redacted_total", {"entity_type": "EMAIL"}) or 0.0


def test_a_redaction_writes_one_record_with_counts_only(records):
    session = "audit-" + uuid.uuid4().hex
    before = _emails_counted()
    response = client.post(
        "/v1/guard/redact",
        headers={"X-Session-ID": session, "X-Request-ID": "guard-audit-1"},
        json={"texts": [f"write to {EMAIL}", f"and {OTHER} and {EMAIL}"]},
    )
    assert response.status_code == 200
    events = _wait_for(records, session, 1)
    assert len(events) == 1, events
    event = events[0]
    assert event["path"] == "v1/guard/redact"
    assert event["status_code"] == 200
    assert event["request_id"] == "guard-audit-1"
    # Two distinct emails: counted once each, as the provider route counts them.
    assert event["entity_breakdown"] == {"EMAIL": 2}
    assert event["total_entities_redacted"] == 2
    assert event["applied_role_name"] == "global_env"
    assert _emails_counted() - before == 2
    joined = "\n".join(records.lines)
    assert EMAIL not in joined and OTHER not in joined
    assert "write to" not in joined


def test_a_second_call_in_the_same_session_counts_only_its_new_values(records):
    session = "audit-" + uuid.uuid4().hex
    headers = {"X-Session-ID": session}
    client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL}"]})
    before = _emails_counted()
    client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL} and {OTHER}"]})
    events = _wait_for(records, session, 2)
    assert [e["entity_breakdown"] for e in events] == [{"EMAIL": 1}, {"EMAIL": 1}]
    assert _emails_counted() - before == 1


def test_text_without_personal_data_is_recorded_with_zero_counts(records):
    """A record is written for every completed redact, so the operator can see it ran."""
    session = "audit-" + uuid.uuid4().hex
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": session}, json={"texts": ["hello"]})
    assert response.json() == {"texts": ["hello"]}
    events = _wait_for(records, session, 1)
    assert len(events) == 1
    assert events[0]["entity_breakdown"] == {}
    assert events[0]["total_entities_redacted"] == 0


def test_a_refused_redact_writes_no_record(records, monkeypatch):
    from llm_shield_proxy.api import guard_router as module

    monkeypatch.setattr(module, "MAX_TEXTS_PER_REQUEST", 1)
    session = "audit-" + uuid.uuid4().hex
    response = client.post(
        "/v1/guard/redact", headers={"X-Session-ID": session}, json={"texts": [EMAIL, OTHER]}
    )
    assert response.status_code == 413
    time.sleep(0.2)
    assert records.events(session) == []


def test_rehydrate_writes_no_redaction_record(records):
    session = "audit-" + uuid.uuid4().hex
    headers = {"X-Session-ID": session}
    masked = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"to {EMAIL}"]}).json()
    client.post("/v1/guard/rehydrate", headers=headers, json=masked)
    time.sleep(0.2)
    assert len(_wait_for(records, session, 1)) == 1


def test_an_audit_write_failure_refuses_the_redact(records, monkeypatch, caplog):
    """A durable audit mode that cannot write: no redacted text without a record."""
    from llm_shield_proxy.observability.audit import AuditLogger

    def broken(*_args, **_kwargs):
        raise RuntimeError(f"sink down while writing {EMAIL}")

    monkeypatch.setattr(AuditLogger, "log_redaction_event", staticmethod(broken))
    response = client.post("/v1/guard/redact", headers={"X-Session-ID": "audit-broken"}, json={"texts": [EMAIL]})
    assert response.status_code == 500
    assert response.json()["error"]["type"] == "audit_error"
    assert EMAIL not in response.text
    assert EMAIL not in caplog.text


@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "SCRUB", "STATELESS_CRYPTO", "HMAC"])
def test_every_masking_mode_is_recorded(records, monkeypatch, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "hmac-" + "test-secret")
    session = "audit-" + uuid.uuid4().hex
    response = client.post(
        "/v1/guard/redact",
        headers={"X-Session-ID": session, "X-Shield-Masking-Mode": mode},
        json={"texts": [f"to {EMAIL}"]},
    )
    assert response.status_code == 200, response.text
    assert EMAIL not in response.text
    events = _wait_for(records, session, 1)
    assert len(events) == 1
    assert events[0]["entity_breakdown"] == {"EMAIL": 1}
    assert EMAIL not in "\n".join(records.lines)


async def test_two_redacts_at_once_on_one_session_count_only_their_own_values(records, monkeypatch):
    """Each record holds the values its own call stored, also when two calls on one
    session overlap. Before, each call counted the other call's values as well."""
    import asyncio

    import httpx

    from llm_shield_proxy.api.main import app as shield_app
    from llm_shield_proxy.engines.pii_engine import pii_engine

    real_redact = pii_engine.redact_text

    def slow_redact(text, vault, active_profile=None):
        time.sleep(0.2)
        return real_redact(text, vault, active_profile=active_profile)

    monkeypatch.setattr(pii_engine, "redact_text", slow_redact)
    session = "audit-" + uuid.uuid4().hex
    headers = {"X-Session-ID": session}
    first = [f"mail a{i}." + EMAIL for i in range(3)]
    second = [f"mail b{i}." + EMAIL for i in range(2)]
    before = _emails_counted()
    transport = httpx.ASGITransport(app=shield_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as http:
        answers = await asyncio.gather(
            http.post("/v1/guard/redact", headers=headers, json={"texts": first}),
            http.post("/v1/guard/redact", headers=headers, json={"texts": second}),
        )
    assert [a.status_code for a in answers] == [200, 200]
    events = _wait_for(records, session, 2)
    assert sorted(e["total_entities_redacted"] for e in events) == [2, 3]
    assert _emails_counted() - before == 5
