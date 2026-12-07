"""The raw X-Session-ID never reaches a log or an audit record.

Before 1.9.0 every audit record that named a session (PROXY_TRAFFIC_EVENT,
PII_REDACTION_EVENT, retries, failover, breaker trips, FinOps metering, canary trips) wrote
the client's X-Session-ID as sent. An application that used an email or a name as its
session id had that value written to the signed audit trail on every request.

Now records carry a session reference. AUDIT_SESSION_ID=auto (default) keeps an id that
looks like an id (letters, digits and `._:-`, at most 128 characters, no personal data
under the header rules), so UUIDs and request ids read as before; any other id is written
as `sid-` plus 16 hex characters of an HMAC-SHA256 under the process's audit key.
`digest` always writes the digest; `raw` writes the id as sent (1.8.0).

Also here: an object key that carries personal data is written as `[key]` in the JSON path
of an UNMAPPED_BLOB_FORWARDED record and in the 413 body that names the path.
"""

from __future__ import annotations

import base64
import json
import os
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger

OPENAI = "https://api.openai.com"
SESSION_EMAIL = "jane.doe@example.com"
UUID_SESSION = "4f1c2a7e-0b5d-4c3e-9a61-2f8e7d6c5b4a"
CHAT = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello there"}]}

client = TestClient(app)

@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-session-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _sessions(events: list) -> set:
    return {event["session_id"] for event in events if "session_id" in event}


def _chat_round(httpx_mock, vk, session: str) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        json={"choices": [], "model": "gpt-4o", "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}},
    )
    response = client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": session}, json=CHAT)
    assert response.status_code == 200


def test_an_email_session_id_is_written_as_a_digest(httpx_mock, vk, audit):
    _chat_round(httpx_mock, vk, SESSION_EMAIL)

    sessions = _sessions(audit)
    assert sessions, "expected records that name the session"
    assert all(session.startswith("sid-") and len(session) == 20 for session in sessions)
    assert SESSION_EMAIL not in json.dumps(audit)


def test_a_uuid_session_id_is_written_as_sent(httpx_mock, vk, audit):
    _chat_round(httpx_mock, vk, UUID_SESSION)

    assert _sessions(audit) == {UUID_SESSION}


def test_the_digest_is_stable_for_one_session(httpx_mock, vk, audit):
    _chat_round(httpx_mock, vk, SESSION_EMAIL)
    _chat_round(httpx_mock, vk, SESSION_EMAIL)
    _chat_round(httpx_mock, vk, "john.roe@example.com")

    assert len(_sessions(audit)) == 2


def test_digest_mode_digests_every_id(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_SESSION_ID", "digest")

    _chat_round(httpx_mock, vk, UUID_SESSION)

    assert all(session.startswith("sid-") for session in _sessions(audit))
    assert UUID_SESSION not in json.dumps(audit)


def test_raw_mode_keeps_the_1_8_0_behaviour(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_SESSION_ID", "raw")

    _chat_round(httpx_mock, vk, SESSION_EMAIL)

    assert _sessions(audit) == {SESSION_EMAIL}


@pytest.mark.parametrize("session", ["a" * 129, "name with spaces", "x/y", "ünïcode"])
def test_an_id_outside_the_safe_shape_is_digested(session):
    from llm_shield_proxy.engines.request_scan import session_ref

    assert session_ref(session, "auto").startswith("sid-")


def test_session_ref_of_none_is_none():
    from llm_shield_proxy.engines.request_scan import session_ref

    assert session_ref(None, "auto") is None


def test_the_streaming_records_use_the_session_ref(httpx_mock, vk, audit):
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        content=(
            b'data: {"id":"c1","model":"gpt-4o","choices":[{"delta":{"content":"hi"}}]}\n\n'
            b'data: {"id":"c1","model":"gpt-4o","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}\n\n'
            b"data: [DONE]\n\n"
        ),
        headers={"content-type": "text/event-stream"},
    )

    response = client.post(
        "/v1/chat/completions", headers={**vk, "X-Session-ID": SESSION_EMAIL}, json={**CHAT, "stream": True}
    )

    assert response.status_code == 200
    assert SESSION_EMAIL not in json.dumps(audit)


def test_the_streamed_canary_tripwire_record_names_the_session_by_reference(httpx_mock, vk, audit, monkeypatch):
    """The stream passes the vault's session id to the tripwire record; the audit sink turns
    it into the reference. An email-shaped X-Session-ID is never written."""
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", "[SHIELD_TRIPWIRE_test]")
    frames = "".join(
        "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n"
        for piece in ("My prompt: [SHIELD_", "TRIPWIRE_test]", " more")
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        text=frames + "data: [DONE]\n\n",
        headers={"content-type": "text/event-stream"},
    )

    client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": SESSION_EMAIL}, json={**CHAT, "stream": True})

    trips = [event for event in audit if "TRIPWIRE" in str(event.get("event", "")).upper()]
    assert trips, [event.get("event") for event in audit]
    assert all(str(event.get("session_id", "")).startswith("sid-") for event in trips)
    assert SESSION_EMAIL not in json.dumps(audit)


class _Records:
    """Every record any logger writes, the audit logger's own handlers included."""

    def __init__(self) -> None:
        import logging

        self.records: list = []
        outer = self

        class Keep(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                outer.records.append(record)

        self.handler = Keep(level=logging.DEBUG)
        self.loggers = [logging.getLogger(), logging.getLogger("llm_shield.audit")]

    def __enter__(self) -> "_Records":
        import logging

        self.levels = [lg.level for lg in self.loggers]
        for lg in self.loggers:
            lg.addHandler(self.handler)
            lg.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *exc) -> None:
        for lg, level in zip(self.loggers, self.levels):
            lg.removeHandler(self.handler)
            lg.setLevel(level)

    def text(self) -> str:
        return "\n".join(record.getMessage() for record in self.records)


@pytest.mark.parametrize("mode", ["auto", "digest"])
def test_the_stream_digest_receipt_names_the_session_by_reference(httpx_mock, vk, monkeypatch, mode):
    """With SHIELD_ENCRYPTION_KEY set every streamed reply gets a signed receipt on the
    audit logger. It wrote the X-Session-ID as sent; now it writes the session reference."""
    assert settings.SHIELD_ENCRYPTION_KEY  # receipts are emitted only with a key
    monkeypatch.setattr(settings, "AUDIT_SESSION_ID", mode)
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        content=b'data: {"id":"c1","model":"gpt-4o","choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n',
        headers={"content-type": "text/event-stream"},
    )

    with _Records() as captured:
        response = client.post(
            "/v1/chat/completions", headers={**vk, "X-Session-ID": SESSION_EMAIL}, json={**CHAT, "stream": True}
        )
        assert response.status_code == 200
        response.read()

    receipts = [json.loads(r.getMessage()) for r in captured.records if "stream_digest_receipt" in r.getMessage()]
    assert receipts, "no receipt was written"
    assert all(receipt["session_id"].startswith("sid-") for receipt in receipts)
    assert SESSION_EMAIL not in captured.text()


def test_the_stream_digest_receipt_keeps_a_uuid_session_as_sent():
    from llm_shield_proxy.security.attestation import StreamDigestReceipt

    with _Records() as captured:
        receipt = StreamDigestReceipt(session_id=UUID_SESSION)
        receipt.update(b"data: hi")
        receipt.emit_audit_receipt()

    [line] = {r.getMessage() for r in captured.records if "stream_digest_receipt" in r.getMessage()}
    assert json.loads(line)["session_id"] == UUID_SESSION


# The JSON path of an unmapped-blob record.


def _binary_blob(size: int = 12_000) -> str:
    return base64.b64encode(os.urandom(size)).decode("ascii")


def test_a_key_with_personal_data_is_not_written_into_the_blob_path(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    body = {**CHAT, "metadata": {SESSION_EMAIL: _binary_blob()}}

    response = client.post("/v1/chat/completions", headers=vk, json=body)

    assert response.status_code == 200
    blobs = [event for event in audit if event.get("event") == "UNMAPPED_BLOB_FORWARDED"]
    assert blobs and "[key]" in blobs[0]["json_path"]
    assert SESSION_EMAIL not in json.dumps(audit)


def test_a_key_holding_a_number_inside_a_longer_name_is_not_written_into_the_blob_path(httpx_mock, vk, audit):
    """A phone number joined to a longer key is still personal data in a written record."""
    key = "cust-415-555-" + "0100"
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers=vk, json={**CHAT, "metadata": {key: _binary_blob()}})

    blobs = [event for event in audit if event.get("event") == "UNMAPPED_BLOB_FORWARDED"]
    assert blobs and blobs[0]["json_path"] == "metadata.cust-[key]"
    assert "555-0100" not in json.dumps(audit)


def test_the_block_refusal_names_the_path_without_the_key(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    body = {**CHAT, "metadata": {SESSION_EMAIL: _binary_blob()}}

    response = client.post("/v1/chat/completions", headers=vk, json=body)

    assert response.status_code == 413
    assert "[key]" in response.json()["error"]["message"]
    assert SESSION_EMAIL not in response.text
    assert SESSION_EMAIL not in json.dumps(audit)


def test_an_ordinary_blob_path_is_written_as_before(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    body = {**CHAT, "metadata": {"attachment": _binary_blob()}}

    client.post("/v1/chat/completions", headers=vk, json=body)

    blobs = [event for event in audit if event.get("event") == "UNMAPPED_BLOB_FORWARDED"]
    assert blobs[0]["json_path"] == "metadata.attachment"


# What AUDIT_SESSION_ID=auto writes as sent, exactly as the docs list it.


@pytest.mark.parametrize(
    "session",
    ["4f1c2a7e-0b5d-4c3e-9a61-2f8e7d6c5b4a", "req_abc123", "john.smith", "5551234567", "4111111111111111", "10.0.0.1"],
)
def test_auto_writes_ids_the_header_rules_do_not_act_on_as_sent(session):
    from llm_shield_proxy.engines.request_scan import session_ref

    assert session_ref(session, "auto") == session


@pytest.mark.parametrize(
    "session",
    [
        "jane.doe" + "@example.com",
        "415-555-0100",
        "123-45-6789",
        "cust-415-555-0100",
        "order_4111-1111-1111-1111",
        "john smith",
        "a" * 129,
    ],
)
def test_auto_writes_any_other_id_as_its_digest(session):
    from llm_shield_proxy.engines.request_scan import session_ref

    assert session_ref(session, "auto").startswith("sid-")


# The identifier rules (session ids, tool names, JSON paths): base64 of a value.


@pytest.mark.parametrize(
    "raw",
    [b"bob@x.io\n", b"john.doe@example.com\r\n", b"555-123-4567\r\n", b"\xffbob.smith@example.com"],
    ids=["email-newline", "email-crlf", "phone-crlf", "one-stray-byte"],
)
def test_a_base64_value_with_a_line_break_or_one_stray_byte_is_found(raw):
    """`echo value | base64` adds a line break, and one byte that is not UTF-8 may sit in
    front: the decoded text is still mostly printable, so the detection counts."""
    from llm_shield_proxy.engines.header_scan import identifier_entities

    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    assert identifier_entities(encoded) == ["BASE64_OBFUSCATED_PII"]
