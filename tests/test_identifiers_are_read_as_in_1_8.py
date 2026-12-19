"""Identifiers are read with the 1.8.0 formats and the 1.8.0 overlap rule.

JSON object keys, request header values and names, the client-IP header, session ids, MCP tool
names and the keys of a JSON path are identifiers, not text. The Tier 1 formats added in 1.9.0
(spaced SSNs, phone extensions, international phone numbers, the newer key prefixes, whole
private keys, more dash characters) and the rule that keeps the part of an overlapping
detection past an earlier one apply to text values only. An identifier is redacted, refused or
digested exactly as 1.8.0 did it: timestamp-shaped build and run ids ("20230403-010545") stay as
sent, as they did in 1.8.0, and a long key costs what it cost in 1.8.0.

Each HTTP test sends a request through the proxy to a stub provider. Key-shaped values are
built from parts at run time.
"""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import header_scan
from llm_shield_proxy.engines import pii_engine as engine_module
from llm_shield_proxy.observability.audit import AuditLogger

OPENAI = "https://api.openai.com"
OPENAI_CHAT = f"{OPENAI}/v1/chat/completions"
CHAT = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello there"}]}

client = TestClient(app)

SSN = "219-09" + "-1000"
VISA = "4111" + "1111" + "1111" + "1111"  # issuer prefix and check digit: high confidence

# Build and run ids that the card and phone patterns both match. 1.8.0 let the card win the
# overlap and then ignored it in a header (not high confidence), so the id went out as sent.
TIMESTAMP_IDS = ["20230403-010545", "run-20230403-010545", "1733500000-123", "20241105-143055123"]

# Values only a format added in 1.9.0 reads as personal data.
NEW_FORMAT_IDS = {
    "spaced ssn": "ORD 664 54 3033",
    "phone extension": "5037009x224",
    "international phone": "+33 1 42 68 53 07",
    "ssn with a horizontal bar": "536―22―8149",
    "ipv6 address": "2001:db8::1",
}


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-ident-{request.node.name}"[:60]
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
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "")
    monkeypatch.setattr(settings, "FORWARD_SESSION_ID_HEADER", False)
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _send(httpx_mock, vk, *, headers=None, key=None, message="hello there"):
    httpx_mock.add_response(
        method="POST",
        url=OPENAI_CHAT,
        json={"choices": [], "model": "gpt-4o", "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}},
    )
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": message}]}
    if key is not None:
        body["metadata"] = {key: "v"}
    return client.post("/v1/chat/completions", headers={**vk, **(headers or {})}, json=body)


def _sessions(events: list) -> set:
    return {event["session_id"] for event in events if "session_id" in event}


# --- Timestamp-shaped ids stay as sent ------------------------------------------------------


@pytest.mark.parametrize("value", TIMESTAMP_IDS)
def test_a_timestamp_shaped_header_value_is_forwarded_as_sent(value, httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")

    response = _send(httpx_mock, vk, headers={"X-Build-Id": value})

    assert response.status_code == 200, response.text
    assert httpx_mock.get_requests()[-1].headers["x-build-id"] == value


@pytest.mark.parametrize("value", TIMESTAMP_IDS)
def test_a_timestamp_shaped_header_value_does_not_refuse_the_request_under_block(value, httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")

    response = _send(httpx_mock, vk, headers={"X-Build-Id": value})

    assert response.status_code == 200, response.text[:200]


@pytest.mark.parametrize("value", TIMESTAMP_IDS)
def test_a_timestamp_shaped_session_id_is_written_as_sent(value, httpx_mock, vk, audit):
    response = _send(httpx_mock, vk, headers={"X-Session-ID": value})

    assert response.status_code == 200
    assert _sessions(audit) == {value}, json.dumps(sorted(_sessions(audit)))


@pytest.mark.parametrize("value", TIMESTAMP_IDS)
def test_a_timestamp_shaped_tool_name_or_json_key_is_left_alone(value):
    assert header_scan.identifier_entities(value, token_bound=True) == []
    assert header_scan.identifier_entities(value) == []
    assert engine_module.safe_json_path(f"$.metadata.{value}") == f"$.metadata.{value}"


# --- Formats added in 1.9.0 apply to text values, not to identifiers -------------------------


@pytest.mark.parametrize("name", sorted(NEW_FORMAT_IDS))
def test_a_header_value_holding_only_a_new_format_is_forwarded_as_sent(name, httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    value = NEW_FORMAT_IDS[name]
    if not value.isascii():
        pytest.skip("an HTTP header value is ASCII")

    response = _send(httpx_mock, vk, headers={"X-Note": value})

    assert response.status_code == 200, response.text
    assert httpx_mock.get_requests()[-1].headers["x-note"] == value


@pytest.mark.parametrize("name", sorted(NEW_FORMAT_IDS))
def test_a_json_key_holding_only_a_new_format_is_forwarded_as_sent(name, httpx_mock, vk):
    key = NEW_FORMAT_IDS[name]

    response = _send(httpx_mock, vk, key=key)

    assert response.status_code == 200, response.text
    assert json.loads(httpx_mock.get_requests()[-1].content)["metadata"] == {key: "v"}


@pytest.mark.parametrize("name", sorted(NEW_FORMAT_IDS))
def test_a_session_id_holding_only_a_new_format_is_written_as_sent(name, httpx_mock, vk, audit):
    value = NEW_FORMAT_IDS[name]
    if not all(character.isalnum() or character in "._:-" for character in value):
        pytest.skip("not an id shape the session reference keeps in any version")

    response = _send(httpx_mock, vk, headers={"X-Session-ID": value})

    assert response.status_code == 200
    assert _sessions(audit) == {value}, json.dumps(sorted(_sessions(audit)))


@pytest.mark.parametrize("name", sorted(NEW_FORMAT_IDS))
def test_the_same_values_in_message_text_are_redacted(name, httpx_mock, vk):
    value = NEW_FORMAT_IDS[name]

    response = _send(httpx_mock, vk, message=f"note {value} end")

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    assert value[-4:] not in sent and "[" in sent and sent.endswith("] end"), sent


def test_no_added_format_is_scanned_on_an_identifier(monkeypatch):
    """Keys, headers, session ids, tool names and JSON paths never run an added format, so they
    cost what they cost in 1.8.0 (a key made of SSNs joined by dashes cost ten times more when
    the added formats and the overlap rule ran on it)."""

    def refuse(_self, _text):
        raise AssertionError("an added Tier 1 format was scanned on an identifier")

    monkeypatch.setattr(engine_module._Gated, "_possible", refuse)
    text = "+44 20 7946 0958 ORD 664 54 3033 5037009x224 " + SSN + "-" + SSN + " sk-" + "proj-" + "u7x2" * 10 + " fe80::1"
    text += " redis://:Tr0ub" "4dor&3@cache"
    text += " DOB: 03/12/1980 742 Evergreen Terrace, Springfield, IL 62704 PO Box 12"

    engine_module.pii_engine.detect_key_spans(text)
    header_scan._scan_piece(text, None, False)
    header_scan._scan_piece(text, None, True)
    header_scan.identifier_entities(text, token_bound=True)
    header_scan.replace_identifier_spans(text, "[key]")
    engine_module.safe_json_path("$." + text)
    with pytest.raises(AssertionError):
        engine_module.pii_engine.detect_spans(text, metered=False)  # text values do


# --- 1.8.0 behaviour that stays ------------------------------------------------------------


@pytest.mark.parametrize(
    "key, expected",
    [
        ("+1 " + SSN, "+1 [SSN_1]"),
        (f"{VISA[:4]} {VISA[4:8]} {VISA[8:12]} {VISA[12:]}", "[CREDIT_CARD_1]"),
        ("415-555-2671", "415-555-2671"),
        ("order_20240115", "order_20240115"),
    ],
    ids=["ssn after +1", "grouped card", "phone (ignored in keys)", "snake_case id"],
)
def test_a_json_key_is_redacted_as_in_1_8(key, expected, httpx_mock, vk):
    response = _send(httpx_mock, vk, key=key)

    assert response.status_code == 200, response.text
    assert json.loads(httpx_mock.get_requests()[-1].content)["metadata"] == {expected: "v"}


@pytest.mark.parametrize("unit", ["415 555 2671 ", "1 2 3 4 5 6 7 8 9 ", "219-09-1000-", "4111 1111 1111 1111 "])
def test_the_key_and_header_rules_stay_linear_on_long_runs_of_values(unit):
    """Counted, not timed: doubling the input at most doubles the work, plus a margin."""
    import sys

    engine = engine_module.PIIEngine(enable_tier2=True, enable_tier3=False)
    counts = []
    for size in (16 * 1024, 32 * 1024):
        text = (unit * 10000)[:size]
        calls = [0]

        def profile(_frame, event, _arg, calls=calls):
            if event in ("call", "c_call"):
                calls[0] += 1

        sys.setprofile(profile)
        try:
            engine.detect_key_spans(text)
            header_scan._scan_piece(text, None, False)
        finally:
            sys.setprofile(None)
        counts.append(calls[0])

    assert counts[1] <= 2.2 * counts[0], counts
