"""REDACTION_ALLOW_VALUES and REDACTION_DISABLED_TYPES, at the HTTP boundary with a stub provider.

Both settings are empty by default and then nothing changes. An allowed value reaches the
provider unchanged only when a detection's whole text is that value; a type turned off is not
replaced. Keys and tokens are never kept by an entry. Key-shaped values are built at run time.
"""

from __future__ import annotations

import base64
import json
import logging
from unittest.mock import patch

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving, startup_summary
from llm_shield_proxy.engines.pii_engine import PIIEngine, pii_engine
from llm_shield_proxy.observability.audit import AuditLogger
from tests.test_overlapping_detections import _round_trip
from tests.test_tier1_misses import _reply_seen_by_client

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
ALLOWED = "support" + "@example.com"
OTHER = "jane.doe" + "@gmail.com"
PHONE = "415-555-" + "2671"
AWS_KEY = "AK" + "IA" + "Q4IV4ZSFS22U95W1"
TOKEN = "Zq8Xw2Lp9Rt4Yv7K" + "mN3bH6cJ"

client = TestClient(app)


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "")
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "")
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _sent(text: str, httpx_mock, headers=None) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=headers or {"Authorization": "Bearer sk-proj-abc123"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


# --- Allowed values ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_an_allowed_address_reaches_the_provider_and_another_is_replaced_and_restored(
    mode, monkeypatch, httpx_mock, audit
):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"{ALLOWED}, 10.0.0.1")
    text = f"Write to {ALLOWED} or {OTHER}, and SUPPORT@Example.com too."

    sent, got = _round_trip(text, mode, f"allow-{mode}", httpx_mock)

    assert ALLOWED in sent and "SUPPORT@Example.com" in sent and OTHER not in sent
    assert got == text
    records = [event for event in audit if event.get("event") == "PII_REDACTION_EVENT"]
    assert records[-1]["allowed_breakdown"] == {"EMAIL": 2} and records[-1]["entity_breakdown"]
    assert ALLOWED not in json.dumps(audit) and "SUPPORT@" not in json.dumps(audit)


def test_the_domain_and_host_wildcards_keep_exactly_their_domain(monkeypatch, httpx_mock, tmp_path):
    patterns = tmp_path / "patterns.yaml"
    patterns.write_text(
        yaml.safe_dump({"custom_patterns": [{"name": "INTERNAL_HOST", "pattern": r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.corp\.test\b"}]})
    )
    monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(patterns))
    engine = PIIEngine()
    monkeypatch.setattr(pii_engine, "_global_strict_profile", engine._global_strict_profile)
    monkeypatch.setattr(pii_engine, "entity_types", engine.entity_types)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ["*@example.com", "*.internal.corp.test"])
    kept = ["a@example.com", "Bob.Smith+x@EXAMPLE.com", "db1.internal.corp.test", "x.y.internal.corp.test"]
    replaced = [
        "a@sub.example.com", "a@example.com.evil.org", "a@example.org", "a@xexample.com",
        "internal.corp.test", "db1.xinternal.corp.test", "db1.internal.corp.test.evil.corp.test", "db1.other.corp.test",
    ]

    sent = _sent(" ; ".join(kept + replaced), httpx_mock).split(" ; ")

    assert sent[: len(kept)] == kept
    assert not set(replaced) & set(sent), sent


@pytest.mark.parametrize(
    "text",
    [
        "x" + ALLOWED,  # glued before: the detection is longer than the entry
        ALLOWED + ".evil.org",  # glued after
        f"{ALLOWED}-{TOKEN}",  # a key detection starts inside the allowed value and runs past it
        f"{TOKEN}={ALLOWED}",  # a key detection ends inside the address
        f"call {PHONE} 99 now",  # the phone grows over the digits after it
        f"ip 10.0.0.1-{PHONE} x",  # a phone detection starts inside the allowed address and runs past it
        f"ids 219-09-1000-{PHONE} here",  # a card match covers the SSN and the allowed phone
    ],
)
def test_an_allowed_value_inside_a_longer_or_overlapping_detection_is_replaced(text, monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"{ALLOWED},{PHONE},10.0.0.1")

    sent = _sent(text, httpx_mock)

    assert ALLOWED not in sent and PHONE not in sent and TOKEN not in sent and "10.0.0.1" not in sent, sent


def test_a_key_inside_an_allowed_address_is_replaced(monkeypatch, httpx_mock):
    """The domain wildcard keeps the address, but not a key that makes up its local part."""
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "*@example.com")

    sent = _sent(f"mail {AWS_KEY}@example.com or {ALLOWED}", httpx_mock)

    assert AWS_KEY not in sent and ALLOWED in sent, sent


def test_a_non_ascii_case_variant_in_a_reply_is_replaced(monkeypatch, httpx_mock, tmp_path):
    """Only ASCII letters fold: the Kelvin sign lower-cases to "k" under Unicode rules. Reply text
    is scanned as received, so a custom pattern that reads any letter sees the sign itself."""
    patterns = tmp_path / "patterns.yaml"
    patterns.write_text(yaml.safe_dump({"custom_patterns": [{"name": "HANDLE", "pattern": r"handle-\pL{1,20}"}]}))
    monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(patterns))
    engine = PIIEngine()
    monkeypatch.setattr(pii_engine, "_global_strict_profile", engine._global_strict_profile)
    monkeypatch.setattr(pii_engine, "entity_types", engine.entity_types)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "handle-kim")
    variant = "handle-\u212aim"

    seen = _reply_seen_by_client(f"Ask handle-kim or {variant} now.", httpx_mock, monkeypatch)

    assert "handle-kim" in seen and variant not in seen, seen


@pytest.mark.parametrize(
    "entry",
    [
        AWS_KEY,
        "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        TOKEN + "Qe5Wr",
        base64.b64encode(ALLOWED.encode()).decode(),  # an encoded address: encoded text is never kept
    ],
)
def test_an_entry_shaped_like_a_key_is_refused_at_start_up_and_never_kept(entry, monkeypatch, httpx_mock, caplog):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"{ALLOWED},{entry}")
    with pytest.raises(StartupRefusal) as refused:
        check_before_serving(settings)
    assert "REDACTION_ALLOW_VALUES entry 2 looks like a key" in str(refused.value)
    assert entry not in str(refused.value)

    # A value that skips the start-up check (a role, a reload) still never keeps a key.
    assert entry not in _sent(f"key {entry} and {ALLOWED}", httpx_mock)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (",".join(f"user{n}@example.com" for n in range(1001)), "lists 1001 entries; at most 1,000"),
        (f"{ALLOWED},{'a' * 250}@example.com", "entry 2 is longer than 256 characters"),
        (f"{ALLOWED},*@com", "entry 2 has a '*'"),
        ("user*@example.com", "entry 1 has a '*'"),
    ],
    ids=["1001 entries", "257 characters", "one-label domain", "star in the local part"],
)
def test_over_the_bounds_or_an_unknown_wildcard_is_refused_with_one_line(value, message, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", value)
    with pytest.raises(StartupRefusal) as refused:
        check_before_serving(settings)
    assert message in str(refused.value) and "\n" not in str(refused.value)
    assert "@example.com" not in str(refused.value)


def test_headers_and_json_keys_are_read_as_before(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ALLOWED)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "EMAIL")
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "metadata": {ALLOWED: "x"}}

    client.post("/v1/chat/completions", headers={"Authorization": "Bearer sk-proj-abc123", "X-Customer": ALLOWED}, json=body)

    upstream = httpx_mock.get_requests()[-1]
    assert ALLOWED not in upstream.content.decode() and ALLOWED not in upstream.headers.get("x-customer", "")


def test_config_yaml_takes_a_list(tmp_path, monkeypatch):
    from llm_shield_proxy.core.config import Settings

    (tmp_path / "config.yaml").write_text(
        yaml.safe_dump({"REDACTION_ALLOW_VALUES": [ALLOWED, "*@example.org"], "REDACTION_DISABLED_TYPES": ["PHONE"]})
    )
    monkeypatch.chdir(tmp_path)
    loaded = Settings()
    loaded.reload()
    assert loaded.REDACTION_ALLOW_VALUES == [ALLOWED, "*@example.org"]
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", loaded.REDACTION_ALLOW_VALUES)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", loaded.REDACTION_DISABLED_TYPES)
    check_before_serving(settings)
    found = pii_engine.detect_spans(f"{ALLOWED} {OTHER} a@example.org {PHONE}", metered=False)
    assert [span[3] for span in found] == [OTHER]


def test_a_thousand_entries_load_and_pass_the_start_up_check(monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ",".join(f"user{n}@example.com" for n in range(1000)))
    check_before_serving(settings)


# --- Per role ---------------------------------------------------------------------------------


@pytest.fixture
def two_keys(monkeypatch, tmp_path):
    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    keys = ["vk-allow-role-a", "vk-allow-role-b"]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", ",".join(keys))
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset(keys))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))
    roles = {
        "code": {"REDACTION_ALLOW_VALUES": [ALLOWED], "REDACTION_DISABLED_TYPES": ["PHONE", "NOT_A_TYPE"]},
        "plain": {"RATE_LIMIT_RPM": 1000},
    }
    doc = {"roles": roles, "virtual_keys": {keys[0]: "code", keys[1]: "plain"}}
    (tmp_path / "policies.yaml").write_text(yaml.safe_dump(doc))
    settings.reload_policies(force=True)
    yield [{"Authorization": f"Bearer {key}"} for key in keys]
    settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
    request_policy_ctx.set({})


def test_a_role_keeps_its_values_and_types_and_another_role_does_not(two_keys, httpx_mock, caplog):
    text = f"Mail {ALLOWED} or {OTHER}, call {PHONE}."
    with caplog.at_level(logging.WARNING, logger="llm_shield_proxy.engines.redaction_choices"):
        role_a = _sent(text, httpx_mock, two_keys[0])
    role_b = _sent(text, httpx_mock, two_keys[1])

    assert ALLOWED in role_a and PHONE in role_a and OTHER not in role_a
    assert ALLOWED not in role_b and PHONE not in role_b and OTHER not in role_b
    # The unknown name in the role is reported by its number and leaves nothing off.
    assert any("REDACTION_DISABLED_TYPES entry 2 is not an entity type" in r.getMessage() for r in caplog.records)


# --- Types turned off -------------------------------------------------------------------------


def test_a_type_turned_off_reaches_the_provider_and_the_others_are_replaced(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PHONE, IP_ADDRESS")
    text = f"Call {PHONE} from 10.1.2.3, mail {OTHER}, card 4111 1111 1111 1111, key {AWS_KEY}."

    sent = _sent(text, httpx_mock)

    assert PHONE in sent and "10.1.2.3" in sent
    assert OTHER not in sent and "4111 1111 1111 1111" not in sent and AWS_KEY not in sent


@pytest.mark.parametrize(
    ("off", "text", "parts"),
    [
        ("CREDIT_CARD", "call me at 1-415-555-2671 99 88 77 today", ["415-555", "2671", "99 88 77"]),
        ("SSN", "ids 219-09-1000-219-09-1001 here", ["219-09", "1000", "1001"]),
    ],
)
def test_turning_a_type_off_does_not_uncover_another_types_value(off, text, parts, monkeypatch, httpx_mock):
    """A type turned off leaves before the overlap rule: the phone a card match also covered,
    and the card digits two SSNs also covered, are still replaced whole."""
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", off)

    sent = _sent(text, httpx_mock)

    assert not [part for part in parts if part in sent], sent


def test_the_global_key_type_warning_is_logged_once(monkeypatch, httpx_mock, caplog):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PHONE,SECRET_KEY")
    with caplog.at_level(logging.WARNING):
        check_before_serving(settings)
        for _ in range(3):
            _sent(f"call {PHONE}", httpx_mock)
    lines = [r.getMessage() for r in caplog.records if "turns off SECRET_KEY" in r.getMessage()]
    assert len(lines) == 1


def test_a_small_scan_budget_does_not_break_the_start_up_check(monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 10)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "probe.person" + "@example.com")
    check_before_serving(settings)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"probe.person@example.com,{AWS_KEY}")
    with pytest.raises(StartupRefusal, match="entry 2 looks like a key"):
        check_before_serving(settings)


def test_identifiers_are_unchanged_when_settings_are_on(monkeypatch, httpx_mock, audit):
    """URL path, session id and tool-name checks read identifiers as before, whatever is set."""
    from llm_shield_proxy.engines import header_scan

    def observe() -> tuple:
        audit.clear()
        httpx_mock.add_response(json={"ok": 1})
        client.get(f"/v1/files/{ALLOWED}", headers={"Authorization": "Bearer sk-proj-abc123", "X-Session-ID": ALLOWED})
        url = str(httpx_mock.get_requests()[-1].url)
        sessions = [event.get("session_id") for event in audit]
        tool = f"lookup_{PHONE}"
        return url, sessions, header_scan.identifier_entities(ALLOWED), header_scan.identifier_entities(tool, token_bound=True)

    before = observe()
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ALLOWED)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "EMAIL,PHONE")
    after = observe()

    assert after == before and before[2] == ["EMAIL"]
    assert all(ALLOWED not in str(session) for session in after[1])


@pytest.mark.parametrize("value", ["PHONES", "EMAIL,phone", "EMAIL,AWS"])
def test_an_unknown_type_name_refuses_start_up_listing_the_valid_names(value, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", value)
    with pytest.raises(StartupRefusal) as refused:
        check_before_serving(settings)
    line = str(refused.value)
    assert "is not an entity type. Valid names:" in line and "\n" not in line
    assert all(name in line for name in ("EMAIL", "PHONE", "IP_ADDRESS", "CREDIT_CARD", "SSN", "SECRET_KEY"))


def test_a_secret_type_turned_off_warns_once_and_the_summary_says_so(monkeypatch, httpx_mock, caplog):
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PHONE,AWS_API_KEY")
    with caplog.at_level(logging.INFO):
        check_before_serving(settings)
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING and "REDACTION_DISABLED_TYPES" in r.getMessage()]
    assert warnings == [
        "REDACTION_DISABLED_TYPES turns off AWS_API_KEY: keys, tokens and encoded values of these types "
        "are sent to the provider unchanged."
    ]
    assert "  Types off: PHONE, AWS_API_KEY\n" in startup_summary(settings, pii_engine)
    assert AWS_KEY in _sent(f"key {AWS_KEY}", httpx_mock)


def test_the_summary_has_no_types_line_when_nothing_is_off():
    assert "Types off" not in startup_summary(settings, pii_engine)


def test_the_redact_command_applies_both_and_refuses_what_start_up_refuses(tmp_path):
    from tests.test_demo_and_redact_commands import _run

    text = f"Mail {ALLOWED} or {OTHER}, call {PHONE}."
    result = _run(
        tmp_path, ["redact", "--json", text], REDACTION_ALLOW_VALUES=ALLOWED, REDACTION_DISABLED_TYPES="PHONE"
    )
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert ALLOWED in report["text"] and PHONE in report["text"] and OTHER not in report["text"]
    assert report["found"] == {"EMAIL": 1}

    refused = _run(tmp_path, ["redact", text], REDACTION_DISABLED_TYPES="PHONES")
    assert refused.returncode != 0 and "entry 1 is not an entity type" in refused.stderr


# --- Replies ----------------------------------------------------------------------------------


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
def test_response_redaction_keeps_allowed_values_and_types_turned_off(stream, monkeypatch, httpx_mock):
    from tests.test_code_output_is_not_rewritten import _streamed_reply

    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ALLOWED)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PHONE")
    reply = f"Write to {ALLOWED} or {OTHER}, or call {PHONE}."

    seen = (_streamed_reply if stream else _reply_seen_by_client)(reply, httpx_mock, monkeypatch)

    assert ALLOWED in seen and PHONE in seen and OTHER not in seen, seen


# --- The leak side: 1,000 entries, 2,000 values that are not on the list ----------------------


def _near_misses() -> list:
    """2,000 values that no entry of the 1,000 below keeps."""
    values = []
    for n in range(250):
        local = f"mail{n}"
        values += [
            f"{local}@example.org",  # same local part, another domain
            f"x{local}@example.com",  # glued before
            f"{local}@example.com.evil.org",  # glued after
            f"{local}.@example.com",  # a dot glued to the local part
            f"{local}@exаmple.com",  # a look-alike of the allowed domain (Cyrillic a)
            f"{local}@sub.example.com",  # a subdomain
            f"MAıL{n}@EXAMPLE.COM",  # dotless i: equal only under a full Unicode case mapping
            f"10.{n // 100}.{n % 100}.250",  # an IP next to the allowed ones
        ]
    return values


def test_with_a_thousand_entries_no_value_off_the_list_is_kept(monkeypatch, httpx_mock):
    entries = [f"mail{n}@example.com" for n in range(990)] + [f"10.0.0.{n}" for n in range(10)]
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", entries)
    planted = _near_misses()
    assert len(planted) == 2000 and len(set(planted)) == 2000

    lost, kept = [], []
    for start in range(0, len(planted), 250):
        batch = planted[start : start + 250]
        sent = _sent(" ; ".join(batch + entries[start // 250 :: 8]), httpx_mock).split(" ; ")
        lost += [value for value in batch if value in sent]
        kept += [value for value in entries[start // 250 :: 8] if value in sent]

    assert lost == []
    assert len(kept) == 1000  # every entry, sent next to the near misses, reached the provider
