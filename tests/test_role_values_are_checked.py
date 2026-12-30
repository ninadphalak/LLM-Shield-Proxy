"""The type of the values inside a role of the policies file.

* A value is read as the global setting of that name reads it from config.yaml: "60" in quotes is the number 60.
* A value the global setting does not take stops the start; on a reload the policy in force stays.
* The file has no ${NAME} expansion, so such a text stops the start instead of being sent as written.

No message carries a value of the file.
"""

from __future__ import annotations

import datetime
import logging
import re

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import ValidationError

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.core.policy_file import _LISTS, PolicyFileError, _role_problems, _words, read_policies
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving
from llm_shield_proxy.security.rate_limit import rate_limiter
from tests.test_policy_file_at_start_up import (  # noqa: F401
    KEY_ONE,
    KEY_TWO,
    _errors,
    _refusal,
    _start_warnings,
    policies,
)

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
MARKER = "team-alpha-" + "7f3k9q2m"
REFERENCE = "${" + MARKER.replace("-", "_") + "}"

client = TestClient(app, raise_server_exceptions=False)


def _write(path, role: dict) -> None:
    file = {"roles": {"big": {}, "r": role}, "virtual_keys": {KEY_ONE: "r", KEY_TWO: "big"}}
    path.write_text(yaml.safe_dump(file, sort_keys=False), encoding="utf-8")


def _read(path, role: dict) -> dict:
    _write(path, role)
    return read_policies(str(path), fail_closed=True).policies[KEY_ONE]


def _chat(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []}, is_optional=True, is_reusable=True)
    return client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {KEY_ONE}"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}]},
    )


# --- A quoted number or switch ---------------------------------------------------------------


@pytest.mark.parametrize(
    "role, answers",
    [
        ({"ENABLE_RATE_LIMITING": True, "RATE_LIMIT_RPM": "60", "RATE_LIMIT_BURST": "1"}, [200, 429]),
        ({"MAX_PAYLOAD_SIZE_BYTES": "20"}, [413]),
        ({"MAX_PAYLOAD_SIZE_BYTES": "20000"}, [200]),
        ({"ENABLE_RATE_LIMITING": "false", "RATE_LIMIT_RPM": 1, "RATE_LIMIT_BURST": 1}, [200, 200]),
    ],
)
def test_a_quoted_value_acts_as_the_same_value_without_quotes(policies, monkeypatch, httpx_mock, role, answers):  # noqa: F811
    rate_limiter._in_memory_buckets.clear()  # a key's bucket keeps the limits it was made with
    _write(policies, role)
    check_before_serving(settings)
    assert [_chat(httpx_mock, monkeypatch).status_code for _ in answers] == answers
    rate_limiter._in_memory_buckets.clear()


OFF_WARNING = (
    "entry 2 under 'roles': {} holds an off word in quotes, so this line now turns the setting off. Up to 1.13.0 it "
    "counted as on. The quotes are not needed: write false to keep it off, or true to turn it on."
)


@pytest.mark.parametrize("word", ["false", "False", "off", "no", "0", "n", "f"])
def test_a_quoted_off_word_gives_one_warning_at_the_start(policies, monkeypatch, httpx_mock, caplog, word):  # noqa: F811
    _write(policies, {"DETECT_DATES_OF_BIRTH": word, "RATE_LIMIT_RPM": "60", "DETECT_PASSWORDS": "true"})
    assert _start_warnings(caplog, monkeypatch) == [f"Policies file {policies}: {OFF_WARNING.format('DETECT_DATES_OF_BIRTH')}"]
    caplog.clear()
    assert [_chat(httpx_mock, monkeypatch).status_code for _ in range(3)] == [200] * 3
    assert "DETECT_DATES_OF_BIRTH" not in caplog.text


def test_a_quoted_off_word_gives_one_warning_for_each_line_on_a_reload(policies, caplog):  # noqa: F811
    _write(policies, {"DETECT_DATES_OF_BIRTH": True})
    check_before_serving(settings)
    caplog.clear()
    _write(policies, {"DETECT_DATES_OF_BIRTH": "false", "DETECT_PASSWORDS": "no"})
    for _ in range(3):
        settings.reload_policies()
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == [f"Policies file {policies}: {OFF_WARNING.format(n)}" for n in ("DETECT_DATES_OF_BIRTH", "DETECT_PASSWORDS")]
    assert settings._flattened_policies[KEY_ONE] == {"DETECT_DATES_OF_BIRTH": False, "DETECT_PASSWORDS": False}


@pytest.mark.parametrize("value", [False, 0, True, "true", "on", "1"])
def test_a_switch_read_as_before_gives_no_warning(policies, monkeypatch, caplog, value):  # noqa: F811
    _write(policies, {"DETECT_DATES_OF_BIRTH": value, "RATE_LIMIT_BURST": "0", "SHIELD_WATERMARK_SECRET": "no", "blocked_tools": "off"})
    assert _start_warnings(caplog, monkeypatch) == []


# --- A value of another type -----------------------------------------------------------------


def test_a_size_with_a_unit_stops_the_start(policies, monkeypatch, httpx_mock):  # noqa: F811
    _write(policies, {"MAX_PAYLOAD_SIZE_BYTES": "10MB"})
    try:
        check_before_serving(settings)
    except StartupRefusal as refused:
        assert "MAX_PAYLOAD_SIZE_BYTES" in str(refused) and "10MB" not in str(refused)
        return
    pytest.fail(f"the proxy started, and a request gets {_chat(httpx_mock, monkeypatch).status_code}")


# --- ${NAME} ---------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["upstream_api_key", "UPSTREAM_API_KEY"])
def test_a_reference_in_the_provider_key_stops_the_start(policies, monkeypatch, httpx_mock, name):  # noqa: F811
    _write(policies, {name: REFERENCE})
    try:
        check_before_serving(settings)
    except StartupRefusal as refused:
        assert name in str(refused) and MARKER.replace("-", "_") not in str(refused)
        return
    _chat(httpx_mock, monkeypatch)
    sent = httpx_mock.get_requests()[-1].headers["authorization"]
    pytest.fail(f"the proxy started; the reference is sent as written: {sent == f'Bearer {REFERENCE}'}")


@pytest.mark.parametrize(
    "role",
    [
        {"UPSTREAM_BASE_URL": f"https://{REFERENCE}/v1"},
        {"RATE_LIMIT_RPM": REFERENCE},
        {"SHIELD_FAILURE_MODE": REFERENCE},
        {"blocked_tools": ["a", REFERENCE]},
        {"allowed_issuers": REFERENCE},
        {"QUERY_FORWARD_ALLOW": [REFERENCE]},
    ],
)
def test_a_reference_anywhere_in_a_role_stops_the_start(policies, role):  # noqa: F811
    _write(policies, role)
    [name] = role
    assert _refusal().endswith(
        f"entry 2 under 'roles': {name} holds a ${{NAME}} reference, and nothing is expanded in this file: "
        "write the value itself. Fix the file."
    )


def test_a_dollar_sign_that_is_no_reference_is_kept(policies):  # noqa: F811
    role = {
        "upstream_api_key": "a$b{c}$",
        "allowed_resources": ["file:///{name}"],
        # A note, and a text that requests hold and that stays as it is.
        "description": f"was {REFERENCE}",
        "REDACTION_ALLOW_VALUES": [REFERENCE],
    }
    assert _read(policies, role) == role


# --- Every setting, against the global one ---------------------------------------------------

VALUES = [
    "60", " 60 ", "60.0", "0.5", "6.5", "-1", "0", "10MB", "", "true", "false", "off", "no", "maybe",
    60, 0, 1, -1, 60.0, 0.5, True, False, None, ["a", "b"], [], {"a": 1}, datetime.date(2023, 6, 1), 10**9,
]  # fmt: skip


NOT_IN_A_ROLE = {"ALLOWED_ISSUERS", "SHIELD_PROFILE", "EXTRA_PROVIDERS", "STORED_VALUES_ENCRYPTION_KEYS"}
NAMES = sorted(name for name in Settings.model_fields if name not in {*NOT_IN_A_ROLE, *_LISTS} and not _words(name))
# On, these need other settings too, which is another rule than the type of the value.
NEED_OTHERS = {"AIR_GAPPED_MODE", "ENABLE_CANARY_TRIPWIRE", "ENABLE_MTLS", "ENABLE_WATERMARKING"}


@pytest.mark.parametrize("value", VALUES, ids=repr)
def test_a_role_reads_a_value_as_the_global_setting_does(value):
    try:
        Settings(_env_file=None, **dict.fromkeys(NAMES, value))
        refused = set()
    except ValidationError as error:
        refused = {str(item["loc"][0]) for item in error.errors() if item["loc"]}
    role = dict.fromkeys(NAMES, value)
    problems = [re.fullmatch(r"([A-Z0-9_]+) (?:is not valid: |has no value: ).+", p) for p in _role_problems(role, shown=0)]
    assert {p[1] for p in problems if p} == refused and len(problems) == len(refused)
    taken = [name for name in NAMES if name not in refused]
    expected = Settings(_env_file=None, **{name: value for name in taken if name not in NEED_OTHERS})
    for name in taken:
        held = getattr(expected, "ENABLE_AGENT_BREAKER" if name in NEED_OTHERS else name)
        assert role[name] == held and type(role[name]) is type(held), name


@pytest.mark.parametrize("name", sorted(_LISTS))
def test_a_list_setting_takes_one_text_a_list_or_nothing_as_its_reader_does(tmp_path, name):
    path = tmp_path / "policies.yaml"
    for value in ("a", "a,b", "", ["a", 4155552671, datetime.date(1990, 1, 2)], [], None):
        assert _read(path, {name: value}) == {name: value}
    for value in ({"a": 1}, 7, True):
        with pytest.raises(PolicyFileError, match=f"{name} is not valid: it must be a text or a list of texts"):
            _read(path, {name: value})


@pytest.mark.parametrize(
    "name, value, reason",
    [
        ("RATE_LIMIT_RPM", MARKER, "is not valid: Input should be a valid integer, unable to parse string as an integer"),
        ("RATE_LIMIT_RPM", 60.5, "is not valid: Input should be a valid integer, got a number with a fractional part"),
        ("RATE_LIMIT_RPM", None, "has no value: write one, or remove the line to use the global setting"),
        ("RESPONSE_PII_SCAN_WINDOW", 734519, "is not valid: Input should be less than or equal to 4096"),
        ("ENABLE_RATE_LIMITING", MARKER, "is not valid: Input should be a valid boolean, unable to interpret input"),
        ("upstream_api_key", 734519, "is not valid: Input should be a valid string (put it in quotes)"),
        ("ANTHROPIC_API_VERSION", datetime.date(2023, 6, 1), "is not valid: Input should be a valid string (put it in quotes)"),
        ("REQUEST_HEADER_FORWARD_ALLOW", [MARKER], "is not valid: it must be one text, not a list; a setting that takes several entries has them separated by commas"),
        ("PAYLOAD_PROTECTED_KEYS", {MARKER: 1}, "is not valid: Input should be a valid string"),
        ("PORT", {MARKER: MARKER}, "is not valid: Input should be a valid integer"),
    ],
)
def test_the_message_names_the_role_by_position_and_the_setting_but_no_value(policies, name, value, reason):  # noqa: F811
    _write(policies, {name: value})
    text = _refusal()
    assert text.endswith(f"{policies} was not applied: entry 2 under 'roles': {name} {reason}. Fix the file.")
    assert MARKER not in text and "734519" not in text and "2023" not in text


def test_a_role_shared_by_an_anchor_is_read_once_for_all(policies):  # noqa: F811
    policies.write_text(
        f"roles:\n  a: &a {{RATE_LIMIT_RPM: '60'}}\n  b: *a\n  c: {{<<: *a, RATE_LIMIT_BURST: '5'}}\n"
        f"virtual_keys: {{{KEY_ONE}: b, {KEY_TWO}: c}}\n",
        encoding="utf-8",
    )
    held = read_policies(str(policies), fail_closed=True).policies
    assert held == {KEY_ONE: {"RATE_LIMIT_RPM": 60}, KEY_TWO: {"RATE_LIMIT_RPM": 60, "RATE_LIMIT_BURST": 5}}


# --- Reload ----------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [{"MAX_PAYLOAD_SIZE_BYTES": "10MB"}, {"upstream_api_key": REFERENCE}, {"RATE_LIMIT_RPM": None}])
def test_a_reload_with_a_wrong_value_keeps_the_policy_in_force(policies, monkeypatch, httpx_mock, caplog, bad):  # noqa: F811
    _write(policies, {"MAX_PAYLOAD_SIZE_BYTES": 20})
    check_before_serving(settings)
    before = settings._flattened_policies
    _write(policies, bad)
    for _ in range(3):
        settings.reload_policies()
    [error] = _errors(caplog)
    assert "entry 2 under 'roles'" in error and "The policy in force was not changed." in error
    assert settings._flattened_policies is before and _chat(httpx_mock, monkeypatch).status_code == 413
    _write(policies, {"MAX_PAYLOAD_SIZE_BYTES": "20000"})
    settings.reload_policies()
    assert _chat(httpx_mock, monkeypatch).status_code == 200
