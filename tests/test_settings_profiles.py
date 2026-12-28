"""SHIELD_PROFILE sets a group of settings at once: strict, balanced (the defaults) or permissive.

A setting the operator sets wins over the profile, also at its default value. A name that is not one
of the three stops the start. The table in deployment.md is the table in the code.
"""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import PROFILES, Settings, settings
from llm_shield_proxy.core.policy_file import PolicyFileError, read_policies
from llm_shield_proxy.core.startup_checks import profile_state
from tests.test_first_hour_startup import MARKER, _refused, _start_and_stop, app_dir, stub  # noqa: F401
from tests.test_replicas_without_shared_store import _container_env, helm_only

REPO = Path(__file__).resolve().parents[1]
OPENAI = "https://api.openai.com"
EMAIL = "jane.roe" + "@acme-corp.com"
GROUPED = sorted({name for group in PROFILES.values() for name in group})
DEFAULTS = {name: Settings.model_fields[name].default for name in GROUPED}


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    """No setting from this machine's environment or .env files."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


def _made(**given) -> Settings:
    return Settings(_env_file=".env", **given)


def _group(made: Settings) -> dict:
    return {name: getattr(made, name) for name in GROUPED}


def _use(monkeypatch, profile: str) -> None:
    for name, value in _group(_made(SHIELD_PROFILE=profile)).items():
        monkeypatch.setattr(settings, name, value)


# --- What a profile sets ----------------------------------------------------------------------


def test_with_no_profile_every_setting_has_its_default():
    made = _made()
    computed = {"CANARY_TOKEN"}  # made at start-up
    for name, field in Settings.model_fields.items():
        if name not in computed:
            assert getattr(made, name) == field.get_default(call_default_factory=True), name
    assert made.SHIELD_PROFILE == "balanced" and PROFILES["balanced"] == {}
    assert made.model_fields_set == set()


@pytest.mark.parametrize("profile", PROFILES)
def test_a_profile_sets_its_group_and_nothing_else(profile):
    plain, made = _made().model_dump(), _made(SHIELD_PROFILE=profile)
    changed = {name for name, value in made.model_dump().items() if value != plain[name]} - {"CANARY_TOKEN"}
    assert changed - {"SHIELD_PROFILE"} == set(PROFILES[profile])
    assert _group(made) == {**DEFAULTS, **PROFILES[profile]}
    assert _group(_made(**PROFILES[profile])) == _group(made)  # each value passes the setting's own check
    assert made.model_fields_set == {"SHIELD_PROFILE"}


@pytest.mark.parametrize("source", ["environment", ".env", "config.yaml"])
def test_a_setting_the_operator_sets_wins_also_at_its_default(source, monkeypatch, tmp_path):
    given = {"SHIELD_PROFILE": "strict", "UNMAPPED_BLOB_POLICY": "warn"}
    if source == "environment":
        for name, value in given.items():
            monkeypatch.setenv(name, value)
    elif source == ".env":
        Path(".env").write_text("".join(f"{n}={v}\n" for n, v in given.items()), encoding="utf-8")
    else:
        Path("config.yaml").write_text(yaml.safe_dump(given), encoding="utf-8")
    made = _made()
    made.reload()  # config.yaml is read here
    assert _group(made) == {**DEFAULTS, "ENABLE_RESPONSE_PII_REDACTION": True}


def test_a_profile_changed_in_a_file_applies_on_reload():
    Path(".env").write_text("SHIELD_PROFILE=balanced\n", encoding="utf-8")
    made = _made()
    Path(".env").write_text("SHIELD_PROFILE=strict\n", encoding="utf-8")
    made.reload()
    assert _group(made) == {**DEFAULTS, **PROFILES["strict"]}


# --- The name ---------------------------------------------------------------------------------


@pytest.mark.parametrize("word", ["strict", "Strict", "STRICT", " strict "])
def test_the_name_is_read_in_any_case_and_with_spaces(word, monkeypatch):
    monkeypatch.setenv("SHIELD_PROFILE", word)
    assert _made().SHIELD_PROFILE == "strict" and _made().UNMAPPED_BLOB_POLICY == "block"


@pytest.mark.parametrize("word", ["permisive", MARKER, ""])
def test_any_other_name_stops_the_start(app_dir, word):  # noqa: F811
    code, output = _refused(app_dir, SHIELD_PROFILE=word)
    assert code == 2 and output.strip().splitlines() == [
        "Setting SHIELD_PROFILE is not valid: Input should be 'strict', 'balanced' or 'permissive', "
        "or the path of a profile file such as ./team.env. "
        "Fix SHIELD_PROFILE in the environment or the .env file, or unset it to use the default."
    ]


def test_a_role_cannot_hold_a_profile(tmp_path):
    path = tmp_path / "policies.yaml"
    path.write_text("roles:\n  r:\n    SHIELD_PROFILE: strict\n", encoding="utf-8")
    with pytest.raises(PolicyFileError, match="name 1 in the role is not a setting or a key that a role can hold"):
        read_policies(str(path), fail_closed=True)


# --- The log ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "given, line",
    [
        ({}, "balanced (the defaults)"),
        ({"SHIELD_PROFILE": "strict"}, "strict (ENABLE_RESPONSE_PII_REDACTION=true, UNMAPPED_BLOB_POLICY=block)"),
        (
            {"SHIELD_PROFILE": "strict", "UNMAPPED_BLOB_POLICY": "warn"},
            "strict (ENABLE_RESPONSE_PII_REDACTION=true); set by you: UNMAPPED_BLOB_POLICY=warn",
        ),
        ({"SHIELD_FAILURE_MODE": "FAIL_OPEN"}, "balanced (the defaults); set by you: SHIELD_FAILURE_MODE=FAIL_OPEN"),
    ],
)
def test_the_profile_line(given, line):
    assert profile_state(_made(**given)) == line


def test_the_start_logs_the_profile_and_strict_needs_no_pdf_reader(app_dir, stub):  # noqa: F811
    blocked = "import sys\nsys.modules['pypdf'] = None\n"
    (app_dir / "sitecustomize.py").write_text(blocked, encoding="utf-8")
    output = _start_and_stop(
        app_dir, stub, SHIELD_PROFILE="strict", UNMAPPED_BLOB_POLICY="warn", PYTHONPATH=f"{app_dir}{os.pathsep}{REPO}"
    )
    assert "  Profile: strict (ENABLE_RESPONSE_PII_REDACTION=true); set by you: UNMAPPED_BLOB_POLICY=warn\n" in output
    assert "FAIL_OPEN" not in output


def test_permissive_logs_what_fail_open_does(app_dir, stub):  # noqa: F811
    output = _start_and_stop(app_dir, stub, SHIELD_PROFILE="permissive")
    assert "  Profile: permissive (SHIELD_FAILURE_MODE=FAIL_OPEN, NER_PLUGIN_ON_ERROR=warn)\n" in output
    assert "WARNING: FAIL_OPEN is on (SHIELD_PROFILE=permissive)" in output and "refused with HTTP 503" in output
    assert "Personal data can reach the provider" in output


# --- Over HTTP --------------------------------------------------------------------------------


def _chat(httpx_mock, monkeypatch, reply: str, **fields):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    message = {"role": "assistant", "content": reply}
    httpx_mock.add_response(json={"choices": [{"index": 0, "message": message}]}, is_optional=True)
    body = {"model": "m", "messages": [{"role": "user", "content": "hello"}], **fields}
    return TestClient(app).post("/v1/chat/completions", headers={"Authorization": "Bearer sk-proj-mock-key"}, json=body)


@pytest.mark.parametrize("profile", ["strict", "balanced"])
def test_strict_redacts_the_reply_and_refuses_an_unknown_file(profile, monkeypatch, httpx_mock):
    _use(monkeypatch, profile)
    assert (EMAIL in _chat(httpx_mock, monkeypatch, f"write to {EMAIL}").text) is (profile == "balanced")
    blob = base64.b64encode(bytes(range(256)) * 40).decode()
    answer = _chat(httpx_mock, monkeypatch, "ok", unknown_field=blob)
    assert answer.status_code == (413 if profile == "strict" else 200)


@pytest.mark.parametrize("profile", ["permissive", "balanced"])
def test_permissive_forwards_after_a_failed_scan(profile, monkeypatch, httpx_mock):
    _use(monkeypatch, profile)
    with patch("llm_shield_proxy.api.main.pii_engine.redact_payload", side_effect=RuntimeError("failed")):
        answer = _chat(httpx_mock, monkeypatch, "ok")
    assert answer.status_code == (200 if profile == "permissive" else 503)
    assert len(httpx_mock.get_requests()) == (1 if profile == "permissive" else 0)


# --- The docs, the example file and the chart ---------------------------------------------------


def test_the_table_in_the_docs_is_the_table_in_the_code():
    text = (REPO / "website/docs/deployment.md").read_text(encoding="utf-8")
    section = text.split("## How strict: profiles\n")[1].split("\n## ")[0]
    rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in section.splitlines() if line.startswith("|")]
    head = next(i for i, row in enumerate(rows) if row[0] == "Setting")
    names = [cell.strip("`") for cell in rows[head][1:]]
    shown = {profile: {} for profile in names}
    for row in rows[head + 2 :]:
        for profile, cell in zip(names, row[1:]):
            shown[profile][row[0].strip("`")] = cell.strip("`")
    values = {p: {**DEFAULTS, **group} for p, group in PROFILES.items()}
    assert shown == {p: {n: v if isinstance(v, str) else json.dumps(v) for n, v in g.items()} for p, g in values.items()}
    assert {row[0].split("`")[1] for row in rows[2 : head]} == set(PROFILES)


def test_the_example_env_file_leaves_the_profile_its_settings():
    text = (REPO / ".env.example").read_text(encoding="utf-8")
    assert not set(re.findall(r"^(\w+)=", text, re.MULTILINE)) & {"SHIELD_PROFILE", *GROUPED}
    assert all(re.search(rf"^# {name} ", text, re.MULTILINE) for name in PROFILES)


@helm_only
def test_the_chart_sends_the_profile_only_when_it_is_set():
    assert "SHIELD_PROFILE" not in _container_env()
    assert _container_env("config.profile=strict")["SHIELD_PROFILE"]["value"] == "strict"
