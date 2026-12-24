"""A role's settings on the reply side, streamed and not, for chat, Anthropic and Responses.

The non-streamed reply scans ran in a worker thread without the request's context, so a role's
REDACTION_ALLOW_VALUES, REDACTION_DISABLED_TYPES and ENABLE_TIER2_ENTROPY were read from the
global settings there. They now run in the request's context, as the streamed path does.
"""

from __future__ import annotations

import json

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from tests.test_code_output_is_not_rewritten import _streamed_reply

ALLOWED = "support" + "@example.com"
OTHER = "jane.doe" + "@gmail.com"
PHONE = "415-555-" + "2671"
REPLY = f"Write to {ALLOWED} or {OTHER}, or call {PHONE}."
TOKEN = "Zq8Xw2Lp9Rt4Yv7K" + "mN3bH6cJQe5Wr1Tu"

client = TestClient(app)


@pytest.fixture
def roles(monkeypatch, tmp_path):
    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    for name, value in {
        "REDACTION_ALLOW_VALUES": ALLOWED,
        "REDACTION_DISABLED_TYPES": "",
        "ENABLE_RESPONSE_PII_REDACTION": True,
        "ENABLE_TIER2_ENTROPY": True,
        "UPSTREAM_API_KEY": "sk-proxy-global-key",
        "OPENAI_API_KEY": None,
        "ANTHROPIC_API_KEY": None,
        "SHIELD_FAILURE_MODE": "FAIL_CLOSED",
        "POLICIES_FILE_PATH": str(tmp_path / "policies.yaml"),
    }.items():
        monkeypatch.setattr(settings, name, value)

    def load(definitions: dict) -> dict:
        keys = {name: f"vk-reply-role-{name}" for name in definitions}
        monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", ",".join(keys.values()))
        monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset(keys.values()))
        doc = {"roles": definitions, "virtual_keys": {key: name for name, key in keys.items()}}
        (tmp_path / "policies.yaml").write_text(yaml.safe_dump(doc))
        settings.reload_policies(force=True)
        return {name: {"Authorization": f"Bearer {key}"} for name, key in keys.items()}

    yield load
    settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
    request_policy_ctx.set({})


def _json_reply(route: str, text: str, headers: dict, httpx_mock, monkeypatch) -> str:
    """The text the client gets from a non-streamed reply carrying `text`."""
    if route == "anthropic":
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
        httpx_mock.add_response(
            method="POST",
            url="https://api.anthropic.com/v1/messages",
            json={"id": "m", "type": "message", "role": "assistant", "content": [{"type": "text", "text": text}]},
        )
        body = {"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}
        response = client.post("/v1/messages", headers=headers, json=body)
        assert response.status_code == 200, response.text
        return response.json()["content"][0]["text"]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    if route == "responses":
        httpx_mock.add_response(
            method="POST",
            url="https://api.openai.com/v1/responses",
            json={"id": "r1", "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}]},
        )
        response = client.post("/v1/responses", headers=headers, json={"model": "gpt-4o", "input": "hi"})
        assert response.status_code == 200, response.text
        return response.json()["output"][0]["content"][0]["text"]
    httpx_mock.add_response(
        method="POST",
        url="https://api.openai.com/v1/chat/completions",
        json={"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]},
    )
    response = client.post("/v1/chat/completions", headers=headers, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
    assert response.status_code == 200, response.text
    return response.json()["choices"][0]["message"]["content"]


@pytest.mark.parametrize("route", ["chat", "anthropic", "responses"])
def test_a_roles_choices_apply_to_its_non_streamed_reply(route, roles, httpx_mock, monkeypatch):
    # The global value keeps ALLOWED. Role "keep" also turns PHONE off; role "strict" sets both
    # settings empty, so nothing is kept for it.
    heads = roles({
        "keep": {"REDACTION_ALLOW_VALUES": [ALLOWED], "REDACTION_DISABLED_TYPES": ["PHONE"]},
        "strict": {"REDACTION_ALLOW_VALUES": [], "REDACTION_DISABLED_TYPES": []},
    })

    keep = _json_reply(route, REPLY, heads["keep"], httpx_mock, monkeypatch)
    strict = _json_reply(route, REPLY, heads["strict"], httpx_mock, monkeypatch)

    assert ALLOWED in keep and PHONE in keep and OTHER not in keep, keep
    assert ALLOWED not in strict and PHONE not in strict and OTHER not in strict, strict


def test_the_strict_role_is_strict_when_streamed_too(roles, httpx_mock, monkeypatch):
    heads = roles({"strict": {"REDACTION_ALLOW_VALUES": [], "REDACTION_DISABLED_TYPES": []}})
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr("tests.test_code_output_is_not_rewritten.BYOK", heads["strict"])
    seen = _streamed_reply(REPLY, httpx_mock, monkeypatch)
    assert ALLOWED not in seen and PHONE not in seen and OTHER not in seen, seen


def test_a_roles_entropy_setting_applies_to_its_non_streamed_reply(roles, httpx_mock, monkeypatch):
    """Before, a role that turned the entropy check on got the global value (off) on a JSON reply."""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    heads = roles({"entropy": {"ENABLE_TIER2_ENTROPY": True}})

    seen = _json_reply("chat", f"the key is {TOKEN} ok", heads["entropy"], httpx_mock, monkeypatch)

    assert TOKEN not in seen, seen


def test_a_reply_larger_than_the_request_scan_budget_still_answers(roles, httpx_mock, monkeypatch):
    """Reply scans are not request text: the request's PAYLOAD_MAX_SCAN_CHARS does not bound them."""
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 2_000)
    heads = roles({"keep": {"REDACTION_ALLOW_VALUES": [ALLOWED]}})
    long_reply = ("filler text " * 1_000) + REPLY

    seen = _json_reply("chat", long_reply, heads["keep"], httpx_mock, monkeypatch)

    assert len(seen) > 12_000 and ALLOWED in seen and OTHER not in seen


def test_the_audit_count_is_the_requests_only(roles, httpx_mock, monkeypatch):
    from unittest.mock import patch

    from llm_shield_proxy.observability.audit import AuditLogger

    heads = roles({"keep": {"REDACTION_ALLOW_VALUES": [ALLOWED]}})
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        _json_reply("chat", f"{REPLY} {ALLOWED} {ALLOWED}", heads["keep"], httpx_mock, monkeypatch)
    records = [event for event in events if event.get("event") == "PII_REDACTION_EVENT"]
    assert records and all("allowed_breakdown" not in record for record in records)  # the request held none


def test_the_stream_hold_window_is_cut_as_without_an_allow_list(httpx_mock, monkeypatch):
    """A value longer than the window that starts like an allowed one is not released early."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "*@example.com")
    value = "averyveryverylongmailboxname.for.the.reply.window.probe.x" + "@example.com"
    events = [f"Write to {value}", ".evil.org now."]
    body = "".join(
        "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n" for piece in events
    )
    httpx_mock.add_response(
        method="POST",
        url="https://api.openai.com/v1/chat/completions",
        text=body + "data: [DONE]\n\n",
        headers={"content-type": "text/event-stream"},
    )
    raw = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-abc123"},
        json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "go"}]},
    ).text
    seen = "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in raw.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )
    assert seen.startswith("Write to ") and "avery" not in seen and ".evil.org" not in seen, seen


def test_a_wrong_value_in_one_setting_is_reported_once_and_leaves_the_other_in_force(roles, httpx_mock, monkeypatch, caplog):
    import logging

    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "")
    off = {"REDACTION_DISABLED_TYPES": ["PHONE", "SECRET_KEY"]}
    heads = roles({"odd": off})
    in_force = settings._flattened_policies
    odd = {"REDACTION_ALLOW_VALUES": {"x": ALLOWED}, **off}
    roles({"odd": odd})
    assert settings._flattened_policies is in_force and "REDACTION_ALLOW_VALUES is not valid" in caplog.text
    # Past the check of the file, which refuses the value, its reader still reports it.
    settings._flattened_policies = dict.fromkeys(in_force, odd)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    messages = [{"role": "user", "content": f"Mail {ALLOWED} or call {PHONE}, part {n}."} for n in range(5)]
    with caplog.at_level(logging.WARNING, logger="llm_shield_proxy.engines.redaction_choices"):
        for _ in range(3):
            httpx_mock.add_response(method="POST", url="https://api.openai.com/v1/chat/completions", json={"choices": []})
            client.post("/v1/chat/completions", headers=heads["odd"], json={"model": "gpt-4o", "messages": messages})
    sent = httpx_mock.get_requests()[-1].content.decode()
    lines = [r.getMessage() for r in caplog.records]

    assert PHONE in sent and ALLOWED not in sent  # the mapping keeps nothing; PHONE stays off
    assert len([line for line in lines if "REDACTION_ALLOW_VALUES is a dict" in line]) == 1, lines
    assert len([line for line in lines if "turns off SECRET_KEY" in line]) == 1, lines
