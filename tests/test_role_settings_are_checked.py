"""The settings inside a role of the policies file.

* A setting is found in upper or lower case, as in config.yaml. A name that is not a setting or
  a key a role can hold stops the start; on a reload the policy in force stays.
* A value is accepted only if the global setting accepts it, and is used in the same form.
* What reads a role takes the closed option for a value it does not know.

No message carries text of the file.
"""

from __future__ import annotations

import difflib
import re
import sys
import textwrap
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.core.policy_file import read_policies
from llm_shield_proxy.core.startup_checks import check_before_serving
from llm_shield_proxy.engines.header_scan import scan_request_headers
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from tests.fault_harness import free_port
from tests.test_first_hour_startup import (  # noqa: F401
    _chat,
    _lines_naming,
    _refused,
    _serving,
    _start,
    _stop,
    app_dir,
    stub,
)
from tests.test_policy_file_at_start_up import KEY_ONE, KEY_TWO, _errors, _refusal, _status, policies  # noqa: F401

REPO = Path(__file__).resolve().parent.parent
OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
MCP_URL = "http://93.184.216.34/mcp"
EMAIL = "jane.roe" + "@acme-corp.com"
NOT_A_MODE = "it is not one of SYNTHETIC, STRUCTURAL_TAG, SCRUB, STATELESS_CRYPTO, HMAC"
MARKER = "team-alpha-" + "7f3k9q2m"

CHAT = {"model": "m", "messages": [{"role": "user", "content": "hello"}]}

client = TestClient(app)


def _file(role: str, name: str = "r") -> str:
    return f"roles:\n  big: {{}}\n  {name}:\n{textwrap.indent(role, '    ')}\nvirtual_keys:\n  {KEY_ONE}: {name}\n  {KEY_TWO}: big\n"


def _load(path: Path, role: str) -> dict:
    path.write_text(_file(role), encoding="utf-8")
    check_before_serving(settings)
    return dict(settings._flattened_policies[KEY_ONE])


def _sent_to_provider(httpx_mock, monkeypatch) -> str:
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {KEY_ONE}"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"mail {EMAIL} please"}]},
    )
    assert response.status_code == 200, response.text
    return httpx_mock.get_requests()[-1].content.decode()


def _shell_exec() -> dict:
    return client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": KEY_ONE},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {}}},
    ).json()


# --- Names -----------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["REDACTION_DISABLED_TYPES", "redaction_disabled_types", "Redaction_Disabled_Types"])
def test_a_setting_in_a_role_applies_in_either_case(policies, monkeypatch, httpx_mock, name):  # noqa: F811
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "EMAIL")
    _load(policies, f"{name}: []")
    assert EMAIL not in _sent_to_provider(httpx_mock, monkeypatch)


@pytest.mark.parametrize(
    "role, reason",
    [
        ("REDACTION_DISABLED_TYPE: []", "name 1 in the role is not a setting or a key that a role can hold (did you mean REDACTION_DISABLED_TYPES?)"),
        ("RATE_LIMIT_RPM: 5\nblocked_tool: [x]", "name 2 in the role is not a setting or a key that a role can hold (did you mean blocked_tools?)"),
        (f"{MARKER}: 1", "name 1 in the role is not a setting or a key that a role can hold"),
        ("7: 1", "name 1 in the role is not a setting"),
        ("? 0x" + "f" * 6000 + "\n: 1", "name 1 in the role is not a setting"),
        ("true: 1", "name 1 in the role is not a setting"),
        ("rate_limit_rpm: 5\nRATE_LIMIT_RPM: 6", "RATE_LIMIT_RPM is set twice, in different spellings"),
        ("upstream_api_key: a\nUPSTREAM_API_KEY: b", "UPSTREAM_API_KEY is set twice"),
        ("Allowed_Tools: [a]\nallowed_tools: [b]", "allowed_tools is set twice"),
    ],
)
def test_an_unknown_or_repeated_name_stops_the_start(policies, role, reason):  # noqa: F811
    policies.write_text(_file(role), encoding="utf-8")
    text = _refusal()
    assert f"{policies} was not applied: entry 2 under 'roles': {reason}" in text
    assert text.endswith("Fix the file.")
    assert MARKER not in text


def test_the_keys_that_are_not_settings_are_accepted_and_kept(policies):  # noqa: F811
    role = {
        "allowed_tools": ["a"], "blocked_tools": "b", "allowed_resources": ["file:///*"], "egress_mode": "ALLOWLIST_ONLY",
        "allowed_domains": ["x.test"], "additional_denied_cidrs": ["10.50.0.0/16"], "allowed_entities": ["*"],
        "blocked_entities": ["SSN"], "payload_skip_keys": ["blob"], "enforced_masking_mode": "SCRUB",
        "allowed_masking_modes": ["SCRUB"], "agent_identity_enforcer": "strict", "allowed_issuers": "https://i.test",
        "allowed_audiences": ["https://a.test"], "upstream_api_key": "k", "role_name": "r", "description": "Finance team",
    }  # fmt: skip
    assert _load(policies, yaml.safe_dump(role)) == role
    assert _load(policies, "PAYLOAD_SKIP_KEYS: [blob]") == {"payload_skip_keys": ["blob"]}


# --- Values ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line, reason",
    [
        ("MCP_EMPTY_ALLOWLIST_MODE: deny_all", "Input should be 'DENY_ALL' or 'BLOCKLIST_ONLY'"),
        ("MCP_EMPTY_ALLOWLIST_MODE: 'DENY_ALL '", "Input should be 'DENY_ALL' or 'BLOCKLIST_ONLY'"),
        ("mcp_empty_allowlist_mode: Deny_All", "Input should be 'DENY_ALL' or 'BLOCKLIST_ONLY'"),
        ("MCP_EMPTY_ALLOWLIST_MODE:", "it has no value"),
        ("SHIELD_FAILURE_MODE: fail_closed", "Input should be 'FAIL_CLOSED' or 'FAIL_OPEN'"),
        ("UNMAPPED_BLOB_POLICY: Block", "Input should be 'skip', 'warn' or 'block'"),
        ("DOCUMENT_SCAN: Block", "Input should be 'off', 'redact' or 'block'"),
        ("DOCUMENT_SCAN: off", "Input should be 'off', 'redact' or 'block' (YAML reads off, on, yes and no as true or false: put the word in quotes)"),
        ("REQUEST_HEADER_PII_POLICY: BLOCK", "Input should be 'redact', 'block' or 'pass'"),
        ("REQUEST_PATH_PII_POLICY: BLOCK", "Input should be 'redact', 'block' or 'pass'"),
        ("REQUEST_HEADER_FORWARD: allow_list", "Input should be 'scan' or 'allowlist'"),
        (f"ALLOW_CLIENT_UPSTREAM_OVERRIDE: {MARKER}", "Input should be a valid boolean, unable to interpret input"),
        ("ALLOW_CLIENT_UPSTREAM_OVERRIDE:", "it has no value"),
        ("RATE_LIMIT_RPM: 10 per minute", "Input should be a valid integer, unable to parse string as an integer"),
        ("PAYLOAD_MAX_SCAN_CHARS: 0", "the value is not valid"),
        ("REDACTION_DISABLED_TYPES: 7", "Input should be a valid string"),
        ("REDACTION_DISABLED_TYPES:", "it has no value"),
        ("QUERY_FORWARD_ALLOW: [x, true]", "an entry of the list is not text"),
        ("REDACTION_ALLOW_VALUES: [x, null]", "an entry of the list is not text"),
        ("ALLOWED_AUDIENCES: [x, [y]]", "an entry of the list is not text"),
        ("SHIELD_DEFAULT_MASKING_MODE: SCRUBB", NOT_A_MODE),
        ("SHIELD_DEFAULT_MASKING_MODE: 'SCRUB '", NOT_A_MODE),
        ("shield_default_masking_mode: ''", NOT_A_MODE),
        ("REQUEST_HEADER_SCAN_EXEMPT: [x-a, x-b]", "Input should be a valid string"),
        ("PUBLIC_BASE_URL: [https://a.test, https://b.test]", "Input should be a valid string"),
        ("PUBLIC_BASE_URL: [https://a.test]", "Input should be a valid string"),
        ("PUBLIC_BASE_URL: {a: 1}", "Input should be a valid string"),
        ("UPSTREAM_BASE_URL: [https://a.test]", "Input should be a valid string"),
        ("QUERY_FORWARD_ALLOW: 7", "Input should be a valid string"),
        ("agent_identity_enforcer: STRICT", "Input should be 'off', 'lenient' or 'strict'"),
        ("ANTHROPIC_API_VERSION: 2023-06-01 10:00:00", "Input should be a valid string"),
        ("ANTHROPIC_API_VERSION: 2023-06-01T10:00:00Z", "Input should be a valid string"),
        ("UPSTREAM_API_KEY: 2023-06-01T10:00:00+02:00", "Input should be a valid string"),
        ("ANTHROPIC_API_VERSION: [2023-06-01]", "Input should be a valid string"),
        ("ANTHROPIC_API_VERSION: {a: 1}", "Input should be a valid string"),
        ("ANTHROPIC_API_VERSION: true", "Input should be a valid string (YAML reads off, on, yes and no as true or false: put the word in quotes)"),
        ("upstream_api_key: [12345]", "Input should be a valid string"),
        ("upstream_api_key: 0x" + "f" * 6000, "Input should be a valid string"),
    ],
)
def test_a_value_the_global_setting_refuses_stops_the_start(policies, line, reason):  # noqa: F811
    policies.write_text(_file(line), encoding="utf-8")
    text = _refusal()
    name = line.split(":")[0]
    shown = name if name.islower() and name in ("agent_identity_enforcer", "upstream_api_key") else name.upper()
    assert f"entry 2 under 'roles': {shown} is not valid: {reason}. Fix the file." in text
    assert MARKER not in text and "12345" not in text


@pytest.mark.parametrize(
    "line, value",
    [
        ("ALLOW_CLIENT_UPSTREAM_OVERRIDE: 'false'", False),
        ("ENABLE_RATE_LIMITING: 'yes'", True),
        ("rate_limit_rpm: '60'", 60),
        ("REDACTION_ALLOW_VALUES: a@b.test, c@d.test", "a@b.test, c@d.test"),
        ("REDACTION_ALLOW_VALUES: [a@b.test]", ["a@b.test"]),
        ("QUERY_FORWARD_ALLOW: [filter, orderBy]", ["filter", "orderBy"]),
        ("ALLOWED_AUDIENCES: https://a.test", ["https://a.test"]),
        ("ALLOWED_AUDIENCES: ''", []),
        # YAML reads these entries as numbers and dates; the readers of the settings take their text.
        ("REDACTION_ALLOW_VALUES: [a@b.test, 4155552671, 4.5, 2026-01-02]", ["a@b.test", "4155552671", "4.5", "2026-01-02"]),
        ("REDACTION_DISABLED_TYPES: [PHONE, 7]", ["PHONE", "7"]),
        ("QUERY_FORWARD_ALLOW: [filter, 7]", ["filter", "7"]),
        ("ALLOWED_AUDIENCES: [7]", ["7"]),
        ("REQUEST_HEADER_SCAN_EXEMPT: []", ""),
        ("PUBLIC_BASE_URL: []", ""),
        ("OPENAI_API_KEY: []", ""),
        ("REQUEST_HEADER_SCAN_EXEMPT: x-a, x-b", "x-a, x-b"),
        ("REQUEST_HEADER_SCAN_EXEMPT: 7", "7"),
        ("PUBLIC_BASE_URL: https://a.test", "https://a.test"),
        ("PUBLIC_BASE_URL: 7", "7"),
        ("PUBLIC_BASE_URL: 2023-06-01", "2023-06-01"),
        ("QUERY_FORWARD_ALLOW: filter, orderBy", "filter, orderBy"),
        ("QUERY_FORWARD_ALLOW: []", []),
        ("UPSTREAM_API_KEY: 12345", "12345"),
        ("OPENAI_API_KEY: 12345", "12345"),
        ("ANTHROPIC_API_VERSION: 2023-06-01", "2023-06-01"),
        ("AWS_REGION: 7", "7"),
        ("SHIELD_DEFAULT_MASKING_MODE: scrub", "scrub"),
        ("UPSTREAM_API_KEY:", None),
        ("AGENT_IDENTITY_ENFORCER: 0", 0),  # as written: its reader takes 0 as strict
    ],
)
def test_an_accepted_value_is_held_as_the_global_setting_holds_it(policies, line, value):  # noqa: F811
    held = _load(policies, line)[line.split(":")[0].upper()]
    assert held == value and type(held) is type(value)


def test_every_setting_is_accepted_in_a_role_with_its_default(policies):  # noqa: F811
    defaults = {k: v for k, v in Settings(_env_file=None).model_dump().items() if v is not None}
    held = _load(policies, yaml.safe_dump(defaults))
    assert held.pop("allowed_issuers") == defaults.pop("ALLOWED_ISSUERS")  # read under this name only
    assert held == defaults


@pytest.mark.parametrize("written, sent", [("2023-06-01", "2023-06-01"), ("7", "7")])
def test_an_unquoted_date_or_number_reaches_anthropic_as_written(policies, monkeypatch, httpx_mock, written, sent):  # noqa: F811
    _load(policies, f"ANTHROPIC_API_VERSION: {written}")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    httpx_mock.add_response(method="POST", url="https://api.anthropic.com/v1/messages", json={"content": []})
    body = {"model": "claude-x", "max_tokens": 5, "messages": [{"role": "user", "content": "hello"}]}
    response = client.post("/v1/messages", headers={"Authorization": f"Bearer {KEY_ONE}"}, json=body)
    assert response.status_code == 200, response.text
    assert httpx_mock.get_requests()[-1].headers["anthropic-version"] == sent


def test_a_number_in_a_roles_allow_list_is_kept(policies, monkeypatch, httpx_mock):  # noqa: F811
    _load(policies, "REDACTION_ALLOW_VALUES: [4155552671]")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "m", "messages": [{"role": "user", "content": "call 4155552671 or 4155552672"}]}
    client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {KEY_ONE}"}, json=body)
    sent = httpx_mock.get_requests()[-1].content.decode()
    assert "4155552671" in sent and "4155552672" not in sent


def test_a_close_name_is_looked_for_in_the_shown_problems_only(policies, monkeypatch):  # noqa: F811
    looked = []
    search = difflib.get_close_matches
    monkeypatch.setattr(difflib, "get_close_matches", lambda *a, **k: looked.append(a[0]) or search(*a, **k))
    roles = "".join(f"  r{n}: {{RATE_LIMIT_RPMS: 1, blocked_tool: x}}\n" for n in range(20))
    policies.write_text(f"roles:\n{roles}", encoding="utf-8")
    text = _refusal()
    assert len(looked) == 5 and text.count("did you mean") == 5 and "; and 35 more" in text


def test_all_wrong_roles_are_named_up_to_five(policies):  # noqa: F811
    policies.write_text("roles:\n" + "".join(f"  r{n}: {{{MARKER}{n}: 1}}\n" for n in range(7)), encoding="utf-8")
    text = _refusal()
    assert text.count("under 'roles'") == 5 and "; and 2 more" in text and MARKER not in text


# --- /v1/mcp ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode, forwarded", [("DENY_ALL", False), ("deny_all", False), ("DENYALL", False), ("BLOCKLIST_ONLY", True)])
def test_only_the_exact_open_mode_forwards_a_tool_without_an_allowlist(policies, monkeypatch, httpx_mock, mode, forwarded):  # noqa: F811
    """The value is put in the role directly, past the check of the file."""
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", MCP_URL)
    httpx_mock.add_response(url=MCP_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_optional=True)
    monkeypatch.setattr(settings, "_flattened_policies", {KEY_ONE: {"MCP_EMPTY_ALLOWLIST_MODE": mode}})
    reply = _shell_exec()
    assert ("result" in reply) is forwarded and bool(httpx_mock.get_requests()) is forwarded
    assert forwarded or reply["error"]["code"] == -32003


def test_the_published_resolver_uses_the_role_the_gateway_found(policies, monkeypatch, httpx_mock):  # noqa: F811
    """A role mapped by the key's fingerprint, with a default_role that allows more."""
    guide = (REPO / "website" / "docs" / "guides" / "mcp-tool-governance.md").read_text(encoding="utf-8")
    [example] = [b for b in re.findall(r"```python\n(.*?)```", guide, re.S) if "class YamlPolicyResolver" in b]
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", MCP_URL)
    httpx_mock.add_response(url=MCP_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_optional=True)
    roles = "roles:\n  narrow: {allowed_tools: [search_kb]}\n  wide: {allowed_tools: [shell_exec]}\ndefault_role: wide\n"
    monkeypatch.setattr(app, "dependency_overrides", dict(app.dependency_overrides))
    exec(compile(example, "guide", "exec"), {"__name__": "guide"})  # noqa: S102
    policies.write_text(f"{roles}virtual_keys:\n  {get_virtual_key_id(KEY_ONE)}: narrow\n", encoding="utf-8")
    check_before_serving(settings)
    assert _shell_exec()["error"]["code"] == -32003 and not httpx_mock.get_requests()
    policies.write_text(f"{roles}virtual_keys:\n  {KEY_TWO}: narrow\n", encoding="utf-8")
    settings.reload_policies()
    assert "result" in _shell_exec()  # not listed: default_role


# --- What reads a role, given a value past the check of the file ------------------------------


def test_an_unknown_path_policy_word_is_recorded_as_blocked(policies, monkeypatch, httpx_mock):  # noqa: F811
    events: list = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda _severity, entry: events.append(entry))
    monkeypatch.setattr(settings, "_flattened_policies", {KEY_ONE: {"REQUEST_PATH_PII_POLICY": "Block"}})
    assert client.get(f"/v1/files/{EMAIL}", headers={"Authorization": f"Bearer {KEY_ONE}"}).status_code == 400
    assert [e["action"] for e in events if e.get("event") == "REQUEST_PATH_PII"] == ["BLOCKED"]


@pytest.mark.parametrize(
    "setting, headers, path",
    [
        ("REQUEST_HEADER_PII_POLICY", {"X-Note": f"mail {EMAIL}"}, "/v1/chat/completions"),
        ("REQUEST_HEADER_PII_POLICY", {EMAIL.replace("@", "."): "x", f"x-{'415-555-2671'}": "x"}, "/v1/chat/completions"),
        ("REQUEST_PATH_PII_POLICY", {}, f"/v1/files/{EMAIL}"),
    ],
)
def test_an_unknown_policy_word_blocks(policies, monkeypatch, httpx_mock, setting, headers, path):  # noqa: F811
    monkeypatch.setattr(settings, "_flattened_policies", {KEY_ONE: {setting: "Block"}})
    response = client.post(path, headers={"Authorization": f"Bearer {KEY_ONE}", **headers}, json={"model": "m", "messages": []})
    assert response.status_code == 400, response.text
    assert EMAIL not in response.text and not httpx_mock.get_requests()


def test_an_unknown_header_forward_word_forwards_the_allowlist_only(policies, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allow-list")
    assert scan_request_headers({"x-unknown": "1", "accept": "a/b"}, None).headers == {"accept": "a/b"}


@pytest.mark.parametrize(
    "broken, method, body, status",
    [
        ("scan_request_headers", "POST", CHAT, 503),
        ("redact_payload", "POST", CHAT, 503),
        ("_add_canary", "POST", CHAT, 503),
        ("_redact_any_json", "PUT", ["a"], 503),
        ("", "PUT", "plain text", 415),
    ],
)
def test_an_unknown_failure_mode_is_closed(policies, monkeypatch, httpx_mock, broken, method, body, status):  # noqa: F811
    from llm_shield_proxy.api import main
    from llm_shield_proxy.engines import request_scan

    def fail(*_args, **_kwargs):
        raise RuntimeError("detector failed")

    if broken:
        where = {"redact_payload": pii_engine, "_add_canary": main}.get(broken, request_scan)
        monkeypatch.setattr(where, broken, fail)
    role = {"SHIELD_FAILURE_MODE": "fail_closed", "ENABLE_CANARY_TRIPWIRE": True, "CANARY_TOKEN": "canary"}
    monkeypatch.setattr(settings, "_flattened_policies", {KEY_ONE: role})
    sent = {"content": body.encode()} if isinstance(body, str) else {"json": body}
    response = client.request(method, "/v1/chat/completions", headers={"Authorization": f"Bearer {KEY_ONE}"}, **sent)
    assert response.status_code == status, response.text
    assert not httpx_mock.get_requests()


# --- Reload, the command and uvicorn ---------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["MAX_PAYLOAD_SIZE_BYTE: 20", "MCP_EMPTY_ALLOWLIST_MODE: deny_all"])
async def test_a_reload_with_a_wrong_role_keeps_the_policy_in_force(policies, caplog, bad):  # noqa: F811
    _load(policies, "max_payload_size_bytes: 20")
    before = settings._flattened_policies
    policies.write_text(_file(bad), encoding="utf-8")
    for _ in range(3):
        settings.reload_policies()
    [error] = _errors(caplog)
    assert "entry 2 under 'roles'" in error and "The policy in force was not changed." in error
    assert settings._flattened_policies is before and await _status(KEY_ONE) == 413


@pytest.mark.parametrize("how", ["command", "two workers", "uvicorn"])
def test_a_wrong_role_is_refused_however_the_proxy_is_started(app_dir, how):  # noqa: F811
    path = app_dir / "policies.yaml"
    path.write_text(_file(f"{MARKER}: 1\nmcp_empty_allowlist_mode: deny_all"), encoding="utf-8")
    argv = None
    if how == "uvicorn":
        argv = [sys.executable, "-m", "uvicorn", "llm_shield_proxy.api.main:app", "--port", str(free_port())]
    code, output = _refused(app_dir, argv, VALID_VIRTUAL_KEYS=KEY_ONE, WORKERS="2" if how == "two workers" else "1")
    assert code != 0 if how == "uvicorn" else code == 2, output[-3000:]
    assert "Traceback" not in output and "Started parent process" not in output, output[-3000:]
    assert MARKER not in output and KEY_ONE not in output
    [line] = _lines_naming(output, str(path), "was not applied")
    assert "name 1 in the role is not a setting" in line and "MCP_EMPTY_ALLOWLIST_MODE is not valid" in line


def test_a_lower_case_role_is_in_force_from_the_first_request(app_dir, stub):  # noqa: F811
    (app_dir / "policies.yaml").write_text(_file("max_payload_size_bytes: '20'"), encoding="utf-8")
    port = free_port()
    proc = _start(
        app_dir, port, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="stub-key", VALID_VIRTUAL_KEYS=f"{KEY_ONE},{KEY_TWO}"
    )
    try:
        assert _serving(proc, port)
        assert [_chat(port, key) for key in (KEY_ONE, KEY_TWO)] == [413, 200]
    finally:
        _stop(proc)


# --- The published examples ------------------------------------------------------------------


def _published() -> list:
    found = []
    for path in sorted((REPO / "website" / "docs").rglob("*.md")):
        for block in re.findall(r"^[ \t]*```ya?ml[^\n]*\n(.*?)^[ \t]*```", path.read_text(encoding="utf-8"), re.M | re.S):
            if re.search(r"^\s*roles:", block, re.M):
                found.append(pytest.param(textwrap.dedent(block), id=f"{path.stem}-{len(found)}"))
    return found


@pytest.mark.parametrize("text", _published())
def test_every_published_policies_example_loads(tmp_path, text):
    path = tmp_path / "policies.yaml"
    path.write_text(text, encoding="utf-8")
    assert not read_policies(str(path), fail_closed=True).empty
