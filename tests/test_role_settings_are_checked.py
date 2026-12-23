"""The settings inside a role of the policies file.

* A name is written exactly as its reader looks it up. Any other name stops the start, one in another
  case too; on a reload the policy in force stays. The message gives the exact name.
* A value is not checked here. These settings take the closed option for a word they do not know:
  MCP_EMPTY_ALLOWLIST_MODE, DOCUMENT_SCAN, REQUEST_HEADER_PII_POLICY, REQUEST_PATH_PII_POLICY
  and REQUEST_HEADER_FORWARD.

No message carries text of the file.
"""

from __future__ import annotations

import datetime
import difflib
import re
import sys
import textwrap
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import Settings, request_policy_ctx, settings
from llm_shield_proxy.core.policy_file import PolicyFileError, read_policies
from llm_shield_proxy.core.startup_checks import check_before_serving
from llm_shield_proxy.engines.header_scan import scan_request_headers
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver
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
MARKER = "team-alpha-" + "7f3k9q2m"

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


def test_a_setting_in_a_role_applies_under_its_exact_name(policies, monkeypatch, httpx_mock):  # noqa: F811
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "EMAIL")
    _load(policies, "REDACTION_DISABLED_TYPES: []")
    assert EMAIL not in _sent_to_provider(httpx_mock, monkeypatch)


@pytest.mark.parametrize("name", sorted(Settings.model_fields))
def test_a_setting_name_in_another_case_stops_the_start_and_names_the_exact_one(tmp_path, name):
    path = tmp_path / "policies.yaml"
    path.write_text(yaml.safe_dump({"roles": {"r": {name.title(): "x"}}}), encoding="utf-8")
    exact = "allowed_issuers" if name == "ALLOWED_ISSUERS" else name
    with pytest.raises(PolicyFileError, match=re.escape(f"(did you mean {exact}?)")):
        read_policies(str(path), fail_closed=True)


@pytest.mark.parametrize(
    "role, reason",
    [
        ("REDACTION_DISABLED_TYPE: []", "name 1 in the role is not a setting or a key that a role can hold (did you mean REDACTION_DISABLED_TYPES?)"),
        ("RATE_LIMIT_RPM: 5\nblocked_tool: [x]", "name 2 in the role is not a setting or a key that a role can hold (did you mean blocked_tools?)"),
        (f"{MARKER}: 1", "name 1 in the role is not a setting or a key that a role can hold"),
        ("7: 1", "name 1 in the role is not a setting"),
        ("? 0x" + "f" * 6000 + "\n: 1", "name 1 in the role is not a setting"),
        ("true: 1", "name 1 in the role is not a setting"),
        ("shield_failure_mode: fail_closed", "name 1 in the role is not a setting or a key that a role can hold (did you mean SHIELD_FAILURE_MODE?)"),
        ("redaction_disabled_types: []", "name 1 in the role is not a setting or a key that a role can hold (did you mean REDACTION_DISABLED_TYPES?)"),
        ("rate_limit_rpm: 5\nRATE_LIMIT_RPM: 6", "name 1 in the role is not a setting or a key that a role can hold (did you mean RATE_LIMIT_RPM?)"),
        ("Allowed_Tools: [a]\nallowed_tools: [b]", "name 1 in the role is not a setting or a key that a role can hold (did you mean allowed_tools?)"),
        ("PAYLOAD_SKIP_KEYS: [blob]", "name 1 in the role is not a setting or a key that a role can hold (did you mean payload_skip_keys?)"),
        ("ALLOWED_ISSUERS: [https://i.test]", "name 1 in the role is not a setting or a key that a role can hold (did you mean allowed_issuers?)"),
    ],
)
def test_an_unknown_name_stops_the_start(policies, role, reason):  # noqa: F811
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
    # Read in both cases, or as a setting and as a role key: both spellings, together too, as they are.
    both = {"UPSTREAM_API_KEY": "a", "upstream_api_key": "b", "ENFORCED_MASKING_MODE": "SCRUB", "ALLOWED_MASKING_MODES": ["SCRUB"]}
    both.update(AGENT_IDENTITY_ENFORCER="off", ALLOWED_AUDIENCES=["https://a.test"])
    assert _load(policies, yaml.safe_dump(both)) == both


def test_every_setting_name_is_accepted_and_its_value_kept(policies):  # noqa: F811
    defaults = {k: v for k, v in Settings(_env_file=None).model_dump().items() if v is not None}
    del defaults["ALLOWED_ISSUERS"]  # refused in a role, above
    assert _load(policies, yaml.safe_dump(defaults)) == defaults


def test_a_close_name_is_looked_for_in_the_shown_problems_only(policies, monkeypatch):  # noqa: F811
    looked = []
    search = difflib.get_close_matches
    monkeypatch.setattr(difflib, "get_close_matches", lambda *a, **k: looked.append(a[0]) or search(*a, **k))
    roles = "".join(f"  r{n}: {{RATE_LIMIT_RPMS: 1, blocked_tool: x}}\n" for n in range(20))
    policies.write_text(f"roles:\n{roles}", encoding="utf-8")
    text = _refusal()
    assert len(looked) == 5 and text.count("did you mean") == 5 and "; and 35 more" in text


@pytest.mark.parametrize(
    "line, value",
    [
        ("REDACTION_ALLOW_VALUES: [help@acme.test, 4155552671]", ["help@acme.test", 4155552671]),
        ("ALLOW_CLIENT_UPSTREAM_OVERRIDE: 'false'", "false"),
        ("ANTHROPIC_API_VERSION: 2023-06-01", datetime.date(2023, 6, 1)),
        ("allowed_issuers: {bad: 1}", {"bad": 1}),
    ],
)
def test_a_value_is_kept_as_written(policies, line, value):  # noqa: F811
    held = _load(policies, line)[line.split(":")[0]]
    assert held == value and type(held) is type(value)


def test_all_wrong_roles_are_named_up_to_five(policies):  # noqa: F811
    policies.write_text("roles:\n" + "".join(f"  r{n}: {{{MARKER}{n}: 1}}\n" for n in range(7)), encoding="utf-8")
    text = _refusal()
    assert text.count("under 'roles'") == 5 and "; and 2 more" in text and MARKER not in text


# --- /v1/mcp ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode, forwarded", [("DENY_ALL", False), ("deny_all", False), ("'DENY_ALL '", False), ("Deny_All", False), ("", False), ("BLOCKLIST_ONLY", True)])
def test_only_the_exact_open_mode_forwards_a_tool_without_an_allowlist(policies, monkeypatch, httpx_mock, mode, forwarded):  # noqa: F811
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", MCP_URL)
    httpx_mock.add_response(url=MCP_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_optional=True)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "DENY_ALL")
    _load(policies, f"MCP_EMPTY_ALLOWLIST_MODE: {mode}")
    reply = _shell_exec()
    assert ("result" in reply) is forwarded and bool(httpx_mock.get_requests()) is forwarded
    assert forwarded or reply["error"]["code"] == -32003


class _ReadsTheRole(BasePolicyResolver):
    """A resolver wired in Python for policies.yaml, as earlier guides showed it."""

    async def resolve_policy(self, virtual_key: str) -> dict:
        role = request_policy_ctx.get()
        return {name: role.get(name, []) for name in ("allowed_tools", "blocked_tools")}


@pytest.mark.parametrize("wired", [False, True], ids=["file-only", "wired-as-before"])
def test_the_role_the_gateway_found_decides(policies, monkeypatch, httpx_mock, wired):  # noqa: F811
    """A role mapped by the key's fingerprint, with a default_role that allows more."""
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", MCP_URL)
    httpx_mock.add_response(url=MCP_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_optional=True)
    roles = "roles:\n  narrow: {allowed_tools: [search_kb]}\n  wide: {allowed_tools: [shell_exec]}\ndefault_role: wide\n"
    monkeypatch.setattr(app, "dependency_overrides", {get_mcp_policy_resolver: _ReadsTheRole} if wired else {})
    policies.write_text(f"{roles}virtual_keys:\n  {get_virtual_key_id(KEY_ONE)}: narrow\n", encoding="utf-8")
    check_before_serving(settings)
    assert _shell_exec()["error"]["code"] == -32003 and not httpx_mock.get_requests()
    policies.write_text(f"{roles}virtual_keys:\n  {KEY_TWO}: narrow\n", encoding="utf-8")
    settings.reload_policies()
    assert "result" in _shell_exec()  # not listed: default_role


def test_the_published_resolver_answers_instead_of_the_file(policies, monkeypatch, httpx_mock):  # noqa: F811
    guide = (REPO / "website" / "docs" / "guides" / "mcp-tool-governance.md").read_text(encoding="utf-8")
    [example] = [b for b in re.findall(r"```python\n(.*?)```", guide, re.S) if "(BasePolicyResolver)" in b]
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", MCP_URL)
    monkeypatch.setattr(app, "dependency_overrides", {})
    exec(compile(example, "guide", "exec"), {"__name__": "guide"})  # noqa: S102
    _load(policies, "allowed_tools: [shell_exec]")
    assert _shell_exec()["error"]["code"] == -32003 and not httpx_mock.get_requests()


# --- What reads a role, given a word it does not know ------------------------------------------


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


# Setting: its word for the closed option, and every line of the package that reads it, by file. Before a
# reader is added here, it must take the closed option for a word it does not know.
READERS = {
    "MCP_EMPTY_ALLOWLIST_MODE": (
        "DENY_ALL",
        {
            ("mcp_router.py", "return _allowlist_warning(role, settings.MCP_EMPTY_ALLOWLIST_MODE)"),
            ("mcp_router.py", "warning = _allowlist_warning(policy, settings.MCP_EMPTY_ALLOWLIST_MODE)"),
            ("mcp_router.py", 'if not allowed and settings.MCP_EMPTY_ALLOWLIST_MODE != "BLOCKLIST_ONLY":'),
        },
    ),
    "DOCUMENT_SCAN": (
        "block",
        {
            ("document_scan.py", "mode = settings.DOCUMENT_SCAN"),
            ("document_scan.py", 'if settings.DOCUMENT_SCAN != "off":'),
            ("document_scan.py", 'return f"DOCUMENT_SCAN={settings.DOCUMENT_SCAN}"'),
            ("document_scan.py", 'if isinstance(policy, Mapping) and policy.get("DOCUMENT_SCAN", "off") != "off":'),
            ("document_scan.py", "return f\"DOCUMENT_SCAN={policy['DOCUMENT_SCAN']} (set for a role in policies.yaml)\""),
            ("request_walk.py", 'if settings.DOCUMENT_SCAN != "off":'),
            ("startup_checks.py", "mode = settings.DOCUMENT_SCAN"),
        },
    ),
    "REQUEST_HEADER_PII_POLICY": ("block", {("header_scan.py", "policy = settings.REQUEST_HEADER_PII_POLICY")}),
    "REQUEST_PATH_PII_POLICY": (
        "block",
        {
            ("url_scan.py", "policy = settings.REQUEST_PATH_PII_POLICY"),
            ("url_scan.py", 'if settings._base.REQUEST_PATH_PII_POLICY != "pass":'),
            ("url_scan.py", 'isinstance(role, dict) and role.get("REQUEST_PATH_PII_POLICY", "pass") != "pass"'),
        },
    ),
    "REQUEST_HEADER_FORWARD": ("allowlist", {("header_scan.py", 'allowlist = settings.REQUEST_HEADER_FORWARD != "scan"')}),
}


@pytest.mark.parametrize("setting", READERS)
def test_every_reader_of_the_setting_takes_the_closed_option(setting):
    closed_word, known = READERS[setting]
    reads = re.compile(rf"\.{setting}\b|[\"']{setting}[\"']")
    found = []
    for path in (REPO / "llm_shield_proxy").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        lines = [line.strip() for line in text.splitlines() if reads.search(line)] if path.name != "config.py" else []
        found += [(path.name, line) for line in lines]
        # A file that keeps a copy of the value never compares it with the closed word: a word nobody
        # knows would then take the open option.
        if any(not re.search(r"[!=]= [\"']", line) for line in lines):
            assert not re.search(rf"[!=]= [\"']{closed_word}[\"']", text), path.name
    assert sorted(found) == sorted(known)


# --- Reload, the command and uvicorn ---------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["MAX_PAYLOAD_SIZE_BYTE: 20", "mcp_empty_allowlist_mode: x\nMCP_EMPTY_ALLOWLIST_MODE: y"])
async def test_a_reload_with_a_wrong_role_keeps_the_policy_in_force(policies, caplog, bad):  # noqa: F811
    _load(policies, "MAX_PAYLOAD_SIZE_BYTES: 20")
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
    path.write_text(_file(f"{MARKER}: 1\nrate_limit_rpm: 5\nRATE_LIMIT_RPM: 6"), encoding="utf-8")
    argv = None
    if how == "uvicorn":
        argv = [sys.executable, "-m", "uvicorn", "llm_shield_proxy.api.main:app", "--port", str(free_port())]
    code, output = _refused(app_dir, argv, VALID_VIRTUAL_KEYS=KEY_ONE, WORKERS="2" if how == "two workers" else "1")
    assert code != 0 if how == "uvicorn" else code == 2, output[-3000:]
    assert "Traceback" not in output and "Started parent process" not in output, output[-3000:]
    assert MARKER not in output and KEY_ONE not in output
    [line] = _lines_naming(output, str(path), "was not applied")
    assert "name 1 in the role is not a setting" in line and "did you mean RATE_LIMIT_RPM?" in line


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
