"""The settings inside a role of the policies file.

* A name is written exactly as its reader looks it up. Any other name stops the start, one in another
  case too; on a reload the policy in force stays. The message gives the exact name.
* A value that must be one of a fixed set of words is one of them, exactly. Any other stops the start in
  the same way. The words are those of the setting's own type. Every other setting's value is checked in
  test_role_values_are_checked.py.
* Past the check, these settings still take the closed option for a word they do not know:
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
from typing import Literal, get_args, get_origin

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import TypeAdapter, ValidationError

from llm_shield_proxy.adapters.provider_factory import resolve_provider
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import Settings, request_policy_ctx, settings
from llm_shield_proxy.core.policy_file import ROLE_KEYS, PolicyFileError, _names, read_policies
from llm_shield_proxy.core.startup_checks import check_before_serving
from llm_shield_proxy.engines.header_scan import scan_request_headers
from llm_shield_proxy.engines.masking import MaskingMode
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

# SHIELD_PROFILE sets other settings when the proxy starts (test_settings_profiles.py). The other two are for the whole proxy.
NOT_IN_A_ROLE = {"SHIELD_PROFILE", "EXTRA_PROVIDERS", "STORED_VALUES_ENCRYPTION_KEYS"}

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


@pytest.mark.parametrize("name", sorted(Settings.model_fields.keys() - NOT_IN_A_ROLE))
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
    del defaults["SHIELD_PROFILE"], defaults["EXTRA_PROVIDERS"]  # the same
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
        ("allowed_tools: {bad: 1}", {"bad": 1}),  # its reader refuses every call
    ],
)
def test_a_value_is_kept_as_written(policies, line, value):  # noqa: F811
    held = _load(policies, line)[line.split(":")[0]]
    assert held == value and type(held) is type(value)


def test_all_wrong_roles_are_named_up_to_five(policies):  # noqa: F811
    policies.write_text("roles:\n" + "".join(f"  r{n}: {{{MARKER}{n}: 1}}\n" for n in range(7)), encoding="utf-8")
    text = _refusal()
    assert text.count("under 'roles'") == 5 and "; and 2 more" in text and MARKER not in text


# --- Values that must be one of a fixed set of words -------------------------------------------

# Every other name a role can hold. A new setting that is not word-valued is added here; its type is checked
# all the same. One whose words are its `Literal` type is checked without a line anywhere.
NOT_CHECKED = {
    # Words, but not to be had from the code: the list of the command's --log-level option. Read at start only.
    "LOG_LEVEL",
    # Words written out in its reader, egress_guard.py. For any other word that takes ALLOWLIST_ONLY, the closed one.
    "egress_mode",
    # Lists of masking modes. An entry that is no mode allows nothing.
    "allowed_masking_modes", "ALLOWED_MASKING_MODES",
    # Lists, texts and notes that only a role holds.
    *"""
    additional_denied_cidrs allowed_audiences allowed_domains allowed_entities allowed_issuers allowed_resources
    allowed_tools blocked_entities blocked_tools description payload_skip_keys role_name upstream_api_key
    """.split(),
    # True or false.
    *"""
    AGENT_BREAKER_ALLOW_CLIENT_BYPASS AIR_GAPPED_MODE ALLOW_CLIENT_UPSTREAM_OVERRIDE ANONYMOUS_USAGE_TRACKING
    ANTHROPIC_LOGIN_PASSTHROUGH DETECT_EUROPEAN_ADDRESSES
    ANTHROPIC_ADAPTER_ALL_ROUTES AUDIT_DURABLE_FSYNC DETECT_DATES_OF_BIRTH DETECT_IPV6_ADDRESSES
    DETECT_EU_IDS
    DETECT_LABELED_SECRETS DETECT_PASSWORDS DETECT_POSTAL_ADDRESSES ENABLE_AGENT_BREAKER
    DETECT_VAT_NUMBERS
    ENABLE_BLAST_RADIUS_LIMITS ENABLE_CANARY_TRIPWIRE ENABLE_DEEP_PAYLOAD_REDACTION ENABLE_EXT_PROC
    DETECT_OTHER_EU_VAT_NUMBERS
    ENABLE_FINOPS_METERING ENABLE_K8S_WEBHOOK ENABLE_MTLS ENABLE_OPEN_BYOK_PASSTHROUGH ENABLE_RATE_LIMITING
    DETECT_NATIONAL_PHONES
    ENABLE_RESPONSE_PII_REDACTION ENABLE_RETRY_FAILOVER ENABLE_SYNTHETIC_SWAPPING ENABLE_TIER2_ENTROPY
    ENABLE_TIER3_ONNX_NER ENABLE_VAULT_SECRETS ENABLE_WATERMARKING FINOPS_STREAM_OPTIONS_ALL_ROUTES
    DETECT_ID_DOCUMENTS
    FINOPS_STREAM_USAGE_TO_ALL_CLIENTS FIPS_STRICT_MODE FORWARD_CLIENT_AUTH FORWARD_SESSION_ID_HEADER
    HIDE_UPSTREAM_RATE_LIMIT_HEADERS INSECURE_SKIP_VERIFY KEEP_VALUES_FOR_NEXT_TURN NER_PLUGIN_ALLOW_PUBLIC_HOST ONNX_ALLOW_SPINNING
    OVERRIDE_CLIENT_AUTH
    PHONE_STAND_IN_KEEPS_PREFIX REDACT_LOOKALIKES RELAY_UPSTREAM_ERROR_MESSAGES RETRY_ON_RATE_LIMIT SCAN_CACHE_ENABLED TELEMETRY_ENABLED
    UPSTREAM_ERROR_GENERIC_TYPE
    """.split(),
    # Numbers.
    *"""
    AGENT_BREAKER_THRESHOLD AST_BRACKET_MULTIPLIER AST_MAX_DEPTH AUDIT_ENQUEUE_TIMEOUT_SECONDS
    BLAST_RADIUS_BURST_CAPACITY BLAST_RADIUS_REPLENISH_RATE_PER_MIN DOCUMENT_SCAN_MAX_BYTES
    DOCUMENT_SCAN_MAX_PAGES DOCUMENT_SCAN_TIMEOUT_SECONDS DRAIN_TIMEOUT_SECONDS EXPECTED_REPLICAS EXPIRED_TURN_MARKER_SECONDS
    GUARD_MAX_CONCURRENT_BATCHES GUARD_MAX_TEXTS_PER_REQUEST GUARD_MAX_TOTAL_TEXT_CHARS
    GUARD_SMALL_BATCH_MAX_CHARS GUARD_STREAM_RATE_LIMIT_BURST GUARD_STREAM_RATE_LIMIT_RPM
    HTTP_CONNECT_TIMEOUT_SECONDS HTTP_MAX_CONNECTIONS HTTP_MAX_KEEPALIVE_CONNECTIONS HTTP_TIMEOUT_SECONDS
    MAX_PAYLOAD_SIZE_BYTES MAX_RETRIES MAX_SESSION_VAULTS MAX_SSE_LINE_LENGTH MAX_UPSTREAM_RESPONSE_BYTES
    METRICS_MAX_MODEL_LABELS METRICS_MAX_VIRTUAL_KEY_LABELS NER_PLUGIN_CACHE_ENTRIES NER_PLUGIN_TIMEOUT_SECONDS
    NEXT_TURN_VALUES_SECONDS ONNX_MAX_WINDOWS_PER_TEXT PAYLOAD_MAX_REDACT_STRING_LENGTH PAYLOAD_MAX_SCAN_CHARS
    POLICIES_RELOAD_INTERVAL_SECONDS PORT RATE_LIMIT_BURST RATE_LIMIT_LOCAL_CACHE_MAXSIZE
    RATE_LIMIT_LOCAL_CACHE_TTL_SECONDS RATE_LIMIT_RPM RBAC_CACHE_TTL_SECONDS
    RBAC_FETCH_TIMEOUT_SECONDS RBAC_MAX_POLICY_AGE_SECONDS REQUEST_BODY_TIMEOUT_SECONDS
    RESPONSE_PII_SCAN_WINDOW SCAN_CACHE_MAX_BYTES SESSION_TTL_SECONDS SHANNON_ENTROPY_THRESHOLD
    SHANNON_MIN_LENGTH STREAM_MAX_DURATION_SECONDS UPSTREAM_ATTEMPT_TIMEOUT_SECONDS
    VAULT_MAX_ENTRIES_PER_SESSION VAULT_REFRESH_INTERVAL_SECONDS WORKERS
    """.split(),
    # Free text and lists. A role cannot hold ALLOWED_ISSUERS.
    *"""
    ALLOWED_AUDIENCES ALLOWED_ISSUERS ANTHROPIC_API_KEY ANTHROPIC_API_VERSION AUDIT_DURABLE_PATH
    AUDIT_SIGNING_KEY_FILE AUDIT_SIGNING_PRIVATE_KEY AWS_REGION BYOK_KEY_PREFIXES CANARY_TOKEN CA_BUNDLE_FILE
    CLIENT_CA_FILE CORS_ALLOWED_ORIGINS CUSTOM_REGEX_PATH DEEPSEEK_API_KEY EGRESS_GATEWAY_URL EXT_PROC_SOCK_PATH
    FALLBACK_API_KEY FALLBACK_BASE_URL GEMINI_API_KEY HOST K8S_SIDECAR_IMAGE K8S_SIDECAR_SECRET_NAME
    K8S_WEBHOOK_AUTH_TOKEN METRICS_BEARER_TOKEN NER_PLUGIN_API_KEY NER_PLUGIN_LANGUAGE NER_PLUGIN_URL
    ONNX_MODEL_PATH OPA_URL OPENAI_API_KEY OUTBOUND_CLIENT_CERT OUTBOUND_CLIENT_KEY PAYLOAD_PROTECTED_KEYS
    POLICIES_FILE_PATH PUBLIC_BASE_URL QUERY_FORWARD_ALLOW REDACTION_ALLOW_VALUES REDACTION_DISABLED_TYPES
    REDIS_URL REQUEST_HEADER_FORWARD_ALLOW REQUEST_HEADER_PAYMENT_NAMES REQUEST_HEADER_SCAN_EXEMPT
    REQUEST_QUERY_PAYMENT_NAMES SHIELD_ENCRYPTION_KEY SHIELD_WATERMARK_SECRET SSL_CA_BUNDLE_PATH
    SSL_CLIENT_CERT_PATH SSL_CLIENT_KEY_PATH TELEMETRY_API_KEY TELEMETRY_ENDPOINT_URL TLS_CERT_FILE TLS_KEY_FILE
    UPSTREAM_API_KEY UPSTREAM_BASE_URL VALID_VIRTUAL_KEYS VAULT_ADDR VAULT_K8S_ROLE VAULT_ROLE_ID
    VAULT_SECRET_ID VAULT_SECRET_PATH VAULT_TOKEN
    """.split(),
}  # fmt: skip
MODES = [mode.value for mode in MaskingMode]
MASKING_NAMES = ["SHIELD_DEFAULT_MASKING_MODE", "enforced_masking_mode", "ENFORCED_MASKING_MODE"]


def _loads(path: Path, name: str, value: object) -> bool:
    path.write_text(yaml.safe_dump({"roles": {"r": {name: value}}, "virtual_keys": {KEY_ONE: "r"}}), encoding="utf-8")
    try:
        held = read_policies(str(path), fail_closed=True).policies[KEY_ONE]
    except PolicyFileError as error:
        assert f"entry 1 under 'roles': {name} must be exactly one of: " in str(error)
        return False
    assert held == {name: value} and type(held[name]) is type(value)
    return True


# _names() holds every name a role can hold, so one that is added there only cannot be missed.
@pytest.mark.parametrize("name", sorted({*Settings.model_fields, *ROLE_KEYS, *_names()} - NOT_IN_A_ROLE))
def test_every_name_is_checked_for_its_words_or_listed_as_not_checked(tmp_path, name):
    path = tmp_path / "policies.yaml"
    path.write_text(yaml.safe_dump({"roles": {"r": {name: "no-word-of-any-setting"}}}), encoding="utf-8")
    try:
        read_policies(str(path), fail_closed=True)
        checked = False
    except PolicyFileError as error:
        checked = f"{name} must be exactly one of: " in str(error)
    assert checked is not (name in NOT_CHECKED), "check its words (policy_file._words) or add it to NOT_CHECKED"


# The type of the global setting says what the setting takes, without converting anything.
WORD_VALUED = {n: f.annotation for n, f in Settings.model_fields.items() if n not in {*NOT_CHECKED, *MASKING_NAMES, *NOT_IN_A_ROLE}}
WORD_VALUED["agent_identity_enforcer"] = WORD_VALUED["AGENT_IDENTITY_ENFORCER"]


@pytest.mark.parametrize("name", WORD_VALUED)
def test_a_role_takes_the_words_the_global_setting_takes_and_nothing_else(tmp_path, name):
    kind = TypeAdapter(WORD_VALUED[name])
    words = [w for part in (WORD_VALUED[name], *get_args(WORD_VALUED[name])) if get_origin(part) is Literal for w in get_args(part)]
    others = [form for w in words for form in (w.upper(), w.lower(), w.title(), f"{w} ", f" {w}", f"{w}x", w[:-1], [w], {w: 1})]
    for value in [*words, *others, "", None, True, False, 1, 0, 1.0, [], {}, datetime.date(2026, 1, 2)]:
        try:
            kind.validate_python(value, strict=True)
            taken = True
        except ValidationError:
            taken = name == "DEFAULT_UPSTREAM_PROVIDER" and isinstance(value, str) and value.lower() in words
        assert _loads(tmp_path / "policies.yaml", name, value) is taken, value


@pytest.mark.parametrize("name", MASKING_NAMES)
def test_a_role_takes_the_masking_modes_in_any_case_as_their_reader_does(tmp_path, name):
    path = tmp_path / "policies.yaml"
    assert all(_loads(path, name, form) for mode in MODES for form in (mode, mode.lower(), mode.title()))
    assert not any(_loads(path, name, value) for value in ("SCRUBB", "SCRUB ", "REDACT", 1, True, ["SCRUB"], {"SCRUB": 1}))
    # Its reader takes an enforced mode with nothing in it as none.
    assert all(_loads(path, name, value) is (name != "SHIELD_DEFAULT_MASKING_MODE") for value in (None, "", False))


@pytest.mark.parametrize(
    "role, reason",
    [
        ("SHIELD_FAILURE_MODE: fail_closed", "SHIELD_FAILURE_MODE must be exactly one of: FAIL_CLOSED, FAIL_OPEN. Fix the file."),
        ("DOCUMENT_SCAN: off", 'DOCUMENT_SCAN must be exactly one of: off, redact, block ("off" needs the quotes). Fix the file.'),
        ("agent_identity_enforcer: STRICT", "agent_identity_enforcer must be exactly one of: off, lenient, strict, true, false. Fix the file."),
        (f"RATE_LIMIT_RPM: 5\nUNMAPPED_BLOB_POLICY: {MARKER}", "UNMAPPED_BLOB_POLICY must be exactly one of: skip, warn, block. Fix the file."),
        (f"AUDIT_SESSION_ID: {{{MARKER}: [{MARKER}]}}", "AUDIT_SESSION_ID must be exactly one of: auto, digest, raw. Fix the file."),
    ],
)
def test_an_unknown_word_stops_the_start_and_the_words_are_listed(policies, role, reason):  # noqa: F811
    policies.write_text(_file(role), encoding="utf-8")
    text = _refusal()
    assert text.endswith(f"{policies} was not applied: entry 2 under 'roles': {reason}")
    assert MARKER not in text


@pytest.mark.parametrize("mode, sent", [("SCRUB", "mail [REDACTED] please"), ("scrub", "mail [REDACTED] please"), ("STRUCTURAL_TAG", "[EMAIL")])
def test_a_masking_mode_that_loads_is_the_one_applied(policies, monkeypatch, httpx_mock, mode, sent):  # noqa: F811
    _load(policies, f"SHIELD_DEFAULT_MASKING_MODE: {mode}")
    assert sent in _sent_to_provider(httpx_mock, monkeypatch)


@pytest.mark.parametrize("provider", ["anthropic", "Anthropic", "ANTHROPIC"])
def test_a_provider_that_loads_is_the_one_used(policies, provider):  # noqa: F811
    role = _load(policies, f"DEFAULT_UPSTREAM_PROVIDER: {provider}")
    token = request_policy_ctx.set(role)
    try:
        assert resolve_provider({}) == "anthropic"
    finally:
        request_policy_ctx.reset(token)


# --- /v1/mcp ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mode, forwarded", [("DENY_ALL", False), ("deny_all", False), ("'DENY_ALL '", False), ("Deny_All", False), ("", False), ("BLOCKLIST_ONLY", True)])
def test_only_the_exact_open_mode_forwards_a_tool_without_an_allowlist(policies, monkeypatch, httpx_mock, mode, forwarded):  # noqa: F811
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", MCP_URL)
    httpx_mock.add_response(url=MCP_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_optional=True)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "DENY_ALL")
    role = yaml.safe_load(f"MCP_EMPTY_ALLOWLIST_MODE: {mode}")  # past the check of the file, which refuses the wrong ones
    monkeypatch.setattr(settings, "_flattened_policies", {KEY_ONE: role})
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
@pytest.mark.parametrize("bad", ["MAX_PAYLOAD_SIZE_BYTE: 20", "mcp_empty_allowlist_mode: x\nMCP_EMPTY_ALLOWLIST_MODE: y", "SHIELD_FAILURE_MODE: fail_closed"])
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
    path.write_text(_file(f"{MARKER}: 1\nrate_limit_rpm: 5\nRATE_LIMIT_RPM: 6\nSHIELD_FAILURE_MODE: {MARKER}"), encoding="utf-8")
    argv = None
    if how == "uvicorn":
        argv = [sys.executable, "-m", "uvicorn", "llm_shield_proxy.api.main:app", "--port", str(free_port())]
    code, output = _refused(app_dir, argv, VALID_VIRTUAL_KEYS=KEY_ONE, WORKERS="2" if how == "two workers" else "1")
    assert code != 0 if how == "uvicorn" else code == 2, output[-3000:]
    assert "Traceback" not in output and "Started parent process" not in output, output[-3000:]
    assert MARKER not in output and KEY_ONE not in output
    [line] = _lines_naming(output, str(path), "was not applied")
    assert "name 1 in the role is not a setting" in line and "did you mean RATE_LIMIT_RPM?" in line
    assert "SHIELD_FAILURE_MODE must be exactly one of: FAIL_CLOSED, FAIL_OPEN" in line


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
