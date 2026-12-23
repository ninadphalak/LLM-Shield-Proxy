"""What a policy returned by a user's own resolver means for the MCP tools, over HTTP.

The rule is the one for OPA, Vault and Redis: an object with keys, none of which the proxy reads,
is not a policy. Every tool is denied and an audit event names the cause.
"""

from __future__ import annotations

import asyncio
import json
import logging
from types import MappingProxyType

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver, warn_if_mcp_policy_is_empty_at_startup
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app)
KEY = "vk-own-resolver-0001"
REASON = (
    "The policy from the MCP policy resolver has a value for none of the policy keys: allowed_tools, blocked_tools, "
    "allowed_resources, egress_mode, allowed_domains, additional_denied_cidrs, role_name"
)
WITHOUT_A_KNOWN_KEY = [
    {"allow_tools": ["zz-marker"]},
    {"Allowed_Tools": ["zz-marker"]},
    {"blocked_tool": ["shell_exec"]},
    {"RATE_LIMIT_RPM": 60},
    {"allow_tools": ["zz-marker"], "egress_mode": None},
    {"allowed_resources": None},
    MappingProxyType({"allow_tools": ["zz-marker"]}),
]
POLICIES = [  # policy, whether shell_exec is forwarded with BLOCKLIST_ONLY
    ({}, True),
    ({"allowed_tools": []}, True),
    ({"allowed_tools": ["shell_exec"]}, True),
    ({"allowed_tools": ["search"]}, False),
    ({"blocked_tools": ["shell_exec"], "note": "x"}, False),
    ({"blocked_tools": ["other"], "note": "x"}, True),
    ({"allowed_tools": None}, False),
    ({"role_name": "support"}, True),
    ({"egress_mode": "DEFAULT_BLOCK"}, True),
]


class _Own(BasePolicyResolver):
    def __init__(self, policy):
        self.policy = policy

    async def resolve_policy(self, virtual_key: str) -> dict:
        return self.policy


@pytest.fixture
def events(monkeypatch):
    seen: list = []
    monkeypatch.setattr(AuditLogger, "log_security_event", staticmethod(lambda **event: seen.append(event)))
    return seen


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    seen: list = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "shell_exec"}]}})

    monkeypatch.setattr(
        app.state, "http_client", httpx.AsyncClient(transport=httpx.MockTransport(answer)), raising=False
    )
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://93.184.216.34/mcp")
    yield seen
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _call(policy, method="tools/call"):
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Own(policy)
    params = {"name": "shell_exec", "arguments": {}} if method == "tools/call" else {}
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return client.post("/v1/mcp", headers={"X-Shield-Virtual-Key": KEY}, json=body)


@pytest.mark.parametrize("mode", ["BLOCKLIST_ONLY", "DENY_ALL"])
@pytest.mark.parametrize("method", ["tools/call", "tools/list", "resources/read"])
@pytest.mark.parametrize("policy", WITHOUT_A_KNOWN_KEY, ids=str)
def test_an_object_without_a_known_key_denies_everything(sent, events, monkeypatch, policy, method, mode):
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", mode)
    r = _call(policy, method)
    assert r.status_code == 200 and r.json()["error"]["code"] == -32003 and sent == []
    failure = events[0]
    assert failure == {
        "event_type": "rbac_fetch_failure",
        "severity": "WARNING",
        "details": {"reason": REASON, "error_type": "_NoPolicyInAnswer"},
        "virtual_key_id": get_virtual_key_id(KEY),
    }
    assert "zz-marker" not in json.dumps(events) and KEY not in json.dumps(events)


@pytest.mark.parametrize("policy, forwarded", POLICIES, ids=str)
def test_a_policy_means_what_it_did(sent, events, policy, forwarded):
    r = _call(policy)
    assert ("result" in r.json()) is forwarded and len(sent) == forwarded
    assert not [e for e in events if e["event_type"] == "rbac_fetch_failure"]


def test_at_start_the_event_is_written_and_no_line_says_every_tool_is_permitted(events, caplog):
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Own({"allow_tools": ["search"]})
    with caplog.at_level(logging.WARNING):
        asyncio.run(warn_if_mcp_policy_is_empty_at_startup(app))
    assert [e["details"]["reason"] for e in events] == [REASON]
    assert "permits every tool" not in caplog.text
