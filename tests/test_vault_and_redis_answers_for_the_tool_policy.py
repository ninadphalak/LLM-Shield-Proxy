"""What each kind of policy stored in Vault or Redis means for the MCP tools, over HTTP.

The rule is the one for OPA (`test_opa_answers_for_the_tool_policy.py`): an object with keys, none
of which the proxy reads, is not a policy. Every tool is denied and an audit event names the cause.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.tool_rbac import RBACValidator, RedisPolicyResolver, VaultPolicyResolver
from tests.fake_redis import FakeRedisServer

VAULT_ADDR = "http://vault.test:8200"
UPSTREAM_URL = "http://93.184.216.34/mcp"  # a literal IP: the egress check resolves names
KEY, OTHER_KEY = "vk-store-dummy-key-0001", "vk-store-dummy-key-0002"
FORBIDDEN = -32003
REASON = (
    "{} policy has a value for none of the policy keys: allowed_tools, blocked_tools, allowed_resources, "
    "egress_mode, allowed_domains, additional_denied_cidrs, role_name"
)
WITHOUT_A_KNOWN_KEY = [
    {"allow_tools": ["zz-marker"]},
    {"Allowed_Tools": ["zz-marker"]},
    {"blocked_tool": ["shell_exec"]},
    {"zz-marker": "zz-marker", "ttl": 60},
    {"policy": {"allowed_tools": ["search_docs"]}},
    {"allow_tools": ["zz-marker"], "egress_mode": None},
    {"allowed_resources": None},
    {"role_name": None, "allowed_domains": None, "additional_denied_cidrs": None},
]

client = TestClient(app)


def _vault_url(key=KEY):
    return f"{VAULT_ADDR}/v1/secret/data/shield/tenant/{key}"


class _Store:
    def __init__(self, kind, httpx_mock, events):
        self.kind, self.httpx_mock, self.events, self.redis = kind, httpx_mock, events, FakeRedisServer()

    def put(self, policy, key=KEY):
        if self.kind == "Redis":
            self.redis.strings[f"shield:rbac:{key}"] = json.dumps(policy)
        else:
            self.httpx_mock.add_response(url=_vault_url(key), json={"data": {"data": {"policy": policy}}})

    def failures(self):
        return [e for e in self.events if e["event_type"] == "rbac_fetch_failure"]

    def sent(self):
        return [r for r in self.httpx_mock.get_requests() if str(r.url) == UPSTREAM_URL]


@pytest.fixture(params=["Vault", "Redis"])
def store(request, httpx_mock, monkeypatch):
    """Route /v1/mcp to the Vault or Redis resolver with an empty cache, and record audit events."""
    events: list[dict] = []
    made = _Store(request.param, httpx_mock, events)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY, OTHER_KEY}))
    monkeypatch.setattr(settings, "OPA_URL", None)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    if request.param == "Vault":
        monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
        monkeypatch.setattr(settings, "VAULT_ADDR", VAULT_ADDR)
        monkeypatch.setattr(settings, "VAULT_TOKEN", "dummy-token")
    else:
        monkeypatch.setattr(vault_module.vault_store, "async_client", made.redis.async_client(), raising=False)
    monkeypatch.setattr(AuditLogger, "log_security_event", staticmethod(lambda **event: events.append(event)))
    httpx_mock.add_response(
        url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}}, is_reusable=True, is_optional=True
    )

    def _forget():
        if hasattr(app.state, "mcp_rbac_state"):
            del app.state.mcp_rbac_state

    _forget()
    yield made
    _forget()


def _send(method="tools/call", key=KEY, **params):
    return client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": key, "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
    )


def _call_tool(tool="shell_exec", key=KEY):
    return _send(key=key, name=tool, arguments={})


@pytest.mark.parametrize("allowlist_mode", ["BLOCKLIST_ONLY", "DENY_ALL"])
@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("policy", WITHOUT_A_KNOWN_KEY)
def test_a_policy_without_a_known_key_denies_every_tool(store, monkeypatch, caplog, policy, failure_mode, allowlist_mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", allowlist_mode)
    store.put(policy)
    response = _call_tool()
    assert response.status_code == 200
    assert response.json()["error"]["code"] == FORBIDDEN
    assert store.sent() == []
    (event,) = store.failures()
    assert event["severity"] == "WARNING"
    assert event["details"] == {"reason": REASON.format(store.kind), "error_type": "_NoPolicyInAnswer"}
    assert KEY not in event["virtual_key_id"]
    assert "zz-marker" not in str(store.events) + caplog.text + response.text


@pytest.mark.parametrize(("method", "params"), [("tools/list", {}), ("resources/read", {"uri": "file:///docs/a"})])
def test_a_policy_without_a_known_key_denies_the_other_methods(store, method, params):
    store.put({"allow_tools": ["search_docs"]})
    assert _send(method, **params).json()["error"]["code"] == FORBIDDEN
    assert store.sent() == []


@pytest.mark.parametrize(
    "policy",
    [
        {},
        {"allowed_tools": []},
        {"allowed_tools": ["shell_exec"], "blocked_tools": ["delete_all"]},
        {"blocked_tools": ["delete_all"], "allow_tools": ["other"], "note": 1},
        {"allowed_resources": ["file:///docs/*"]},
        {"egress_mode": "DEFAULT_BLOCK"},
        {"allowed_domains": []},
        {"additional_denied_cidrs": []},
        {"role_name": "engineering"},
    ],
)
def test_an_empty_object_or_one_known_key_is_a_policy(store, policy):
    store.put(policy)
    assert "result" in _call_tool().json()
    assert store.failures() == []


def test_the_default_mode_still_denies_an_empty_object_without_a_fetch_failure(store, monkeypatch):
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "DENY_ALL")
    store.put({})
    assert _call_tool().json()["error"]["code"] == FORBIDDEN
    assert store.failures() == []


@pytest.mark.parametrize("key", ["allowed_tools", "blocked_tools"])
@pytest.mark.parametrize("value", [None, 7, {}])
def test_a_tool_list_of_a_wrong_type_still_denies(store, key, value):
    store.put({key: value})
    assert _call_tool().json()["error"]["code"] == FORBIDDEN
    assert store.sent() == []
    assert store.failures() == []


def test_the_denial_is_for_that_caller_only(store):
    store.put({"allow_tools": ["search_docs"]})
    store.put({"allowed_tools": ["shell_exec"]}, key=OTHER_KEY)
    assert _call_tool().json()["error"]["code"] == FORBIDDEN
    assert "result" in _call_tool(key=OTHER_KEY).json()
    assert _call_tool().json()["error"]["code"] == FORBIDDEN


@pytest.mark.asyncio
async def test_a_policy_that_loses_its_known_keys_is_replaced_by_the_denial_and_back(store):
    """The stream validator and Vault's background refresh read the policy through the same check."""

    async def _stream():
        yield b'{"name": "search_docs"}'

    async def _passes(resolver):
        if store.kind == "Vault":
            await resolver._safe_background_fetch(KEY)
        (chunk,) = [c async for c in RBACValidator(resolver).validate_stream(_stream(), KEY)]
        return jsonio.loads(chunk) == {"name": "search_docs"}

    async with httpx.AsyncClient() as http_client:
        if store.kind == "Vault":
            resolver = VaultPolicyResolver(http_client, VAULT_ADDR, "dummy-token")
        else:
            resolver = RedisPolicyResolver(store.redis.async_client())  # type: ignore[arg-type]
        verdicts = []
        for policy in ({"blocked_tools": ["x"]}, {"block_tools": ["x"]}, {"blocked_tools": ["x"]}):
            store.put(policy)
            verdicts.append(await _passes(resolver))
    assert verdicts == [True, False, True]
    assert [e["details"]["reason"] for e in store.failures()] == [REASON.format(store.kind)]
