"""How /v1/mcp reads the list keys of a role: `allowed_tools`, `blocked_tools`,
`allowed_resources`, `allowed_domains`, `additional_denied_cidrs`.

One string is a list of one entry. A value that is neither a string nor a list of strings
never widens what the role allows, and is logged once at ERROR by key name.
"""

from __future__ import annotations

import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.middleware.mcp_pruner import MCPDiscoveryPrunerMiddleware
from llm_shield_proxy.security import role_lists
from llm_shield_proxy.security.egress_guard import EgressPolicyViolationError, evaluate_url
from llm_shield_proxy.security.tool_rbac import (
    BasePolicyResolver,
    OPAPolicyResolver,
    RBACValidator,
    RedisPolicyResolver,
    VaultPolicyResolver,
)

client = TestClient(app, raise_server_exceptions=False)

UPSTREAM_URL = "http://93.184.216.34/mcp"
KEY = "vk-mcp-role-forms"
MARKER = "zz-value-marker"
# None of these is a string or a list of strings. MARKER must never reach a log line.
BAD_VALUES = [7, True, {MARKER: True}, [MARKER, 7], [[MARKER]], [None]]


class _Static(BasePolicyResolver):
    def __init__(self, policy):
        self.policy = policy

    async def resolve_policy(self, virtual_key: str) -> dict:
        return self.policy


def _use(resolver):
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: resolver


@pytest.fixture(autouse=True)
def _setup(monkeypatch):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", UPSTREAM_URL)
    role_lists._reported.clear()
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)
    role_lists._reported.clear()


@pytest.fixture
def upstream(httpx_mock):
    tools = [{"name": "fetch"}, {"name": "shell_exec"}]
    httpx_mock.add_response(
        url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}, is_reusable=True, is_optional=True
    )
    return httpx_mock


def _send(method="tools/call", **params):
    return client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": KEY},
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
    )


def _tool(name):
    return _send(name=name, arguments={"q": "weather"})


def _forbidden(response):
    return response.status_code == 200 and response.json().get("error", {}).get("code") == -32003


def _to_mcp(httpx_mock):
    return [r for r in httpx_mock.get_requests() if str(r.url) == UPSTREAM_URL]


# --- one string is a list of one ----------------------------------------------------------


class _RedisStub:
    def __init__(self, policy):
        self.policy = policy

    async def get(self, key):
        return json.dumps(self.policy).encode()


def _resolver(kind, policy, httpx_mock):
    if kind == "redis":
        return RedisPolicyResolver(_RedisStub(policy))  # type: ignore[arg-type]
    if kind == "opa":
        httpx_mock.add_response(url="http://opa.test/p", json={"result": policy}, is_optional=True)
        return OPAPolicyResolver(httpx.AsyncClient(), "http://opa.test/p")
    if kind == "vault":
        httpx_mock.add_response(
            url=f"http://vault.test/v1/secret/data/shield/tenant/{KEY}",
            json={"data": {"data": {"policy": policy}}},
            is_optional=True,
        )
        return VaultPolicyResolver(httpx.AsyncClient(), "http://vault.test", "test-token")
    return _Static(policy)


@pytest.mark.parametrize("kind", ["custom", "redis", "opa", "vault"])
def test_blocked_tools_as_one_string_blocks_that_tool(upstream, kind):
    _use(_resolver(kind, {"allowed_tools": [], "blocked_tools": "shell_exec"}, upstream))
    assert _forbidden(_tool("shell_exec"))
    assert _to_mcp(upstream) == []
    assert "result" in _tool("fetch").json()
    assert _send("tools/list").json()["result"]["tools"] == [{"name": "fetch"}]


def test_allowed_tools_as_one_string_allows_only_that_tool(upstream):
    _use(_Static({"allowed_tools": "fetch"}))
    assert "result" in _tool("fetch").json()
    assert _forbidden(_tool("shell_exec")) and _forbidden(_tool("f"))
    assert _send("tools/list").json()["result"]["tools"] == [{"name": "fetch"}]


def test_allowed_resources_as_one_string_is_one_pattern(upstream):
    _use(_Static({"allowed_tools": ["fetch"], "allowed_resources": "file:///docs/*"}))
    assert "result" in _send("resources/read", uri="file:///docs/a.md").json()
    assert _forbidden(_send("resources/read", uri="file:///other/a.md"))


def test_additional_denied_cidrs_as_one_string_is_one_range(upstream):
    _use(_Static({"allowed_tools": ["fetch"], "additional_denied_cidrs": "34.200.0.0/16"}))
    assert "result" in _tool("fetch").json()
    assert _forbidden(_send(name="fetch", arguments={"url": "http://34.200.1.1/x"}))


def test_allowed_domains_as_one_string_is_one_domain(upstream):
    policy = {"allowed_tools": ["fetch"], "egress_mode": "ALLOWLIST_ONLY", "allowed_domains": "93.184.216.34"}
    _use(_Static(policy))
    assert "result" in _tool("fetch").json()
    assert _forbidden(_send(name="fetch", arguments={"url": "http://34.200.1.1/x"}))


# --- a value of any other form ------------------------------------------------------------


@pytest.mark.parametrize("mode", ["BLOCKLIST_ONLY", "DENY_ALL"])
@pytest.mark.parametrize("value", [*BAD_VALUES, None], ids=repr)
@pytest.mark.parametrize("key", ["allowed_tools", "blocked_tools"])
def test_a_tool_list_of_another_form_refuses_every_method(upstream, monkeypatch, caplog, key, value, mode):
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", mode)
    _use(_Static({"allowed_tools": ["fetch"], "allowed_resources": ["*"], key: value}))
    with caplog.at_level(logging.DEBUG):
        for response in (_tool("fetch"), _tool(MARKER), _send("tools/list"), _send("resources/read", uri="file:///a")):
            assert _forbidden(response)
    assert _to_mcp(upstream) == []
    _logged_once(caplog, key)


@pytest.mark.parametrize("value", BAD_VALUES, ids=repr)
def test_allowed_resources_of_another_form_grants_nothing(upstream, caplog, value):
    _use(_Static({"allowed_tools": ["fetch"], "allowed_resources": value}))
    with caplog.at_level(logging.DEBUG):
        assert _forbidden(_send("resources/read", uri=MARKER))
        assert _forbidden(_send("resources/read", uri="file:///a"))
        assert _to_mcp(upstream) == []
        assert "result" in _tool("fetch").json()
    _logged_once(caplog, "allowed_resources")


@pytest.mark.parametrize("value", [*BAD_VALUES, ["34.200.0.0/99"], MARKER, ""], ids=repr)
def test_additional_denied_cidrs_that_cannot_be_read_refuse_the_call(upstream, caplog, value):
    _use(_Static({"allowed_tools": ["fetch"], "additional_denied_cidrs": value}))
    if value == "":  # an empty string is an empty list
        assert "result" in _tool("fetch").json()
        return
    with caplog.at_level(logging.DEBUG):
        assert _forbidden(_tool("fetch")) and _forbidden(_tool("fetch"))
    assert _to_mcp(upstream) == []
    _logged_once(caplog, "additional_denied_cidrs")


@pytest.mark.parametrize("value", [*BAD_VALUES, ["93.184.216.34", 7]], ids=repr)
def test_allowed_domains_of_another_form_allows_no_domain(upstream, caplog, value):
    _use(_Static({"allowed_tools": ["fetch"], "egress_mode": "ALLOWLIST_ONLY", "allowed_domains": value}))
    with caplog.at_level(logging.DEBUG):
        assert _forbidden(_tool("fetch")) and _forbidden(_tool("fetch"))
    assert _to_mcp(upstream) == []
    _logged_once(caplog, "allowed_domains")


def _logged_once(caplog, key):
    lines = [r for r in caplog.records if r.name == role_lists.logger.name]
    assert [r.levelno for r in lines] == [logging.ERROR]
    assert f'"{key}"' in lines[0].getMessage()
    assert MARKER not in caplog.text.replace(f'"tool_name": "{MARKER}"', "")
    assert KEY not in caplog.text


# --- correct roles are read as before -------------------------------------------------------


@pytest.mark.parametrize("empty", [{}, {"additional_denied_cidrs": None, "allowed_domains": None, "allowed_resources": None}])
def test_correct_lists_are_read_as_before(upstream, caplog, empty):
    _use(_Static({"allowed_tools": ["fetch", "other"], "blocked_tools": ["other"], **empty}))
    assert "result" in _tool("fetch").json()
    assert _forbidden(_tool("other")) and _forbidden(_tool("shell_exec"))
    assert _forbidden(_send("resources/read", uri="file:///a"))
    assert not [r for r in caplog.records if r.name == role_lists.logger.name]


@pytest.mark.parametrize("policy", [{}, {"allowed_tools": [], "blocked_tools": []}, {"allowed_tools": "", "blocked_tools": ""}])
@pytest.mark.parametrize(("mode", "served"), [("BLOCKLIST_ONLY", True), ("DENY_ALL", False)])
def test_an_empty_allowlist_still_follows_its_setting(upstream, monkeypatch, policy, mode, served):
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", mode)
    _use(_Static(policy))
    assert _forbidden(_tool("fetch")) is not served


# --- the other readers of the same keys -----------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("policy", "passes"),
    [({"blocked_tools": "shell_exec"}, False), ({"blocked_tools": 7}, False), ({"blocked_tools": ["other"]}, True)],
)
async def test_the_stream_validator_reads_the_same_forms(policy, passes):
    async def stream():
        yield b'{"name": "shell_exec"}'

    out = [chunk async for chunk in RBACValidator(_Static(policy)).validate_stream(stream(), KEY)]
    assert (out == [b'{"name": "shell_exec"}']) is passes


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("policy", "names"),
    [
        ({"blocked_tools": "shell_exec"}, ["fetch"]),
        ({"allowed_tools": "fetch"}, ["fetch"]),
        ({"blocked_tools": 7}, []),
        ({"allowed_tools": []}, ["fetch", "shell_exec"]),
    ],
)
async def test_the_catalog_pruner_reads_the_same_forms(upstream, policy, names):
    class Redis:
        async def get(self, key):
            return None

        async def set(self, key, value, ex=None):
            return None

    sent: list = []

    async def receive():
        return {"type": "http.request", "body": b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}', "more_body": False}

    async def send(message):
        sent.append(message)

    pruner = MCPDiscoveryPrunerMiddleware(None, Redis(), _Static(policy))  # type: ignore[arg-type]
    scope = {"type": "http", "path": "/", "headers": [(b"x-upstream-url", UPSTREAM_URL.encode())]}
    await pruner(scope, receive, send)
    body = json.loads(b"".join(m.get("body", b"") for m in sent))
    assert [tool["name"] for tool in body["result"]["tools"]] == names


@pytest.mark.asyncio
async def test_unreadable_ranges_are_an_egress_violation_and_not_a_crash():
    with pytest.raises(EgressPolicyViolationError):
        await evaluate_url("http://93.184.216.34/", {"additional_denied_cidrs": 7})
