"""The tool rules of a role in the policies file apply on /v1/mcp with nothing else configured.

The first part starts the `llm-shield-proxy` command with a policies file, with and without a Redis
that holds sessions only. The second part runs the app in this process: which policy source wins,
every role key the route reads, and what the start-up lines say.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import types
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver, warn_if_mcp_policy_is_empty_at_startup
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.tool_rbac import _OTHER_POLICY_KEYS, _TOOL_KEYS, BasePolicyResolver, RedisPolicyResolver
from tests.fake_redis import FakeRedisServer
from tests.fault_harness import FakeRedis, StubProvider, free_port, wait_until

REPO = Path(__file__).resolve().parent.parent
FORBIDDEN = -32003
LISTED, BLOCKING, OTHER = "vk-file-listed-01", "vk-file-blocking-02", "vk-file-default-03"
CATALOG = ["search_docs", "fetch_url", "shell_exec"]

ROLES = """
roles:
  listed:
    allowed_tools: [search_docs, fetch_url{added}]
    additional_denied_cidrs: ["93.184.216.0/24"]
  blocking:
    MCP_EMPTY_ALLOWLIST_MODE: BLOCKLIST_ONLY
    blocked_tools: [shell_exec{blocked}]
  chat_only:
    RATE_LIMIT_RPM: 600
virtual_keys:
  vk-file-listed-01: listed
  vk-file-blocking-02: blocking
default_role: chat_only
"""


# --- the command, with a policies file only ----------------------------------------------


@pytest.fixture(scope="module")
def tool_server():
    server = StubProvider()

    async def answer(connection):
        call = connection.json
        result = {"tools": [{"name": n} for n in CATALOG]} if call["method"] == "tools/list" else {"ok": True}
        await connection.json_reply({"jsonrpc": "2.0", "id": call["id"], "result": result})

    server.reset(answer)
    yield server
    server.close()


class _Proxy:
    def __init__(self, folder: Path, tool_server: StubProvider, redis_url: str = ""):
        self.folder, self.tool_server, self.port = folder, tool_server, free_port()
        self.write()
        dropped = ("SHIELD_", "LLM_SHIELD", "OPA_", "VAULT_", "ENABLE_VAULT", "REDIS_", "POLICIES_", "MCP_")
        env = {k: v for k, v in os.environ.items() if not k.startswith(dropped)}
        env.update(
            PYTHONPATH=str(REPO),
            ENABLE_EXT_PROC="false",
            TELEMETRY_ENABLED="false",
            TELEMETRY_ENDPOINT_URL="",
            VALID_VIRTUAL_KEYS=",".join((LISTED, BLOCKING, OTHER)),
            UPSTREAM_MCP_BASE_URL=tool_server.url + "/mcp",
            POLICIES_RELOAD_INTERVAL_SECONDS="1",
            NO_PROXY="*",
        )
        if redis_url:
            env["REDIS_URL"] = redis_url
        self.log = open(folder / "log", "wb")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=folder, env=env, stdout=self.log, stderr=self.log,
        )  # fmt: skip
        assert wait_until(self._alive, 60, 0.2), self.log_text()

    def _alive(self) -> bool:
        try:
            return httpx.get(f"http://127.0.0.1:{self.port}/livez").status_code == 200
        except httpx.HTTPError:
            return False

    def write(self, added: str = "", blocked: str = "") -> None:
        new = self.folder / "policies.new"
        new.write_text(ROLES.format(added=added, blocked=blocked))
        os.replace(new, self.folder / "policies.yaml")

    def log_text(self) -> str:
        return (self.folder / "log").read_text(errors="replace")

    def send(self, key: str, method: str, **params) -> dict:
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        url = f"http://127.0.0.1:{self.port}/v1/mcp"
        return httpx.post(url, headers={"X-Shield-Virtual-Key": key}, json=body, timeout=30).json()

    def call(self, key: str, tool: str, **arguments) -> bool:
        """Whether the call reached the tool server."""
        before = len(self.tool_server.requests)
        reply = self.send(key, "tools/call", name=tool, arguments=arguments)
        forwarded = len(self.tool_server.requests) > before
        assert forwarded is ("result" in reply), reply
        assert forwarded or reply["error"]["code"] == FORBIDDEN, reply
        return forwarded

    def tools(self, key: str) -> list:
        return [tool["name"] for tool in self.send(key, "tools/list")["result"]["tools"]]

    def stop(self) -> None:
        self.process.kill()
        self.process.wait(20)
        self.log.close()


@pytest.fixture(params=["no-redis", "redis-for-sessions"])
def proxy(request, tmp_path, tool_server):
    redis = FakeRedis() if request.param == "redis-for-sessions" else None
    started = _Proxy(tmp_path, tool_server, redis.url if redis else "")
    yield started
    started.stop()
    if redis:
        assert any(command[0].upper() == "GET" for command in redis.commands)  # it was in use
        redis.close()


def test_the_command_applies_the_tool_rules_of_the_file(proxy):
    assert proxy.call(LISTED, "search_docs", q="weather")
    assert not proxy.call(LISTED, "shell_exec", cmd="ls")
    assert proxy.tools(LISTED) == ["search_docs", "fetch_url"]

    assert proxy.call(BLOCKING, "search_docs", q="weather")
    assert not proxy.call(BLOCKING, "shell_exec", cmd="ls")
    assert proxy.tools(BLOCKING) == ["search_docs", "fetch_url"]

    # The default role has no tool rules, so the default mode refuses every tool.
    assert not proxy.call(OTHER, "search_docs", q="weather")

    # The role's own range, and the private ranges that hold for every role.
    assert proxy.call(LISTED, "fetch_url", url="http://8.8.8.8/a")
    assert not proxy.call(LISTED, "fetch_url", url="http://93.184.216.34/a")
    assert not proxy.call(LISTED, "fetch_url", url="http://10.1.2.3/a")
    assert proxy.call(BLOCKING, "fetch_url", url="http://93.184.216.34/a")
    assert not proxy.call(BLOCKING, "fetch_url", url="http://169.254.169.254/latest")

    # A saved file changes both rules without a restart.
    proxy.write(added=", shell_exec", blocked=", search_docs")
    assert wait_until(lambda: not proxy.call(BLOCKING, "search_docs", q="weather"), 20, 0.3)
    assert proxy.tools(BLOCKING) == ["fetch_url"]
    assert proxy.call(LISTED, "shell_exec", cmd="ls")

    log = proxy.log_text()
    assert "1 of 3 roles in use in the policies file has no allowed_tools entries" in log  # chat_only
    assert "the startup resolver" not in log and "have no policy in Redis" not in log
    assert not [key for key in (LISTED, BLOCKING, OTHER) if key in log]


# --- in this process ----------------------------------------------------------------------

client = TestClient(app)
KEY, UNMAPPED = "vk-file-inside-0001", "vk-file-inside-0002"
TOOL = "fetch_url"


@pytest.fixture
def events(monkeypatch):
    seen: list = []
    monkeypatch.setattr(AuditLogger, "log_security_event", staticmethod(lambda **event: seen.append(event)))
    return seen


@pytest.fixture(autouse=True)
def sent(monkeypatch, events):
    seen: list = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    # Once per test: pytest 9.2 deletes an attribute of app.state on undo, and a second deletion fails.
    monkeypatch.setattr(app.state, "http_client", http_client, raising=False)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY, UNMAPPED}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    monkeypatch.setattr(settings, "OPA_URL", None)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://8.8.4.4/mcp")
    monkeypatch.delattr(app.state, "mcp_rbac_state", raising=False)
    yield seen
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)
    if hasattr(app.state, "mcp_rbac_state"):
        del app.state.mcp_rbac_state


@pytest.fixture
def load(monkeypatch):
    def put_in_force(policies):
        monkeypatch.setattr(settings, "_flattened_policies", types.MappingProxyType(policies))
        monkeypatch.setattr(settings, "_policies_loaded", True)

    return put_in_force


@pytest.fixture
def redis_policies(monkeypatch):
    server = FakeRedisServer()
    monkeypatch.setattr(vault_module.vault_store, "async_client", server.async_client(), raising=False)

    def put(policy, key=KEY):
        server.strings[f"shield:rbac:{key}"] = json.dumps(policy)

    return put


def _send(key=KEY, method="tools/call", params=None):
    params = {"name": TOOL, "arguments": {}} if params is None else params
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return client.post("/v1/mcp", headers={"X-Shield-Virtual-Key": key}, json=body).json()


def _forwarded(**kwargs) -> bool:
    reply = _send(**kwargs)
    assert "result" in reply or reply["error"]["code"] == FORBIDDEN, reply
    return "result" in reply


BLOCKS = {"blocked_tools": [TOOL]}


@pytest.mark.parametrize("entry", [KEY, get_virtual_key_id(KEY), "default_role"], ids=["key", "fingerprint", "default"])
def test_the_rules_of_the_role_the_key_maps_to_apply(load, sent, entry):
    load({entry: BLOCKS})
    assert not _forwarded() and sent == []
    load({entry: {"blocked_tools": ["other"]}})
    assert _forwarded() and len(sent) == 1


def test_a_caller_without_a_key_gets_the_rules_of_the_default_role(load, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    load({"default_role": BLOCKS, KEY: {}})
    assert not _forwarded(key="not-a-configured-key")
    assert _forwarded(key=KEY)


def _url_call(url):
    return {"params": {"name": TOOL, "arguments": {"url": url}}}


READ = {"method": "resources/read", "params": {"uri": "file:///docs/a"}}
# Each key the route reads: a role with it, a request it decides, and the answer without the key.
DECIDES = {
    "allowed_tools": ({"allowed_tools": ["other"]}, {}, True),
    "blocked_tools": (BLOCKS, {}, True),
    "allowed_resources": ({"allowed_resources": ["file:///docs/*"]}, READ, False),
    "egress_mode": ({"egress_mode": "ALLOWLIST_ONLY"}, _url_call("http://1.1.1.1/"), True),
    "additional_denied_cidrs": ({"additional_denied_cidrs": ["1.1.1.0/24"]}, _url_call("http://1.1.1.1/"), True),
}


@pytest.mark.parametrize("name", DECIDES)
def test_each_role_key_the_route_reads_applies_from_the_file(load, name):
    role, request, without = DECIDES[name]
    load({KEY: {}})
    assert _forwarded(**request) is without
    load({KEY: role})
    assert _forwarded(**request) is not without


def test_allowed_domains_and_role_name_apply_from_the_file(load, events, monkeypatch):
    async def resolve(host):
        return ["1.1.1.1"]

    monkeypatch.setattr("llm_shield_proxy.security.egress_guard._default_resolve", resolve)
    # The operator's tool server follows the role's list too, so 8.8.4.4 is on it.
    role = {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["8.8.4.4", "*.example.org"], "role_name": "engineering"}
    load({KEY: role})
    assert _forwarded(**_url_call("http://docs.example.org/"))
    (allowed,) = events
    assert allowed["event_type"] == "mcp_tool_allowed"
    assert allowed["severity"] == "INFO"
    assert allowed["virtual_key_id"] == get_virtual_key_id(KEY)
    request_id = allowed["details"].pop("request_id")
    assert request_id and request_id != "n/a"
    assert allowed["details"] == {"tool_name": TOOL, "method": "tools/call", "applied_role_name": "engineering"}
    assert not _forwarded(**_url_call("http://docs.example.net/"))
    (_, refused) = events
    assert refused["event_type"] == "mcp_egress_policy_violation"
    assert refused["details"]["applied_role_name"] == "engineering"


def test_the_two_tests_above_cover_every_role_key_the_route_reads():
    assert {*DECIDES, "allowed_domains", "role_name"} == {*_TOOL_KEYS, *_OTHER_POLICY_KEYS}


@pytest.mark.parametrize("allowed", [None, 7, {}, "a, b"], ids=str)
def test_a_tool_list_that_cannot_be_read_denies_every_tool(load, sent, allowed):
    load({KEY: {"allowed_tools": allowed}})
    assert not _forwarded() and sent == []


def test_a_policy_in_redis_wins_and_a_key_without_one_gets_its_role(load, redis_policies, sent):
    load({KEY: BLOCKS, UNMAPPED: BLOCKS})
    redis_policies({"blocked_tools": []})
    assert _forwarded(key=KEY)
    assert not _forwarded(key=UNMAPPED)
    redis_policies({})  # an empty object is a policy too
    assert _forwarded(key=KEY)
    redis_policies({"allow_tools": [TOOL]})  # one the proxy cannot use is a denial, not a missing one
    load({KEY: {}, UNMAPPED: {}})
    assert not _forwarded(key=KEY)
    assert len(sent) == 2


@pytest.mark.parametrize("source", ["wired", "opa", "vault"])
def test_a_policy_source_set_for_all_keys_wins_over_the_file(load, monkeypatch, httpx_mock, source):
    load({KEY: BLOCKS})
    if source == "wired":

        class _Own(BasePolicyResolver):
            async def resolve_policy(self, virtual_key: str) -> dict:
                return {"allowed_tools": [TOOL]}

        app.dependency_overrides[get_mcp_policy_resolver] = _Own
        assert _forwarded()
        return
    if source == "opa":
        monkeypatch.setattr(settings, "OPA_URL", "http://opa.test/v1/data/tools")
    else:
        monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
        monkeypatch.setattr(settings, "VAULT_ADDR", "http://vault.test:8200")
        monkeypatch.setattr(settings, "VAULT_TOKEN", "dummy-token")

    policy = {"allowed_tools": [TOOL]}
    vault_answer = {"data": {"data": {"policy": policy}}}

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "8.8.4.4":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})
        return httpx.Response(200, json={"result": policy} if source == "opa" else vault_answer)

    app.state.http_client = httpx.AsyncClient(transport=httpx.MockTransport(answer))  # undone by `sent`
    assert _forwarded()


# --- what the start-up lines say ----------------------------------------------------------


def _start_lines(caplog) -> str:
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="llm_shield_proxy.api.mcp_router"):
        asyncio.run(warn_if_mcp_policy_is_empty_at_startup(app))
    assert request_policy_ctx.get() == {}
    return caplog.text


def test_the_start_is_silent_when_every_role_lists_its_tools(load, caplog):
    load({KEY: {"allowed_tools": [TOOL]}, "default_role": {"allowed_tools": ["search_docs"]}})
    assert _start_lines(caplog) == ""


def test_the_start_counts_the_roles_of_each_kind(load, caplog):
    shared = {"blocked_tools": [TOOL]}
    denying = {"MCP_EMPTY_ALLOWLIST_MODE": "DENY_ALL"}
    load({KEY: shared, UNMAPPED: shared, "a": denying, "b": {"allowed_tools": 7}, "c": {"allowed_tools": [TOOL]}})
    lines = _start_lines(caplog)
    assert lines.count("1 of 4 roles in use in the policies file") == 3
    assert "permits every tool not explicitly named" in lines
    assert "MCP_EMPTY_ALLOWLIST_MODE=DENY_ALL is fail-closed" in lines
    assert "cannot be read" in lines
    assert "startup resolver" not in lines and KEY not in lines


def test_the_start_names_keys_without_a_role_when_they_are_served(load, monkeypatch, caplog):
    load({KEY: {"allowed_tools": [TOOL]}})
    assert _start_lines(caplog) == ""  # such a key gets HTTP 403
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    assert "the policy of a key without a role has no allowed_tools entries" in _start_lines(caplog)


def test_the_start_reads_the_file_when_redis_holds_sessions_only(load, redis_policies, caplog):
    load({KEY: {"allowed_tools": [TOOL]}})
    assert _start_lines(caplog) == ""


@pytest.mark.parametrize("stored, count", [((), 0), ((KEY,), 2), ((KEY, UNMAPPED), 1), ("all", 0)], ids=str)
def test_the_start_counts_the_keys_that_get_tools_from_the_file_beside_policies_in_redis(
    load, redis_policies, monkeypatch, caplog, stored, count
):
    by_fingerprint, no_tools, unreadable = "vk-file-inside-0003", "vk-file-inside-0004", "vk-file-inside-0005"
    keys = frozenset({KEY, UNMAPPED, by_fingerprint, no_tools, unreadable})
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", keys)
    lists_tools = {"allowed_tools": [TOOL]}
    load({"default_role": lists_tools, get_virtual_key_id(by_fingerprint): lists_tools, KEY: lists_tools,
          no_tools: BLOCKS, unreadable: {"allowed_tools": 7}})  # fmt: skip
    for key in keys if stored == "all" else stored:
        redis_policies({}, key)
    lines = _start_lines(caplog)
    assert ("have no policy in Redis" in lines) is bool(count)
    assert not count or f"{count} of 5 configured keys have no policy in Redis" in lines
    assert not [key for key in keys if key in lines or get_virtual_key_id(key) in lines]


def test_a_failed_count_of_the_policies_in_redis_does_not_stop_the_start(load, redis_policies, monkeypatch, caplog):
    async def fails(self, keys):
        raise TimeoutError("vk-secret-in-the-error")

    monkeypatch.setattr(RedisPolicyResolver, "keys_with_a_policy", fails)
    load({KEY: {"allowed_tools": [TOOL]}})
    assert _start_lines(caplog) == ""


@pytest.mark.parametrize("mode", ["DENY_ALL", "BLOCKLIST_ONLY"])
def test_the_documented_redis_policy_takes_every_tool_from_a_key(load, redis_policies, monkeypatch, sent, mode):
    page = REPO / "website/docs/features/ultra-low-latency-streaming-traffic-engineering/opa-vault-rbac-resolvers.md"
    documented = '{"allowed_tools": ["none"]}'
    assert f"`{documented}`" in page.read_text(encoding="utf-8")
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", mode)
    load({KEY: {"allowed_tools": [TOOL], "allowed_resources": ["*"]}})
    assert _forwarded()
    sent.clear()
    redis_policies(json.loads(documented))
    assert not _forwarded() and not _forwarded(**READ) and sent == []


def test_the_start_says_when_another_source_hides_the_tool_rules_of_the_file(load, monkeypatch, caplog):
    policy = {"result": {"allowed_tools": [TOOL]}}
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=policy))
    app.state.http_client = httpx.AsyncClient(transport=transport)  # undone by `sent`
    monkeypatch.setattr(settings, "OPA_URL", "http://opa.test/v1/data/tools")
    load({KEY: {"RATE_LIMIT_RPM": 60}})
    assert _start_lines(caplog) == ""
    load({KEY: BLOCKS})
    assert "tool rules in the policies file are not applied" in _start_lines(caplog)


def test_without_a_policies_file_the_start_line_is_as_before(monkeypatch, caplog):
    monkeypatch.setattr(settings, "_flattened_policies", {})
    monkeypatch.setattr(settings, "_policies_loaded", False)
    assert "the startup resolver policy has no allowed_tools entries" in _start_lines(caplog)


def test_the_start_does_not_warn_about_tools_where_nothing_sets_mcp_up(load, monkeypatch, caplog):
    """No MCP server and no tool rules: that every tool is refused is no news to a chat proxy."""
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "DENY_ALL")
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL")
    load({KEY: {"RATE_LIMIT_RPM": 60}})
    assert _start_lines(caplog) == ""
    monkeypatch.setattr(settings, "_flattened_policies", {})
    monkeypatch.setattr(settings, "_policies_loaded", False)
    assert _start_lines(caplog) == ""
    assert asyncio.run(warn_if_mcp_policy_is_empty_at_startup(app)) == (
        "and no tool rules; a call that names its own server is refused"
    )
    monkeypatch.setattr(vault_module.vault_store, "async_client", FakeRedisServer().async_client(), raising=False)
    monkeypatch.delattr(app.state, "mcp_rbac_state", raising=False)
    assert asyncio.run(warn_if_mcp_policy_is_empty_at_startup(app)) == (
        "and no tool rules; a call that names its own server is refused, unless Redis holds a tool policy for the key"
    )
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://mcp.test")
    assert "the startup resolver policy has no allowed_tools entries" in _start_lines(caplog)
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL")
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    assert "SECURITY RISK" in _start_lines(caplog)
