"""What each kind of OPA answer means for the MCP tool policy, over HTTP with a stub OPA.

An answer that holds a policy object is the policy. An answer that holds none is not an empty
policy: the caller is denied and an audit event names the cause. An object with keys, none of
which the proxy reads, holds no policy either. An outage was already denied.
"""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.tool_rbac import OPAPolicyResolver, RBACValidator

OPA_URL = "http://opa.test:8181/v1/data/shield/policy"
UPSTREAM_URL = "http://93.184.216.34/mcp"  # a literal IP: the egress check resolves names
KEY = "vk-opa-dummy-key-0001"
FORBIDDEN = -32003
NO_KNOWN_KEY = (
    "OPA result has a value for none of the policy keys: allowed_tools, blocked_tools, allowed_resources, "
    "egress_mode, allowed_domains, additional_denied_cidrs, role_name"
)

client = TestClient(app)


@pytest.fixture
def events(monkeypatch):
    """Route /v1/mcp to the OPA resolver with an empty cache, and record audit events."""
    recorded: list[dict] = []
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OPA_URL", OPA_URL)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    monkeypatch.setattr(AuditLogger, "log_security_event", staticmethod(lambda **event: recorded.append(event)))

    def _forget():
        if hasattr(app.state, "mcp_rbac_state"):
            del app.state.mcp_rbac_state

    _forget()
    yield recorded
    _forget()


def _call_tool(tool="search_docs"):
    return client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}},
    )


def _sent_upstream(httpx_mock):
    return [r for r in httpx_mock.get_requests() if str(r.url) == UPSTREAM_URL]


def _fetch_failures(events):
    return [e for e in events if e["event_type"] == "rbac_fetch_failure"]


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ({}, "OPA answered without a result"),
        ({"decision_id": "d-123"}, "OPA answered without a result"),
        ([], "OPA answered without a result"),
        ({"result": None}, "OPA result is not a policy object"),
        ({"result": True}, "OPA result is not a policy object"),
        ({"result": ["search_docs"]}, "OPA result is not a policy object"),
    ],
)
def test_an_answer_without_a_policy_denies_and_names_the_cause(httpx_mock, monkeypatch, events, answer, reason, failure_mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    httpx_mock.add_response(url=OPA_URL, json=answer)
    response = _call_tool()
    assert response.status_code == 200
    assert response.json()["error"]["code"] == FORBIDDEN
    assert _sent_upstream(httpx_mock) == []
    (event,) = _fetch_failures(events)
    assert event["details"]["reason"] == reason
    assert KEY not in str(events) and "d-123" not in str(events)


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("kind", ["status", "timeout", "malformed"])
def test_a_failed_fetch_still_denies(httpx_mock, monkeypatch, events, kind, failure_mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    if kind == "status":
        httpx_mock.add_response(url=OPA_URL, status_code=500, json={"result": {}})
    elif kind == "timeout":
        httpx_mock.add_exception(httpx.ReadTimeout("slow"), url=OPA_URL)
    else:
        httpx_mock.add_response(url=OPA_URL, content=b'{"result": ')
    assert _call_tool().json()["error"]["code"] == FORBIDDEN
    assert _sent_upstream(httpx_mock) == []
    (event,) = _fetch_failures(events)
    assert event["details"]["reason"] == "OPA fetch failed"


@pytest.mark.parametrize(
    ("policy", "allowlist_mode", "tool", "forwarded"),
    [
        ({"allowed_tools": ["search_docs"]}, "DENY_ALL", "search_docs", True),
        ({"allowed_tools": ["search_docs"]}, "DENY_ALL", "delete_all", False),
        ({"blocked_tools": ["delete_all"]}, "BLOCKLIST_ONLY", "search_docs", True),
        ({"blocked_tools": ["delete_all"]}, "BLOCKLIST_ONLY", "delete_all", False),
        ({}, "BLOCKLIST_ONLY", "search_docs", True),
        ({}, "DENY_ALL", "search_docs", False),
    ],
)
def test_a_policy_object_means_what_it_did(httpx_mock, monkeypatch, events, policy, allowlist_mode, tool, forwarded):
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", allowlist_mode)
    httpx_mock.add_response(url=OPA_URL, json={"result": policy})
    if forwarded:
        httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    body = _call_tool(tool).json()
    assert ("result" in body) is forwarded
    assert len(_sent_upstream(httpx_mock)) == int(forwarded)
    asked = next(r for r in httpx_mock.get_requests() if str(r.url) == OPA_URL)
    assert jsonio.loads(asked.content) == {"input": {"virtual_key": KEY}}
    assert _fetch_failures(events) == []


@pytest.mark.parametrize("allowlist_mode", ["BLOCKLIST_ONLY", "DENY_ALL"])
@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize(
    "result",
    [
        {"allow_tools": ["zz-marker"]},
        {"Allowed_Tools": ["zz-marker"]},
        {"blocked_tool": ["shell_exec"]},
        {"decision": True},
        {"allow": False, "zz-marker": "zz-marker"},
        {"policy": {"allowed_tools": ["search_docs"]}},
        {"allow_tools": ["zz-marker"], "egress_mode": None},
        {"allowed_resources": None},
        {"role_name": None, "allowed_domains": None, "additional_denied_cidrs": None},
    ],
)
def test_a_result_without_a_known_key_denies_every_tool(
    httpx_mock, monkeypatch, caplog, events, result, failure_mode, allowlist_mode
):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", allowlist_mode)
    httpx_mock.add_response(url=OPA_URL, json={"result": result})
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {}}, is_optional=True)
    response = _call_tool("shell_exec")
    assert response.status_code == 200
    assert response.json()["error"]["code"] == FORBIDDEN
    assert _sent_upstream(httpx_mock) == []
    (event,) = _fetch_failures(events)
    assert event["severity"] == "WARNING"
    assert event["details"] == {"reason": NO_KNOWN_KEY, "error_type": "_NoPolicyInAnswer"}
    assert "zz-marker" not in str(events) + caplog.text + response.text


@pytest.mark.parametrize(("method", "params"), [("tools/list", {}), ("resources/read", {"uri": "file:///docs/a"})])
def test_a_result_without_a_known_key_denies_the_other_methods(httpx_mock, events, method, params):
    httpx_mock.add_response(url=OPA_URL, json={"result": {"allow_tools": ["search_docs"]}})
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {}}, is_optional=True)
    body = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
    ).json()
    assert body["error"]["code"] == FORBIDDEN
    assert _sent_upstream(httpx_mock) == []


@pytest.mark.parametrize(
    "result",
    [
        {"allowed_tools": []},
        {"blocked_tools": []},
        {"allowed_resources": ["file:///docs/*"]},
        {"egress_mode": "DEFAULT_BLOCK"},
        {"allowed_domains": []},
        {"additional_denied_cidrs": []},
        {"role_name": "engineering"},
        {"blocked_tools": ["delete_all"], "decision": True, "allow_tools": ["other"]},
    ],
)
def test_one_known_key_is_enough_for_a_policy(httpx_mock, events, result):
    httpx_mock.add_response(url=OPA_URL, json={"result": result})
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    assert "result" in _call_tool().json()
    assert _fetch_failures(events) == []


@pytest.mark.parametrize("key", ["allowed_tools", "blocked_tools"])
@pytest.mark.parametrize("value", [None, 7, True, {}, ["search_docs", 7]])
def test_a_tool_list_of_a_wrong_type_still_denies(httpx_mock, events, key, value):
    httpx_mock.add_response(url=OPA_URL, json={"result": {key: value}})
    assert _call_tool().json()["error"]["code"] == FORBIDDEN
    assert _sent_upstream(httpx_mock) == []
    assert _fetch_failures(events) == []


@pytest.mark.asyncio
async def test_a_refresh_that_loses_the_known_keys_replaces_the_policy_with_the_denial(httpx_mock, events):
    """The background refresh and the stream validator read the answer through the same check."""
    httpx_mock.add_response(url=OPA_URL, json={"result": {"blocked_tools": ["delete_all"]}})
    httpx_mock.add_response(url=OPA_URL, json={"result": {"block_tools": ["delete_all"]}})

    async def _stream():
        yield b'{"name": "search_docs"}'

    async with httpx.AsyncClient() as http_client:
        resolver = OPAPolicyResolver(http_client, OPA_URL)
        validator = RBACValidator(resolver)
        assert [c async for c in validator.validate_stream(_stream(), KEY)] == [b'{"name": "search_docs"}']
        await resolver._safe_background_fetch(KEY)
        (chunk,) = [c async for c in validator.validate_stream(_stream(), KEY)]
    assert jsonio.loads(chunk)["error"]["code"] == "TOOL_ACCESS_FORBIDDEN"
    assert [e["details"]["reason"] for e in _fetch_failures(events)] == [NO_KNOWN_KEY]
