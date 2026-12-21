"""What each kind of OPA answer means for the MCP tool policy, over HTTP with a stub OPA.

An answer that holds a policy object is the policy. An answer that holds none is not an empty
policy: the caller is denied and an audit event names the cause. An outage was already denied.
"""

from __future__ import annotations

import httpx
import orjson
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger

OPA_URL = "http://opa.test:8181/v1/data/shield/policy"
UPSTREAM_URL = "http://93.184.216.34/mcp"  # a literal IP: the egress check resolves names
KEY = "vk-opa-dummy-key-0001"
FORBIDDEN = -32003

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
    assert orjson.loads(asked.content) == {"input": {"virtual_key": KEY}}
    assert _fetch_failures(events) == []
