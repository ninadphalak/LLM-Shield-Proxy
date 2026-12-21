"""With AIR_GAPPED_MODE on, /v1/mcp calls only the MCP server the operator configured."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app)

CONFIGURED = "http://93.184.216.34/mcp"
CHOSEN = "http://tools.example.test/mcp/customer-7731"
KEY = "vk-mcp-air-gapped"
BODY = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch", "arguments": {"q": "weather"}}}


class _Resolver(BasePolicyResolver):
    def __init__(self):
        pass

    async def resolve_policy(self, virtual_key: str) -> dict:
        return {"allowed_tools": ["fetch"]}


@pytest.fixture(autouse=True)
def _setup(monkeypatch):
    app.dependency_overrides[get_mcp_policy_resolver] = _Resolver
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", "http://egress-proxy.internal:8080")
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", CONFIGURED)
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


@pytest.fixture
def lookups(monkeypatch):
    names: list = []

    async def resolve(host):
        names.append(host)
        return ["93.184.216.35"]

    monkeypatch.setattr("llm_shield_proxy.security.egress_guard._default_resolve", resolve)
    return names


@pytest.fixture
def servers(httpx_mock):
    for url in (CONFIGURED, "http://93.184.216.35/mcp/customer-7731"):
        httpx_mock.add_response(
            url=url, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}, is_reusable=True, is_optional=True
        )
    return httpx_mock


def _post(chosen=None, key=KEY, body=BODY):
    headers = {"X-Shield-Virtual-Key": key}
    if chosen is not None:
        headers["X-Shield-Upstream-URL"] = chosen
    return client.post("/v1/mcp", headers=headers, json=body)


@pytest.mark.parametrize("chosen", [CHOSEN, "http://93.184.216.35/mcp", CONFIGURED, "not a url"])
@pytest.mark.parametrize("body", [BODY, [BODY, BODY]], ids=["single", "batch"])
def test_a_client_chosen_server_is_refused_before_any_lookup_or_call(servers, lookups, chosen, body):
    r = _post(chosen, body=body)
    assert r.status_code == 403
    assert r.json() == {
        "jsonrpc": "2.0",
        "id": None,
        "error": {
            "code": -32003,
            "message": "X-Shield-Upstream-URL is not available: with AIR_GAPPED_MODE on, /v1/mcp calls only "
            "the MCP server in UPSTREAM_MCP_BASE_URL. Remove the header.",
        },
    }
    assert lookups == [] and servers.get_requests() == []


def test_the_refusal_comes_before_the_body_is_read(servers, lookups, monkeypatch):
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 10)
    assert _post().status_code == 413  # the same body without the header
    assert _post(CHOSEN).status_code == 403

    async def unreadable(*args):
        raise AssertionError("the body was read")

    monkeypatch.setattr("llm_shield_proxy.api.mcp_router._read_body_capped", unreadable)
    assert _post(CHOSEN).status_code == 403


def test_the_refusal_is_in_the_audit_record_without_the_path(servers, lookups, monkeypatch):
    events: list = []
    monkeypatch.setattr(AuditLogger, "log_security_event", lambda **event: events.append(event))
    assert _post(CHOSEN).status_code == 403
    (event,) = events
    assert event["event_type"] == "mcp_egress_policy_violation"
    assert event["details"] == {
        "reason": "air_gapped_mode",
        "method": "upstream_routing",
        "blocked_url": "http://tools.example.test",
    }
    assert KEY not in json.dumps(event)


@pytest.mark.parametrize("blank", [None, "", "  "])
def test_the_configured_server_is_called_directly(servers, lookups, blank):
    assert _post(blank).json() == {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
    (sent,) = servers.get_requests()
    assert str(sent.url) == CONFIGURED and json.loads(sent.content) == BODY


def test_an_anonymous_caller_still_gets_the_configured_server(servers, lookups, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    assert "result" in _post(CHOSEN, key="unknown").json()
    assert [str(r.url) for r in servers.get_requests()] == [CONFIGURED] and lookups == []


def test_with_the_mode_off_a_client_chosen_server_is_called(servers, lookups, monkeypatch):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", False)
    assert "result" in _post(CHOSEN).json()
    (sent,) = servers.get_requests()
    assert sent.headers["host"] == "tools.example.test" and lookups == ["tools.example.test"]
