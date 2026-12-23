"""The MCP server in UPSTREAM_MCP_BASE_URL may be on a private or loopback address. One a caller names may not."""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app)

KEY = "vk-mcp-operator-upstream"
REPLY = {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
OPERATOR_MAY = [
    "10.0.0.0", "10.1.2.3", "10.255.255.255",
    "172.16.0.9", "172.31.255.255",
    "192.168.1.20",
    "100.64.0.1", "100.127.255.255",
    "127.0.0.1", "127.8.8.8", "::1",
    "fc00::1", "fd00::12",
    "::ffff:10.1.2.3",
]  # fmt: skip
OPERATOR_MAY_NOT = [
    "169.254.10.1", "169.254.169.254", "169.254.170.2", "fe80::1",  # link-local, with the metadata services there
    "100.100.100.200", "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254",  # metadata services in ranges that are open
    "fd00:c1::a9fe:a9fe", "fd00:42::42", "fd00:a9fe:a9fe::1",  # as above
    "0.0.0.0", "0.1.2.3", "::",  # unspecified
    "224.0.0.1", "239.1.1.1", "ff02::1",  # multicast
    "192.0.0.192", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "255.255.255.255",
    "fec0::1", "2001:2::1", "100:0:0:1::1", "3fff::1", "5f00::1",
    "100::1", "2001:db8::1", "64:ff9b::a01:203",
    "::ffff:169.254.169.254",
    "2002:a01:203::1", "::a01:203", "::ffff:0:a01:203", "64:ff9b:1::a01:203",  # carry 10.1.2.3
    "2002:a9fe:a9fe::1", "::a9fe:a9fe",  # carry 169.254.169.254
]  # fmt: skip


def _in_url(address):
    return f"[{address}]" if ":" in address else address


def _body(arguments=None):
    params = {"name": "fetch", "arguments": arguments or {"q": "weather"}}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


@pytest.fixture(params=[False, True], ids=["mode-off", "air-gapped"])
def air_gapped(request, monkeypatch):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", request.param)
    monkeypatch.setattr(settings, "EGRESS_GATEWAY_URL", "http://egress-proxy.internal:8080")
    return request.param


@pytest.fixture
def policy():
    return {"allowed_tools": ["fetch"]}


@pytest.fixture
def events(monkeypatch):
    seen: list = []
    monkeypatch.setattr(AuditLogger, "log_security_event", lambda **event: seen.append(event))
    return seen


@pytest.fixture
def dns(monkeypatch):
    """Answers for names, one list per lookup; the last list stays."""
    answers: dict = {}
    lookups: list = []

    async def resolve(host):
        lookups.append(host)
        given = answers[host]
        found = given.pop(0) if len(given) > 1 else given[0]
        if isinstance(found, Exception):
            raise found
        return found

    monkeypatch.setattr("llm_shield_proxy.security.egress_guard._default_resolve", resolve)
    answers["lookups"] = lookups
    return answers


@pytest.fixture(autouse=True)
def sent(monkeypatch, policy, events, dns):
    """The requests that left the proxy."""

    class _Resolver(BasePolicyResolver):
        def __init__(self):
            pass

        async def resolve_policy(self, virtual_key: str) -> dict:
            return policy

    seen: list = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=REPLY)

    app.dependency_overrides[get_mcp_policy_resolver] = _Resolver
    monkeypatch.setattr(
        app.state, "http_client", httpx.AsyncClient(transport=httpx.MockTransport(answer)), raising=False
    )
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL", raising=False)
    yield seen
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _post(chosen=None, key=KEY, arguments=None):
    headers = {"X-Shield-Virtual-Key": key}
    if chosen is not None:
        headers["X-Shield-Upstream-URL"] = chosen
    return client.post("/v1/mcp", headers=headers, json=_body(arguments))


@pytest.mark.parametrize("address", OPERATOR_MAY)
def test_the_operators_server_may_be_on_a_private_or_loopback_address(sent, events, monkeypatch, air_gapped, address):
    url = f"http://{_in_url(address)}:8080/mcp"
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", url)
    assert _post().json() == REPLY
    (request,) = sent
    assert str(request.url) == str(httpx.URL(url)) and json.loads(request.content) == _body()
    assert [event["event_type"] for event in events] == ["mcp_tool_allowed"]


@pytest.mark.parametrize("named", [False, True], ids=["address", "name"])
@pytest.mark.parametrize("address", OPERATOR_MAY_NOT)
def test_the_operators_server_may_not_be_on_the_other_special_addresses(
    sent, dns, events, monkeypatch, air_gapped, address, named
):
    dns["mcp.corp.internal"] = [["10.1.2.3", address]]  # one bad answer is enough
    host = "mcp.corp.internal" if named else _in_url(address)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", f"http://{host}:8080/mcp")
    r = _post()
    assert r.status_code == 200 and r.json()["error"]["code"] == -32003 and sent == []
    (event,) = events
    assert event["details"]["reason"] == "ip_in_denied_cidr" and event["details"]["matched_rule"]


@pytest.mark.parametrize("host", ["metadata.google.internal", "METADATA.google.internal.", "metadata.goog"])
def test_a_metadata_name_is_refused_for_the_operator_without_a_lookup(sent, dns, monkeypatch, air_gapped, host):
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", f"http://{host}/mcp")
    assert _post().json()["error"]["code"] == -32003 and sent == [] and dns["lookups"] == []


@pytest.mark.parametrize("later", ["169.254.169.254", "fd00:c1::a9fe:a9fe"])
@pytest.mark.parametrize("address", [a for a in OPERATOR_MAY if a != "::ffff:10.1.2.3"])
def test_the_operators_name_is_looked_up_once_and_the_answer_is_dialled(
    sent, dns, monkeypatch, air_gapped, address, later
):
    dns["mcp.corp.internal"] = [[address], [later]]
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "https://user:pw@mcp.corp.internal:8443/mcp?tenant=a")
    assert _post().json() == REPLY
    (request,) = sent
    assert request.url.host == address and request.url.port == 8443
    assert request.url.raw_path == b"/mcp?tenant=a"
    assert request.headers["host"] == "mcp.corp.internal:8443"
    assert request.extensions["sni_hostname"] == "mcp.corp.internal"
    assert request.headers["authorization"].startswith("Basic ")
    assert dns["lookups"] == ["mcp.corp.internal"]


@pytest.mark.parametrize("answer", [OSError("no such name mcp.corp.internal"), TimeoutError(), []])
def test_an_operators_name_that_does_not_resolve_is_a_503_and_nothing_is_called(
    sent, dns, events, monkeypatch, air_gapped, answer
):
    dns["mcp.corp.internal"] = [answer]
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://mcp.corp.internal/mcp")
    r = _post()
    assert r.status_code == 503
    assert r.json()["error"] == {
        "code": -32000,
        "message": "The proxy could not resolve the host name in UPSTREAM_MCP_BASE_URL.",
    }
    assert sent == []
    (event,) = events
    assert event["details"]["reason"].startswith("dns_resolution_")


@pytest.mark.parametrize("url", ["ftp://10.1.2.3/mcp", "10.1.2.3:8080/mcp", "http:/10.1.2.3/mcp", "http://a\\@10.1.2.3/"])
def test_a_malformed_operator_url_is_still_refused(sent, monkeypatch, url):
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", url)
    r = _post()
    assert r.status_code == 200 and r.json()["error"]["code"] == -32003 and sent == []


@pytest.mark.parametrize(
    "rule",
    [
        {"additional_denied_cidrs": ["10.0.0.0/8"]},
        {"egress_mode": "ALLOWLIST_ONLY", "allowed_domains": ["api.example.com"]},
        {"additional_denied_cidrs": 7},
    ],
)
def test_the_rules_of_the_role_still_hold_for_the_operators_server(sent, policy, monkeypatch, rule):
    policy.update(rule)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://10.1.2.3/mcp")
    assert _post().json()["error"]["code"] == -32003 and sent == []


@pytest.mark.parametrize("address", OPERATOR_MAY + OPERATOR_MAY_NOT)
def test_a_server_the_caller_names_is_refused_there(sent, events, monkeypatch, air_gapped, address):
    url = f"http://{_in_url(address)}:8080/mcp"
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", url)  # naming the operator's own server changes nothing
    r = _post(url)
    assert r.status_code == (403 if air_gapped else 200)
    assert r.json()["error"]["code"] == -32003 and sent == []
    (event,) = events
    assert event["details"]["reason"] == ("air_gapped_mode" if air_gapped else "ip_in_denied_cidr")


@pytest.mark.parametrize("address", ["10.1.2.3", "fd00::12", "169.254.169.254", "127.0.0.1"])
def test_a_name_from_the_caller_with_such_an_answer_is_refused(sent, dns, monkeypatch, address):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", False)
    dns["tools.example.test"] = [["93.184.216.34", address]]
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://10.1.2.3/mcp")
    assert _post("http://tools.example.test/mcp").json()["error"]["code"] == -32003 and sent == []


def test_a_callers_name_that_does_not_resolve_is_answered_as_before(sent, dns, monkeypatch):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", False)
    dns["tools.example.test"] = [OSError()]
    r = _post("http://tools.example.test/mcp")
    assert r.status_code == 200 and r.json()["error"]["code"] == -32003 and sent == []


def test_a_url_in_a_call_may_not_name_the_operators_server(sent, monkeypatch, air_gapped):
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://10.1.2.3:8080/mcp")
    assert _post(arguments={"url": "http://10.1.2.3:8080/mcp"}).json()["error"]["code"] == -32003 and sent == []


def test_an_anonymous_caller_gets_the_operators_server_whatever_it_names(sent, monkeypatch, air_gapped):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", "http://10.1.2.3:8080/mcp")
    assert _post("http://10.9.9.9/mcp", key="unknown").json() == REPLY
    assert [str(r.url) for r in sent] == ["http://10.1.2.3:8080/mcp"]
