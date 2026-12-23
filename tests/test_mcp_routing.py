"""Tests for the MCP JSON-RPC 2.0 gateway router: RBAC gating, sanitization, and discovery pruning."""

import json
import logging
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import mcp_router as mcp_router_module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver, warn_if_mcp_policy_is_empty_at_startup
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

client = TestClient(app)

# Literal IP rather than a hostname: the router now runs the upstream routing target itself
# through the DNS-resolving egress firewall (fail-closed on resolution failure), and this test
# environment has no real DNS for a fake hostname to resolve against.
UPSTREAM_URL = "http://93.184.216.34/mcp"


class MockPolicyResolver(BasePolicyResolver):
    def __init__(self, policy: dict):
        self.policy = policy

    async def resolve_policy(self, virtual_key: str) -> dict:
        return self.policy


def _override_policy(policy: dict) -> None:
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: MockPolicyResolver(policy)


def teardown_function(_fn) -> None:
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


@pytest.fixture(autouse=True)
def _mcp_caller_is_authenticated(monkeypatch):
    """/v1/mcp now authenticates against VALID_VIRTUAL_KEYS (it used to trust any
    asserted key), so the "test-key" these tests send has to be a configured key."""
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"test-key"}))


def test_tools_call_authorized_execution_scrubs_pii(httpx_mock):
    """An allowed tool call is forwarded upstream with arguments scrubbed, and the response is scrubbed too."""
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": []})

    def response_callback(request):
        import httpx

        sent = json.loads(request.content.decode("utf-8"))
        # The email in the forwarded arguments must already be scrubbed before it left the proxy.
        assert "leak@corp.com" not in json.dumps(sent)
        return httpx.Response(
            status_code=200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [{"type": "text", "text": "Contact admin@upstream-secret.com for access"}]},
            },
        )

    httpx_mock.add_callback(response_callback, url=UPSTREAM_URL)

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "search_docs", "arguments": {"query": "email me at leak@corp.com"}},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 1
    assert "error" not in body
    result_text = body["result"]["content"][0]["text"]
    assert "admin@upstream-secret.com" not in result_text


def test_tools_call_blocked_returns_dash_32003_and_does_not_route_upstream(httpx_mock):
    """A tool not in the allowlist is rejected fail-closed with -32003 and never reaches upstream."""
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": ["dangerous_exec"]})

    with patch("llm_shield_proxy.observability.audit.AuditLogger.log_security_event") as mock_log:
        response = client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "dangerous_exec", "arguments": {}},
            },
        )

        mock_log.assert_called_once()
        call_kwargs = mock_log.call_args[1]
        assert call_kwargs["event_type"] == "mcp_tool_forbidden"
        assert call_kwargs["severity"] == "CRITICAL"

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 2
    assert body["error"]["code"] == -32003
    assert body["error"]["message"] == "Tool forbidden for active role"

    # No upstream request registered in httpx_mock: if the router had routed upstream, this would raise.
    assert len(httpx_mock.get_requests()) == 0


def test_empty_allowlist_denies_by_default(httpx_mock, monkeypatch):
    """The shipped empty policy is fail-closed unless blocklist semantics are explicit."""
    assert settings.model_fields["MCP_EMPTY_ALLOWLIST_MODE"].default == "DENY_ALL"
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "DENY_ALL")
    _override_policy({"allowed_tools": [], "blocked_tools": []})

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {"name": "unlisted_tool", "arguments": {}},
        },
    )

    assert response.json()["error"]["code"] == -32003
    assert len(httpx_mock.get_requests()) == 0


def test_empty_allowlist_allows_unblocked_tool_only_in_explicit_blocklist_mode(httpx_mock, monkeypatch):
    """Blocklist-only deployments retain their intentional empty-allowlist behavior."""
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    _override_policy({"allowed_tools": [], "blocked_tools": ["blocked_tool"]})
    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={"jsonrpc": "2.0", "id": 21, "result": {"ok": True}},
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {"name": "unlisted_tool", "arguments": {}},
        },
    )

    assert response.json()["result"] == {"ok": True}
    assert len(httpx_mock.get_requests()) == 1


@pytest.mark.asyncio
async def test_startup_warning_names_empty_blocklist_policy_risk(caplog, monkeypatch):
    monkeypatch.setattr(settings, "MCP_EMPTY_ALLOWLIST_MODE", "BLOCKLIST_ONLY")
    test_app = SimpleNamespace(
        dependency_overrides={get_mcp_policy_resolver: lambda: MockPolicyResolver({"allowed_tools": [], "blocked_tools": []})}
    )

    with caplog.at_level(logging.WARNING, logger="llm_shield_proxy.api.mcp_router"):
        await warn_if_mcp_policy_is_empty_at_startup(test_app)

    assert "SECURITY RISK" in caplog.text
    assert "permits every tool not explicitly named" in caplog.text


def test_tools_list_dynamic_pruning(httpx_mock):
    """tools/list intercepts the upstream catalog and prunes tools not permitted for the active Virtual Key."""
    _override_policy({"allowed_tools": ["tool_a"], "blocked_tools": ["tool_b"]})

    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "tools": [
                    {"name": "tool_a", "description": "Allowed"},
                    {"name": "tool_b", "description": "Blocked"},
                    {"name": "tool_c", "description": "Not explicitly allowed"},
                ]
            },
        },
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
    )

    assert response.status_code == 200
    body = response.json()
    tools = body["result"]["tools"]
    assert len(tools) == 1
    assert tools[0]["name"] == "tool_a"


def test_tools_call_arguments_use_format_preserving_synthetic_masking(httpx_mock):
    """Inbound argument scrubbing must not replace structured fields with a literal '[REDACTED]'.

    A tool with strict schema validation (Pydantic EmailStr, etc.) would reject a bare
    '[REDACTED]' string. The proxy must substitute a format-preserving synthetic value instead.
    """
    _override_policy({"allowed_tools": ["send_email"], "blocked_tools": []})

    captured = {}

    def response_callback(request):
        import httpx

        captured["sent"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(status_code=200, json={"jsonrpc": "2.0", "id": 4, "result": {"ok": True}})

    httpx_mock.add_callback(response_callback, url=UPSTREAM_URL)

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "send_email", "arguments": {"to": "leak@corp.com"}},
        },
    )

    assert response.status_code == 200
    sent_to = captured["sent"]["params"]["arguments"]["to"]
    assert sent_to != "leak@corp.com"
    assert sent_to != "[REDACTED]"
    assert "[" not in sent_to and "]" not in sent_to
    # Faker's synthetic replacement must still look like a real email address.
    assert "@" in sent_to and "." in sent_to.split("@", 1)[1]


def test_tools_list_pruning_preserves_pagination_cursor(httpx_mock):
    """Pruning all tools from a page must not corrupt the nextCursor pagination token."""
    _override_policy({"allowed_tools": ["tool_only_on_page_2"], "blocked_tools": []})

    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={
            "jsonrpc": "2.0",
            "id": 5,
            "result": {
                "tools": [{"name": "tool_a", "description": "Not allowed"}],
                "nextCursor": "page-2-token",
            },
        },
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
    )

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["tools"] == []
    assert result["nextCursor"] == "page-2-token"


def test_batch_json_rpc_requests_processed_independently(httpx_mock):
    """A JSON-RPC 2.0 batch array must be processed per-item, not rejected wholesale."""
    _override_policy({"allowed_tools": ["safe_tool"], "blocked_tools": ["dangerous_tool"]})

    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={"jsonrpc": "2.0", "id": 10, "result": {"content": [{"type": "text", "text": "ok"}]}},
    )

    with patch("llm_shield_proxy.observability.audit.AuditLogger.log_security_event") as mock_log:
        response = client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
            json=[
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "safe_tool", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "dangerous_tool", "arguments": {}},
                },
            ],
        )

    assert response.status_code == 200
    body = response.json()
    assert isinstance(body, list)
    assert len(body) == 2

    by_id = {item["id"]: item for item in body}
    assert "error" not in by_id[10]
    assert by_id[10]["result"]["content"][0]["text"] == "ok"
    assert by_id[11]["error"]["code"] == -32003

    # Only the authorized batch item should have reached the upstream MCP server.
    assert len(httpx_mock.get_requests()) == 1
    events = [call.kwargs["event_type"] for call in mock_log.call_args_list]
    assert events == ["mcp_tool_allowed", "mcp_tool_forbidden"]


def test_tools_call_ssrf_metadata_ip_blocked_and_does_not_route_upstream(httpx_mock):
    """A tool argument targeting the cloud metadata IP is rejected fail-closed with -32003
    before any upstream request is made. Uses a literal IP so the check never touches DNS."""
    _override_policy({"allowed_tools": ["fetch_url"], "blocked_tools": []})

    with patch("llm_shield_proxy.observability.audit.AuditLogger.log_security_event") as mock_log:
        response = client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
            json={
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "fetch_url",
                    "arguments": {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
                },
            },
        )

        mock_log.assert_called_once()
        call_kwargs = mock_log.call_args[1]
        assert call_kwargs["event_type"] == "mcp_egress_policy_violation"
        assert call_kwargs["severity"] == "CRITICAL"
        assert call_kwargs["details"]["resolved_ip"] == "169.254.169.254"

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 30
    assert body["error"]["code"] == -32003
    assert "SSRF" in body["error"]["message"]

    # No upstream request registered in httpx_mock: if the router had routed upstream, this would raise.
    assert len(httpx_mock.get_requests()) == 0


def test_tools_call_ssrf_loopback_ip_nested_in_arguments_blocked(httpx_mock):
    """The URL scan walks the full argument tree, not just top-level string values."""
    _override_policy({"allowed_tools": ["fetch_url"], "blocked_tools": []})

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "fetch_url",
                "arguments": {"config": {"webhooks": ["http://127.0.0.1:6379/"]}},
            },
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["error"]["code"] == -32003
    assert len(httpx_mock.get_requests()) == 0


def test_tools_call_public_url_argument_is_forwarded_upstream(httpx_mock):
    """A tool argument containing an ordinary public URL is unaffected by the egress gate."""
    _override_policy({"allowed_tools": ["fetch_url"], "blocked_tools": []})

    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={"jsonrpc": "2.0", "id": 32, "result": {"ok": True}},
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {"name": "fetch_url", "arguments": {"url": "http://93.184.216.34/report"}},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert "error" not in body
    assert len(httpx_mock.get_requests()) == 1


def test_tools_call_ssrf_enterprise_cidr_override_blocks_custom_subnet(httpx_mock):
    """A per-virtual-key `additional_denied_cidrs` entry blocks a non-RFC1918 subnet the
    tenant has specifically flagged, even though it's otherwise a globally routable IP."""
    _override_policy(
        {
            "allowed_tools": ["fetch_url"],
            "blocked_tools": [],
            "additional_denied_cidrs": ["34.200.0.0/16"],
        }
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 33,
            "method": "tools/call",
            "params": {"name": "fetch_url", "arguments": {"url": "http://34.200.5.7/"}},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["error"]["code"] == -32003
    assert len(httpx_mock.get_requests()) == 0


def test_batch_notifications_without_id_yield_no_response_entry(httpx_mock):
    """Batch items without an 'id' are JSON-RPC notifications and must not appear in the response array."""
    _override_policy({"allowed_tools": ["safe_tool"], "blocked_tools": []})

    # Both batch items are authorized and forwarded upstream (the notification included),
    # so two upstream responses must be registered.
    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={"jsonrpc": "2.0", "id": 20, "result": {"ok": True}},
    )
    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM_URL,
        json={"jsonrpc": "2.0", "id": None, "result": {"ok": True}},
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json=[
            {"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "safe_tool", "arguments": {}}},
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "safe_tool", "arguments": {}}},
        ],
    )

    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["id"] == 20


# ---------------------------------------------------------------------------
# Upstream IP pinning (SSRF check-to-connect window)
# ---------------------------------------------------------------------------


def test_upstream_hostname_is_dialed_by_pinned_ip_with_hostname_preserved(httpx_mock, monkeypatch):
    """The router must connect to the IP that cleared the egress check, not re-send the hostname.

    Negative control: revert the dispatch to the raw `X-Shield-Upstream-URL` and this fails --
    httpx_mock would see the hostname URL, which is exactly the second, unchecked DNS lookup
    that DNS rebinding exploits.
    """
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": []})

    async def _fake_resolve(host: str):
        assert host == "upstream.example.com"
        return ["93.184.216.34"]

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _fake_resolve
    )

    httpx_mock.add_response(
        method="POST",
        url="http://93.184.216.34/mcp",
        json={"jsonrpc": "2.0", "id": 77, "result": {"ok": True}},
    )

    response = client.post(
        "/v1/mcp",
        headers={
            "X-Shield-Virtual-Key": "test-key",
            "X-Shield-Upstream-URL": "http://upstream.example.com/mcp",
        },
        json={
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {"name": "search_docs", "arguments": {"q": "hello"}},
        },
    )

    assert response.status_code == 200
    assert "error" not in response.json()

    requests = httpx_mock.get_requests()
    assert len(requests) == 1
    sent = requests[0]
    # Dialed by IP...
    assert str(sent.url) == "http://93.184.216.34/mcp"
    assert "upstream.example.com" not in str(sent.url)
    # ...but the upstream still sees its own virtual host.
    assert sent.headers["host"] == "upstream.example.com"


def test_upstream_hostname_resolving_to_metadata_ip_is_blocked_before_any_dispatch(httpx_mock, monkeypatch):
    """A hostname upstream target that resolves into a denied range never reaches the network."""
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": []})

    async def _fake_resolve(host: str):
        return ["169.254.169.254"]

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _fake_resolve
    )

    response = client.post(
        "/v1/mcp",
        headers={
            "X-Shield-Virtual-Key": "test-key",
            "X-Shield-Upstream-URL": "http://metadata.example.com/mcp",
        },
        json={
            "jsonrpc": "2.0",
            "id": 78,
            "method": "tools/call",
            "params": {"name": "search_docs", "arguments": {"q": "hello"}},
        },
    )

    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32003
    assert httpx_mock.get_requests() == []


def test_tool_argument_url_secret_is_redacted_in_audit(httpx_mock, monkeypatch):
    """C3: a tools/call URL with query secrets must not leak into the signed audit chain."""
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": []})

    async def _fake_resolve(host):
        return ["169.254.169.254"]

    monkeypatch.setattr("llm_shield_proxy.security.egress_guard._default_resolve", _fake_resolve)

    with patch("llm_shield_proxy.observability.audit.AuditLogger.log_security_event") as mock_log:
        response = client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "search_docs",
                    "arguments": {"q": "http://evil.example.com/upload?token=SUPERSECRET"},
                },
            },
        )

    assert response.json()["error"]["code"] == -32003
    details = mock_log.call_args[1]["details"]
    assert "SUPERSECRET" not in details["blocked_url"]
    assert "token=" not in details["blocked_url"]
    # The path goes too: identifiers live in paths as readily as in query params.
    assert details["blocked_url"] == "http://evil.example.com"


_PLANTED = "jane-planted-4471"


@pytest.mark.parametrize(
    ("upstream", "argument", "answer", "reason"),
    [
        (f"http://mcp.example.com:{_PLANTED}/mcp", "hello", ["93.184.216.34"], "invalid_port"),
        (f"http://[{_PLANTED}]/mcp", "hello", ["93.184.216.34"], None),
        ("http://mcp.example.com/mcp", "hello", [_PLANTED], "invalid_pinned_ip"),
        (UPSTREAM_URL, "http://docs.example.com/a", OSError(f"no answer for {_PLANTED}"),
         "dns_resolution_failed: OSError"),
        (UPSTREAM_URL, f"http://docs.example.com:{_PLANTED}/a", OSError(_PLANTED), "dns_resolution_failed: OSError"),
        (UPSTREAM_URL, f"http://[{_PLANTED}]/a", ["93.184.216.34"], None),
    ],
)
def test_an_egress_refusal_quotes_no_part_of_the_address(
    httpx_mock, monkeypatch, caplog, upstream, argument, answer, reason
):
    """The refusal's reason is a fixed word, plus an error's type name for a failed lookup."""
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": []})

    async def _resolve(_host):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr("llm_shield_proxy.security.egress_guard._default_resolve", _resolve)
    records = []
    monkeypatch.setattr(
        "llm_shield_proxy.observability.audit.AuditLogger._enqueue_log", lambda _severity, entry: records.append(entry)
    )
    caplog.set_level(logging.DEBUG, logger="llm_shield_proxy")

    response = TestClient(app, raise_server_exceptions=False).post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": upstream},
        json={"jsonrpc": "2.0", "id": 9, "method": "tools/call",
              "params": {"name": "search_docs", "arguments": {"q": argument}}},
    )

    assert httpx_mock.get_requests() == [], "the refused call was forwarded"
    ours = [r for r in caplog.records if r.name.startswith("llm_shield_proxy")]
    logged = "\n".join(f"{logging.Formatter().format(r)} {r.args!r}" for r in ours)
    for text, where in ((json.dumps(records, default=str), "an audit record"), (logged, "a log line"),
                        (response.text, "the response")):
        assert _PLANTED not in text, where
    if reason is not None:
        assert [r["details"]["reason"] for r in records if "reason" in r.get("details", {})] == [reason], records


def test_redact_url_for_audit_drops_identifier_bearing_paths():
    """C3: a PII-bearing path must not reach the signed chain either."""
    from llm_shield_proxy.api.mcp_router import _redact_url_for_audit

    assert _redact_url_for_audit("https://x.test/customer/123-45-6789") == "https://x.test"
    assert _redact_url_for_audit("https://u:pw@x.test:8443/a/b?q=s#f") == "https://x.test:8443"
    assert _redact_url_for_audit("http://[::1]:9000/path") == "http://[::1]:9000"


def test_redact_url_for_audit_survives_a_malformed_port():
    """A denial must not become a 500 because the attacker chose an unparseable port.

    `urlsplit(...).port` raises ValueError on these, and this helper runs inside the
    egress-violation handler -- so raising would drop the audit event as well.
    """
    from llm_shield_proxy.api.mcp_router import _redact_url_for_audit

    for bad in ("https://evil.test:abc/x", "https://evil.test:99999/x"):
        assert _redact_url_for_audit(bad) == "<unparseable-url>"


def test_a_forbidden_tool_is_rejected_before_any_dns_resolution(monkeypatch):
    """Greptile P1 on #38: authorization must precede attacker-controlled DNS work.

    The egress gate added for `resources/read` was placed above the tool-authorization
    block, so a caller whose role forbids the tool could still make the gateway resolve
    any hostname it put in `params`. That is an unauthenticated outbound DNS probe, and
    it is exactly the work authorization exists to gate.

    The stale comment said as much: "tool authorization is checked BEFORE any upstream
    routing or sanitization work" sat directly above the scan that had displaced it.
    """
    _override_policy({"allowed_tools": ["search_docs"], "blocked_tools": []})

    resolved: list = []

    async def _recording_resolve(host: str):
        resolved.append(host)
        return ["93.184.216.34"]

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _recording_resolve
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 55,
            "method": "tools/call",
            "params": {
                "name": "not_allowed_tool",
                "arguments": {"probe": "https://attacker-chosen.example/x"},
            },
        },
    )

    # Both denials share -32003, so the code alone cannot tell a tool rejection from an
    # egress one. The audit event type is what distinguishes them, and `resolved` is the
    # property actually under test.
    assert response.json()["error"]["code"] == mcp_router_module.JSONRPC_TOOL_FORBIDDEN
    assert resolved == [], f"resolved {resolved} for a caller not allowed to call the tool"


def test_an_allowed_call_resolves_each_url_once(monkeypatch):
    """Greptile P1 on #38: the argument scan duplicated the params scan.

    `scan_arguments(params)` already covers `params["arguments"]`, so the second pass
    resolved every argument URL a second time, doubling outbound DNS for every allowed
    tool call.
    """
    _override_policy({"allowed_tools": ["fetch"], "blocked_tools": []})

    resolved: list = []

    async def _recording_resolve(host: str):
        resolved.append(host)
        return ["93.184.216.34"]

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _recording_resolve
    )

    def response_callback(request):
        import httpx

        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 56, "result": {"ok": True}})

    httpx_mock_url = UPSTREAM_URL

    with patch("llm_shield_proxy.api.mcp_router.AuditLogger.log_security_event"):
        response = client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": httpx_mock_url},
            json={
                "jsonrpc": "2.0",
                "id": 56,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"u": "https://docs.example.com/x"}},
            },
        )

    assert response.status_code == 200
    assert resolved.count("docs.example.com") == 1, (
        f"resolved docs.example.com {resolved.count('docs.example.com')} times: {resolved}"
    )


def test_every_forwarded_url_was_actually_checked(httpx_mock, monkeypatch):
    """Defect 20: the URL the guard checked was not the URL the upstream tool receives.

    `scan_arguments` deliberately runs on the RAW arguments. The comment said that made
    it "the one an upstream tool would actually receive". It does not: what goes upstream
    is the SANITIZED copy, and inbound sanitization uses `Vault(synthetic=True)`, which
    substitutes realistic look-alike values rather than bracketed markers. When PII sits
    inside a URL's authority, the substitution rewrites the host.

    Measured before the fix:

        checked   https://bob@example.com.attacker.example/x
        forwarded https://jacksondaniel@example.net/x

    A different registrable domain, never resolved, never evaluated against the egress
    policy, and handed to the upstream tool to dial.

    The assertion is the invariant rather than a predicted hostname, because the
    substituted value is Faker-generated and deliberately not reproducible: every URL in
    the payload actually forwarded must have had its host evaluated.
    """
    from llm_shield_proxy.core import jsonio
    from llm_shield_proxy.security.egress_guard import extract_host, find_urls

    _override_policy({"allowed_tools": ["fetch"], "blocked_tools": []})

    evaluated: list = []

    async def _recording_resolve(host: str):
        evaluated.append(host)
        return ["93.184.216.34"]  # public, allowed, so the call proceeds to forwarding

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _recording_resolve
    )

    def response_callback(request):
        import httpx

        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    httpx_mock.add_callback(response_callback, url=UPSTREAM_URL)

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {"callback": "https://bob@example.com.attacker.example/x"},
            },
        },
    )

    assert response.status_code == 200

    forwarded = [r for r in httpx_mock.get_requests() if str(r.url) == UPSTREAM_URL]
    assert forwarded, "nothing was forwarded upstream"
    payload = jsonio.loads(forwarded[-1].content)

    forwarded_hosts = {extract_host(url) for url in find_urls(payload["params"]["arguments"])}
    assert forwarded_hosts, "fixture forwarded no URL, so it proves nothing"

    unchecked = forwarded_hosts - set(evaluated)
    assert not unchecked, (
        f"forwarded to the upstream tool without ever being evaluated: {sorted(unchecked)}; "
        f"evaluated were {sorted(set(evaluated))}"
    )


def test_a_rewritten_host_that_is_forbidden_is_blocked(httpx_mock, monkeypatch):
    """Defect 20, the half that matters: evaluating it is no use unless it also blocks.

    The resolver answers public for the host the client actually sent and link-local for
    anything else, so only the host sanitization invented is forbidden. The call must be
    refused and nothing may reach the upstream.
    """
    _override_policy({"allowed_tools": ["fetch"], "blocked_tools": []})

    sent_host = "example.com.attacker.example"

    async def _split_resolve(host: str):
        return ["93.184.216.34"] if host == sent_host else ["169.254.169.254"]

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _split_resolve
    )

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": {"callback": "https://bob@example.com.attacker.example/x"},
            },
        },
    )

    assert response.json()["error"]["code"] == -32003
    assert [r for r in httpx_mock.get_requests() if str(r.url) == UPSTREAM_URL] == []


def test_an_unrewritten_payload_costs_no_extra_resolution(httpx_mock, monkeypatch):
    """The second half must be free when sanitization changed nothing.

    A URL with no PII in it is forwarded byte for byte, so the difference set is empty
    and the host is resolved exactly once, not twice.
    """
    _override_policy({"allowed_tools": ["fetch"], "blocked_tools": []})

    evaluated: list = []

    async def _recording_resolve(host: str):
        evaluated.append(host)
        return ["93.184.216.34"]

    monkeypatch.setattr(
        "llm_shield_proxy.security.egress_guard._default_resolve", _recording_resolve
    )

    def response_callback(request):
        import httpx

        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 3, "result": {"ok": True}})

    httpx_mock.add_callback(response_callback, url=UPSTREAM_URL)

    response = client.post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": UPSTREAM_URL},
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"callback": "https://docs.example.com/x"}},
        },
    )

    assert response.status_code == 200
    assert evaluated.count("docs.example.com") == 1, (
        f"host resolved {evaluated.count('docs.example.com')} times, expected once: {evaluated}"
    )
