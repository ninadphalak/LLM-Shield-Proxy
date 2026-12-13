"""Request headers that reach the provider are scanned, and the proxy's own are not forwarded.

The provider routes copied the client's headers into the upstream request and removed only
host, length, encoding and the credentials. An application that puts an end user's email in
a custom header, or uses an email as its session id, sent it to the provider as written, and
the proxy's own `X-Shield-*` and `X-Session-ID` headers went upstream too.

Now control headers are removed, credentials and protocol headers are forwarded untouched,
and every other header value is scanned: a detected value is replaced one-way by a fixed
marker (REQUEST_HEADER_PII_POLICY=redact), or the request is refused (block), or headers are
forwarded unscanned (pass). Every path that forwards headers is exercised below at the HTTP
boundary against a stub provider, and the Envoy ext_proc headers phase directly.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import betterproto
import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.ext_proc_pb import HeaderMap, HeaderValue, HttpHeaders, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.engines import header_scan
from llm_shield_proxy.observability.audit import AuditLogger

OPENAI = "https://api.openai.com"
ANTHROPIC = "https://api.anthropic.com"
EMAIL = "bob.smith@example.com"
SESSION_EMAIL = "jane.doe@example.com"
CHAT = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello there"}]}

client = TestClient(app)


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-headers-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", False)
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "")
    monkeypatch.setattr(settings, "FORWARD_SESSION_ID_HEADER", False)
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _header_events(events: list) -> list:
    return [event for event in events if event.get("event") == "REQUEST_HEADER_PII"]


def _sent(httpx_mock, index: int = 0) -> httpx.Headers:
    return httpx_mock.get_requests()[index].headers


# The leak, on every path that forwards headers.


def test_a_custom_header_with_an_email_is_redacted_on_a_chat_request(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert response.status_code == 200
    assert _sent(httpx_mock)["x-end-user-email"] == "[REDACTED_EMAIL]"
    assert EMAIL not in str(httpx_mock.get_requests()[0].headers.raw)
    [event] = _header_events(audit)
    assert event["header"] == "x-end-user-email"
    assert event["entity_types"] == ["EMAIL"]
    assert event["action"] == "REDACTED"
    assert EMAIL not in json.dumps(audit)


def test_a_streamed_request_gets_the_same_headers(httpx_mock, vk):
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        content=b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n',
        headers={"content-type": "text/event-stream"},
    )

    response = client.post(
        "/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json={**CHAT, "stream": True}
    )

    assert response.status_code == 200
    assert _sent(httpx_mock)["x-end-user-email"] == "[REDACTED_EMAIL]"


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT", "PATCH"])
def test_every_other_method_gets_the_same_headers(httpx_mock, vk, method):
    httpx_mock.add_response(method=method, url=f"{OPENAI}/v1/files/file-abc", json={"ok": True})

    response = client.request(
        method,
        "/v1/files/file-abc",
        headers={**vk, "X-End-User-Email": EMAIL, "Content-Type": "application/json"},
        content=b'{"purpose": "batch"}' if method in ("PUT", "PATCH") else None,
    )

    assert response.status_code == 200
    assert _sent(httpx_mock)["x-end-user-email"] == "[REDACTED_EMAIL]"


def test_every_retry_attempt_gets_the_same_headers(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    url = f"{OPENAI}/v1/chat/completions"
    httpx_mock.add_response(method="POST", url=url, status_code=503, json={"error": "busy"})
    httpx_mock.add_response(method="POST", url=url, json={"choices": []})

    response = client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 2
    for index in range(2):
        assert _sent(httpx_mock, index)["x-end-user-email"] == "[REDACTED_EMAIL]"


def test_the_stateless_json_rpc_branch_gets_the_same_headers(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post(
        "/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json={**CHAT, "jsonrpc": "2.0"}
    )

    assert response.status_code == 200
    assert _sent(httpx_mock)["x-end-user-email"] == "[REDACTED_EMAIL]"


def test_the_anthropic_adapter_path_gets_the_same_headers(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "sk-ant-proxy-key")
    httpx_mock.add_response(
        method="POST",
        url=f"{ANTHROPIC}/v1/messages",
        json={"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]},
    )

    response = client.post(
        "/v1/chat/completions",
        headers={**vk, "X-End-User-Email": EMAIL, "X-Shield-Provider": "anthropic"},
        json={**CHAT, "model": "claude-sonnet-4-5"},
    )

    assert response.status_code == 200
    sent = _sent(httpx_mock)
    assert sent["x-end-user-email"] == "[REDACTED_EMAIL]"
    assert "x-shield-provider" not in sent


def test_failopen_does_not_reopen_the_gap(httpx_mock, vk, monkeypatch):
    """FAIL_OPEN changes what happens when a detector fails, not whether headers are scanned."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert response.status_code == 200
    assert _sent(httpx_mock)["x-end-user-email"] == "[REDACTED_EMAIL]"


def test_a_detector_error_drops_unscanned_headers_under_failopen(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(header_scan, "_scan_value", _raise)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post(
        "/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL, "Anthropic-Version": "2023-06-01"}, json=CHAT
    )

    assert response.status_code == 200
    sent = _sent(httpx_mock)
    assert "x-end-user-email" not in sent
    assert sent["anthropic-version"] == "2023-06-01"  # protocol headers are never scanned
    assert sent["authorization"] == "Bearer sk-proxy-global-key"
    assert ("x-end-user-email", "DROPPED") in [(event["header"], event["action"]) for event in _header_events(audit)]


def test_a_detector_error_refuses_the_request_under_failclosed(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(header_scan, "_scan_value", _raise)

    response = client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert response.status_code == 503
    assert response.json()["error"]["type"] == "dlp_failure"
    assert httpx_mock.get_requests() == []


def _raise(*_args, **_kwargs):
    raise RuntimeError(f"detector failure near {EMAIL}")


# Control headers.


def test_the_proxy_control_headers_are_not_forwarded(httpx_mock, vk):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post(
        "/v1/chat/completions",
        headers={
            **vk,
            "X-Session-ID": SESSION_EMAIL,
            "X-Shield-Masking-Mode": "structural_tag",
            "X-Shield-Bypass-Breaker": "false",
            "X-Upstream-Base-Url": "https://example.invalid",
        },
        json=CHAT,
    )

    assert response.status_code == 200
    sent = _sent(httpx_mock)
    assert not [name for name in sent if name.startswith("x-shield-")]
    assert "x-session-id" not in sent
    assert "x-upstream-base-url" not in sent


def test_the_session_header_is_forwarded_scanned_when_enabled(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "FORWARD_SESSION_ID_HEADER", True)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", is_reusable=True, json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": SESSION_EMAIL}, json=CHAT)
    client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": "conv-8841"}, json=CHAT)

    assert _sent(httpx_mock, 0)["x-session-id"] == "[REDACTED_EMAIL]"
    assert _sent(httpx_mock, 1)["x-session-id"] == "conv-8841"


def test_the_session_id_still_keys_the_session_inside_the_proxy(httpx_mock, vk):
    """The header is consumed before it is removed: the circuit breaker and vault still see it."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    with patch("llm_shield_proxy.api.main.record_breaker_step") as breaker:
        response = client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": "conv-1"}, json=CHAT)

    assert response.status_code == 200
    assert breaker.call_args.args[0] == "conv-1"


# Normal traffic is unchanged.


OPENAI_SDK_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
    "User-Agent": "OpenAI/Python 1.54.3",
    "X-Stainless-Lang": "python",
    "X-Stainless-Package-Version": "1.54.3",
    "X-Stainless-OS": "MacOS",
    "X-Stainless-Arch": "arm64",
    "X-Stainless-Runtime": "CPython",
    "X-Stainless-Runtime-Version": "3.12.1",
    "X-Stainless-Async": "false",
    "X-Stainless-Retry-Count": "0",
    "X-Stainless-Read-Timeout": "600",
    "OpenAI-Organization": "org-AbCdEf1234567890",
    "OpenAI-Project": "proj_abc123def456",
    "Idempotency-Key": "stainless-python-retry-9741b29d-01fc-4664-9466-41696f9d3358",
    "X-Request-ID": "8c4f1d0e9b7a46e2a5d3c1b0f9e8d7c6",
    "tracestate": "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE",
    "baggage": "tenant=acme,deploy=blue;weight=0.5",
}

ANTHROPIC_SDK_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
    "User-Agent": "Anthropic/Python 0.39.0",
    "anthropic-version": "2023-06-01",
    "anthropic-beta": "prompt-caching-2024-07-31,messages-2023-12-15",
    "X-Stainless-Lang": "python",
    "X-Stainless-Retry-Count": "0",
    "X-Stainless-Timeout": "600",
}

GATEWAY_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "x-goog-api-client": "gl-python/3.12.1 grpc/1.66.0 gax/2.21.0 gapic/0.8.3",
    "x-goog-user-project": "my-gcp-project-123456",
    "Helicone-Auth": "Bearer sk-helicone-abc123",
    "Helicone-Property-Environment": "staging",
    "x-portkey-api-key": "pk-portkey-secret-value",
    "x-litellm-tags": "team-a,batch",
    "cf-aig-authorization": "Bearer cf-token-value",
    "cf-aig-cache-ttl": "3600",
    "x-datadog-trace-id": "3479672725693615132",
    "X-Request-Start": "t=1733390000123",
}


@pytest.mark.parametrize("sent_headers", [OPENAI_SDK_HEADERS, ANTHROPIC_SDK_HEADERS, GATEWAY_HEADERS])
def test_normal_traffic_reaches_the_provider_byte_for_byte(httpx_mock, vk, audit, sent_headers):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers={**vk, **sent_headers}, json=CHAT)

    assert response.status_code == 200
    sent = _sent(httpx_mock)
    for name, value in sent_headers.items():
        if name.lower() == "tracestate":
            continue  # re-injected by the proxy's own span, as in 1.7.3
        assert sent[name] == value, name
    assert _header_events(audit) == []


def test_credentials_are_forwarded_unscanned(httpx_mock, vk):
    """A credential header is never rewritten, whatever it holds."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    gateway_key = f"user:{EMAIL}"

    response = client.post(
        "/v1/chat/completions",
        headers={**vk, "X-Gateway-Api-Key": gateway_key, "Helicone-Auth": gateway_key, "Cookie": f"u={EMAIL}"},
        json=CHAT,
    )

    assert response.status_code == 200
    sent = _sent(httpx_mock)
    assert sent["authorization"] == "Bearer sk-proxy-global-key"
    assert sent["x-gateway-api-key"] == gateway_key
    assert sent["helicone-auth"] == gateway_key
    assert sent["cookie"] == f"u={EMAIL}"


# Settings.


def test_block_refuses_the_request_and_names_only_the_header(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")

    response = client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["type"] == "request_header_pii"
    assert "x-end-user-email" in error["message"] and "EMAIL" in error["message"]
    assert EMAIL not in response.text
    assert httpx_mock.get_requests() == []
    assert _header_events(audit)[0]["action"] == "BLOCKED"


def test_pass_forwards_header_values_unscanned(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "pass")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post(
        "/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL, "X-Shield-Provider": "openai"}, json=CHAT
    )

    sent = _sent(httpx_mock)
    assert sent["x-end-user-email"] == EMAIL
    assert "x-shield-provider" not in sent  # control headers are removed in every mode
    assert _header_events(audit) == []


def test_exempt_headers_are_forwarded_unscanned(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "X-End-User-Email, x-my-gateway-*")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post(
        "/v1/chat/completions",
        headers={**vk, "X-End-User-Email": EMAIL, "X-My-Gateway-User": EMAIL, "X-Other": EMAIL},
        json=CHAT,
    )

    sent = _sent(httpx_mock)
    assert sent["x-end-user-email"] == EMAIL
    assert sent["x-my-gateway-user"] == EMAIL
    assert sent["x-other"] == "[REDACTED_EMAIL]"


@pytest.fixture
def policies(tmp_path, monkeypatch):
    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))

    def load(doc: dict) -> None:
        (tmp_path / "policies.yaml").write_text(yaml.safe_dump(doc))
        settings.reload_policies(force=True)

    yield load
    settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
    request_policy_ctx.set({})


def test_the_policy_is_overridable_per_key(httpx_mock, vk, policies):
    key = vk["Authorization"].removeprefix("Bearer ")
    policies({"roles": {"strict": {"REQUEST_HEADER_PII_POLICY": "block"}}, "virtual_keys": {key: "strict"}})

    response = client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert response.status_code == 400
    assert httpx_mock.get_requests() == []


# Shapes.


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("baggage", f"user={EMAIL},tenant=acme;prop=1", "user=[REDACTED_EMAIL],tenant=acme;prop=1"),
        ("baggage", "user=bob.smith%40example.com,tenant=acme", "user=[REDACTED_PERCENT_OBFUSCATED_PII],tenant=acme"),
        ("baggage", f"tenant=acme;owner={EMAIL}", "tenant=acme;owner=[REDACTED_EMAIL]"),
        ("x-forwarded-for", "203.0.113.7, 198.51.100.2", "[REDACTED_IP_ADDRESS], [REDACTED_IP_ADDRESS]"),
        ("forwarded", "for=203.0.113.7;proto=https", "for=[REDACTED_IP_ADDRESS];proto=https"),
        ("user-agent", f"my-crawler/1.0 (+contact {EMAIL})", "my-crawler/1.0 (+contact [REDACTED_EMAIL])"),
        ("x-customer-phone", "+1 415 555 0100", "[REDACTED_PHONE]"),
        ("x-card", "4111 1111 1111 1111", "[REDACTED_CREDIT_CARD]"),
    ],
)
def test_structured_and_typical_values(httpx_mock, vk, name, value, expected):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, name: value}, json=CHAT)

    assert _sent(httpx_mock)[name] == expected


def test_tracestate_from_the_client_is_scanned_after_the_proxy_reinjects_it(httpx_mock, vk):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"

    client.post(
        "/v1/chat/completions",
        headers={**vk, "traceparent": parent, "tracestate": f"vendor=ok,acct={EMAIL.replace('@', '-at-')}"},
        json=CHAT,
    )

    sent = _sent(httpx_mock)
    assert sent["traceparent"].split("-")[1] == parent.split("-")[1]  # the trace continues
    assert "vendor=ok" in sent["tracestate"]


def test_lookalike_ids_and_versions_are_not_rewritten(httpx_mock, vk):
    """Ids, timestamps and version strings look like phones, cards and IPs to Tier 1."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    values = {
        "x-conversation-id": "550e8400-e29b-41d4-a716-446655440000",
        "x-trace": "1733390000123",
        "x-app-version": "131.0.0.0",
        "x-order": "778812345678",
        "x-build": "2024-06-01T12:30:00Z",
    }

    client.post("/v1/chat/completions", headers={**vk, **values}, json=CHAT)

    sent = _sent(httpx_mock)
    for name, value in values.items():
        assert sent[name] == value, name


def test_a_header_name_carrying_data_is_dropped_and_not_named(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "x-user-415-555-0100": "1"}, json=CHAT)

    assert "x-user-415-555-0100" not in _sent(httpx_mock)
    assert _header_events(audit)[0]["header"] == header_scan.NAME_REDACTED
    # The header name's number, not "555": a timestamp's microseconds can hold "555".
    assert "555-0100" not in json.dumps(audit)


def test_a_signed_header_with_personal_data_is_refused_not_rewritten(httpx_mock, vk, monkeypatch):
    """Rewriting a header AWS SigV4 signed breaks the signature, so the request is refused."""
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset())
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    sigv4 = (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20240601/us-east-1/bedrock/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date;x-end-user, Signature=abcdef0123456789"
    )

    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": sigv4, "X-Amz-Date": "20240601T000000Z", "X-End-User": EMAIL},
        json=CHAT,
    )

    assert response.status_code == 400
    assert "signature" in response.json()["error"]["message"]
    assert EMAIL not in response.text
    assert httpx_mock.get_requests() == []


def test_header_scanning_is_charged_to_the_request_scan_budget(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 2_000)

    response = client.post("/v1/chat/completions", headers={**vk, "X-Note": "a" * 3_000}, json=CHAT)

    assert response.status_code == 413
    assert response.json()["error"]["type"] == "scan_budget_exceeded"
    assert httpx_mock.get_requests() == []


def test_nothing_is_logged_with_the_value(httpx_mock, vk, caplog):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    assert EMAIL not in caplog.text


# Paths that do not forward client headers.


def test_mcp_calls_do_not_forward_client_headers(httpx_mock, monkeypatch):
    from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
    from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

    class _Policy(BasePolicyResolver):
        async def resolve_policy(self, virtual_key: str) -> dict:
            return {"allowed_tools": ["write_note"], "blocked_tools": []}

    upstream = "http://93.184.216.34/mcp"
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"test-key"}))
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Policy()
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}}), url=upstream
    )
    try:
        client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "test-key", "X-Shield-Upstream-URL": upstream, "X-End-User-Email": EMAIL},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_note", "arguments": {}}},
        )
    finally:
        app.dependency_overrides.pop(get_mcp_policy_resolver, None)

    sent = _sent(httpx_mock)
    assert "x-end-user-email" not in sent
    assert not [name for name in sent if name.startswith("x-shield-")]


# Envoy ext_proc: Envoy forwards the headers, the listener says what to change.


class _Stream:
    def __init__(self, requests):
        self.requests = requests
        self.responses = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _ext_proc_headers(pairs: list) -> object:
    headers = HeaderMap(headers=[HeaderValue(key=key, raw_value=value.encode()) for key, value in pairs])
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    [response] = stream.responses
    return response


@pytest.fixture
def ext_proc_settings(monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "")
    monkeypatch.setattr(settings, "FORWARD_SESSION_ID_HEADER", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")


def test_ext_proc_rewrites_and_removes_headers(ext_proc_settings):
    response = _ext_proc_headers(
        [
            (":path", "/v1/chat/completions"),
            ("content-type", "application/json"),
            ("x-end-user-email", EMAIL),
            ("x-session-id", SESSION_EMAIL),
            ("x-shield-provider", "openai"),
            ("authorization", "Bearer sk-own"),
        ]
    )

    assert betterproto.which_one_of(response, "response")[0] == "request_headers"
    mutation = response.request_headers.response.header_mutation
    assert {(option.header.key, option.header.raw_value) for option in mutation.set_headers} == {
        ("x-end-user-email", b"[REDACTED_EMAIL]")
    }
    assert sorted(mutation.remove_headers) == ["x-session-id", "x-shield-provider"]


def test_ext_proc_leaves_normal_headers_alone(ext_proc_settings):
    response = _ext_proc_headers([(":path", "/v1/chat/completions"), *[(k.lower(), v) for k, v in OPENAI_SDK_HEADERS.items()]])

    mutation = response.request_headers.response.header_mutation
    assert list(mutation.set_headers) == [] and list(mutation.remove_headers) == []


def test_ext_proc_block_answers_400_and_forwards_nothing(ext_proc_settings, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")

    response = _ext_proc_headers([("x-end-user-email", EMAIL)])

    assert betterproto.which_one_of(response, "response")[0] == "immediate_response"
    assert response.immediate_response.status.code == 400
    body = json.loads(response.immediate_response.body)
    assert body["error"]["type"] == "request_header_pii"
    assert EMAIL not in response.immediate_response.body.decode()


def test_ext_proc_detector_error_drops_under_failopen_and_refuses_under_failclosed(ext_proc_settings, monkeypatch):
    monkeypatch.setattr(header_scan, "_scan_value", _raise)

    closed = _ext_proc_headers([("x-end-user-email", EMAIL)])
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    opened = _ext_proc_headers([("x-end-user-email", EMAIL)])

    assert closed.immediate_response.status.code == 503
    assert opened.request_headers.response.header_mutation.remove_headers == ["x-end-user-email"]


# Hop-by-hop headers and framing, on the wire.


def _raw_upstream(captured: list) -> int:
    """An HTTP/1.1 listener that records the exact bytes the proxy sends."""
    import socket
    import threading

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)

    def serve() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            conn.settimeout(2)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = next(
                    (int(line.split(b":", 1)[1]) for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:")),
                    0,
                )
                while len(body) < length:
                    body += conn.recv(65536)
            except OSError:
                pass
            captured.append(data)
            conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_hop_by_hop_headers_never_reach_the_provider(vk, monkeypatch, method):
    captured: list = []
    port = _raw_upstream(captured)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"http://127.0.0.1:{port}")

    async def send() -> int:
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as proxy:
            response = await proxy.request(
                method,
                "/v1/chat/completions",
                headers={
                    **vk,
                    "Connection": "keep-alive, X-Foo",
                    "X-Foo": "bar",
                    "Keep-Alive": "timeout=5",
                    "Proxy-Connection": "keep-alive",
                    "Transfer-Encoding": "chunked",
                    "TE": "trailers",
                    "Trailer": "X-Checksum",
                    "Upgrade": "h2c",
                    "Proxy-Authorization": "Basic dXNlcjpwYXNz",
                    "Proxy-Authenticate": "Basic",
                    "Expect": "100-continue",
                    "Content-Type": "application/json",
                    "X-Kept": "yes",
                },
                content=json.dumps(CHAT).encode(),
            )
            return response.status_code

    assert asyncio.run(send()) == 200
    head = captured[-1].split(b"\r\n\r\n", 1)[0].decode("latin-1").lower()
    names = [line.split(":", 1)[0] for line in head.split("\r\n")[1:]]
    for name in ("keep-alive", "proxy-connection", "te", "trailer", "upgrade", "proxy-authorization",
                 "proxy-authenticate", "expect", "x-foo", "transfer-encoding"):
        assert name not in names, name
    assert names.count("content-length") == 1
    assert "x-kept" in names
    assert [name for name in names if name == "connection"] in ([], ["connection"])  # the client's own, if any
    assert "x-foo" not in head


def test_ext_proc_leaves_hop_by_hop_headers_to_envoy(ext_proc_settings):
    response = _ext_proc_headers([("connection", "keep-alive"), ("te", "trailers"), ("x-end-user-email", EMAIL)])

    mutation = response.request_headers.response.header_mutation
    assert list(mutation.remove_headers) == []
    assert [option.header.key for option in mutation.set_headers] == ["x-end-user-email"]


# Precision: ids and trace headers are never rewritten by mistake.

EXEMPT_TRACE_AND_SDK_HEADERS = {
    "x-cloud-trace-context": "105445aa7843bc8bf206b12000100000/18446744073709551615;o=1",
    "grpc-trace-bin": "AABKcHVibGlzaGVkAAAAAAAAAAAAAAAAAQ",
    "b3": "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1",
    "x-b3-traceid": "80f198ee56343ba864fe8b2a57d3eff7",
    "x-b3-spanid": "e457b5a2e4d86bd1",
    "x-amzn-trace-id": "Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=1",
    "x-amz-cf-id": "4111111111111111-AbCdEf",
    "x-request-id": "4111111111111111",
    "x-correlation-id": "4111111111111111",
    "request-id": "4111111111111111",
    "x-ms-client-request-id": "4111111111111111",
    "x-ms-request-id": "4111111111111111",
    "cf-ray": "8f1c2d3e4a5b6c7d-AMS",
    "x-vercel-id": "fra1::iad1::4111111111111111",
    "fly-request-id": "01J4111111111111111-fra",
    "x-datadog-parent-id": "4111111111111111",
    "sentry-trace": "771a43a4192642f0b136d5159a501700-4111111111111111-1",
    "x-envoy-expected-rq-timeout-ms": "4111111111111111",
    "idempotency-key": "4111111111111111",
    "x-stainless-retry-count": "0",
    "openai-organization": "org-4111111111111111",
    "anthropic-dangerous-direct-browser-access": "true",
    "x-goog-user-project": "project-4111111111111111",
    "x-amz-user-agent": "aws-sdk-js/3.600.0",
    "x-ms-useragent": "azsdk-python-ai/1.0.0",
    "api-version": "2024-10-21",
}


def test_trace_platform_and_sdk_headers_are_forwarded_unscanned(httpx_mock, vk, audit):
    """Even a valid card-shaped value: these headers carry ids and are exempt by name."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, **EXEMPT_TRACE_AND_SDK_HEADERS}, json=CHAT)

    sent = _sent(httpx_mock)
    for name, value in EXEMPT_TRACE_AND_SDK_HEADERS.items():
        assert sent[name] == value, name
    assert _header_events(audit) == []


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("x-order-ref", "4111 1111 1111 1111", "[REDACTED_CREDIT_CARD]"),  # formatted: anywhere
        ("x-order-ref", "4111-1111-1111-1111", "[REDACTED_CREDIT_CARD]"),
        ("x-order-ref", "ref 4111 1111 1111 1111 v2", "ref [REDACTED_CREDIT_CARD] v2"),
        ("x-order-ref", "4111111111111111", "4111111111111111"),  # bare, ordinary header: reported only
        ("x-order-ref", "ref 4111111111111111 v2", "ref 4111111111111111 v2"),
        ("x-payment-card", "4111111111111111", "[REDACTED_CREDIT_CARD]"),  # bare, payment header
        ("x-payment-card", "ref 4111111111111111 v2", "ref [REDACTED_CREDIT_CARD] v2"),
        ("x-cc-number", "5555555555554444", "[REDACTED_CREDIT_CARD]"),
        ("x-payment-card", "41111111111111111", "41111111111111111"),  # 17 digits: not a Visa length
        ("x-order-ref", "1733390000123", "1733390000123"),  # epoch milliseconds
        ("x-order-ref", "1859371287469453312", "1859371287469453312"),  # snowflake id
    ],
)
def test_bare_digit_runs_count_as_cards_only_in_payment_headers(httpx_mock, vk, name, value, expected):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, name: value}, json=CHAT)

    assert _sent(httpx_mock)[name] == expected


def test_a_header_listed_as_a_payment_header_gets_bare_cards_redacted(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PAYMENT_NAMES", "x-order-ref, x-wallet-*")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post(
        "/v1/chat/completions",
        headers={**vk, "X-Order-Ref": "4111111111111111", "X-Wallet-Pan": "ref 378282246310005", "X-Other": "4111111111111111"},
        json=CHAT,
    )

    sent = _sent(httpx_mock)
    assert sent["x-order-ref"] == "[REDACTED_CREDIT_CARD]"
    assert sent["x-wallet-pan"] == "ref [REDACTED_CREDIT_CARD]"
    assert sent["x-other"] == "4111111111111111"


def test_block_never_refuses_on_a_bare_number_in_an_ordinary_header(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers={**vk, "X-Order-Ref": "4111111111111111"}, json=CHAT)
    refused = client.post("/v1/chat/completions", headers={**vk, "X-Card-Number": "4111111111111111"}, json=CHAT)

    assert response.status_code == 200
    assert refused.status_code == 400


def test_a_possible_card_is_reported_without_its_digits(httpx_mock, vk, audit, caplog, monkeypatch):
    monkeypatch.setattr(header_scan, "_WARNED_NAMES", set())
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)

    with caplog.at_level("WARNING", logger="llm_shield_proxy.engines.header_scan"):
        for _ in range(2):
            client.post("/v1/chat/completions", headers={**vk, "X-Order-Ref": "5555555555554444"}, json=CHAT)

    assert _sent(httpx_mock, 1)["x-order-ref"] == "5555555555554444"
    events = [event for event in audit if event.get("event") == "REQUEST_HEADER_POSSIBLE_CARD"]
    assert len(events) == 2 and events[0]["header"] == "x-order-ref"
    lines = [r.getMessage() for r in caplog.records if r.name == "llm_shield_proxy.engines.header_scan"]
    assert len(lines) == 1 and "REQUEST_HEADER_PAYMENT_NAMES" in lines[0]
    # Audit records and log lines hold random ids, hashes and timestamps, so a short digit run
    # can appear by chance. Eight digits of the card in a row cannot.
    card = "5555555555554444"
    runs = {card} | {card[i : i + 8] for i in range(len(card) - 7)}
    for text in (json.dumps(audit), caplog.text):
        assert not [run for run in sorted(runs) if run in text]
    assert _header_events(audit) == []


def test_numeric_ids_are_never_rewritten_in_an_ordinary_header(httpx_mock, vk, audit):
    """Every id below passes the card prefix, length and Luhn checks."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    ids = {"x-user-id": "4000000000000002", "x-span": "id=5105105105105100;v=2", "x-snowflake": "6011000990139424"}

    client.post("/v1/chat/completions", headers={**vk, **ids}, json=CHAT)

    sent = _sent(httpx_mock)
    for name, value in ids.items():
        assert sent[name] == value


def test_a_changed_header_is_logged_once_per_name_without_its_value(httpx_mock, vk, caplog, monkeypatch):
    monkeypatch.setattr(header_scan, "_WARNED_NAMES", set())
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)

    with caplog.at_level("WARNING", logger="llm_shield_proxy.engines.header_scan"):
        for _ in range(3):
            client.post("/v1/chat/completions", headers={**vk, "X-End-User-Email": EMAIL}, json=CHAT)

    lines = [r.getMessage() for r in caplog.records if r.name == "llm_shield_proxy.engines.header_scan"]
    assert len(lines) == 1
    assert "x-end-user-email" in lines[0] and "EMAIL" in lines[0]
    assert EMAIL not in caplog.text


def test_the_once_per_name_log_is_bounded(monkeypatch, caplog):
    monkeypatch.setattr(header_scan, "_WARNED_NAMES", set())
    with caplog.at_level("WARNING", logger="llm_shield_proxy.engines.header_scan"):
        for index in range(header_scan.MAX_WARNED_NAMES + 50):
            header_scan._warn_once(header_scan.HeaderFinding(header=f"x-h{index}", entity_types=["EMAIL"], action="REDACTED"))

    assert len(header_scan._WARNED_NAMES) == header_scan.MAX_WARNED_NAMES + 1
    assert len(caplog.records) == header_scan.MAX_WARNED_NAMES + 1
