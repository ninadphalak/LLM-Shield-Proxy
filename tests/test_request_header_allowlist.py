"""REQUEST_HEADER_FORWARD=allowlist forwards only the headers an operator expects.

The default (`scan`) is unchanged: every header that is not a credential, protocol or
exempt header is scanned and forwarded. `allowlist` is for deployments that want the
stricter rule: forward credential headers, protocol headers, REQUEST_HEADER_SCAN_EXEMPT
names and REQUEST_HEADER_FORWARD_ALLOW names, drop every other header, and write one
REQUEST_HEADER_NOT_FORWARDED audit record per dropped name. Allowed headers that are not
exempt are still scanned. Applies to the HTTP proxy and to the Envoy ext_proc listener.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.ext_proc_pb import HeaderMap, HeaderValue, HttpHeaders, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.observability.audit import AuditLogger

OPENAI = "https://api.openai.com"
EMAIL = "bob.smith@example.com"
CHAT = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello there"}]}

client = TestClient(app)

@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-allow-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "")
    return {"Authorization": f"Bearer {key}"}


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


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _dropped(events: list) -> list:
    return [event["header"] for event in events if event.get("event") == "REQUEST_HEADER_NOT_FORWARDED"]


def test_the_default_still_forwards_unknown_headers_after_the_scan(httpx_mock, vk):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-Team": "search", "X-End-User": EMAIL}, json=CHAT)

    sent = httpx_mock.get_requests()[0].headers
    assert sent["x-team"] == "search"
    assert sent["x-end-user"] == "[REDACTED_EMAIL]"


def test_allowlist_drops_unknown_headers_and_audits_each_name(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD_ALLOW", "x-team")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post(
        "/v1/chat/completions",
        headers={
            **vk,
            "X-Team": EMAIL,
            "X-End-User": EMAIL,
            "X-Unknown-Thing": "1",
            "X-Customer-Email": EMAIL,
            "Anthropic-Version": "2023-06-01",
            "OpenAI-Organization": "org-1",
        },
        json=CHAT,
    )

    assert response.status_code == 200
    sent = httpx_mock.get_requests()[0].headers
    assert sent["x-team"] == "[REDACTED_EMAIL]"  # allowed, still scanned
    assert "x-end-user" not in sent and "x-unknown-thing" not in sent
    assert sent["anthropic-version"] == "2023-06-01"
    assert sent["openai-organization"] == "org-1"
    assert sent["authorization"] == "Bearer sk-proxy-global-key"
    # The test client's own user-agent is not on the list either.
    assert sorted(_dropped(audit)) == ["user-agent", "x-customer-email", "x-end-user", "x-unknown-thing"]
    assert EMAIL not in json.dumps(audit)
    # Exactly these reach the provider: what the client sent and the mode keeps, plus what
    # the proxy's HTTP client adds itself (connection, length, its own user-agent).
    assert set(sent.keys()) == {
        "accept",
        "accept-encoding",
        "anthropic-version",
        "authorization",
        "connection",
        "content-length",
        "content-type",
        "host",
        "openai-organization",
        "traceparent",
        "user-agent",
        "x-team",
    }
    assert sent["user-agent"].startswith("python-httpx")


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE"])
def test_allowlist_applies_to_every_method(httpx_mock, vk, monkeypatch, method):
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    httpx_mock.add_response(method=method, url=f"{OPENAI}/v1/files/file-abc", json={"ok": True})

    client.request(
        method,
        "/v1/files/file-abc",
        headers={**vk, "X-End-User": "u1", "Content-Type": "application/json"},
        content=b'{"purpose": "batch"}' if method == "PUT" else None,
    )

    sent = httpx_mock.get_requests()[0].headers
    assert "x-end-user" not in sent
    assert sent["content-type"] == "application/json"


def test_allowlist_is_overridable_per_key(httpx_mock, vk, policies):
    key = vk["Authorization"].removeprefix("Bearer ")
    policies({"roles": {"strict": {"REQUEST_HEADER_FORWARD": "allowlist"}}, "virtual_keys": {key: "strict"}})
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-End-User": "u1"}, json=CHAT)

    assert "x-end-user" not in httpx_mock.get_requests()[0].headers


def test_allowlist_never_names_a_header_whose_name_carries_data(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-User-415-555-0100": "1"}, json=CHAT)

    assert "[redacted header name]" in _dropped(audit)
    assert "555-0100" not in json.dumps(audit)


def test_allowlist_applies_to_ext_proc(monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD_ALLOW", "")
    headers = HeaderMap(
        headers=[
            HeaderValue(key=key, raw_value=value.encode())
            for key, value in [(":path", "/v1/chat/completions"), ("content-type", "application/json"), ("x-end-user", "u1")]
        ]
    )
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])

    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]

    mutation = stream.responses[0].request_headers.response.header_mutation
    assert list(mutation.remove_headers) == ["x-end-user"]


class _Stream:
    def __init__(self, requests):
        self.requests = requests
        self.responses = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _ext_proc_removed(pairs: list) -> list:
    headers = HeaderMap(headers=[HeaderValue(key=key, raw_value=value.encode()) for key, value in pairs])
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    mutation = stream.responses[0].request_headers.response.header_mutation
    return sorted(mutation.remove_headers) if mutation is not None else []


def _sigv4(signed: str) -> str:
    return (
        "AWS4-HMAC-SHA256 Credential=" + "AK" + "IAEXAMPLEKEYID00" + "/20250101/us-east-1/bedrock/aws4_request, "
        f"SignedHeaders={signed}, Signature=" + "ab" * 32
    )


BEDROCK_HEADERS = [
    (":path", "/model/anthropic.claude-3-5-sonnet-20241022-v2:0/invoke"),
    ("host", "bedrock-runtime.us-east-1.amazonaws.com"),
    ("content-type", "application/json"),
    ("x-amz-date", "20250101T000000Z"),
    ("x-amzn-bedrock-guardrailidentifier", "gr-abc123"),
    ("x-amzn-bedrock-guardrailversion", "1"),
    ("x-amzn-bedrock-trace", "ENABLED"),
]


def test_allowlist_never_removes_a_header_the_sigv4_signature_covers(monkeypatch):
    """Removing a signed header breaks the signature (AWS answers 403)."""
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD_ALLOW", "")
    signed = "content-type;host;x-amz-date;x-amzn-bedrock-guardrailidentifier;x-team-signed"
    pairs = BEDROCK_HEADERS + [("authorization", _sigv4(signed)), ("x-team-signed", "search"), ("x-end-user", "u1")]

    assert _ext_proc_removed(pairs) == ["x-end-user"]


def test_allowlist_forwards_the_amzn_namespace_scanned(monkeypatch, audit):
    """Bedrock guardrail headers (`x-amzn-bedrock-*`) are AWS's own: forwarded, still scanned."""
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD_ALLOW", "")

    assert _ext_proc_removed(BEDROCK_HEADERS + [("x-amzn-bedrock-note", EMAIL)]) == []
    redacted = [event for event in audit if event.get("event") == "REQUEST_HEADER_PII"]
    assert [event["header"] for event in redacted] == ["x-amzn-bedrock-note"]


def test_scan_mode_still_scans_the_amzn_namespace(httpx_mock, vk):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-Amzn-Bedrock-Note": EMAIL}, json=CHAT)

    assert httpx_mock.get_requests()[0].headers["x-amzn-bedrock-note"] == "[REDACTED_EMAIL]"


@pytest.mark.parametrize("route", ["http", "ext_proc"])
def test_allowlist_does_not_write_a_bare_digit_header_name(httpx_mock, vk, monkeypatch, audit, caplog, route):
    """A header name that is a phone number without separators is not detected by the header
    rules; under allowlist its record and WARNING used to carry it as sent."""
    import logging

    from llm_shield_proxy.engines import header_scan

    monkeypatch.setattr(settings, "REQUEST_HEADER_FORWARD", "allowlist")
    monkeypatch.setattr(header_scan, "_WARNED_NAMES", set())
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_optional=True)
    with caplog.at_level(logging.WARNING):
        if route == "http":
            client.post("/v1/chat/completions", headers={**vk, "X-4155550132": "1"}, json=CHAT)
        else:
            _ext_proc_removed([(":path", "/v1/chat/completions"), ("x-4155550132", "1")])

    assert "[redacted header name]" in _dropped(audit)
    assert "4155550132" not in json.dumps(audit) + caplog.text
