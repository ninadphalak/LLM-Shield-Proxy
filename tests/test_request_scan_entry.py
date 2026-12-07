"""Every route that carries request data enters one scan first, and nothing comes before it.

Before 1.9.0 each route called its own scanners, in its own order. The catch-all ran the
agent circuit breaker and the FinOps `stream_options` injection on the raw body, wrote a
PROXY_TRAFFIC_EVENT with the raw path and session id before any scan, and answered a POST
whose JSON root was not an object with HTTP 500. The Envoy ext_proc body phase returned a
JSON list unchanged, and MCP `tools/call` forwarded `params.name`, `_meta` and every other
sibling of `arguments` unscanned.

Now `engines/request_scan.py` is the one request-side entry: catch-all (every method),
ext_proc (headers phase and body phase), MCP and the guard route all call it before they
read, edit, log or audit the request. Everything below is exercised at the HTTP boundary
against a stub provider (or through the ext_proc stream), with no network.
"""

from __future__ import annotations

import asyncio
import json
import logging
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.ext_proc_pb import HttpBody, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

OPENAI = "https://api.openai.com"
EMAIL = "bob.smith@example.com"
SESSION_EMAIL = "jane.doe@example.com"
PATH_EMAIL = "carol.white@example.com"
HEADER_EMAIL = "dan.brown@example.com"
MCP_UPSTREAM = "http://93.184.216.34/mcp"
SEEDED = (EMAIL, SESSION_EMAIL, PATH_EMAIL, HEADER_EMAIL)

client = TestClient(app)

@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-entry-{request.node.name}"[:60]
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
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", True)
    monkeypatch.setattr(settings, "AGENT_BREAKER_THRESHOLD", 3)
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _chat(text: str = f"Please email {EMAIL} today", **extra) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": text}], **extra}


def _sent_body(httpx_mock, index: int = 0) -> str:
    return httpx_mock.get_requests()[index].content.decode("utf-8")


def _proxy_log(caplog) -> str:
    """Everything the proxy logged. Only the HTTP client library's own line for the test
    request (logger `httpx`, URL `http://testserver/...`) is left out: it is the test
    client's, not the proxy's. A proxy logger that writes the full request URL is kept."""
    return "\n".join(
        record.getMessage()
        for record in caplog.records
        if not (record.name.startswith("httpx") and "http://testserver/" in record.getMessage())
    )


def _assert_nothing_seeded(text: str) -> None:
    for value in SEEDED:
        assert value not in text, value


# The entry: every route goes through it.


def test_every_route_enters_the_request_scan(httpx_mock, vk, monkeypatch):
    from llm_shield_proxy.engines import request_scan

    routes: list = []
    real = request_scan.scan_request_sync

    def spy(**kwargs):
        routes.append(kwargs["route"])
        return real(**kwargs)

    monkeypatch.setattr(request_scan, "scan_request_sync", spy)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    httpx_mock.add_response(method="GET", url=f"{OPENAI}/v1/models", json={"data": []})

    client.post("/v1/chat/completions", headers=vk, json=_chat())
    client.get("/v1/models", headers=vk)
    client.post("/v1/guard/redact", headers=vk, json={"texts": [EMAIL]})
    _ext_proc_body(json.dumps(_chat()).encode())

    assert routes == ["catch_all", "catch_all", "guard", "ext_proc"]


def test_the_routes_reach_the_request_scanners_only_through_the_entry():
    """No route module calls a request-side scanner itself: they all call request_scan."""
    import pathlib

    import llm_shield_proxy

    api = pathlib.Path(llm_shield_proxy.__file__).parent / "api"
    scanners = (
        "scan_request_headers",
        "StatelessASTVisitor",
        "DynamicSchemaRewriter",
        "redact_payload",
        "_redact_unexpected",
        "_redact_key",
        "identifier_entities",
    )
    for module in ("main.py", "grpc_service.py", "mcp_router.py", "guard_router.py"):
        source = (api / module).read_text(encoding="utf-8")
        for name in scanners:
            assert name not in source, f"{module} calls {name} itself"
        assert "request_scan.scan_request" in source, module


# What a route module may use from the entry: the entry itself, its refusal and constants,
# and the helpers that write logs and audit records from an already scanned request.
ROUTE_MAY_USE = {
    "scan_request",
    "scan_request_sync",
    "ROUTE_CATCH_ALL",
    "ROUTE_EXT_PROC",
    "ROUTE_MCP",
    "ROUTE_GUARD",
    "RequestRefused",
    "profile_for",
    "target_for_log",
    "session_ref",
    "tool_name_for_audit",
    "AccessLogPathFilter",
    "PATH_NOT_RECORDED",
    "CLIENT_SHAPE_ERRORS",
}


def test_the_routes_use_only_the_public_entry_and_no_scanner_by_name():
    """Read as code, not text: a route may not reach a scanner through a helper of the
    entry (`request_scan.scan_path`, `request_scan._scan_text_body`) or through `getattr`
    on a scanning module."""
    import ast
    import pathlib

    import llm_shield_proxy

    api = pathlib.Path(llm_shield_proxy.__file__).parent / "api"
    scanning_modules = {"pii_engine", "header_scan", "request_scan"}
    for module in ("main.py", "grpc_service.py", "mcp_router.py", "guard_router.py"):
        tree = ast.parse((api / module).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "request_scan":
                assert node.attr in ROUTE_MAY_USE, f"{module} uses request_scan.{node.attr}"
            if isinstance(node, ast.ImportFrom) and node.module and node.module.endswith("request_scan"):
                names = {alias.name for alias in node.names}
                assert names <= ROUTE_MAY_USE, f"{module} imports {names - ROUTE_MAY_USE} from request_scan"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and node.args:
                target = node.args[0]
                assert not (isinstance(target, ast.Name) and target.id in scanning_modules), (
                    f"{module} reaches {target.id} through getattr"
                )


# Gap 1: a POST whose JSON root is not an object.


@pytest.mark.parametrize("body", [[{"text": EMAIL}], EMAIL, [EMAIL, 1]])
def test_a_post_with_a_json_root_that_is_not_an_object_is_scanned_and_forwarded(httpx_mock, vk, body):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/embeddings", json={"data": []})

    response = client.post("/v1/embeddings", headers={**vk, "Content-Type": "application/json"}, content=json.dumps(body))

    assert response.status_code == 200, response.text
    sent = _sent_body(httpx_mock)
    assert EMAIL not in sent
    assert isinstance(json.loads(sent), type(body))


def test_a_forwarded_post_with_a_json_list_root_is_audited(httpx_mock, vk, audit):
    """Forwarded like the same body sent with PUT, and recorded like it: one
    PROXY_TRAFFIC_EVENT with the status the client got (1.8.0 answered 500)."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/embeddings", json={"data": []})

    response = client.post(
        "/v1/embeddings", headers={**vk, "X-Session-ID": SESSION_EMAIL}, json=[f"mail {EMAIL} today"]
    )

    assert response.status_code == 200
    assert EMAIL not in _sent_body(httpx_mock)
    [event] = _traffic(audit)
    assert event["method"] == "POST" and event["status_code"] == 200
    assert event["path"] == "v1/embeddings"
    assert event["session_id"].startswith("sid-")
    _assert_nothing_seeded(json.dumps(audit))


def test_a_post_list_root_the_upstream_refuses_is_audited_with_its_status(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/embeddings", status_code=422, json={"error": "bad"})

    response = client.post("/v1/embeddings", headers=vk, json=["hello"])

    assert response.status_code == 422
    [event] = _traffic(audit)
    assert event["status_code"] == 422


def test_a_post_list_root_is_refused_not_forwarded_when_the_scan_fails_closed(httpx_mock, vk, monkeypatch):
    from llm_shield_proxy.engines.pii_engine import pii_engine

    def boom(*_args, **_kwargs):
        raise RuntimeError("detector down")

    monkeypatch.setattr(pii_engine, "_redact_unexpected", boom)

    response = client.post("/v1/embeddings", headers={**vk, "Content-Type": "application/json"}, content=json.dumps([EMAIL]))

    assert response.status_code == 503
    assert httpx_mock.get_requests() == []
    assert EMAIL not in response.text


# Ordering in the catch-all: the breaker, FinOps and the watermark see scanned data only.


def test_the_breaker_gets_digests_of_the_request_not_its_text(httpx_mock, vk):
    """The entry digests the request as received (keyed HMAC); the breaker never sees text."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    seen: list = []

    async def spy(session_id, digests, virtual_key_id, key):
        seen.append((session_id, digests))

    with patch("llm_shield_proxy.api.main.record_breaker_step", side_effect=spy):
        response = client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": "s-1"}, json=_chat())

    assert response.status_code == 200
    [(session_id, digests)] = seen
    assert session_id == "s-1"
    tool_digest, body_digest = digests
    assert tool_digest == "" and len(body_digest) == 64
    assert EMAIL not in json.dumps(seen)


BREAKER_MODES = ["SYNTHETIC", "STRUCTURAL_TAG", "HMAC", "SCRUB", "STATELESS_CRYPTO"]
CUSTOMERS = [
    "alice.adams@example.com",
    "bob.brown@example.org",
    "carol.clark@example.net",
    "dave.dunn@example.com",
    "erin.eve@example.org",
]


def _template(email: str) -> dict:
    return {
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "You are a billing assistant. Answer with the account status only."},
            {"role": "user", "content": f"Look up the billing status of the customer {email} and summarise it."},
        ],
    }


def _agent_turn(step: int) -> dict:
    """A growing agent conversation: each turn the model asks for the next customer's record."""
    messages: list = [{"role": "user", "content": "Check the billing status of every customer on today's list."}]
    for index in range(step + 1):
        call = {"name": "lookup_customer", "arguments": json.dumps({"email": CUSTOMERS[index]})}
        messages.append(
            {"role": "assistant", "content": None, "tool_calls": [{"id": f"call_{index}", "type": "function", "function": call}]}
        )
        if index < step:
            messages.append({"role": "tool", "tool_call_id": f"call_{index}", "content": f"status for row {index}: paid"})
    return {"model": "gpt-4o", "messages": messages}


@pytest.fixture
def hmac_secret(monkeypatch):
    # HMAC mode keys its stand-ins with the watermark secret.
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "test-watermark-secret-" + "0" * 16)


def _statuses(vk, session: str, mode: str, bodies: list) -> list:
    headers = {**vk, "X-Session-ID": session, "X-Shield-Masking-Mode": mode}
    return [client.post("/v1/chat/completions", headers=headers, json=body).status_code for body in bodies]


@pytest.mark.parametrize("mode", BREAKER_MODES)
def test_the_breaker_trips_on_a_real_loop_in_every_masking_mode(httpx_mock, vk, hmac_secret, mode):
    """Same body three times: the third is refused, as in 1.8.0, whatever the masking mode."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)

    assert _statuses(vk, f"loop-{mode}", mode, [_chat()] * 3) == [200, 200, 429]


@pytest.mark.parametrize("mode", BREAKER_MODES)
def test_the_breaker_does_not_trip_on_one_template_with_different_customers(httpx_mock, vk, hmac_secret, mode):
    """In SCRUB every value becomes the same token, in STATELESS_CRYPTO every token is random:
    the breaker compares the request as received, so five customers are five steps."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)

    assert _statuses(vk, f"batch-{mode}", mode, [_template(email) for email in CUSTOMERS]) == [200] * 5


@pytest.mark.parametrize("mode", BREAKER_MODES)
def test_the_breaker_does_not_trip_on_one_tool_with_a_different_customer_each_turn(httpx_mock, vk, hmac_secret, mode):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)

    assert _statuses(vk, f"agent-{mode}", mode, [_agent_turn(step) for step in range(5)]) == [200] * 5


@pytest.mark.parametrize("mode", BREAKER_MODES)
def test_the_breaker_trips_on_one_tool_call_repeated_in_every_masking_mode(httpx_mock, vk, hmac_secret, mode):
    """The agent asks for the same customer turn after turn: a loop in every mode."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)
    bodies = []
    for step in range(3):
        body = _agent_turn(0)
        body["messages"].extend([{"role": "user", "content": f"try again {step}"}])
        body["messages"].append(_agent_turn(0)["messages"][1])
        bodies.append(body)

    assert _statuses(vk, f"tool-loop-{mode}", mode, bodies) == [200, 200, 429]


def test_the_breaker_compares_requests_as_received_under_fail_open_fallback(httpx_mock, vk, monkeypatch):
    """The shape walk fails, FAIL_OPEN forwards its text-level pass: the breaker still
    trips on a loop and still tells different customers apart."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(
        "llm_shield_proxy.engines.pii_engine.pii_engine.redact_payload",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("walk failed")),
    )
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)

    assert _statuses(vk, "fo-batch", "SCRUB", [_template(email) for email in CUSTOMERS]) == [200] * 5
    assert _statuses(vk, "fo-loop", "SCRUB", [_template(CUSTOMERS[0])] * 3) == [200, 200, 429]
    assert all(CUSTOMERS[0] not in request.content.decode() for request in httpx_mock.get_requests())


def test_the_breaker_does_not_trip_on_the_json_rpc_branch_with_different_customers(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_reusable=True)
    bodies = [{**_template(email), "jsonrpc": "2.0"} for email in CUSTOMERS]

    assert _statuses(vk, "jsonrpc-batch", "SYNTHETIC", bodies) == [200] * 5


def test_the_breaker_still_trips_on_a_loop_with_personal_data(httpx_mock, vk):
    """Same value, same placeholder within a session: a repeated step is still a repeat."""
    for _ in range(2):
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    headers = {**vk, "X-Session-ID": "loop-session-1"}

    statuses = [client.post("/v1/chat/completions", headers=headers, json=_chat()).status_code for _ in range(3)]

    assert statuses == [200, 200, 429]


@pytest.mark.parametrize("mode", ["STATELESS_CRYPTO"])
def test_the_breaker_still_trips_when_tokens_are_encrypted(httpx_mock, vk, monkeypatch, mode):
    """Encrypted tokens differ on every request; the breaker compares them as one token."""
    for _ in range(2):
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    headers = {**vk, "X-Session-ID": "loop-session-2", "X-Shield-Masking-Mode": mode}

    statuses = [client.post("/v1/chat/completions", headers=headers, json=_chat()).status_code for _ in range(3)]

    assert statuses == [200, 200, 429]


def test_the_breaker_still_trips_on_the_json_rpc_branch(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    for _ in range(2):
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    headers = {**vk, "X-Session-ID": "loop-session-3"}

    statuses = [
        client.post("/v1/chat/completions", headers=headers, json=_chat(jsonrpc="2.0")).status_code for _ in range(3)
    ]

    assert statuses == [200, 200, 429]


def test_the_breaker_trip_audit_names_no_raw_session_id(httpx_mock, vk, audit):
    for _ in range(2):
        httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    headers = {**vk, "X-Session-ID": SESSION_EMAIL}

    statuses = [client.post("/v1/chat/completions", headers=headers, json=_chat()).status_code for _ in range(3)]

    assert statuses[-1] == 429
    tripped = [event for event in audit if event.get("event") == "CIRCUIT_BREAKER_TRIPPED"]
    assert tripped and tripped[0]["session_id"].startswith("sid-")
    assert SESSION_EMAIL not in json.dumps(audit)


def test_finops_injects_usage_into_the_scanned_payload(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    seen: list = []

    async def spy(session_id, digests, virtual_key_id, key):
        seen.append((digests, key))

    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        content=b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n',
        headers={"content-type": "text/event-stream"},
    )

    with patch("llm_shield_proxy.api.main.record_breaker_step", side_effect=spy):
        response = client.post(
            "/v1/chat/completions", headers={**vk, "X-Session-ID": "s-2"}, json=_chat(stream=True)
        )

    assert response.status_code == 200
    sent = json.loads(_sent_body(httpx_mock))
    assert sent["stream_options"] == {"include_usage": True}
    assert EMAIL not in json.dumps(sent)
    # The breaker compared the request as the client sent it, without the injection.
    from llm_shield_proxy.security.circuit_breaker import request_digests

    [(digests, key)] = seen
    assert digests == request_digests(_chat(stream=True), key)


def test_finops_keeps_a_client_stream_options_object(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        content=b"data: [DONE]\n\n",
        headers={"content-type": "text/event-stream"},
    )

    client.post(
        "/v1/chat/completions",
        headers=vk,
        json=_chat(stream=True, stream_options={"include_obfuscation": False}),
    )

    sent = json.loads(_sent_body(httpx_mock))
    assert sent["stream_options"] == {"include_obfuscation": False, "include_usage": True}


# Nothing reads, logs or audits the request before the scan: every route, seeded values.


@pytest.mark.parametrize("method", ["POST", "GET", "PUT", "PATCH", "DELETE"])
def test_no_seeded_value_reaches_a_log_or_audit_record_on_any_method(httpx_mock, vk, audit, caplog, method):
    httpx_mock.add_response(method=method, json={"ok": True})
    body = json.dumps(_chat()) if method in ("POST", "PUT", "PATCH") else None

    with caplog.at_level(logging.DEBUG):
        response = client.request(
            method,
            f"/v1/users/{PATH_EMAIL}/notes",
            headers={
                **vk,
                "X-Session-ID": SESSION_EMAIL,
                "X-End-User": HEADER_EMAIL,
                "Content-Type": "application/json",
            },
            content=body,
        )

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    _assert_nothing_seeded(str(sent.url))
    _assert_nothing_seeded(sent.content.decode("utf-8"))
    _assert_nothing_seeded(str(sent.headers.raw))
    _assert_nothing_seeded(json.dumps(audit))
    _assert_nothing_seeded(_proxy_log(caplog))
    assert audit, "expected audit records for the request"


def test_the_traffic_record_carries_the_scanned_path_and_session_ref(httpx_mock, vk, audit):
    httpx_mock.add_response(method="GET", json={"ok": True})

    client.get(f"/v1/users/{PATH_EMAIL}", headers={**vk, "X-Session-ID": SESSION_EMAIL})

    [event] = [event for event in audit if event.get("event") == "PROXY_TRAFFIC_EVENT"]
    assert event["path"] == "v1/users/REDACTED_EMAIL"
    assert event["session_id"].startswith("sid-")


def _traffic(audit: list) -> list:
    return [event for event in audit if event.get("event") == "PROXY_TRAFFIC_EVENT"]


def test_a_non_post_request_that_ends_in_an_unhandled_error_still_gets_a_traffic_record(vk, httpx_mock, audit):
    """1.8.0 wrote the record before the body was read, so it existed whatever happened
    later. An unhandled error after the scan keeps it, with status 500 and the scanned path."""
    httpx_mock.add_exception(RuntimeError("unexpected"))
    local = TestClient(app, raise_server_exceptions=False)

    response = local.get(f"/v1/files/{PATH_EMAIL}/content", headers=vk)

    assert response.status_code == 500
    [event] = _traffic(audit)
    assert event["status_code"] == 500 and event["path"] == "v1/files/REDACTED_EMAIL/content"
    assert PATH_EMAIL not in json.dumps(audit)


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_a_refused_non_post_request_still_gets_a_traffic_record_with_its_status(httpx_mock, vk, audit, method):
    """1.8.0 wrote PROXY_TRAFFIC_EVENT for every non-POST request (with status 200, before
    the body was read). Refused requests keep their record, now with the real status."""
    response = client.request(
        method, f"/v1/users/{PATH_EMAIL}/files", headers={**vk, "Content-Type": "text/plain"}, content=b"not json"
    )

    assert response.status_code == 415
    [event] = _traffic(audit)
    assert event["status_code"] == 415 and event["method"] == method
    assert event["path"] == "v1/users/REDACTED_EMAIL/files"
    assert PATH_EMAIL not in json.dumps(audit)
    assert httpx_mock.get_requests() == []


def test_a_non_post_request_over_the_size_limit_gets_a_traffic_record(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 64)

    response = client.put(f"/v1/users/{PATH_EMAIL}", headers=vk, content=b'{"x": "' + b"a" * 200 + b'"}')

    assert response.status_code == 413
    [event] = _traffic(audit)
    assert event["status_code"] == 413
    assert event["path"] == "v1/users/REDACTED_EMAIL"
    assert PATH_EMAIL not in json.dumps(audit)


def test_a_path_the_scan_refuses_is_not_recorded(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "block")

    response = client.get(f"/v1/users/{PATH_EMAIL}", headers=vk)

    assert response.status_code == 400
    [event] = _traffic(audit)
    assert event["status_code"] == 400 and event["path"] == "[path not recorded]"


def test_a_path_whose_scan_fails_is_not_recorded(httpx_mock, vk, audit, monkeypatch):
    from llm_shield_proxy.engines import request_scan

    def broken(*_args, **_kwargs):
        raise RuntimeError("detector down")

    monkeypatch.setattr(request_scan, "identifier_entities", broken)
    request_scan._CLEAN_SEGMENTS.clear()

    response = client.get(f"/v1/users/{PATH_EMAIL}", headers=vk)

    assert response.status_code == 503
    [event] = _traffic(audit)
    assert event["status_code"] == 503 and event["path"] == "[path not recorded]"


def test_a_header_refusal_on_a_non_post_request_is_recorded_with_a_scanned_path(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")

    response = client.get(f"/v1/users/{PATH_EMAIL}", headers={**vk, "X-End-User": HEADER_EMAIL})

    assert response.status_code == 400
    [event] = _traffic(audit)
    assert event["status_code"] == 400
    _assert_nothing_seeded(json.dumps(audit))


@pytest.mark.parametrize("upstream_status", [200, 404])
def test_a_forwarded_non_post_request_is_recorded_with_the_status_the_client_got(httpx_mock, vk, audit, upstream_status):
    httpx_mock.add_response(method="GET", status_code=upstream_status, json={"ok": upstream_status == 200})

    response = client.get(f"/v1/users/{PATH_EMAIL}/files", headers={**vk, "X-Session-ID": SESSION_EMAIL})

    assert response.status_code == upstream_status
    [event] = _traffic(audit)
    assert event["status_code"] == upstream_status
    assert event["path"] == "v1/users/REDACTED_EMAIL/files"
    assert event["session_id"].startswith("sid-")


def test_a_post_request_still_gets_no_traffic_record(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers=vk, json=_chat())

    assert _traffic(audit) == []


def test_no_seeded_value_reaches_a_record_on_a_failed_upstream_with_retries(httpx_mock, vk, audit, caplog, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    monkeypatch.setattr("llm_shield_proxy.api.main.asyncio.sleep", _no_sleep)
    httpx_mock.add_response(method="POST", status_code=503, json={"error": "busy"})
    httpx_mock.add_response(method="POST", status_code=503, json={"error": "busy"})

    with caplog.at_level(logging.DEBUG):
        response = client.post(
            f"/v1/users/{PATH_EMAIL}/chat/completions",
            headers={**vk, "X-Session-ID": SESSION_EMAIL},
            json=_chat(),
        )

    assert response.status_code == 503
    _assert_nothing_seeded(json.dumps(audit))
    _assert_nothing_seeded(_proxy_log(caplog))
    assert any(event.get("event") == "UPSTREAM_RETRY_ATTEMPT" for event in audit)


def test_an_unhandled_error_logs_the_scanned_path(vk, audit, caplog, monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr("llm_shield_proxy.api.main.get_http_client", boom)
    local = TestClient(app, raise_server_exceptions=False)

    with caplog.at_level(logging.DEBUG):
        response = local.get(f"/v1/users/{PATH_EMAIL}", headers=vk)

    assert response.status_code == 500
    _assert_nothing_seeded(json.dumps(audit))
    _assert_nothing_seeded(_proxy_log(caplog))


# Failure paths after and inside the scan.


@pytest.mark.parametrize("step", ["blast_radius", "adapter"])
def test_fail_open_after_the_scan_forwards_the_scanned_body(httpx_mock, vk, monkeypatch, step):
    """FAIL_OPEN, a step after the scan fails: the body already scanned goes out, never the
    request as received (before 1.9.0: a text pass over the raw body)."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    def broken(*_args, **_kwargs):
        raise RuntimeError("step failed")

    if step == "blast_radius":
        from llm_shield_proxy.security.rate_limit import blast_radius_limiter

        monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", True)
        monkeypatch.setattr(blast_radius_limiter, "check_blast_radius", broken)
    else:
        monkeypatch.setattr("llm_shield_proxy.api.main.resolve_provider", broken)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    response = client.post("/v1/chat/completions", headers=vk, json=_chat())

    assert response.status_code == 200
    sent = _sent_body(httpx_mock)
    assert EMAIL not in sent
    assert "Please email" in sent


def test_fail_closed_after_the_scan_forwards_nothing(httpx_mock, vk, monkeypatch):
    from llm_shield_proxy.security.rate_limit import blast_radius_limiter

    def broken(*_args, **_kwargs):
        raise RuntimeError("step failed")

    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", True)
    monkeypatch.setattr(blast_radius_limiter, "check_blast_radius", broken)

    response = client.post("/v1/chat/completions", headers=vk, json=_chat())

    assert response.status_code == 503
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_path_scan_error_answers_503_and_forwards_nothing(httpx_mock, vk, monkeypatch, mode, method):
    """A path cannot be dropped like a header: in both failure modes an unscanned path is
    never forwarded."""
    from llm_shield_proxy.engines import request_scan

    def broken(*_args, **_kwargs):
        raise RuntimeError("detector down")

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(request_scan, "identifier_entities", broken)
    request_scan._CLEAN_SEGMENTS.clear()

    response = client.request(method, f"/v1/users/{PATH_EMAIL}/chat/completions", headers=vk, json=_chat())

    assert response.status_code == 503
    assert response.json()["error"]["type"] == "dlp_failure"
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_ext_proc_a_path_scan_error_answers_503(monkeypatch, mode):
    from llm_shield_proxy.api.ext_proc_pb import HeaderMap, HeaderValue, HttpHeaders
    from llm_shield_proxy.engines import request_scan

    def broken(*_args, **_kwargs):
        raise RuntimeError("detector down")

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(request_scan, "identifier_entities", broken)
    request_scan._CLEAN_SEGMENTS.clear()
    headers = HeaderMap(headers=[HeaderValue(key=":path", raw_value=f"/v1/users/{PATH_EMAIL}".encode())])
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])

    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]

    [response] = stream.responses
    assert response.immediate_response.status.code == 503


@pytest.mark.parametrize(
    "session",
    [
        "123-45-6789",
        "415-555-0100",
        "4111-1111-1111-1111",
        "order_4111-1111-1111-1111",
        "cust-415-555-0100",
        "user1-415.555.0100",
    ],
)
def test_a_session_id_shaped_like_an_id_but_holding_personal_data_is_digested(httpx_mock, vk, audit, session):
    """The safe shape alone is not enough: an SSN or a formatted phone number matches
    `[A-Za-z0-9._:-]`, and the identifier scan must still digest it."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})

    client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": session}, json=_chat())

    sessions = {event["session_id"] for event in audit if "session_id" in event}
    assert sessions and all(value.startswith("sid-") for value in sessions)
    assert session not in json.dumps(audit)


def test_the_access_log_filter_is_attached_to_the_uvicorn_access_logger():
    from llm_shield_proxy.engines.request_scan import AccessLogPathFilter

    access = logging.getLogger("uvicorn.access")
    assert any(isinstance(item, AccessLogPathFilter) for item in access.filters)
    record = access.makeRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", f"/v1/users/{PATH_EMAIL}", "1.1", 200), None,
    )
    assert access.filter(record)
    assert PATH_EMAIL not in record.getMessage()


# Normal traffic is unchanged.


def test_normal_traffic_is_forwarded_byte_for_byte(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    body = {"model": "gpt-4o-2024-08-06", "messages": [{"role": "user", "content": "What is 2+2?"}]}

    response = client.post("/v1/chat/completions", headers={**vk, "X-Session-ID": "4f1c2a7e-0b5d-4c3e-9a61-2f8e7d6c5b4a"}, json=body)

    assert response.status_code == 200
    sent = httpx_mock.get_requests()[0]
    assert sent.url == f"{OPENAI}/v1/chat/completions"
    assert json.loads(sent.content) == body
    assert not [event for event in audit if event.get("event") in ("REQUEST_PATH_PII", "REQUEST_HEADER_PII")]


# Envoy ext_proc body phase (gap 2).


class _Stream:
    def __init__(self, requests):
        self.requests = requests
        self.responses = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _ext_proc_body(body: bytes):
    stream = _Stream([ProcessingRequest(request_body=HttpBody(body=body, end_of_stream=True))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    [response] = stream.responses
    return response


@pytest.mark.parametrize("body", [[{"text": EMAIL}], EMAIL, [EMAIL]])
def test_ext_proc_scans_a_body_that_is_not_an_object(body):
    response = _ext_proc_body(json.dumps(body).encode())

    sent = response.request_body.response.body_mutation.body.decode("utf-8")
    assert EMAIL not in sent
    assert isinstance(json.loads(sent), type(body))


def test_ext_proc_still_scans_an_object_body():
    response = _ext_proc_body(json.dumps(_chat()).encode())

    sent = response.request_body.response.body_mutation.body.decode("utf-8")
    assert EMAIL not in sent
    assert json.loads(sent)["model"] == "gpt-4o"


# MCP tools/call (gap 3).


class _Policy(BasePolicyResolver):
    async def resolve_policy(self, virtual_key: str) -> dict:
        return {"allowed_tools": ["write_note", f"note_for_{EMAIL}", "lookup-415-555-" + "0100"], "blocked_tools": []}


@pytest.fixture
def mcp(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"mcp-entry-key"}))
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Policy()
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
        url=MCP_UPSTREAM,
        is_optional=True,
    )

    def call(params: dict, method: str = "tools/call"):
        return client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "mcp-entry-key", "X-Shield-Upstream-URL": MCP_UPSTREAM},
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        )

    yield call
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def test_mcp_scans_meta_and_every_sibling_of_arguments(mcp, httpx_mock):
    response = mcp(
        {
            "name": "write_note",
            "arguments": {"text": "hello"},
            "_meta": {"progressToken": "p-1", "requester": EMAIL},
            "context": {"owner": EMAIL},
        }
    )

    assert response.status_code == 200
    sent = json.loads(_sent_body(httpx_mock))
    assert EMAIL not in json.dumps(sent)
    assert sent["params"]["name"] == "write_note"
    assert sent["params"]["_meta"]["progressToken"] == "p-1"


def test_mcp_scans_object_keys_like_body_keys(mcp, httpx_mock):
    response = mcp({"name": "write_note", "arguments": {"notes_by_user": {EMAIL: "call back"}}})

    assert response.status_code == 200
    sent = _sent_body(httpx_mock)
    assert EMAIL not in sent
    assert "call back" in sent


def test_mcp_refuses_a_tool_name_with_personal_data(mcp, httpx_mock, audit):
    response = mcp({"name": f"note_for_{EMAIL}", "arguments": {}})

    assert response.status_code == 200
    error = response.json()["error"]
    assert "tool name contains personal data" in error["message"]
    assert httpx_mock.get_requests() == []
    assert EMAIL not in response.text
    assert EMAIL not in json.dumps(audit)


def test_mcp_enters_the_request_scan(mcp, monkeypatch):
    from llm_shield_proxy.engines import request_scan

    routes: list = []
    real = request_scan.scan_request_sync

    def spy(**kwargs):
        routes.append(kwargs["route"])
        return real(**kwargs)

    monkeypatch.setattr(request_scan, "scan_request_sync", spy)

    mcp({"name": "write_note", "arguments": {}})

    assert routes == ["mcp"]


def test_mcp_normal_calls_are_unchanged(mcp, httpx_mock):
    params = {"name": "write_note", "arguments": {"text": "hello", "count": 3}, "_meta": {"progressToken": "p-9"}}

    response = mcp(params)

    assert response.status_code == 200
    assert json.loads(_sent_body(httpx_mock))["params"] == params


class _OnlySearchDocs(BasePolicyResolver):
    async def resolve_policy(self, virtual_key: str) -> dict:
        return {"allowed_tools": ["search_docs"], "blocked_tools": []}


@pytest.fixture
def mcp_restricted(monkeypatch, httpx_mock):
    """A key whose role may call only `search_docs`."""
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"mcp-entry-key"}))
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _OnlySearchDocs()
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}}),
        url=MCP_UPSTREAM,
        is_optional=True,
        is_reusable=True,
    )

    def call(body):
        return client.post(
            "/v1/mcp",
            headers={"X-Shield-Virtual-Key": "mcp-entry-key", "X-Shield-Upstream-URL": MCP_UPSTREAM},
            json=body,
        )

    yield call
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _forbidden_records(audit: list) -> list:
    return [event for event in audit if event.get("event_type") == "mcp_tool_forbidden" or event.get("event") == "mcp_tool_forbidden"]


def _nested(depth: int) -> dict:
    node: dict = {"leaf": "x"}
    for _ in range(depth):
        node = {"n": node}
    return node


def test_mcp_the_forbidden_tool_name_is_scanned_off_the_event_loop(mcp_restricted, httpx_mock, audit, monkeypatch):
    """A batch of forbidden calls must not run one detector call per item on the event
    loop: the name for the record is scanned in a worker thread, as the request scan is."""
    from llm_shield_proxy.engines import request_scan

    on_loop: list = []
    real = request_scan.identifier_entities

    def where(text, *args, **kwargs):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        return real(text, *args, **kwargs)

    monkeypatch.setattr(request_scan, "identifier_entities", where)
    batch = [
        {"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": f"rm_rf_{index}", "arguments": {}}}
        for index in range(1, 6)
    ]

    response = mcp_restricted(batch)

    assert {item["error"]["code"] for item in response.json()} == {-32003}
    assert len(_forbidden_records(audit)) == 5
    assert on_loop and not any(on_loop), on_loop
    assert httpx_mock.get_requests() == []


def test_mcp_a_forbidden_tool_with_deep_arguments_is_refused_and_recorded(mcp_restricted, httpx_mock, audit):
    """The role check comes first: nesting cannot hide a forbidden call from the CRITICAL record."""
    call = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "rm_rf", "arguments": _nested(40)}}

    response = mcp_restricted(call)

    assert response.json()["error"]["code"] == -32003
    [record] = _forbidden_records(audit)
    assert record["severity"] == "CRITICAL"
    assert record["details"]["tool_name"] == "rm_rf"
    assert httpx_mock.get_requests() == []


def test_mcp_a_forbidden_tool_whose_name_has_personal_data_is_recorded_by_type(mcp_restricted, httpx_mock, audit):
    response = mcp_restricted(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": f"x_{EMAIL}", "arguments": {}}}
    )

    assert response.json()["error"]["code"] == -32003
    [record] = _forbidden_records(audit)
    assert record["details"]["tool_name"] is None
    assert record["details"]["tool_name_entity_types"] == ["EMAIL"]
    assert EMAIL not in json.dumps(audit) + response.text


def test_mcp_a_forbidden_tool_whose_name_holds_a_number_inside_a_token_is_recorded_by_type(mcp_restricted, httpx_mock, audit):
    """The record is written, not forwarded: a phone number joined to a longer name is
    still personal data there."""
    name = "lookup-415-555-" + "0100"

    response = mcp_restricted({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": {}}})

    assert response.json()["error"]["code"] == -32003
    [record] = _forbidden_records(audit)
    assert record["details"]["tool_name"] is None
    assert record["details"]["tool_name_entity_types"] == ["PHONE"]
    assert name not in json.dumps(audit)


def test_mcp_an_allowed_tool_whose_name_holds_a_number_inside_a_token_is_forwarded(mcp, httpx_mock):
    """The tool name must match on the server, so a name the server knows is never refused
    for a digit run that is part of it (as in 1.8.0)."""
    name = "lookup-415-555-" + "0100"

    response = mcp({"name": name, "arguments": {}})

    assert response.status_code == 200 and "error" not in response.json()
    assert json.loads(_sent_body(httpx_mock))["params"]["name"] == name


@pytest.mark.parametrize("mode", ["FAIL_OPEN", "FAIL_CLOSED"])
def test_mcp_a_forbidden_tool_is_refused_and_recorded_when_the_detector_fails(mcp_restricted, httpx_mock, audit, monkeypatch, mode):
    from llm_shield_proxy.engines.pii_engine import pii_engine

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)

    def broken(*_args, **_kwargs):
        raise RuntimeError("detector down")

    monkeypatch.setattr(pii_engine, "detect_spans", broken)
    response = mcp_restricted(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "rm_rf", "arguments": {"q": EMAIL}}}
    )

    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32003
    [record] = _forbidden_records(audit)
    assert record["details"]["tool_name"] is None  # the name could not be checked, so it is not written
    assert httpx_mock.get_requests() == []


def test_mcp_a_forbidden_call_costs_no_scan_of_its_arguments(mcp_restricted, monkeypatch):
    from llm_shield_proxy.engines import request_scan

    scans: list = []
    real = request_scan.scan_request_sync

    def spy(**kwargs):
        scans.append(kwargs["route"])
        return real(**kwargs)

    monkeypatch.setattr(request_scan, "scan_request_sync", spy)
    response = mcp_restricted(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "rm_rf", "arguments": {"q": "x" * 200_000}}}
    )

    assert response.json()["error"]["code"] == -32003
    assert scans == []


def test_mcp_a_batch_refuses_the_forbidden_deep_item_and_forwards_the_allowed_one(mcp_restricted, httpx_mock, audit):
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "rm_rf", "arguments": _nested(40)}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_docs", "arguments": {"q": EMAIL}}},
    ]

    response = mcp_restricted(batch)

    by_id = {item["id"]: item for item in response.json()}
    assert by_id[1]["error"]["code"] == -32003
    assert "result" in by_id[2]
    assert len(_forbidden_records(audit)) == 1
    [sent] = httpx_mock.get_requests()
    assert EMAIL not in sent.content.decode()


def test_mcp_a_tools_call_without_arguments_is_forwarded_with_empty_arguments(mcp, httpx_mock):
    """As in 1.8.0: the upstream always receives an `arguments` object."""
    response = mcp({"name": "write_note"})

    assert response.status_code == 200
    assert json.loads(_sent_body(httpx_mock))["params"] == {"name": "write_note", "arguments": {}}


def test_mcp_key_pii_policy_pass_forwards_keys_as_sent(mcp, httpx_mock, monkeypatch):
    """MCP_KEY_PII_POLICY=pass is the 1.8.0 behaviour: keys are neither rewritten nor counted."""
    monkeypatch.setattr(settings, "MCP_KEY_PII_POLICY", "pass")

    response = mcp({"name": "write_note", "arguments": {"notes_by_user": {EMAIL: "call back"}}})

    assert response.status_code == 200
    sent = json.loads(_sent_body(httpx_mock))
    assert list(sent["params"]["arguments"]["notes_by_user"]) == [EMAIL]


def test_mcp_key_pii_policy_is_overridable_per_key(mcp, httpx_mock, monkeypatch, tmp_path):
    import yaml

    from llm_shield_proxy.core.config import request_policy_ctx

    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))
    (tmp_path / "policies.yaml").write_text(
        yaml.safe_dump({"roles": {"tools": {"MCP_KEY_PII_POLICY": "pass"}}, "virtual_keys": {"mcp-entry-key": "tools"}})
    )
    settings.reload_policies(force=True)
    try:
        response = mcp({"name": "write_note", "arguments": {"notes_by_user": {EMAIL: "call back"}}})
    finally:
        settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
        request_policy_ctx.set({})

    assert response.status_code == 200
    assert list(json.loads(_sent_body(httpx_mock))["params"]["arguments"]["notes_by_user"]) == [EMAIL]


def test_mcp_key_pii_policy_of_a_key_with_an_empty_role_is_not_taken_from_default_role(
    mcp, httpx_mock, monkeypatch, tmp_path
):
    """A key mapped to a role that sets nothing has the global value, as on the provider
    routes; it must not fall through to default_role's value."""
    import yaml

    from llm_shield_proxy.core.config import request_policy_ctx

    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))
    (tmp_path / "policies.yaml").write_text(
        yaml.safe_dump(
            {
                "roles": {"plain": {}, "legacy": {"MCP_KEY_PII_POLICY": "pass"}},
                "default_role": "legacy",
                "virtual_keys": {"mcp-entry-key": "plain"},
            }
        )
    )
    settings.reload_policies(force=True)
    try:
        response = mcp({"name": "write_note", "arguments": {"notes_by_user": {EMAIL: "call back"}}})
    finally:
        settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
        request_policy_ctx.set({})

    assert response.status_code == 200
    assert EMAIL not in _sent_body(httpx_mock)


@pytest.mark.parametrize("policy, status", [("redact", 413), ("pass", 200)])
def test_mcp_keys_count_toward_the_scan_budget_only_when_they_are_scanned(mcp, monkeypatch, policy, status):
    monkeypatch.setattr(settings, "MCP_KEY_PII_POLICY", policy)
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 2000)

    response = mcp({"name": "write_note", "arguments": {"k" * 1000: "v" * 990}})

    assert response.status_code == status


# Guard: only texts[] is scanned, through the same entry.


def test_guard_redacts_texts_through_the_entry(vk):
    response = client.post("/v1/guard/redact", headers={**vk, "X-Session-ID": "g-1"}, json={"texts": [EMAIL, "plain"]})

    assert response.status_code == 200
    texts = response.json()["texts"]
    assert EMAIL not in texts[0]
    assert texts[1] == "plain"


async def _no_sleep(_seconds: float) -> None:
    return None
