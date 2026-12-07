"""The URL path is scanned like a header value before it is forwarded or written anywhere.

Before 1.9.0 the catch-all forwarded the client's path as sent, and the Envoy ext_proc
listener left `:path` (and the query in it) untouched. An application that puts an end
user's email or phone number in a resource path (`/v1/users/bob@example.com/files`) sent it
to the provider, and the proxy wrote it to its audit trail.

Now each path segment is percent-decoded and scanned with the header rules (Tier 1 and its
decoders; generic digit runs, UUIDs, bare-digit phone and card numbers and IP addresses are
not acted on). REQUEST_PATH_PII_POLICY decides what happens on a hit: `redact` (default)
replaces the segment with `REDACTED_<TYPE>`, `block` refuses the request with 400, `pass`
forwards the path as sent (1.8.0). The query of an ext_proc `:path` is scanned pair by pair.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from unittest.mock import patch
from urllib.parse import quote

import betterproto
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
# Shaped like a Google API key, built at run time so no key-shaped literal is in the source.
GOOGLE_KEY = "AI" + "za" + "SyA-" + "1234567890" + "abcdefghijklmnopqrstu"

client = TestClient(app)

@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-path-{request.node.name}"[:60]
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
    return {"Authorization": f"Bearer {key}"}


def _policy(monkeypatch, value: str) -> None:
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", value)


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _path_events(events: list) -> list:
    return [event for event in events if event.get("event") == "REQUEST_PATH_PII"]


def _sent_path(httpx_mock, index: int = 0) -> str:
    return httpx_mock.get_requests()[index].url.raw_path.decode("ascii")


# The catch-all, every method and branch.


def test_an_email_in_a_post_path_is_redacted(httpx_mock, vk, audit):
    httpx_mock.add_response(method="POST", json={"choices": []})

    response = client.post(f"/v1/users/{EMAIL}/chat/completions", headers=vk, json=CHAT)

    assert response.status_code == 200
    assert _sent_path(httpx_mock) == "/v1/users/REDACTED_EMAIL/chat/completions"
    [event] = _path_events(audit)
    assert event["part"] == "path"
    assert event["segment_index"] == 2
    assert event["entity_types"] == ["EMAIL"]
    assert event["action"] == "REDACTED"
    assert EMAIL not in json.dumps(audit)


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT", "PATCH", "HEAD"])
def test_every_other_method_gets_the_path_scanned(httpx_mock, vk, method):
    httpx_mock.add_response(method=method, json={"ok": True})

    response = client.request(
        method,
        f"/v1/users/{EMAIL}",
        headers={**vk, "Content-Type": "application/json"},
        content=b'{"note": "x"}' if method in ("PUT", "PATCH") else None,
    )

    assert response.status_code == 200
    assert _sent_path(httpx_mock) == "/v1/users/REDACTED_EMAIL"


def test_a_streamed_post_gets_the_path_scanned(httpx_mock, vk):
    httpx_mock.add_response(
        method="POST",
        content=b"data: [DONE]\n\n",
        headers={"content-type": "text/event-stream"},
    )

    response = client.post(f"/v1/users/{EMAIL}/chat/completions", headers=vk, json={**CHAT, "stream": True})

    assert response.status_code == 200
    assert _sent_path(httpx_mock) == "/v1/users/REDACTED_EMAIL/chat/completions"


def test_the_json_rpc_branch_gets_the_path_scanned(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    httpx_mock.add_response(method="POST", json={"choices": []})

    response = client.post(f"/v1/users/{EMAIL}/chat/completions", headers=vk, json={**CHAT, "jsonrpc": "2.0"})

    assert response.status_code == 200
    assert _sent_path(httpx_mock) == "/v1/users/REDACTED_EMAIL/chat/completions"


def test_failopen_gets_the_path_scanned(httpx_mock, vk, monkeypatch):
    from llm_shield_proxy.engines.pii_engine import pii_engine

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    def boom(*_args, **_kwargs):
        raise RuntimeError("walk failed")

    monkeypatch.setattr(pii_engine, "redact_payload", boom)
    httpx_mock.add_response(method="POST", json={"choices": []})

    response = client.post(f"/v1/users/{EMAIL}/chat/completions", headers=vk, json=CHAT)

    assert response.status_code == 200
    assert _sent_path(httpx_mock) == "/v1/users/REDACTED_EMAIL/chat/completions"


def test_every_retry_and_the_failover_use_the_scanned_path(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", "https://fallback.example.net")
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "sk-fallback")
    monkeypatch.setattr("llm_shield_proxy.api.main.asyncio.sleep", _no_sleep)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/users/REDACTED_EMAIL/chat/completions", status_code=503)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/users/REDACTED_EMAIL/chat/completions", status_code=503)
    httpx_mock.add_response(
        method="POST", url="https://fallback.example.net/v1/users/REDACTED_EMAIL/chat/completions", json={"choices": []}
    )

    response = client.post(f"/v1/users/{EMAIL}/chat/completions", headers=vk, json=CHAT)

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 3


@pytest.mark.parametrize(
    ("segment", "entity"),
    [
        ("bob.smith%2540example.com", "EMAIL"),  # encoded twice: the ASGI server decodes once
        ("123-45-6789", "SSN"),
        ("%2B1%20415%20555%200100", "PHONE"),
        ("4111-1111-1111-1111", "CREDIT_CARD"),
    ],
)
def test_hostile_segments_are_caught(httpx_mock, vk, segment, entity):
    httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get(f"/v1/records/{segment}", headers=vk)

    assert response.status_code == 200
    assert _sent_path(httpx_mock).startswith("/v1/records/REDACTED_")


# Normal provider paths are never changed.


@pytest.mark.parametrize(
    "path",
    [
        "v1/chat/completions",
        "v1/files/file-abc123XYZ789/content",
        "v1/batches/batch_67f3a1b2c3d4e5f6a7b8c9d0/cancel",
        "v1/threads/thread_abc123/runs/run_def456/steps",
        "v1/vector_stores/vs_abc123/files/file-xyz789",
        "v1/fine_tuning/jobs/ftjob-abc123/events",
        "v1/models/ft:gpt-4o-mini-2024-07-18:acme::9xYz1234",
        "v1beta/models/gemini-1.5-pro-002:generateContent",
        "openai/deployments/gpt-4o-prod-eastus2/chat/completions",
        "model/anthropic.claude-3-5-sonnet-20241022-v2:0/invoke",
        "v1/responses/resp_67cb71b351908190a308f3859487620d06981a8637e6bc44",
        "api/chat",
    ],
)
def test_provider_paths_are_forwarded_unchanged(httpx_mock, vk, audit, path):
    httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get(f"/{path}", headers=vk)

    assert response.status_code == 200
    assert _sent_path(httpx_mock) == f"/{path}"
    assert _path_events(audit) == []


# Policy.


def test_block_refuses_the_request_and_forwards_nothing(httpx_mock, vk, monkeypatch, audit):
    _policy(monkeypatch, "block")

    response = client.post(f"/v1/users/{EMAIL}/chat/completions", headers=vk, json=CHAT)

    assert response.status_code == 400
    assert response.json()["error"]["type"] == "request_path_pii"
    assert EMAIL not in response.text
    assert httpx_mock.get_requests() == []
    assert _path_events(audit)[0]["action"] == "BLOCKED"


def test_pass_forwards_the_path_as_sent(httpx_mock, vk, monkeypatch, audit):
    _policy(monkeypatch, "pass")
    httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get(f"/v1/users/{EMAIL}", headers=vk)

    assert response.status_code == 200
    assert EMAIL in httpx_mock.get_requests()[0].url.path
    assert _path_events(audit) == []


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
    policies({"roles": {"strict": {"REQUEST_PATH_PII_POLICY": "block"}}, "virtual_keys": {key: "strict"}})

    response = client.get(f"/v1/users/{EMAIL}", headers=vk)

    assert response.status_code == 400
    assert httpx_mock.get_requests() == []


def test_a_changed_path_is_logged_once_per_route_without_its_value(httpx_mock, vk, caplog):
    from llm_shield_proxy.engines import request_scan

    request_scan._WARNED_ROUTES.clear()
    for _ in range(3):
        httpx_mock.add_response(method="GET", json={"ok": True})

    with caplog.at_level(logging.WARNING, logger="llm_shield_proxy.engines.request_scan"):
        for _ in range(3):
            client.get(f"/v1/users/{EMAIL}", headers=vk)

    lines = [r.getMessage() for r in caplog.records if r.name == "llm_shield_proxy.engines.request_scan"]
    assert len(lines) == 1
    assert "REQUEST_PATH_PII_POLICY" in lines[0]
    assert EMAIL not in caplog.text


def test_the_access_log_shows_the_scanned_path(caplog):
    from llm_shield_proxy.engines.request_scan import AccessLogPathFilter

    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", f"/v1/users/{EMAIL}?key={GOOGLE_KEY}&who={EMAIL}", "1.1", 200),
        None,
    )

    assert AccessLogPathFilter().filter(record) is True
    assert EMAIL not in record.getMessage()
    assert "/v1/users/REDACTED_EMAIL" in record.getMessage()


def test_a_very_long_target_is_not_written_to_the_access_log(monkeypatch):
    """Over MAX_LOGGED_TARGET_CHARS the target is neither scanned (the line is written on
    the event loop) nor written."""
    from llm_shield_proxy.engines.request_scan import MAX_LOGGED_TARGET_CHARS, AccessLogPathFilter

    calls = _count_detector_calls(monkeypatch)
    target = f"/v1/users/{EMAIL}/" + "a" * MAX_LOGGED_TARGET_CHARS
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:5000", "GET", target, "1.1", 200), None
    )

    AccessLogPathFilter().filter(record)

    assert EMAIL not in record.getMessage()
    assert "[path not logged: too long]" in record.getMessage()
    assert calls == []


def _access_line(target: str) -> str:
    """The access line uvicorn writes for `target`, through the real `uvicorn.access` logger."""
    records: list = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    access = logging.getLogger("uvicorn.access")
    handler, level, propagate = Keep(), access.level, access.propagate
    access.addHandler(handler)
    access.setLevel(logging.INFO)
    access.propagate = False
    try:
        access.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET", target, "1.1", 200)
    finally:
        access.removeHandler(handler)
        access.setLevel(level)
        access.propagate = propagate
    return " | ".join(record.getMessage() for record in records)


def _count_detector_calls(monkeypatch) -> list:
    from llm_shield_proxy.engines.pii_engine import pii_engine

    calls: list = []
    real = pii_engine.detect_spans

    def counting(text, *args, **kwargs):
        calls.append(len(text))
        return real(text, *args, **kwargs)

    monkeypatch.setattr(pii_engine, "detect_spans", counting)
    return calls


def test_a_logged_target_costs_one_detector_call_however_many_pieces_it_has(monkeypatch):
    """The access line is written on the event loop: one detector call per target, not one
    per segment or query piece. A 2 KB query of 500 short pairs cost 500+ calls."""
    calls = _count_detector_calls(monkeypatch)
    query = "&".join(f"{chr(97 + i % 26)}={i % 10}" for i in range(500))
    segments = "/".join(f"s{i}" for i in range(300))

    for target in (f"/x?{query}", f"/v1/{segments}", "/v1/chat/completions"):
        assert len(target) <= 2048
        calls.clear()
        _access_line(target)
        assert len(calls) <= 1, (target[:40], len(calls))


def test_the_access_line_scan_does_not_grow_with_the_query(monkeypatch):
    from llm_shield_proxy.engines import request_scan

    request_scan._CLEAN_TARGETS.clear()
    calls = _count_detector_calls(monkeypatch)
    _access_line("/health?" + "&".join(f"{chr(97 + i)}={i}" for i in range(5)))
    small = len(calls)
    calls.clear()
    large = "/health?" + "&".join(f"{chr(97 + i % 26)}={i % 10}" for i in range(500))
    assert len(large) <= request_scan.MAX_LOGGED_TARGET_CHARS
    _access_line(large)

    assert small == 1 and len(calls) == 1


def test_the_access_line_is_scanned_when_a_key_asks_for_it_under_a_global_pass(monkeypatch, policies):
    """Global pass, one role with redact: uvicorn's access logger has no request context,
    so the line is scanned whenever any key could need it."""
    _policy(monkeypatch, "pass")
    policies({"roles": {"strict": {"REQUEST_PATH_PII_POLICY": "redact"}}, "virtual_keys": {"vk-any": "strict"}})

    line = _access_line(f"/v1/users/{EMAIL}/files?user={EMAIL}")

    assert EMAIL not in line
    assert "/v1/users/REDACTED_EMAIL/files?user=REDACTED_EMAIL" in line


def test_the_access_line_is_written_as_sent_when_every_key_passes(monkeypatch, policies):
    """REQUEST_PATH_PII_POLICY=pass everywhere is the 1.8.0 behaviour."""
    _policy(monkeypatch, "pass")
    policies({"roles": {"open": {"REQUEST_PATH_PII_POLICY": "pass"}}, "virtual_keys": {"vk-any": "open"}})

    assert f"/v1/users/{EMAIL}/files" in _access_line(f"/v1/users/{EMAIL}/files")


def test_a_logged_target_is_scanned_under_a_global_redact_inside_a_request_whose_role_passes(monkeypatch, policies):
    """The global value decides, not the value of the request being handled: a role with
    pass under a global redact does not turn off the scan of log lines, and roles that set
    nothing take the global redact."""
    from llm_shield_proxy.engines.request_scan import target_for_log

    _policy(monkeypatch, "redact")
    policies({"roles": {"open": {"REQUEST_PATH_PII_POLICY": "pass"}, "plain": {}}, "virtual_keys": {"vk-any": "open"}})
    request_policy_ctx.set({"REQUEST_PATH_PII_POLICY": "pass"})

    logged = target_for_log(f"/v1/users/{EMAIL}/files")

    assert EMAIL not in logged
    assert "/v1/users/REDACTED_EMAIL/files" in logged


def test_the_error_line_before_the_scan_follows_a_per_key_redact_under_a_global_pass(vk, monkeypatch, policies, caplog):
    key = vk["Authorization"].removeprefix("Bearer ")
    _policy(monkeypatch, "pass")
    policies({"roles": {"strict": {"REQUEST_PATH_PII_POLICY": "redact"}}, "virtual_keys": {key: "strict"}})

    def boom(*_args, **_kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr("llm_shield_proxy.api.main.get_http_client", boom)
    local = TestClient(app, raise_server_exceptions=False)
    with patch.object(AuditLogger, "_enqueue_log") as enqueue, caplog.at_level(logging.ERROR):
        response = local.get(f"/v1/users/{EMAIL}", headers=vk)

    assert response.status_code == 500
    lines = [r.getMessage() for r in caplog.records if r.name == "llm_shield_proxy.api.main"]
    assert lines and all(EMAIL not in line for line in lines)
    assert any("/v1/users/REDACTED_EMAIL" in line for line in lines)
    assert EMAIL not in json.dumps([c.args for c in enqueue.call_args_list], default=str)


def test_an_unhandled_error_after_the_scan_names_the_scanned_path_with_its_slash(vk, monkeypatch, caplog):
    """After the scan the error line and the UNHANDLED_EXCEPTION record carry the scanned
    path, starting with "/" as before the scan and as in 1.8.0."""
    from llm_shield_proxy.api import main

    real = main.build_target_url
    calls: list = []

    def second_call_fails(base, path):
        calls.append(path)
        if len(calls) == 2:  # the first call is before the scan, the second after it
            raise RuntimeError("unexpected")
        return real(base, path)

    monkeypatch.setattr(main, "build_target_url", second_call_fails)
    local = TestClient(app, raise_server_exceptions=False)
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _s, entry: events.append(entry)):
        with caplog.at_level(logging.ERROR):
            response = local.get(f"/v1/users/{EMAIL}/files", headers=vk)

    assert response.status_code == 500 and len(calls) == 2
    [line] = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Unhandled exception")]
    assert "GET /v1/users/REDACTED_EMAIL/files " in line
    [record] = [e for e in events if e.get("event") == "UNHANDLED_EXCEPTION"]
    assert record["path"] == "/v1/users/REDACTED_EMAIL/files"
    assert EMAIL not in line + json.dumps(events)


def test_query_pairs_passed_to_the_entry_are_scanned(audit):
    """The provider routes drop the query today; a route that forwards one passes its pairs in."""
    from llm_shield_proxy.engines import request_scan

    scanned = request_scan.scan_request_sync(
        route=request_scan.ROUTE_CATCH_ALL,
        method="GET",
        path="v1beta/models/gemini-pro:streamGenerateContent",
        query=[("alt", "sse"), ("user", EMAIL)],
        headers={},
        raw_body=b"",
    )

    assert scanned.query == [("alt", "sse"), ("user", "REDACTED_EMAIL")]
    assert [(event["part"], event["segment_index"]) for event in _path_events(audit)] == [("query", 1)]


# Envoy ext_proc :path.


class _Stream:
    def __init__(self, requests):
        self.requests = requests
        self.responses = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _ext_proc_headers(pairs: list):
    headers = HeaderMap(headers=[HeaderValue(key=key, raw_value=value.encode()) for key, value in pairs])
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    [response] = stream.responses
    return response


@pytest.fixture
def ext_proc_settings(monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")


def _path_mutation(response):
    mutation = response.request_headers.response.header_mutation
    return {option.header.key: (option.header.raw_value or option.header.value.encode()).decode() for option in mutation.set_headers}


def test_ext_proc_rewrites_a_path_with_personal_data(ext_proc_settings, audit):
    response = _ext_proc_headers([(":path", "/v1/users/bob.smith%40example.com/files"), ("content-type", "application/json")])

    assert _path_mutation(response) == {":path": "/v1/users/REDACTED_EMAIL/files"}
    assert response.request_headers.response.clear_route_cache is True
    assert EMAIL not in json.dumps(audit)
    assert _path_events(audit)[0]["route"] == "ext_proc"


def test_ext_proc_scans_the_query_pair_by_pair(ext_proc_settings):
    response = _ext_proc_headers([(":path", "/v1beta/models/gemini-pro:streamGenerateContent?alt=sse&user=bob.smith%40example.com")])

    assert _path_mutation(response) == {":path": "/v1beta/models/gemini-pro:streamGenerateContent?alt=sse&user=REDACTED_EMAIL"}


def test_ext_proc_leaves_a_normal_path_and_query_alone(ext_proc_settings):
    response = _ext_proc_headers(
        [(":path", f"/v1beta/models/gemini-1.5-pro-002:streamGenerateContent?alt=sse&key={GOOGLE_KEY}")]
    )

    mutation = response.request_headers.response.header_mutation
    assert list(mutation.set_headers) == [] and list(mutation.remove_headers) == []


def test_ext_proc_block_answers_400(ext_proc_settings, monkeypatch):
    _policy(monkeypatch, "block")

    response = _ext_proc_headers([(":path", f"/v1/users/{EMAIL}")])

    assert betterproto.which_one_of(response, "response")[0] == "immediate_response"
    assert response.immediate_response.status.code == 400
    assert EMAIL not in response.immediate_response.body.decode()


def test_ext_proc_pass_leaves_the_path(ext_proc_settings, monkeypatch):
    _policy(monkeypatch, "pass")

    response = _ext_proc_headers([(":path", f"/v1/users/{EMAIL}")])

    assert list(response.request_headers.response.header_mutation.set_headers) == []


async def _no_sleep(_seconds: float) -> None:
    return None


# What the URL scan acts on: personal data, not credentials, not pieces of longer ids.


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _jwt(claims: dict) -> str:
    """A JWT-shaped token (not signed), built at run time."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    return ".".join([header, _b64url(json.dumps(claims).encode()), "s" + "ig" * 20])


AWS_KEY_ID = "AK" + "IA" + "IOSFODNN7" + "EXAMPLX"
GITHUB_TOKEN = "gh" + "p_" + "a1B2" * 9
OPENROUTER_ID = "gen-" + "1743464097" + "-8jzPde0IgxLd6GncfBAe"


def _presigned_query() -> str:
    credential = quote(f"{AWS_KEY_ID}/20250101/us-east-1/s3/aws4_request", safe="")
    return (
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + credential + "&X-Amz-Date=20250101T000000Z"
        "&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=" + "ab12" * 16
    )


@pytest.mark.parametrize(
    "target",
    [
        lambda: "/model/anthropic.claude-3/invoke?" + _presigned_query(),
        lambda: "/v1/realtime?access_token=" + _jwt({"sub": "1234", "email": EMAIL}),
        lambda: "/v1/files?token=" + GITHUB_TOKEN,
        lambda: "/api/v1/generation?id=" + OPENROUTER_ID,
        lambda: "/api/v1/generation/" + OPENROUTER_ID,
        lambda: "/v1/chat/completions/chatcmpl-1743464097-8abc",
    ],
    ids=["presigned-s3", "jwt-access-token", "github-token", "openrouter-query", "openrouter-path", "chatcmpl-path"],
)
def test_ext_proc_leaves_credentials_and_ids_in_the_url_alone(ext_proc_settings, audit, target):
    """A credential in a URL is meant for the upstream, and a phone-shaped run inside a
    longer id is part of the id: rewriting either broke the call (403 or not found)."""
    response = _ext_proc_headers([(":path", target())])

    mutation = response.request_headers.response.header_mutation
    assert mutation is None or list(mutation.set_headers) == []
    assert _path_events(audit) == []


@pytest.mark.parametrize(
    "target, expected",
    [
        ("/v1/users/415-555-0100/files", "/v1/users/REDACTED_PHONE/files"),
        ("/v1/sms?to=%2B1%20415%20555%200100", "/v1/sms?to=REDACTED_PHONE"),
        ("/v1/organization/audit_logs?actor_emails[]=admin%40example.com", "/v1/organization/audit_logs?actor_emails[]=REDACTED_EMAIL"),
        ("/v1/pay?card=4111-1111-1111-1111", "/v1/pay?card=REDACTED_CREDIT_CARD"),
    ],
)
def test_ext_proc_still_redacts_personal_data_in_the_url(ext_proc_settings, target, expected):
    assert _path_mutation(_ext_proc_headers([(":path", target)])) == {":path": expected}


def test_the_catch_all_forwards_a_credential_or_a_long_id_in_the_path_unchanged(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"ok": True}, is_reusable=True)

    for segment in (GITHUB_TOKEN, OPENROUTER_ID, _jwt({"sub": "1"})):
        response = client.get(f"/v1/things/{segment}/content", headers=vk)
        assert response.status_code == 200
        assert segment in httpx_mock.get_requests()[-1].url.path
    assert _path_events(audit) == []


def test_a_logged_target_still_hides_a_credential(monkeypatch):
    """A log line breaks no provider call, so a credential is replaced there."""
    line = _access_line("/v1/realtime?access_token=" + _jwt({"sub": "1234"}))

    assert "access_token=REDACTED_JWT_TOKEN" in line


@pytest.mark.parametrize("name, expected", [("INT#ID", "REDACTED_INT_ID"), ("a/b?c", "REDACTED_A_B_C"), ("WHO\\", "REDACTED_WHO_")])
def test_a_custom_pattern_name_cannot_break_the_url(httpx_mock, vk, monkeypatch, name, expected):
    """The entity type written into a URL is letters, digits and underscores only."""
    import re

    from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine

    base = pii_engine._global_strict_profile
    profile = CompiledProfile(
        name="global_strict",
        tier1_patterns=list(base.tier1_patterns) + [(name, re.compile(r"EMP-\d{6}"))],
        tier3_ner_entities=set(base.tier3_ner_entities),
    )
    monkeypatch.setattr(pii_engine, "_global_strict_profile", profile)
    monkeypatch.setattr(pii_engine, "get_profile", lambda _key: profile)
    httpx_mock.add_response(json={"ok": True})

    response = client.get("/v1/files/EMP-123456/content", headers=vk)

    assert response.status_code == 200
    assert httpx_mock.get_requests()[0].url.path == f"/v1/files/{expected}/content"


def test_ext_proc_keeps_the_bytes_of_a_segment_it_does_not_change():
    """A raw :path that is not UTF-8: the segment with a finding changes, the others keep
    their bytes exactly (they used to become U+FFFD)."""
    headers = HeaderMap(headers=[HeaderValue(key=":path", raw_value=b"/v1/\xff\xfeid/bob.smith@example.com?q=\xe9")])
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    [response] = stream.responses

    [option] = response.request_headers.response.header_mutation.set_headers
    assert option.header.key == ":path"
    assert option.header.raw_value == b"/v1/\xff\xfeid/REDACTED_EMAIL?q=\xe9"


@pytest.mark.parametrize(
    "raw",
    [b"bob@x.io\n", b"john.doe@example.com\r\n", b"555-123-4567\r\n", b"\xffbob.smith@example.com"],
    ids=["email-newline", "email-crlf", "phone-crlf", "one-stray-byte"],
)
def test_a_base64_value_with_a_line_break_or_one_stray_byte_is_caught(raw):
    from llm_shield_proxy.engines.request_scan import scan_path

    new_path, findings = scan_path(f"/v1/users/{_b64url(raw)}/files")

    assert findings and new_path == "/v1/users/REDACTED_BASE64_OBFUSCATED_PII/files"


@pytest.mark.parametrize("change", ["replaced", "appended_in_place"])
def test_a_segment_cached_as_clean_is_scanned_again_when_the_patterns_change(monkeypatch, change):
    """The clean-segment cache is keyed by the patterns themselves, not by the identity of
    a list that can be replaced (and whose id can be reused) or changed in place."""
    import re

    from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine
    from llm_shield_proxy.engines.request_scan import scan_path

    segment_path = "/v1/files/EMP-778899/content"
    assert scan_path(segment_path) == (segment_path, [])  # cached as clean
    base = pii_engine._global_strict_profile
    pattern = ("EMPLOYEE_ID", re.compile(r"EMP-\d{6}"))
    if change == "replaced":
        profile = CompiledProfile(
            name=base.name, tier1_patterns=list(base.tier1_patterns) + [pattern], tier3_ner_entities=set(base.tier3_ner_entities)
        )
        monkeypatch.setattr(pii_engine, "_global_strict_profile", profile)
    else:
        # The same list object, changed in place: a cache keyed by the list's id() would
        # still answer "clean". Its contents are put back afterwards.
        saved = list(base.tier1_patterns)
        base.tier1_patterns.append(pattern)

    try:
        new_path, findings = scan_path(segment_path)
    finally:
        if change != "replaced":
            base.tier1_patterns[:] = saved

    assert new_path == "/v1/files/REDACTED_EMPLOYEE_ID/content" and findings


def test_query_pairs_passed_to_the_entry_leave_credentials_and_long_ids_alone(audit):
    """The pairs a provider route will forward (#250 passes them in) follow the same rules
    as the ext_proc query: credentials and pieces of longer ids are not acted on."""
    from llm_shield_proxy.engines import request_scan

    pairs = [("alt", "sse"), ("key", GOOGLE_KEY), ("token", GITHUB_TOKEN), ("id", OPENROUTER_ID), ("user", EMAIL)]
    scanned = request_scan.scan_request_sync(
        route=request_scan.ROUTE_CATCH_ALL, method="GET", path="v1beta/models/gemini-pro:streamGenerateContent",
        query=pairs, headers={}, raw_body=b"",
    )

    assert scanned.query == pairs[:4] + [("user", "REDACTED_EMAIL")]


# One audit record per URL part, however many findings it has.


def test_a_path_with_many_findings_writes_one_record(httpx_mock, vk, audit):
    """A 2,000-segment path of emails is one request: one REQUEST_PATH_PII record with the
    count and the first indexes, not one record per segment (the audit queue holds 10,000
    and drops other requests' records when full)."""
    httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get("/v1/" + "/".join(["a@b.co"] * 2000), headers=vk)

    assert response.status_code == 200
    assert len(_path_events(audit)) == 1
    [event] = _path_events(audit)
    assert event["part"] == "path" and event["findings"] == 2000
    assert event["segment_index"] == 1
    assert event["segment_indexes"] == list(range(1, 21))
    assert event["entity_types"] == ["EMAIL"]


def test_ext_proc_writes_one_record_per_url_part(ext_proc_settings, audit):
    target = "/v1/" + "/".join(["a@b.co"] * 3000) + "?" + "&".join(f"u{i}=a@b.co" for i in range(50)) + "&alt=sse"

    response = _ext_proc_headers([(":path", target)])

    assert _path_mutation(response)[":path"].endswith("&alt=sse")
    events = _path_events(audit)
    assert [(event["part"], event["findings"], len(event["segment_indexes"])) for event in events] == [
        ("path", 3000, 20),
        ("query", 50, 20),
    ]
    assert all(event["route"] == "ext_proc" and event["action"] == "REDACTED" for event in events)


def test_a_blocked_path_with_many_findings_writes_one_record(httpx_mock, vk, audit, monkeypatch):
    _policy(monkeypatch, "block")

    response = client.get("/v1/" + "/".join(["a@b.co"] * 500), headers=vk)

    assert response.status_code == 400
    [event] = _path_events(audit)
    assert event["action"] == "BLOCKED" and event["findings"] == 500
    assert httpx_mock.get_requests() == []


# Log targets hide what the forwarded URL scan replaces, base64 included.


def _b64std(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


_LOG_VALUES = [
    ("email", EMAIL),
    ("ssn", "123-45-" + "6789"),
    ("phone", "(415) 555-" + "0142"),
    ("card", "4111 1111 " + "1111 1111"),
]


@pytest.mark.parametrize("kind, value", _LOG_VALUES, ids=[kind for kind, _ in _LOG_VALUES])
@pytest.mark.parametrize("encode", [_b64url, _b64std], ids=["base64url", "base64"])
@pytest.mark.parametrize("place", ["first", "middle", "last", "query"])
def test_a_logged_target_hides_a_base64_value_the_forwarded_scan_replaces(kind, value, encode, place):
    from llm_shield_proxy.engines.request_scan import scan_path, scan_query_string, target_for_log

    encoded = encode(value.encode("utf-8"))
    if "/" in encoded or "+" in encoded:
        pytest.skip("a base64 value holding / or + is split by the URL itself")
    target = {
        "first": f"/{encoded}/files",
        "middle": f"/v1/users/{encoded}/files",
        "last": f"/v1/users/{encoded}",
        "query": f"/v1/files?limit=20&email={quote(encoded, safe='')}&order=desc",
    }[place]
    path, _, query = target.partition("?")
    forwarded = scan_query_string(query)[0] if query else scan_path(path)[0]
    assert encoded not in forwarded  # the forwarding scan replaces it

    line = _access_line(target)

    assert encoded not in line and encoded.rstrip("=") not in line
    assert "REDACTED_BASE64_OBFUSCATED_PII" in line
    assert target_for_log(target) in line


def test_a_logged_target_keeps_its_separators_around_a_base64_value():
    from llm_shield_proxy.engines.request_scan import target_for_log

    encoded = _b64url(EMAIL.encode())

    assert target_for_log(f"/v1/users/{encoded}/files?alt=sse&id={encoded}") == (
        "/v1/users/REDACTED_BASE64_OBFUSCATED_PII/files?alt=sse&id=REDACTED_BASE64_OBFUSCATED_PII"
    )


def test_a_header_refused_get_records_no_base64_value_in_its_traffic_record(httpx_mock, vk, audit, monkeypatch):
    """Refused before its path scan: PROXY_TRAFFIC_EVENT names the target scanned for a log line."""
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")
    encoded = _b64url(EMAIL.encode())

    response = client.get(f"/v1/users/{encoded}/files", headers={**vk, "X-Customer": EMAIL})

    assert response.status_code == 400
    [event] = [event for event in audit if event.get("event") == "PROXY_TRAFFIC_EVENT"]
    assert event["path"] == "v1/users/REDACTED_BASE64_OBFUSCATED_PII/files"
    assert encoded not in json.dumps(audit)


# The forwarding URL scan: bounded detector work per URL, and a URL the client can send.


def _count_url_scans(monkeypatch) -> list:
    from llm_shield_proxy.engines import request_scan

    calls: list = []
    real = request_scan.identifier_entities

    def counting(text, *args, **kwargs):
        calls.append(len(text))
        return real(text, *args, **kwargs)

    monkeypatch.setattr(request_scan, "identifier_entities", counting)
    request_scan._CLEAN_SEGMENTS.clear()
    return calls


@pytest.mark.parametrize(
    "target",
    [
        "/v1/" + "/".join(f"s{i}" for i in range(3000)),
        "/v1/files?" + "&".join(f"k{i}=v{i}" for i in range(2000)),
        "/v1/files?" + "&".join(f"k{i}=1" for i in range(2000)),
    ],
    ids=["many_segments", "many_pairs", "many_names_one_value"],
)
def test_ext_proc_url_scan_makes_a_bounded_number_of_detector_calls(ext_proc_settings, monkeypatch, target):
    """One detector call per piece cost 1 to 2 s for a 58 KiB :path. At most
    MAX_URL_PIECES_ONE_BY_ONE pieces are scanned one by one; the rest take one call."""
    from llm_shield_proxy.engines.request_scan import MAX_URL_PIECES_ONE_BY_ONE

    calls = _count_url_scans(monkeypatch)

    response = _ext_proc_headers([(":path", target)])

    assert list(response.request_headers.response.header_mutation.set_headers) == []
    assert 0 < len(calls) <= MAX_URL_PIECES_ONE_BY_ONE + 1, len(calls)


def test_ext_proc_a_repeated_query_pair_is_scanned_once(ext_proc_settings, monkeypatch):
    calls = _count_url_scans(monkeypatch)

    _ext_proc_headers([(":path", "/v1/files?" + "&".join(["a=1"] * 5000))])

    assert len(calls) <= 4, len(calls)


def test_personal_data_after_the_pieces_scanned_one_by_one_refuses_the_request(httpx_mock, vk, audit):
    """It cannot be put in its place without one call per piece, so it is refused, never
    forwarded: 414, naming the setting."""
    from llm_shield_proxy.engines.request_scan import MAX_URL_PIECES_ONE_BY_ONE

    path = "/v1/" + "/".join(f"s{i}" for i in range(MAX_URL_PIECES_ONE_BY_ONE + 50)) + f"/{EMAIL}"

    response = client.get(path, headers=vk)

    assert response.status_code == 414
    assert "REQUEST_PATH_PII_POLICY" in response.json()["error"]["message"]
    assert httpx_mock.get_requests() == []
    [event] = _path_events(audit)
    assert event["action"] == "BLOCKED" and event["entity_types"] == ["EMAIL"]
    assert EMAIL not in json.dumps(audit)


def test_ext_proc_personal_data_after_the_pieces_scanned_one_by_one_is_refused(ext_proc_settings):
    target = "/v1/files?" + "&".join(f"k{i}=v{i}" for i in range(400)) + "&user=bob.smith%40example.com"

    response = _ext_proc_headers([(":path", target)])

    assert response.immediate_response.status.code == 414
    assert EMAIL not in response.immediate_response.body.decode()


def test_a_path_that_redaction_makes_too_long_to_send_is_refused_with_414(httpx_mock, vk, audit):
    """Markers are longer than short values: a long path could pass the HTTP client's URL
    limit after redaction (a 500 before). It is refused, naming the setting."""
    path = "/v1/" + "x" * 62000 + "/" + "/".join(["a@b.co"] * 400)
    assert len(path) < 65000 < len(path) + 400 * len("REDACTED_EMAIL")

    response = client.get(path, headers=vk)

    assert response.status_code == 414
    assert "REQUEST_PATH_PII_POLICY" in response.json()["error"]["message"]
    assert httpx_mock.get_requests() == []
