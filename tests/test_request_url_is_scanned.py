"""The URL path and query are scanned once, piece by piece, before they are forwarded or written.

1.8.0 forwarded the path as sent, and the Envoy ext_proc listener left `:path` and its query
alone; the access line, error lines and the traffic record named the path and query as sent.
Now REQUEST_PATH_PII_POLICY decides: `redact` replaces each path segment, query name or value
with personal data by `REDACTED_<TYPE>`, `block` answers 400, `pass` is 1.8.0. Every piece is
scanned on its own, digits-only pieces are ids, a URL past 128 pieces or 8,192 characters is
answered 414, and the forwarded URL, the access line and the records use the one result.
"""

from __future__ import annotations

import asyncio
import base64
import http.client
import json
import logging
import re
from typing import Iterator
from unittest.mock import patch
from urllib.parse import quote

import betterproto
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.ext_proc_pb import HeaderMap, HeaderValue, HttpHeaders, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine
from llm_shield_proxy.observability.audit import AuditLogger
from tests.fault_harness import ProxyServer, StubProvider

OPENAI = "https://api.openai.com"
EMAIL = "bob.smith@example.com"
PHONE = "415-555-0132"
GITHUB_TOKEN = "gh" + "p_" + "a1B2" * 9  # built at run time: no token-shaped literal in the source
OPENROUTER_ID = "gen-" + "1743464097" + "-8jzPde0IgxLd6GncfBAe"
GOOGLE_KEY = "AI" + "za" + "SyA-1234567890abcdefghijklmnopqrstu"

client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-url-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "redact")
    for name in ("ENABLE_FINOPS_METERING", "ENABLE_RETRY_FAILOVER", "ENABLE_CANARY_TRIPWIRE", "ENABLE_BLAST_RADIUS_LIMITS"):
        monkeypatch.setattr(settings, name, False)
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _url_events(events: list) -> list:
    return [event for event in events if event.get("event") == "REQUEST_PATH_PII"]


def _traffic_path(events: list) -> str:
    [event] = [event for event in events if event.get("event") == "PROXY_TRAFFIC_EVENT"]
    return event["path"]


def _sent(httpx_mock) -> str:
    request = httpx_mock.get_requests()[-1]
    return request.url.raw_path.decode("ascii")


# The catch-all: path segment and query value, per policy.


@pytest.mark.parametrize("policy", ["redact", "block", "pass"])
def test_personal_data_in_a_path_segment_follows_the_policy(httpx_mock, vk, audit, monkeypatch, caplog, policy):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", policy)
    if policy != "block":
        httpx_mock.add_response(method="GET", json={"ok": True})

    with caplog.at_level(logging.DEBUG):
        response = client.get(f"/v1/users/{EMAIL}/files", headers=vk)

    # No proxy log line holds the value (the test client's own request line is not the proxy's).
    logged = [r.getMessage() for r in caplog.records if "http://testserver/" not in r.getMessage()]
    assert policy == "pass" or not [line for line in logged if EMAIL in line or quote(EMAIL) in line]

    if policy == "redact":
        assert response.status_code == 200
        assert _sent(httpx_mock) == "/v1/users/REDACTED_EMAIL/files"
        [event] = _url_events(audit)
        assert (event["part"], event["segment_indexes"], event["entity_types"]) == ("path", [2], ["EMAIL"])
        assert _traffic_path(audit) == "v1/users/REDACTED_EMAIL/files"
    elif policy == "block":
        assert response.status_code == 400
        assert response.json()["error"]["type"] == "request_path_pii"
        assert httpx_mock.get_requests() == []
        assert _traffic_path(audit) == "[path not recorded]"
    else:
        assert _sent(httpx_mock) == f"/v1/users/{quote(EMAIL, safe='@')}/files"
        assert _url_events(audit) == []
    assert EMAIL not in json.dumps(response.json()) + json.dumps(_url_events(audit))


@pytest.mark.parametrize("policy", ["redact", "block", "pass"])
def test_personal_data_in_a_query_value_follows_the_policy(httpx_mock, vk, audit, monkeypatch, policy):
    """On the provider routes QUERY_FORWARD decides which pairs may be forwarded; the URL scan
    drops a pair with personal data (redact) or refuses the request (block)."""
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", policy)
    if policy != "block":
        httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get(f"/v1/files?limit=5&after={quote(PHONE)}&user={quote(EMAIL)}", headers=vk)

    if policy == "block":
        assert response.status_code == 400 and httpx_mock.get_requests() == []
        assert PHONE not in response.text and EMAIL not in response.text
    else:
        assert response.status_code == 200 and _sent(httpx_mock) == "/v1/files?limit=5"
    if policy == "pass":
        assert _url_events(audit) == []
    else:
        [event] = _url_events(audit)
        assert (event["part"], event["segment_indexes"], event["findings"]) == ("query", [1, 2], 2)
        assert event["action"] == ("BLOCKED" if policy == "block" else "REDACTED")


def test_a_request_refused_after_the_url_scan_records_the_scanned_path(httpx_mock, vk, audit, monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "block")

    response = client.get(f"/v1/users/{EMAIL}", headers={**vk, "X-End-User": "dan.brown@example.com"})

    assert response.status_code == 400 and _traffic_path(audit) == "v1/users/REDACTED_EMAIL"


def test_ids_and_credentials_in_the_url_reach_the_provider_unchanged(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"ok": True}, is_reusable=True)

    for segment in (GITHUB_TOKEN, OPENROUTER_ID, "file-abc123XYZ789", "2024-01-15"):
        response = client.get(f"/v1/things/{segment}/content?limit=20", headers=vk)
        assert response.status_code == 200
        assert _sent(httpx_mock) == f"/v1/things/{segment}/content?limit=20"
    assert _url_events(audit) == []


# D1, D2: every piece on its own; digits-only pieces are ids; one fixed cap.


@pytest.mark.parametrize("value", [PHONE, "123-45-6789", "4111-1111-1111-1111", EMAIL])
@pytest.mark.parametrize("where", ["path", "query"])
def test_personal_data_after_many_numbers_never_reaches_the_provider(httpx_mock, vk, audit, value, where):
    """A number before the value used to be joined to it, and the joined match was dropped."""
    ids = [str(1000 + i) for i in range(60)]
    if where == "path":
        target = "/v1/items/" + "/".join(ids) + "/" + quote(value)
    else:
        target = "/v1/items?" + "&".join(f"i={i}" for i in ids[:60]) + "&i=" + quote(value)
    httpx_mock.add_response(method="GET", json={"ok": True})

    response = client.get(target, headers=vk)

    assert response.status_code == 200
    assert value not in _sent(httpx_mock) and quote(value) not in _sent(httpx_mock)
    assert len(_url_events(audit)) == 1


def test_a_list_of_ids_under_the_cap_is_forwarded_unchanged_every_time(httpx_mock, vk, audit):
    """Numbers next to numbers (card-shaped, zip codes, 3 and 4 digit groups) are ids, and the
    answer does not depend on what the process scanned before."""
    ids = ["4111111111111111", "94103", "1299", "415", "555", "0132", "4111", "1111", "1111", "1111"] * 6
    target = "/v1/items/" + "/".join(ids) + "?limit=50"
    httpx_mock.add_response(method="GET", json={"ok": True}, is_reusable=True)

    for _ in range(2):
        response = client.get(target, headers=vk)
        assert response.status_code == 200 and _sent(httpx_mock) == target
    assert _url_events(audit) == []


@pytest.mark.parametrize("policy", ["redact", "block", "pass"])
@pytest.mark.parametrize("shape", ["pieces", "characters"])
def test_a_url_past_the_cap_is_answered_414_every_time(httpx_mock, vk, audit, monkeypatch, policy, shape):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", policy)
    target = "/v1/items/" + ("/".join(str(i) for i in range(130)) if shape == "pieces" else "a" * 8200)
    if policy == "pass":
        httpx_mock.add_response(method="GET", json={"ok": True}, is_reusable=True)

    for _ in range(2):
        response = client.get(target, headers=vk)
        assert response.status_code == (200 if policy == "pass" else 414)
    if policy != "pass":
        assert response.json()["error"]["type"] == "request_path_pii"
        assert "REQUEST_PATH_PII_POLICY" in response.json()["error"]["message"]
        assert httpx_mock.get_requests() == []


def test_many_findings_write_one_record_per_url_part(httpx_mock, vk, audit):
    httpx_mock.add_response(method="GET", json={"ok": True})
    emails = [f"user{i}@example.com" for i in range(30)]

    client.get("/v1/" + "/".join(emails) + "?" + "&".join(f"e={e}" for e in emails), headers=vk)

    path_event, query_event = _url_events(audit)
    assert (path_event["findings"], len(path_event["segment_indexes"])) == (30, 20)
    assert (query_event["findings"], query_event["segment_indexes"][:2]) == (30, [0, 1])


def test_a_custom_pattern_name_cannot_break_the_url(httpx_mock, vk, monkeypatch):
    base = pii_engine._global_strict_profile
    profile = CompiledProfile(
        name="global_strict",
        tier1_patterns=list(base.tier1_patterns) + [("INT#ID/x?", re.compile(r"EMP-\d{6}"))],
        tier3_ner_entities=set(base.tier3_ner_entities),
    )
    monkeypatch.setattr(pii_engine, "get_profile", lambda _key: profile)
    httpx_mock.add_response(json={"ok": True})

    assert client.get("/v1/files/EMP-123456/content", headers=vk).status_code == 200
    assert _sent(httpx_mock) == "/v1/files/REDACTED_INT_ID_X_/content"


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_url_scan_error_answers_503_and_forwards_nothing(httpx_mock, vk, audit, monkeypatch, mode):
    from llm_shield_proxy.engines import url_scan

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(url_scan, "identifier_entities", lambda *_a, **_k: 1 / 0)

    response = client.get("/v1/users/someone/files", headers=vk)

    assert response.status_code == 503 and httpx_mock.get_requests() == []
    assert _traffic_path(audit) == "[path not recorded]"


def test_an_unhandled_error_after_the_scan_names_the_scanned_path(vk, monkeypatch, caplog):
    from llm_shield_proxy.api import main

    real = main.build_target_url
    calls: list = []

    def second_call_fails(base, path):
        calls.append(path)
        if len(calls) == 2:  # the first call is before the scan, the second after it
            raise RuntimeError("unexpected")
        return real(base, path)

    monkeypatch.setattr(main, "build_target_url", second_call_fails)
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _s, entry: events.append(entry)):
        with caplog.at_level(logging.ERROR):
            response = client.get(f"/v1/users/{EMAIL}/files", headers=vk)

    assert response.status_code == 500
    [line] = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Unhandled exception")]
    assert "GET /v1/users/REDACTED_EMAIL/files " in line
    [record] = [e for e in events if e.get("event") == "UNHANDLED_EXCEPTION"]
    assert record["path"] == "/v1/users/REDACTED_EMAIL/files"
    assert EMAIL not in caplog.text + json.dumps(events)


# The access line: the stored result, never a scan of its own.


@pytest.fixture(scope="module")
def served() -> Iterator[tuple]:
    stub = StubProvider()
    settings.ENABLE_EXT_PROC = False
    server = ProxyServer(app)
    yield server, stub
    server.stop()
    stub.close()


@pytest.fixture
def access_lines(served, vk, monkeypatch):
    server, stub = served

    async def ok(connection):
        await connection.json_reply({"ok": True})

    stub.reset(ok)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    lines: list = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(record.getMessage())  # type: ignore[method-assign]
    access = logging.getLogger("uvicorn.access")
    level = access.level
    access.setLevel(logging.INFO)
    access.addHandler(handler)

    def get(target: str, headers: dict = vk) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=30)
        connection.request("GET", target, headers=headers)
        status = connection.getresponse().status
        connection.close()
        return status

    yield get, lines, stub
    access.removeHandler(handler)
    access.setLevel(level)


@pytest.mark.parametrize(
    "target, expected, forwarded",
    [
        (f"/v1/logs/2024/{PHONE}", "/v1/logs/2024/REDACTED_PHONE", "/v1/logs/2024/REDACTED_PHONE"),
        (
            f"/v1/tenants/1001/123-45-6789?limit=5&to={quote(EMAIL)}",
            "/v1/tenants/1001/REDACTED_SSN?limit=5&to=REDACTED_EMAIL",
            "/v1/tenants/1001/REDACTED_SSN?limit=5",
        ),
        ("/v1/files?limit=5&token=" + GITHUB_TOKEN, "/v1/files?limit=5&token=REDACTED_GITHUB_PAT", "/v1/files?limit=5"),
        ("/v1/models?limit=5&key=" + GOOGLE_KEY, "/v1/models?limit=5&key=REDACTED_CREDENTIAL", "/v1/models?limit=5"),
    ],
)
def test_the_access_line_writes_the_scanned_target(access_lines, monkeypatch, target, expected, forwarded):
    from llm_shield_proxy.engines import url_scan

    get, lines, stub = access_lines
    calls: list = []
    real = url_scan.identifier_entities
    monkeypatch.setattr(url_scan, "identifier_entities", lambda *a, **k: calls.append(1) or real(*a, **k))

    assert get(target) == 200
    [line] = lines
    assert f'"GET {expected} HTTP/1.1" 200' in line
    assert stub.requests[0]["path"] == forwarded
    for value in (PHONE, EMAIL, quote(EMAIL), GITHUB_TOKEN, GOOGLE_KEY):
        assert value not in line
    # The pieces were scanned once, by the request scan; the log line added no detector call.
    assert len(calls) == len([p for p in re.split(r"[/?&=]", target) if p and not p.isdigit()])


def test_the_access_line_of_a_request_refused_before_the_scan_names_no_path(access_lines):
    get, lines, _stub = access_lines

    assert get(f"/v1/users/{EMAIL}", headers={"Authorization": "Bearer wrong"}) == 401
    assert get("/health") == 200
    assert '"GET [path not recorded] HTTP/1.1" 401' in lines[0]
    assert '"GET /health HTTP/1.1" 200' in lines[1]


def test_a_key_that_redacts_under_a_global_pass_gets_its_access_line_scanned(access_lines, monkeypatch):
    get, lines, _stub = access_lines
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "pass")

    assert get(f"/v1/users/{EMAIL}", headers={"Authorization": "Bearer wrong"}) == 401
    monkeypatch.setattr(settings, "_flattened_policies", {"strict": {"REQUEST_PATH_PII_POLICY": "redact"}})
    assert get(f"/v1/users/{EMAIL}", headers={"Authorization": "Bearer wrong"}) == 401

    assert f"/v1/users/{quote(EMAIL)}" in lines[0]  # every key passes: written as sent, as in 1.8.0
    assert '"GET [path not recorded] HTTP/1.1" 401' in lines[1]


def test_the_access_log_filter_is_attached():
    from llm_shield_proxy.engines.url_scan import AccessLogPathFilter

    assert [f for f in logging.getLogger("uvicorn.access").filters if isinstance(f, AccessLogPathFilter)]


# Envoy ext_proc `:path`.


class _Stream:
    def __init__(self, requests):
        self.requests = requests
        self.responses: list = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response):
        self.responses.append(response)


def _ext_proc(path: bytes):
    headers = HeaderMap(headers=[HeaderValue(key=":path", raw_value=path), HeaderValue(key=":method", raw_value=b"GET")])
    stream = _Stream([ProcessingRequest(request_headers=HttpHeaders(headers=headers))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]
    [response] = stream.responses
    return response


def _new_path(response):
    mutation = response.request_headers.response.header_mutation
    paths = [o.header.raw_value for o in (mutation.set_headers if mutation else []) if o.header.key == ":path"]
    return paths[0] if paths else None


@pytest.fixture
def ext_proc(monkeypatch):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")


@pytest.mark.parametrize("policy", ["redact", "block", "pass"])
def test_ext_proc_follows_the_policy_for_a_path_segment_and_a_query_value(ext_proc, audit, monkeypatch, policy):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", policy)

    response = _ext_proc(b"/v1/users/bob.smith%40example.com/files?alt=sse&to=%2B1%20415%20555%200132")

    if policy == "redact":
        assert _new_path(response) == b"/v1/users/REDACTED_EMAIL/files?alt=sse&to=REDACTED_PHONE"
        assert response.request_headers.response.clear_route_cache is True
        assert [(e["route"], e["part"]) for e in _url_events(audit)] == [("ext_proc", "path"), ("ext_proc", "query")]
    elif policy == "block":
        assert betterproto.which_one_of(response, "response")[0] == "immediate_response"
        assert response.immediate_response.status.code == 400
        assert b"bob.smith" not in response.immediate_response.body
    else:
        assert _new_path(response) is None and _url_events(audit) == []


def test_ext_proc_after_many_numbers_and_past_the_cap(ext_proc):
    ids = "/".join(str(1000 + i) for i in range(100))
    redacted = _ext_proc(f"/v1/{ids}/415-555-0132".encode())
    refused = _ext_proc(f"/v1/{ids}/{ids}".encode())

    assert _new_path(redacted) == f"/v1/{ids}/REDACTED_PHONE".encode()
    assert refused.immediate_response.status.code == 414


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


@pytest.mark.parametrize(
    "target",
    [
        "/b/input.jsonl?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
        + quote("AK" + "IA" + "IOSFODNN7EXAMPLX/20250101/us-east-1/s3/aws4_request", safe="")
        + "&X-Amz-Signature=" + "ab12" * 16,
        "/v1/realtime?access_token=" + ".".join([_b64url(b'{"alg":"HS256"}'), _b64url(b'{"sub":"1"}'), "s" + "ig" * 20]),
        "/v1/files?token=" + GITHUB_TOKEN,
        "/api/v1/generation?id=" + OPENROUTER_ID,
        "/v1beta/models/gemini-1.5-pro:streamGenerateContent?alt=sse&key=" + GOOGLE_KEY,
    ],
    ids=["presigned-s3", "jwt-access-token", "github-token", "openrouter-id", "gemini-key"],
)
def test_ext_proc_leaves_credentials_and_ids_alone(ext_proc, audit, target):
    assert _new_path(_ext_proc(target.encode())) is None
    assert _url_events(audit) == []


def test_ext_proc_keeps_the_bytes_of_pieces_it_does_not_change(ext_proc):
    response = _ext_proc(b"/v1/\xff\xfeid/bob.smith@example.com?q=\xe9")

    assert _new_path(response) == b"/v1/\xff\xfeid/REDACTED_EMAIL?q=\xe9"


def test_ext_proc_a_url_scan_error_answers_503(ext_proc, monkeypatch):
    from llm_shield_proxy.engines import url_scan

    monkeypatch.setattr(url_scan, "identifier_entities", lambda *_a, **_k: 1 / 0)

    assert _ext_proc(b"/v1/users/someone").immediate_response.status.code == 503
