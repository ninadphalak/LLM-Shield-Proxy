"""REQUEST_PATH_PII_POLICY covers the path and query of a base URL the client sends.

X-Upstream-Base-Url and X-Shield-Fallback-Url carry a base URL whose path is joined with the
request's own path. Both parts follow the same policy, before any provider call.

HTTP in; the provider is pytest-httpx. No network is used.
"""

from __future__ import annotations

import logging
import re
import time
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import url_scan
from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

client = TestClient(app, raise_server_exceptions=False)
RESOLVE = main._resolve_and_validate_hostname

PERSON = "jane.doe@example.com"
HOST = "https://provider.example"
PINNED = "https://93.184.216.34"
PRIMARY = "https://api.openai.com/v1/chat/completions"
OVERRIDE, FALLBACK = "X-Upstream-Base-Url", "X-Shield-Fallback-Url"
SSE = b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'

each_header = pytest.mark.parametrize("header", [OVERRIDE, FALLBACK])
each_reply = pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    async def resolve(hostname):
        return True, "93.184.216.34"

    monkeypatch.setattr(main, "_resolve_and_validate_hostname", resolve)
    for name, value in {
        "ENABLE_OPEN_BYOK_PASSTHROUGH": True,
        "ALLOW_CLIENT_UPSTREAM_OVERRIDE": True,
        "ENABLE_RETRY_FAILOVER": True,
        "MAX_RETRIES": 0,
        "FALLBACK_BASE_URL": None,
        "REQUEST_PATH_PII_POLICY": "redact",
    }.items():
        monkeypatch.setattr(settings, name, value)


def _send(header, base, stream=False, method="POST"):
    body = {"model": "gpt-4o-mini", "stream": stream, "messages": [{"role": "user", "content": "hi"}]}
    return client.request(
        method,
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-mock-key", header: base},
        json=body if method == "POST" else None,
    )


def _provider(httpx_mock, header, target, stream=False):
    """The provider answers at `target`; for the failover header the first provider fails."""
    if header == FALLBACK:
        httpx_mock.add_response(url=PRIMARY, status_code=503)
    if stream:
        httpx_mock.add_response(url=target, content=SSE, headers={"content-type": "text/event-stream"})
    else:
        httpx_mock.add_response(url=target, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})


def _logged(caplog) -> str:
    deadline = time.time() + 5
    while AuditLogger._log_queue.unfinished_tasks and time.time() < deadline:
        time.sleep(0.01)
    return "\n".join(f"{record.name} {record.getMessage()}" for record in caplog.records)


@each_header
@each_reply
@pytest.mark.parametrize("written", [PERSON, quote(PERSON, safe="")])
def test_redact_replaces_the_segment(httpx_mock, caplog, header, stream, written):
    _provider(httpx_mock, header, f"{PINNED}/accounts/REDACTED_EMAIL/v1/chat/completions", stream)

    with caplog.at_level(logging.INFO):
        response = _send(header, f"{HOST}/accounts/{written}/v1", stream)

    assert response.status_code == 200
    logged = _logged(caplog)
    assert '"event": "REQUEST_PATH_PII"' in logged
    assert PERSON not in logged and written not in logged


def test_redact_covers_a_request_without_a_body(httpx_mock):
    _provider(httpx_mock, OVERRIDE, f"{PINNED}/accounts/REDACTED_EMAIL/v1/chat/completions")
    assert _send(OVERRIDE, f"{HOST}/accounts/{PERSON}/v1", method="GET").status_code == 200


@each_header
@pytest.mark.parametrize("tail", [f"/accounts/{PERSON}/v1", f"/v1?user={PERSON}"], ids=["path", "query"])
def test_block_refuses_before_any_provider_call(httpx_mock, monkeypatch, caplog, header, tail):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "block")

    with caplog.at_level(logging.INFO):
        response = _send(header, HOST + tail)

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["type"] == "request_path_pii"
    assert error["message"].startswith(f"{header}: ")
    assert PERSON not in response.text and PERSON not in _logged(caplog)
    assert httpx_mock.get_requests() == []


@each_header
def test_a_base_url_over_the_size_limit_is_refused(httpx_mock, header):
    response = _send(header, HOST + "/a" * (url_scan.MAX_URL_PIECES + 1))
    assert response.status_code == 414
    assert response.json()["error"]["message"].startswith(f"{header}: ")
    assert httpx_mock.get_requests() == []


@each_header
@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_detector_error_refuses_the_request(httpx_mock, monkeypatch, header, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    real = url_scan.identifier_entities

    def broken(text, *args, **kwargs):
        if text == "tenant-a":
            raise RuntimeError(text)
        return real(text, *args, **kwargs)

    monkeypatch.setattr(url_scan, "identifier_entities", broken)
    response = _send(header, f"{HOST}/tenant-a/v1")
    assert response.status_code == 503
    assert "tenant-a" not in response.text
    assert httpx_mock.get_requests() == []


@each_header
@each_reply
@pytest.mark.parametrize(
    ("policy", "path"),
    [
        ("redact", "/openai/deployments/gpt-4o-2024-08-06"),
        ("block", "/v1beta/openai/"),
        ("redact", "/projects/123456789012/locations/us-central1/v1"),
        ("redact", "/a%2Fb/v1"),
        ("redact", ""),
        ("pass", f"/accounts/{PERSON}/v1"),
    ],
)
def test_other_base_urls_are_used_as_sent(httpx_mock, monkeypatch, header, stream, policy, path):
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", policy)
    target = main.build_target_url(PINNED + path, "v1/chat/completions")
    _provider(httpx_mock, header, target, stream)
    assert _send(header, HOST + path, stream).status_code == 200
    assert str(httpx_mock.get_requests()[-1].url) == target


def test_a_header_with_no_effect_is_not_inspected(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", False)
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "block")
    httpx_mock.add_response(url=PRIMARY, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
    assert _send(OVERRIDE, f"{HOST}/accounts/{PERSON}/v1").status_code == 200


def test_the_policy_of_the_key_is_used(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "_flattened_policies", {"default_role": {"REQUEST_PATH_PII_POLICY": "block"}})
    monkeypatch.setattr(settings, "_policies_loaded", True, raising=False)
    assert _send(OVERRIDE, f"{HOST}/accounts/{PERSON}/v1").status_code == 400
    assert httpx_mock.get_requests() == []


# The host part of the base URL.


@pytest.fixture
def lookups(monkeypatch):
    """Every name looked up for a client's base URL."""
    seen: list = []

    async def resolve(hostname):
        seen.append(hostname)
        return True, "93.184.216.34"

    monkeypatch.setattr(main, "_resolve_and_validate_hostname", resolve)
    return seen


@each_header
@each_reply
@pytest.mark.parametrize("user", ["jane:pw@", "jane@", "jane.doe%40example.com:pw@", "@"])
def test_a_base_url_with_a_user_is_refused(httpx_mock, caplog, lookups, header, stream, user):
    with caplog.at_level(logging.INFO):
        response = _send(header, f"https://{user}provider.example/v1", stream)

    assert response.status_code == 400
    assert response.json()["error"] == {
        "message": f"{header} may not contain a user name or password (user:password@host).",
        "type": "invalid_request_error",
    }
    assert "jane" not in _logged(caplog)
    assert lookups == []
    assert httpx_mock.get_requests() == []


MALFORMED = ["https://[jane]/v1", "https://[::1/v1", "https://provider.example:jane/v1", "https://[v1.jane]/v1", "https://jan\xe4jane.example/v1".encode("latin-1")]


@each_header
@each_reply
@pytest.mark.parametrize("base", MALFORMED)
def test_a_malformed_host_is_refused(httpx_mock, caplog, lookups, header, stream, base):
    with caplog.at_level(logging.INFO):
        response = _send(header, base, stream)

    assert response.status_code == 403
    assert response.json()["error"]["type"] == "security_error"
    assert "jane" not in response.text and "jane" not in _logged(caplog)
    assert lookups == []
    assert httpx_mock.get_requests() == []


@each_header
@pytest.mark.parametrize("host", ["provider..example", "a" * 64 + ".example"])
def test_a_host_name_that_cannot_be_looked_up_is_refused(httpx_mock, monkeypatch, header, host):
    monkeypatch.setattr(main, "_resolve_and_validate_hostname", RESOLVE)
    assert _send(header, f"https://{host}/v1").status_code == 403
    assert httpx_mock.get_requests() == []


def test_an_ipv6_address_is_still_accepted(httpx_mock):
    _provider(httpx_mock, OVERRIDE, f"{PINNED}/v1/chat/completions")
    assert _send(OVERRIDE, "https://[2606:4700::1111]:443/v1").status_code == 200
    assert httpx_mock.get_requests()[0].headers["host"] == "[2606:4700::1111]:443"


@each_header
def test_the_detection_profile_of_the_key_is_used(httpx_mock, monkeypatch, header):
    """A type one key's profile adds is found for that key, and not for another key."""
    own = CompiledProfile(
        name="own", tier1_patterns=[("TEAM_CODE", re.compile(r"team-[a-z]{4}"))], tier3_ner_entities=set()
    )
    real = pii_engine.get_profile
    this_key = get_virtual_key_id("sk-proj-mock-key")
    monkeypatch.setattr(pii_engine, "get_profile", lambda key_id: own if key_id == this_key else real(key_id))
    _provider(httpx_mock, header, f"{PINNED}/REDACTED_TEAM_CODE/v1/chat/completions")
    assert _send(header, f"{HOST}/team-blue/v1").status_code == 200

    this_key = "another key"
    _provider(httpx_mock, header, f"{PINNED}/team-blue/v1/chat/completions")
    assert _send(header, f"{HOST}/team-blue/v1").status_code == 200


@each_header
def test_the_role_of_the_key_is_used_for_the_profile(httpx_mock, monkeypatch, header):
    """A role that turns names off turns them off in this scan too."""
    monkeypatch.setattr(settings, "_flattened_policies", {"default_role": {"ENABLE_TIER3_ONNX_NER": False}})
    monkeypatch.setattr(settings, "_policies_loaded", True, raising=False)
    profiles: list = []
    real = url_scan.identifier_entities

    def spy(text, profile, **kwargs):
        if text == "tenant-a":
            profiles.append(profile)
        return real(text, profile, **kwargs)

    monkeypatch.setattr(url_scan, "identifier_entities", spy)
    _provider(httpx_mock, header, f"{PINNED}/tenant-a/v1/chat/completions")
    assert _send(header, f"{HOST}/tenant-a/v1").status_code == 200
    assert [profile.tier3_ner_entities for profile in profiles] == [set()]


@each_header
@pytest.mark.parametrize("tail", ["#part", ";team=a", "?a=b"])
def test_only_the_path_of_the_base_url_is_sent(httpx_mock, header, tail):
    _provider(httpx_mock, header, f"{PINNED}/team/v1/chat/completions")
    assert _send(header, f"{HOST}/team/v1{tail}").status_code == 200


@each_header
@pytest.mark.parametrize("address", ["fec0::1", "2001:2::1", "100:0:0:1::1", "3fff::1", "5f00::1"])
def test_a_special_purpose_ipv6_address_is_refused(httpx_mock, monkeypatch, header, address):
    monkeypatch.setattr(main, "_resolve_and_validate_hostname", RESOLVE)
    assert _send(header, f"http://[{address}]/v1").status_code == 403
    assert httpx_mock.get_requests() == []
