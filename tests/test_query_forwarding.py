"""The provider routes forward only named query parameters, and only clean values.

1.8.0 dropped the whole URL query. Real clients need part of it: Gemini streaming sends
`?alt=sse`, Azure OpenAI `?api-version=`, list endpoints paginate with `after` and `limit`,
and Claude Code calls `/v1/messages?beta=true` and `/v1/models?limit=1000`. Now a parameter
is forwarded when its name is on the built-in list or in QUERY_FORWARD_ALLOW and its value is
short and clean under the identifier rules. Everything else is dropped. A credential name is
never forwarded. QUERY_FORWARD=none restores 1.8.0.
"""

from __future__ import annotations

import json
import logging
from typing import List
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving
from llm_shield_proxy.observability.audit import AuditLogger

OPENAI = "https://api.openai.com"
ANTHROPIC = "https://api.anthropic.com"
GEMINI = "https://generativelanguage.googleapis.com"
AZURE = "https://myres.openai.azure.com"
FALLBACK = "https://fallback.example.com"
CHAT = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello there"}]}
# Values built at run time, so no key-shaped literal sits in the source.
GOOGLE_KEY = "AI" + "za" + "SyD3x4mpl3K3yV4lu3F0rT3st1ng0nly12"
EMAIL = "bob.smith" + "@example.com"
PHONE = "+1 (415) 555-" + "0132"
CARD = "4111 1111 " + "1111 1111"
BARE_CARD = "4111111111" + "111111"

client = TestClient(app)


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-query-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", None)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", None, raising=False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "QUERY_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "")
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def audit():
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        yield events


def _queries(httpx_mock) -> List[str]:
    return [request.url.query.decode("ascii") for request in httpx_mock.get_requests()]


def _logs(caplog) -> str:
    """Every captured line but the test client's own request line (the client side)."""
    return "\n".join(r.getMessage() for r in caplog.records if "http://testserver" not in r.getMessage())


def _dropped(events: list) -> list:
    return [(e["parameter"], e["reason"], e.get("entity_types", [])) for e in events if e.get("event") == "QUERY_PARAMETER_DROPPED"]


# Each client call that broke on 1.8.0 now reaches the provider with its parameter.


def test_gemini_stream_keeps_alt_sse(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    sse = b'data: {"candidates": [{"content": {"parts": [{"text": "hi"}]}}]}\n\n'
    httpx_mock.add_response(headers={"content-type": "text/event-stream"}, content=sse)

    response = client.post(
        "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
        headers=vk,
        json={"contents": [{"role": "user", "parts": [{"text": "hello"}]}]},
    )

    assert response.status_code == 200
    assert b"hi" in response.content
    sent = httpx_mock.get_requests()[0]
    assert sent.url.path == "/v1beta/models/gemini-2.5-flash:streamGenerateContent"
    assert _queries(httpx_mock) == ["alt=sse"]


def test_azure_keeps_api_version(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", AZURE)
    httpx_mock.add_response(json={"choices": []})

    client.post("/openai/deployments/my-deploy/chat/completions?api-version=2024-10-21", headers=vk, json=CHAT)

    assert _queries(httpx_mock) == ["api-version=2024-10-21"]


def test_openai_list_keeps_purpose_limit_and_after_in_order(httpx_mock, vk):
    httpx_mock.add_response(json={"data": [], "has_more": False})

    client.get("/v1/files?purpose=batch&limit=2&after=file-abc123&order=desc", headers=vk)

    assert _queries(httpx_mock) == ["purpose=batch&limit=2&after=file-abc123&order=desc"]


def test_anthropic_beta_and_model_list_limit(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    httpx_mock.add_response(json={"type": "message", "content": [{"type": "text", "text": "ok"}]})
    httpx_mock.add_response(json={"data": [], "has_more": False})

    client.post(
        "/v1/messages?beta=true",
        headers=vk,
        json={"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]},
    )
    client.get("/v1/models?limit=1000", headers=vk)

    assert _queries(httpx_mock) == ["beta=true", "limit=1000"]


def test_repeated_names_and_encoded_brackets_keep_every_pair_and_their_encoding(httpx_mock, vk):
    httpx_mock.add_response(json={"id": "resp_1"})

    raw = "include%5B%5D=file_search_call.results&include%5B%5D=message.input_image.image_url&include[]=reasoning.encrypted_content"
    client.get(f"/v1/responses/resp_1?{raw}", headers=vk)

    assert _queries(httpx_mock) == [raw]


# What is dropped.


def test_names_not_on_the_list_are_dropped_silently(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/files?user={EMAIL}&limit=5&debug=1&ALT=sse&Limit=9", headers=vk)

    assert _queries(httpx_mock) == ["limit=5"]
    assert _dropped(audit) == []


def test_operator_names_are_forwarded_and_still_checked(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "deployment_tag, region")
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/files?deployment_tag=blue&region={EMAIL}", headers=vk)

    assert _queries(httpx_mock) == ["deployment_tag=blue"]
    assert _dropped(audit) == [("region", "personal_data", ["EMAIL"])]


@pytest.mark.parametrize("name", ["key", "api_key", "api-key", "access_token", "token", "sig", "signature", "x-goog-api-key"])
def test_a_credential_name_is_never_forwarded_and_its_value_never_logged(httpx_mock, vk, monkeypatch, audit, caplog, name):
    # A per-key policy can set QUERY_FORWARD_ALLOW at run time; a credential name in it is ignored.
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", f"{name},region")
    httpx_mock.add_response(json={"data": []})

    with caplog.at_level(logging.DEBUG):
        client.get(f"/v1/files?{name}={GOOGLE_KEY}&limit=3", headers=vk)

    assert _queries(httpx_mock) == ["limit=3"]
    assert GOOGLE_KEY not in _logs(caplog)
    assert GOOGLE_KEY not in json.dumps(audit)


@pytest.mark.parametrize("name", ["key", "API_KEY", "access-token", "client_secret", "sig", "my_token", "x-auth"])
def test_a_credential_name_in_the_setting_is_refused_at_start_up(monkeypatch, name):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", f"region,{name}")
    with pytest.raises(StartupRefusal, match=f"QUERY_FORWARD_ALLOW lists {name}, which names a credential"):
        check_before_serving(settings)


def test_built_in_names_pass_the_start_up_check(monkeypatch):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "pageToken,page_token,after,region")
    check_before_serving(settings)


@pytest.mark.parametrize(
    ("value", "reason", "types"),
    [
        (EMAIL, "personal_data", ["EMAIL"]),
        (PHONE, "personal_data", ["PHONE"]),
        (CARD, "personal_data", ["CREDIT_CARD"]),
        (BARE_CARD, "personal_data", ["CREDIT_CARD"]),
        ("a" * 257, "too_long", []),
        ("x%26key%3Dsecret", "unsafe_characters", []),
        ("bob%2540example.com", "unsafe_characters", []),
        ("x%0Ay", "unsafe_characters", []),
    ],
)
def test_an_allowlisted_pair_with_a_bad_value_is_dropped_with_one_record_and_no_value(
    httpx_mock, vk, audit, caplog, value, reason, types
):
    httpx_mock.add_response(json={"data": []})
    encoded = value.replace("@", "%40").replace(" ", "%20").replace("+", "%2B").replace("(", "%28").replace(")", "%29")

    with caplog.at_level(logging.DEBUG):
        response = client.get(f"/v1/files?after={encoded}&limit=7", headers=vk)

    assert response.status_code == 200
    assert _queries(httpx_mock) == ["limit=7"]
    assert _dropped(audit) == [("after", reason, types)]
    for seed in {value, encoded, value.replace("%26", "&")}:
        assert seed not in _logs(caplog)
        assert seed not in json.dumps(audit)


def test_the_value_bound_is_exactly_256_characters(httpx_mock, vk):
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/files?after={'a' * 256}", headers=vk)

    assert _queries(httpx_mock) == [f"after={'a' * 256}"]


def test_more_than_32_allowlisted_pairs_drops_the_rest_with_one_record(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"data": []})
    pairs = "&".join(f"include[]=v{i}" for i in range(40))

    client.get(f"/v1/responses/resp_1?{pairs}", headers=vk)

    assert _queries(httpx_mock) == ["&".join(f"include[]=v{i}" for i in range(32))]
    assert _dropped(audit) == [("include[]", "too_many", [])]


def test_a_smuggled_separator_cannot_make_a_second_parameter(httpx_mock, vk):
    httpx_mock.add_response(json={"data": []})

    # %26 and %3D in a name or a value stay inside it; a name that only decodes to an
    # allowlisted name after a second decoding, or differs in case, is not that name.
    client.get("/v1/files?limit=1%26key%3Dabc&x%26limit=2&lim%2569t=3&LIMIT=4&limit%00=5&after=ok", headers=vk)

    assert _queries(httpx_mock) == ["after=ok"]


def test_an_encoded_allowlisted_name_is_the_same_name_after_one_decoding(httpx_mock, vk):
    httpx_mock.add_response(json={"data": []})

    client.get("/v1/files?l%69mit=3", headers=vk)

    assert _queries(httpx_mock) == ["l%69mit=3"]


def test_a_detector_error_drops_the_pair_instead_of_forwarding_it(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"data": []})

    with patch("llm_shield_proxy.engines.query_scan.identifier_entities", side_effect=RuntimeError("boom")):
        response = client.get("/v1/files?after=file-1&limit=2", headers=vk)

    assert response.status_code == 200
    assert _queries(httpx_mock) == [""]
    assert sorted(_dropped(audit)) == [("after", "scan_failed", []), ("limit", "scan_failed", [])]


def test_query_forward_none_restores_1_8_0(httpx_mock, vk, monkeypatch, audit):
    monkeypatch.setattr(settings, "QUERY_FORWARD", "none")
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/files?limit=2&after={EMAIL}", headers=vk)

    sent = httpx_mock.get_requests()[0]
    assert str(sent.url) == f"{OPENAI}/v1/files"
    assert _dropped(audit) == []


# Every path that sends a request carries the same forwarded query.


def test_retry_and_failover_carry_the_query(httpx_mock, vk, monkeypatch, audit, caplog):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", FALLBACK)
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", "sk-fallback")
    monkeypatch.setattr("llm_shield_proxy.api.main.asyncio.sleep", _no_sleep)
    for stream in (False, True):
        httpx_mock.add_response(url=f"{OPENAI}/v1/chat/completions?api-version=2024-10-21", status_code=500, json={})
        httpx_mock.add_response(url=f"{OPENAI}/v1/chat/completions?api-version=2024-10-21", status_code=500, json={})
        reply = {"headers": {"content-type": "text/event-stream"}, "content": b"data: [DONE]\n\n"} if stream else {"json": {"choices": []}}
        httpx_mock.add_response(url=f"{FALLBACK}/v1/chat/completions?api-version=2024-10-21", **reply)

        with caplog.at_level(logging.DEBUG, logger="llm_shield_proxy"):
            response = client.post("/v1/chat/completions?api-version=2024-10-21&tag=x", headers=vk, json={**CHAT, "stream": stream})
        assert response.status_code == 200

    assert _queries(httpx_mock) == ["api-version=2024-10-21"] * 6
    hosts = [request.url.host for request in httpx_mock.get_requests()]
    assert hosts == ["api.openai.com", "api.openai.com", "fallback.example.com"] * 2
    # Retry and failover records name the URL without the query, as before.
    assert "2024-10-21" not in json.dumps(audit)
    assert "2024-10-21" not in "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("llm_shield"))


async def _no_sleep(_seconds: float) -> None:
    return None


def test_the_anthropic_adapter_path_carries_the_query(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    httpx_mock.add_response(
        json={
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-x",
            "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
    )

    response = client.post("/v1/chat/completions?beta=true", headers=vk, json={**CHAT, "model": "claude-x"})

    assert response.status_code == 200
    sent = httpx_mock.get_requests()[0]
    assert sent.url.path == "/v1/messages"
    assert _queries(httpx_mock) == ["beta=true"]


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT", "PATCH", "POST-list"])
def test_every_method_carries_the_query(httpx_mock, vk, method):
    httpx_mock.add_response(json={"ok": True})
    url = "/v1/files/file-1?api-version=2024-10-21&secret_flag=1"

    if method == "POST-list":
        client.post(url, headers=vk, json=[1, 2])
    else:
        client.request(method, url, headers=vk, json={"name": "x"} if method in ("PUT", "PATCH") else None)

    assert _queries(httpx_mock) == ["api-version=2024-10-21"]


# Normal traffic is unchanged.


def test_requests_without_a_query_go_out_as_before(httpx_mock, vk):
    for _ in range(3):
        httpx_mock.add_response(json={"data": []})

    client.get("/v1/files", headers=vk)
    client.get("/v1/files?", headers=vk)
    client.post("/v1/chat/completions", headers=vk, json=CHAT)

    assert [str(request.url) for request in httpx_mock.get_requests()] == [
        f"{OPENAI}/v1/files",
        f"{OPENAI}/v1/files",
        f"{OPENAI}/v1/chat/completions",
    ]


def test_no_request_value_reaches_a_log_or_audit_line(httpx_mock, vk, monkeypatch, audit, caplog):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "region")
    httpx_mock.add_response(status_code=404, json={"error": {"message": "nope"}})
    seeds = ["seedvalue7341", "seednotlisted9927", EMAIL, PHONE]
    query = (
        f"after=seedvalue7341&region={EMAIL.replace('@', '%40')}&user=seednotlisted9927"
        f"&after={PHONE.replace(' ', '%20').replace('+', '%2B').replace('(', '%28').replace(')', '%29')}"
        f"&{EMAIL.replace('@', '%40')}=1"
    )

    with caplog.at_level(logging.DEBUG):
        client.get(f"/v1/files?{query}", headers=vk)

    assert _queries(httpx_mock) == ["after=seedvalue7341"]
    own_logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore")))
    for seed in seeds:
        assert seed not in own_logs
        assert seed not in json.dumps(audit)
    assert "Query parameters not forwarded: 2 (user)" in own_logs


def test_httpx_keeps_forwarded_bytes_as_sent():
    # The upstream URL is built from the forwarded pairs as received; httpx must not re-encode them.
    raw = "include%5B%5D=a&include[]=b&after=x%2By&pageToken=abc%3D%3D&alt=sse&q=a+b"
    assert httpx.URL(f"{OPENAI}/v1/x?{raw}").query.decode("ascii") == raw
