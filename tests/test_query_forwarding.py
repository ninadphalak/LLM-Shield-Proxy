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
from urllib.parse import quote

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
GOOGLE_KEY = "AI" + "za" + "SyD3x4mpl3K3yV4lu3F0rT3st1ng0nly12X"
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


GEMINI_BODY = {"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}
MESSAGES_BODY = {"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}


@pytest.mark.parametrize(
    ("base", "method", "url", "body", "expected"),
    [
        (GEMINI, "POST", "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", GEMINI_BODY, "alt=sse"),
        (AZURE, "POST", "/openai/deployments/d/chat/completions?api-version=2024-10-21", CHAT, "api-version=2024-10-21"),
        (OPENAI, "GET", "/v1/files?purpose=batch&limit=2&after=file-abc123&order=desc", None, None),
        (ANTHROPIC, "POST", "/v1/messages?beta=true", MESSAGES_BODY, "beta=true"),
        (ANTHROPIC, "GET", "/v1/models?limit=1000&after_id=model_1", None, None),
    ],
)
def test_the_client_calls_that_broke_reach_the_provider_with_their_parameters(
    httpx_mock, vk, monkeypatch, base, method, url, body, expected
):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
    httpx_mock.add_response(headers={"content-type": "text/event-stream"}, content=b'data: {"text": "hi"}\n\n')

    response = client.request(method, url, headers=vk, json=body)

    assert response.status_code == 200 and b"hi" in response.content
    assert httpx_mock.get_requests()[0].url.path == url.split("?")[0]
    assert _queries(httpx_mock) == [expected or url.split("?")[1]]


def test_repeated_names_keep_every_pair_its_position_and_its_bytes(httpx_mock, vk):
    httpx_mock.add_response(json={"id": "resp_1"})
    # Encoded brackets, a name encoded as a whole, a value of exactly 256 characters, `+`, `=`.
    raw = f"include%5B%5D=file_search_call.results&include[]=x&l%69mit=3&after={'a' * 256}&pageToken=a%2Bb%3D%3D&q=1"

    client.get(f"/v1/responses/resp_1?{raw}", headers=vk)

    assert _queries(httpx_mock) == [raw.removesuffix("&q=1")]


# What is dropped.


def test_other_names_and_smuggled_separators_are_dropped_silently(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"data": []})

    # Not listed, or not the listed name after exactly one decoding (case, %26 or %00 in the
    # name, a second encoding layer). %26 and %3D in a value stay inside that value.
    client.get(f"/v1/files?user={EMAIL}&ALT=sse&x%26limit=2&lim%2569t=3&LIMIT=4&limit%00=5&limit=5", headers=vk)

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
        client.get(f"/v1/files?{name}={GOOGLE_KEY}&{GOOGLE_KEY}&limit=3", headers=vk)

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
    encoded = quote(value, safe="%")

    with caplog.at_level(logging.DEBUG):
        response = client.get(f"/v1/files?after={encoded}&limit=7", headers=vk)

    assert response.status_code == 200
    assert _queries(httpx_mock) == ["limit=7"]
    assert _dropped(audit) == [("after", reason, types)]
    for seed in {value, encoded, value.replace("%26", "&")}:
        assert seed not in _logs(caplog)
        assert seed not in json.dumps(audit)


def test_more_than_32_allowlisted_pairs_drops_the_rest_with_one_record(httpx_mock, vk, audit):
    httpx_mock.add_response(json={"data": []})
    pairs = "&".join(f"include[]=v{i}" for i in range(40))

    client.get(f"/v1/responses/resp_1?{pairs}", headers=vk)

    assert _queries(httpx_mock) == ["&".join(f"include[]=v{i}" for i in range(32))]
    assert _dropped(audit) == [("include[]", "too_many", [])]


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
    message = {"id": "m", "type": "message", "role": "assistant", "model": "claude-x", "stop_reason": "end_turn"}
    httpx_mock.add_response(json={**message, "content": [{"type": "text", "text": "ok"}], "usage": {}})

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

    urls = [str(request.url) for request in httpx_mock.get_requests()]
    assert urls == [f"{OPENAI}/v1/files", f"{OPENAI}/v1/files", f"{OPENAI}/v1/chat/completions"]


def test_no_request_value_reaches_a_log_or_audit_line(httpx_mock, vk, monkeypatch, audit, caplog):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "region")
    httpx_mock.add_response(status_code=404, json={"error": {"message": "nope"}})
    seeds = ["seedvalue7341", "seednotlisted9927", EMAIL, PHONE]
    query = f"after=seedvalue7341&region={quote(EMAIL)}&user=seednotlisted9927&after={quote(PHONE)}&{quote(EMAIL)}=1"

    with caplog.at_level(logging.DEBUG):
        client.get(f"/v1/files?{query}", headers=vk)

    assert _queries(httpx_mock) == ["after=seedvalue7341"]
    own_logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore")))
    for seed in seeds:
        assert seed not in own_logs
        assert seed not in json.dumps(audit)
    assert "Query parameters not forwarded: 2 (user)" in own_logs


# Key and token formats: a credential never leaves in a forwarded query, ids and cursors do.

_JWT_HEAD = "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
KEY_VALUES = {
    "openai": "sk-" + "A" * 20 + "b1C2d3E4f5G6h7I8j9K0",
    "openai-project": "sk-" + "proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z_-Q",
    "anthropic": "sk-" + "ant-api03-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z",
    "aws": "AK" + "IA" + "IOSFODNN7EXAMPLE",
    "aws-sts": "AS" + "IA" + "IOSFODNN7EXAMPLE",
    "github": "gh" + "p_" + "a" * 18 + "B" * 18,
    "github-oauth": "gh" + "o_" + "c1" * 18,
    "github-fine-grained": "github" + "_pat_" + "11ABCDEFG0123456789_abcdefghijk",
    "slack": "xo" + "xb-" + "1234567890-1234567890-AbCdEfGhIjKlMnOp",
    "jwt": _JWT_HEAD + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "google": GOOGLE_KEY,
}


@pytest.mark.parametrize("family", sorted(KEY_VALUES))
def test_a_key_shaped_value_is_dropped_with_one_record_and_no_value(httpx_mock, vk, audit, caplog, family):
    value = KEY_VALUES[family]
    httpx_mock.add_response(json={"data": []})

    with caplog.at_level(logging.DEBUG):
        client.get(f"/v1/files?after={quote(value, safe='')}&limit=7", headers=vk)

    assert _queries(httpx_mock) == ["limit=7"]
    assert [(name, reason) for name, reason, _types in _dropped(audit)] == [("after", "credential")]
    assert value not in _logs(caplog) and value not in json.dumps(audit)
    assert quote(value, safe="") not in _logs(caplog)


def _ids() -> List[str]:
    import random

    rng = random.Random(20261207)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

    def body(size: int, extra: str = "") -> str:
        return "".join(rng.choice(alphabet + extra) for _ in range(size))

    fixed = [
        "msg_01XFDUDYJgAACzvnptvVoYEL", "msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d", "file_011CNha8iCJcU1wXNR6q4V8w",
        "gen-1743464097-8jzPde0IgxLd6GncfBAe", "ft:gpt-4o-mini-2024-07-18:acme:custom:9a8b7c6d",
        "chatcmpl-B9MBs8CjcvOU2jLn4n570S5qMJKcT", "cachedContents/abc123xyz", "models/gemini-2.5-flash",
        "files/abc-123def", "2024-10-21", "2025-04-01-preview", "1000", "desc", "sse",
        "step_details.tool_calls[*].file_search.results[*].content", "ttl,expireTime",
        "CiAKGnByb2plY3RzL2Zvby9tb2RlbHMvYmFyEgIIAQ==", "Cg4KDGdlbWluaS0xLjUtcHJvEAE+/w==",
        "3f8e2a1c-6b4d-4e5f-9a7b-1c2d3e4f5a6b", "eyJwYWdlIjoyfQ",
    ]
    generated = [f"{prefix}{body(24)}" for prefix in ("resp_", "file-", "batch_", "asst_", "thread_", "run_", "vs_")]
    generated += [f"{prefix}{body(29)}" for prefix in ("msg_", "toolu_", "ftjob-", "conv_", "step_")]
    generated += [body(80, "-_") for _ in range(6)] + [body(44, "+/") + "==" for _ in range(4)]
    return fixed + generated


def test_provider_ids_cursors_and_enums_are_still_forwarded(httpx_mock, vk, audit):
    ids = _ids()
    assert len(ids) >= 40
    chunks = [ids[i : i + 30] for i in range(0, len(ids), 30)]
    for _ in chunks:
        httpx_mock.add_response(json={"data": []})

    sent = []
    for chunk in chunks:
        query = "&".join(f"after={quote(value, safe='')}" for value in chunk)
        sent.append(query)
        client.get(f"/v1/files?{query}", headers=vk)

    assert _dropped(audit) == []
    assert _queries(httpx_mock) == sent


def test_filter_is_free_text_and_forwarded_only_when_the_operator_adds_it(httpx_mock, vk, monkeypatch, audit):
    httpx_mock.add_response(json={"models": []})
    httpx_mock.add_response(json={"models": []})
    query = "filter=displayName%3D%22Ann%20Lee%22&pageSize=5"

    client.get(f"/v1beta/tunedModels?{query}", headers=vk)
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "filter")
    client.get(f"/v1beta/tunedModels?{query}", headers=vk)

    assert _queries(httpx_mock) == ["pageSize=5", query]
    assert _dropped(audit) == []


@pytest.mark.parametrize("value", ["John%20Smith", "desc%22", "a%40b", "x%3Cy%3E", "(1)", "a%7Eb"])
def test_a_built_in_value_outside_the_plain_character_set_is_dropped(httpx_mock, vk, audit, value):
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/chat/completions?model={value}&limit=2", headers=vk)

    assert _queries(httpx_mock) == ["limit=2"]
    assert _dropped(audit) == [("model", "unsafe_characters", [])]
