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
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core import config
from llm_shield_proxy.core.config import Settings, request_policy_ctx, settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving
from llm_shield_proxy.engines import query_scan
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


CREDENTIAL_NAMES = [
    "key", "api_key", "api-key", "access_token", "token", "sig", "signature", "x-goog-api-key",
    "pwd", "passwd", "passphrase", "accessKeyId", "AWSAccessKeyId", "secretAccessKey", "otp", "hmac",
    "session", "sessionid", "cookie", "jwt", "bearer", "assertion", "code", "refresh_token",
    "id_token", "client_secret", "Access-Key-Id", "REFRESH-TOKEN", "Client.Secret",
]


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


def _allow_from(source: str, allow, vk, monkeypatch, policies, tmp_path) -> None:
    """Puts a QUERY_FORWARD_ALLOW value in force the way `source` would."""
    if source == "global":
        monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", allow)
    elif source == "per-key":
        policies({"roles": {"r": {"QUERY_FORWARD_ALLOW": allow}}, "virtual_keys": {vk["Authorization"][7:]: "r"}})
    else:  # a reload of the settings files (no start-up check runs then)
        (tmp_path / "config.yaml").write_text(f"QUERY_FORWARD_ALLOW: '{allow}'\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        reloaded = Settings()
        reloaded.reload()
        monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", reloaded.QUERY_FORWARD_ALLOW)


@pytest.mark.parametrize("source", ["global", "per-key", "reload"])
def test_a_credential_name_is_never_forwarded_even_with_a_clean_value(
    httpx_mock, vk, monkeypatch, policies, tmp_path, audit, caplog, source
):
    _allow_from(source, ",".join(CREDENTIAL_NAMES + ["region"]), vk, monkeypatch, policies, tmp_path)
    httpx_mock.add_response(json={"data": []})
    # Every value passes every value check: only the name rule can drop these pairs.
    sent = "&".join(f"{quote(name)}=abc123x{index}" for index, name in enumerate(CREDENTIAL_NAMES[:30]))

    with caplog.at_level(logging.DEBUG):
        client.get(f"/v1/files?{sent}&{GOOGLE_KEY}&region=eu&limit=3", headers=vk)

    assert _queries(httpx_mock) == ["region=eu&limit=3"]
    assert GOOGLE_KEY not in _logs(caplog) and GOOGLE_KEY not in json.dumps(audit)
    assert _dropped(audit) == []


@pytest.mark.parametrize("source", ["global", "per-key"])
def test_a_list_of_names_works_like_a_comma_separated_string(httpx_mock, vk, monkeypatch, policies, tmp_path, source):
    _allow_from(source, ["region", "key"], vk, monkeypatch, policies, tmp_path)
    httpx_mock.add_response(json={"data": []})

    response = client.get("/v1/files?limit=7&region=eu&key=x1", headers=vk)

    assert response.status_code == 200
    assert _queries(httpx_mock) == ["limit=7&region=eu"]


def test_a_setting_of_another_type_adds_no_name_and_warns_once(httpx_mock, vk, monkeypatch, policies, caplog):
    key = vk["Authorization"][7:]
    policies({"roles": {"r": {}}, "virtual_keys": {key: "r"}})
    in_force = settings._flattened_policies
    policies({"roles": {"r": {"QUERY_FORWARD_ALLOW": {"region": True}}}, "virtual_keys": {key: "r"}})
    assert settings._flattened_policies is in_force and "QUERY_FORWARD_ALLOW is not valid" in caplog.text
    # Past the check of the file, which refuses the value, its reader still adds no name.
    settings._flattened_policies = {key: {"QUERY_FORWARD_ALLOW": {"region": True}}}
    httpx_mock.add_response(json={"data": []})
    httpx_mock.add_response(json={"data": []})

    with caplog.at_level(logging.WARNING, logger="llm_shield_proxy.engines.query_scan"):
        first = client.get("/v1/files?limit=7&region=eu", headers=vk)
        second = client.get("/v1/files?limit=8&region=eu", headers=vk)

    assert (first.status_code, second.status_code) == (200, 200)
    assert _queries(httpx_mock) == ["limit=7", "limit=8"]
    warnings = [r.getMessage() for r in caplog.records if "QUERY_FORWARD_ALLOW for virtual key" in r.getMessage()]
    assert len(warnings) == 1 and vk["Authorization"][7:] not in warnings[0]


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
    pairs = "&".join(f"include[]=v{chr(97 + i // 26)}{chr(97 + i % 26)}" for i in range(40))

    client.get(f"/v1/responses/resp_1?{pairs}", headers=vk)

    assert _queries(httpx_mock) == [pairs.rsplit("&", 8)[0]]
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
_HEX64 = "0123456789abcdef" * 4
KEY_VALUES = {
    "openai": "sk-" + "A" * 20 + "b1C2d3E4f5G6h7I8j9K0",
    "openai-project": "sk-" + "proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z_-Q",
    "anthropic": "sk-" + "ant-api03-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z",
    "anthropic-oauth": "sk-" + "ant-oat01-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z_-Q",
    "openrouter": "sk-" + "or-v1-" + _HEX64,
    "sk-24": "sk-" + "Ab3dEf6hIj9kLm2nOp5qRs8t",
    "stripe": "sk_" + "live_" + "51Hb3dEf6hIj9kLm2nOp5qRs8t",
    "stripe-restricted": "rk_" + "live_" + "51Hb3dEf6hIj9kLm2nOp5qRs8t",
    "huggingface": "hf_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zA",
    "groq": "gsk_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3dEf6hIj9kLm2nOp5q",
    "xai": "xai-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3dEf6hIj9kLm2nOp5q",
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


@pytest.mark.parametrize("name", ["after", "pageToken", "model", "region"])
@pytest.mark.parametrize("family", sorted(KEY_VALUES))
def test_a_key_shaped_value_is_dropped_with_one_record_and_no_value(httpx_mock, vk, monkeypatch, audit, caplog, family, name):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "region")
    value = KEY_VALUES[family]
    httpx_mock.add_response(json={"data": []})

    with caplog.at_level(logging.DEBUG):
        client.get(f"/v1/files?{name}={quote(value, safe='')}&limit=7", headers=vk)

    assert _queries(httpx_mock) == ["limit=7"]
    assert [(name, reason) for name, reason, _types in _dropped(audit)] == [(name, "credential")]
    assert value not in _logs(caplog) and value not in json.dumps(audit)
    assert quote(value, safe="") not in _logs(caplog)


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("4155550132", "unexpected_value"),  # a bare phone number
        ("123456789", "unexpected_value"),  # a bare SSN or account number
        ("10.1.2.3", "unexpected_value"),
        ("8.8.8.8", "unexpected_value"),
        ("file-" + BARE_CARD, "personal_data"),  # a card number joined to an id
        ("file-4111-1111-" + "1111-1111", "personal_data"),
    ],
)
def test_a_cursor_that_is_a_number_an_address_or_holds_a_card_is_dropped(httpx_mock, vk, audit, value, reason):
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/files?after={value}&limit=7", headers=vk)

    assert _queries(httpx_mock) == ["limit=7"]
    assert [(name, why) for name, why, _types in _dropped(audit)] == [("after", reason)]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("alt", "xml"), ("alt", "SSE"), ("order", "random"), ("beta", "yes"), ("stream", "1"),
        ("limit", "abc"), ("limit", "1234567"), ("api-version", "bob"), ("api-version", "2024-10-21x"),
        ("include[]", "Bob"), ("include[]", "a.b:c"), ("updateMask", "ttl/x"), ("view", "basic"),
        ("purpose", "Fine Tune"), ("model", "John%20Smith"), ("model", "desc%22"), ("model", "a%40b"),
        ("model", "x%3Cy%3E"), ("model", "(1)"), ("model", "a%7Eb"), ("after", "a,b"), ("pageToken", "a:b"),
        ("variant", "full"), ("bucket_width", "2h"), ("status", "a-b"),
    ],
)
def test_a_built_in_value_without_its_shape_is_dropped(httpx_mock, vk, audit, name, value):
    httpx_mock.add_response(json={"data": []})

    client.get(f"/v1/files?{name}={value}&limit=2", headers=vk)

    assert _queries(httpx_mock) == ["limit=2"]
    assert _dropped(audit) == [(name, "unexpected_value", [])]


def _ids() -> List[tuple]:
    import random

    rng = random.Random(20261207)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

    def body(size: int, extra: str = "") -> str:
        return "".join(rng.choice(alphabet + extra) for _ in range(size))

    fixed = [
        ("after", "msg_01XFDUDYJgAACzvnptvVoYEL"), ("after_id", "msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d"),
        ("before_id", "file_011CNha8iCJcU1wXNR6q4V8w"), ("after", "gen-1743464097-8jzPde0IgxLd6GncfBAe"),
        ("model", "ft:gpt-4o-mini-2024-07-18:acme:custom:9a8b7c6d"), ("after", "chatcmpl-B9MBs8CjcvOU2jLn4n570S5qMJKcT"),
        ("model", "models/gemini-2.5-flash"), ("model", "claude-sonnet-4-5-20250929"), ("after_id", "claude-3-5-haiku-20241022"),
        ("api-version", "2024-10-21"), ("api-version", "2025-04-01-preview"), ("api-version", "preview"),
        ("api-version", "latest"), ("api-version", "v1"), ("limit", "1000"), ("order", "desc"), ("alt", "sse"),
        ("include[]", "step_details.tool_calls[*].file_search.results[*].content"),
        ("include", "message.input_image.image_url"), ("updateMask", "ttl,expireTime"),
        ("pageToken", "CiAKGnByb2plY3RzL2Zvby9tb2RlbHMvYmFyEgIIAQ=="), ("pageToken", "Cg4KDGdlbWluaS0xLjUtcHJvEAE+/w=="),
        ("after", "3f8e2a1c-6b4d-4e5f-9a7b-1c2d3e4f5a6b"), ("page_token", "eyJwYWdlIjoyfQ"),
        ("purpose", "fine-tune"), ("status", "QUEUED"), ("view", "PUBLISHER_MODEL_VIEW_BASIC"), ("pageSize", "50"),
        ("starting_after", "42"), ("datasetType", "embed-input"), ("supported_parameters", "tools,structured_outputs"),
    ]
    generated = [("after", f"{prefix}{body(24)}") for prefix in ("resp_", "file-", "batch_", "asst_", "thread_", "vs_")]
    generated += [("run_id", f"run_{body(24)}")]
    generated += [("before", f"{prefix}{body(29)}") for prefix in ("msg_", "toolu_", "ftjob-", "conv_", "step_")]
    generated += [("pageToken", body(80, "-_")) for _ in range(6)] + [("pageToken", body(44, "+/") + "==") for _ in range(4)]
    return fixed + generated


def test_provider_ids_cursors_and_enums_are_still_forwarded(httpx_mock, vk, audit):
    ids = _ids()
    assert len(ids) >= 40
    chunks = [ids[i : i + 30] for i in range(0, len(ids), 30)]
    for _ in chunks:
        httpx_mock.add_response(json={"data": []})

    sent = []
    for chunk in chunks:
        query = "&".join(f"{name}={quote(value, safe='')}" for name, value in chunk)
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


# The raw character and length guards, on the scan itself: a test client re-encodes raw bytes.


def test_raw_characters_and_the_raw_length_bound(monkeypatch, audit):
    monkeypatch.setattr(settings, "QUERY_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", 'region,odd"name')
    decoded: list = []
    real = query_scan.unquote_plus

    def counting(text: str, *args, **kwargs) -> str:
        decoded.append(len(text))
        return real(text, *args, **kwargs)

    monkeypatch.setattr(query_scan, "unquote_plus", counting)

    pairs = query_scan.scan_query('region=a<b&odd"name=1&region=' + "%41" * 257 + "&limit=1", None, "vk", None)

    assert pairs == [("limit", "1")]
    assert [(e["parameter"], e["reason"]) for e in audit] == [("region", "unsafe_characters"), ("region", "too_long")]
    assert max(decoded) < 3 * 257  # the 771-character value was refused before any decoding


# Credential names in compound forms. Short words count as a whole part only, long words anywhere.

_SHORT = sorted(config._CREDENTIAL_QUERY_WORDS)
_LONG = sorted(config._CREDENTIAL_QUERY_SUBSTRINGS)


def _forms(word: str) -> List[str]:
    camel = word[0].upper() + word[1:]
    forms = [word.upper(), f"user_{word}", f"my{camel}", f"{word}Value", f"x-{word}", f"{word}_value", f"a.{word}.b"]
    if word in _LONG:
        forms.append(f"my{word}value")  # no separator at all
    return forms


@pytest.mark.parametrize("word", sorted(set(_SHORT) | set(_LONG)))
def test_a_credential_word_in_any_form_is_refused_at_start_up_and_never_forwarded(
    httpx_mock, vk, monkeypatch, policies, word
):
    names = _forms(word)
    assert config.credential_query_names(",".join(names + ["region"])) == names
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", ",".join(names))
    with pytest.raises(StartupRefusal):
        check_before_serving(settings)
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "")
    policies({"roles": {"r": {"QUERY_FORWARD_ALLOW": names + ["region"]}}, "virtual_keys": {vk["Authorization"][7:]: "r"}})
    httpx_mock.add_response(json={"data": []})

    client.get("/v1/files?" + "&".join(f"{quote(n)}=abc123x{i}" for i, n in enumerate(names)) + "&region=eu&limit=3", headers=vk)

    assert _queries(httpx_mock) == ["region=eu&limit=3"]


HARMLESS_NAMES = [
    "monkey", "design", "encoding", "author", "authority", "keyboard", "turkey", "hockey", "signal", "signup",
    "codec", "barcode", "decode", "keyword", "passenger", "compass", "region", "deployment_tag", "filter", "id",
    "readMask", "orderBy", "upload_id", "upload_protocol", "search", "created_after", "metadata[team]", "language",
    "zone", "nonce",
]


def test_harmless_names_are_forwarded_and_country_code_and_tokenizer_are_refused(httpx_mock, vk, monkeypatch):
    assert len(HARMLESS_NAMES) == 30
    assert config.credential_query_names(",".join(HARMLESS_NAMES)) == []
    # "code" as a whole part is an OAuth code; any name holding "token" is refused (documented).
    assert config.credential_query_names("country_code,tokenizer") == ["country_code", "tokenizer"]
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", ",".join(HARMLESS_NAMES))
    check_before_serving(settings)
    httpx_mock.add_response(json={"data": []})
    sent = "&".join(f"{quote(name)}=abc123x{i}" for i, name in enumerate(HARMLESS_NAMES))

    client.get(f"/v1/files?{sent}", headers=vk)

    assert _queries(httpx_mock) == [sent]


def test_a_query_of_20000_pairs_costs_bounded_work_and_one_small_record(monkeypatch, audit):
    monkeypatch.setattr(settings, "QUERY_FORWARD", "allowlist")
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "")
    calls = {"decode": 0, "value": 0}
    real_decode, real_value = query_scan.unquote_plus, query_scan._value_problem

    def decode(*args, **kwargs):
        calls["decode"] += 1
        return real_decode(*args, **kwargs)

    def value(*args, **kwargs):
        calls["value"] += 1
        return real_value(*args, **kwargs)

    monkeypatch.setattr(query_scan, "unquote_plus", decode)
    monkeypatch.setattr(query_scan, "_value_problem", value)
    counts = ["limit", "page", "offset", "pageSize", "page_size", "expiry", "starting_after"]
    named = [counts[i % len(counts)] for i in range(19999)]
    raw = "&".join(["after=bob%40example.com"] + [f"{name}=1" for name in named])

    pairs = query_scan.scan_query(raw, None, "vk", None)

    # The first 32 named pairs are judged as usual: the e-mail is dropped, 31 limits go through.
    assert pairs == [(name, "1") for name in named[:31]]
    assert calls["value"] == 32
    assert calls["decode"] <= query_scan.QUERY_MAX_SEGMENTS + 32
    records = [(e["parameter"], e["reason"], e["count"]) for e in audit]
    assert records[0] == ("after", "personal_data", 1)
    assert records[1][1:] == ("too_many", 20000 - 32) and len(records[1][0].split(",")) <= 4
    assert len(records) == 2
    assert all(len(json.dumps(e)) < 600 for e in audit)


def test_a_query_past_the_length_bound_forwards_nothing(monkeypatch, audit):
    monkeypatch.setattr(settings, "QUERY_FORWARD", "allowlist")
    raw = "limit=1&" * (query_scan.QUERY_MAX_QUERY_CHARS // 8 + 1)

    assert query_scan.scan_query(raw, None, "vk", None) == []
    assert [(e["parameter"], e["reason"]) for e in audit] == [("*", "too_long")]
