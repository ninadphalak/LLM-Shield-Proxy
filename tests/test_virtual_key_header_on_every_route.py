"""The proxy key in X-Shield-Virtual-Key works on every route that takes a client key.

`Authorization` is then free for the signed token of the agent identity check. Each test sends
a request over HTTP and looks at what a stub provider gets. The tokens are signed; the issuer's
key set comes from a table, so no network is used.
"""

from __future__ import annotations

import logging
import re
import types
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from llm_shield_proxy.api import guard_router
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.security import identity
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.rate_limit import rate_limiter
from tests.test_identity_settings_match_exactly import (  # noqa: F401 (fixtures)
    AUDIENCE,
    ISSUER,
    jwks_fetches,
    signed_headers,
)

HEADER = "X-Shield-Virtual-Key"
KEY, OTHER = "vk-header-one", "vk-header-two"
PROVIDER_KEY, ROLE_KEY, OTHER_ROLE_KEY = "provider-key-0001", "provider-key-role", "provider-key-other"
PAGE = Path(__file__).parents[1] / "website" / "docs" / "features" / "agent_identity_enforcer.md"

CHAT = {"model": "m", "messages": [{"role": "user", "content": "hello"}]}
# Every route that takes a client key, and with it every way a body is passed on.
# /v1/mcp has read this header all along: tests/test_mcp_key_policy_gate.py.
PROVIDER_ROUTES = {
    "chat": ("POST", "/v1/chat/completions", {"json": CHAT}),
    "chat stream": ("POST", "/v1/chat/completions", {"json": {**CHAT, "stream": True}}),
    "completions": ("POST", "/v1/completions", {"json": {"model": "m", "prompt": "hello"}}),
    "messages": ("POST", "/v1/messages", {"json": {**CHAT, "max_tokens": 5}}),
    "responses": ("POST", "/v1/responses", {"json": {"model": "m", "input": "hello"}}),
    "embeddings": ("POST", "/v1/embeddings", {"json": {"model": "m", "input": "hello"}}),
    "gemini": ("POST", "/v1beta/models/m:generateContent", {"json": {"contents": [{"parts": [{"text": "hello"}]}]}}),
    "batches": ("POST", "/v1/batches", {"json": {"input_file_id": "file-1", "endpoint": "/v1/embeddings"}}),
    "files": ("GET", "/v1/files", {}),
    "models": ("GET", "/v1/models", {}),
    "delete a file": ("DELETE", "/v1/files/file-1", {}),
}
GUARD_ROUTES = {
    "guard redact": ("POST", "/v1/guard/redact", {"json": {"texts": ["hello"]}}),
    "guard rehydrate": ("POST", "/v1/guard/rehydrate", {"json": {"texts": ["hello"]}}),
    "guard stream": ("POST", "/v1/guard/rehydrate/stream", {"json": {"text": "hello", "carry": "", "final": True}}),
}
ROUTES = {**PROVIDER_ROUTES, **GUARD_ROUTES}
every_route = pytest.mark.parametrize("route", ROUTES)

client = TestClient(app)


@pytest.fixture(autouse=True)
def two_keys(monkeypatch, jwks_fetches):  # noqa: F811
    values = {
        "_valid_virtual_keys_set": frozenset({KEY, OTHER}),
        "UPSTREAM_API_KEY": PROVIDER_KEY,
        "OPENAI_API_KEY": None,
        "OVERRIDE_CLIENT_AUTH": False,
        "ENABLE_OPEN_BYOK_PASSTHROUGH": False,
        "PUBLIC_BASE_URL": "",
        "SHIELD_FAILURE_MODE": "FAIL_CLOSED",
        "_flattened_policies": {},
        "_policies_loaded": False,
    }
    for name, value in values.items():
        monkeypatch.setattr(settings, name, value)
    identity._dpop_replay_cache.clear()
    guard_router._limit_log_last.clear()
    rate_limiter._in_memory_buckets.clear()
    yield
    guard_router._limit_log_last.clear()
    rate_limiter._in_memory_buckets.clear()
    request_policy_ctx.set({})


@pytest.fixture
def provider(httpx_mock):
    httpx_mock.add_response(json={"id": "x", "choices": []}, is_reusable=True, is_optional=True)
    return httpx_mock


def _roles(monkeypatch, **roles):
    monkeypatch.setattr(settings, "_flattened_policies", types.MappingProxyType(roles))
    monkeypatch.setattr(settings, "_policies_loaded", True)


STRICT = {"agent_identity_enforcer": "strict", "allowed_issuers": [ISSUER], "allowed_audiences": [AUDIENCE]}


def _send(route, headers):
    method, path, content = ROUTES[route]
    return client.request(method, path, headers=headers, **content)


def _credentials(request):
    """The value of every key header the provider got, without `Bearer`."""
    return [request.headers[name].removeprefix("Bearer ") for name in KEY_HEADERS if name in request.headers]


def _signed(route):
    method, path, _ = ROUTES[route]
    return signed_headers(htm=method, htu=f"http://testserver{path}")


# --- With the agent identity check ----------------------------------------------------------


@every_route
def test_a_key_with_a_strict_role_a_token_and_a_proof_is_served(route, provider, monkeypatch, caplog):
    _roles(monkeypatch, **{KEY: STRICT})
    signed = _signed(route)
    with caplog.at_level(logging.DEBUG):
        response = _send(route, {**signed, HEADER: KEY})
    assert response.status_code == 200, response.text
    assert KEY not in caplog.text and signed["Authorization"][7:] not in caplog.text
    sent = provider.get_requests()
    assert len(sent) == (route in PROVIDER_ROUTES)
    for request in sent:
        assert _credentials(request) == [PROVIDER_KEY]
        everything = f"{request.url} {request.headers.raw}".encode() + request.content
        assert KEY.encode() not in everything and signed["Authorization"][7:].encode() not in everything
        assert not [name for name in request.headers if name.startswith("x-shield-")]


@every_route
def test_a_wrong_key_or_a_missing_token_is_refused(route, provider, monkeypatch):
    _roles(monkeypatch, **{KEY: STRICT})
    signed = _signed(route)
    for headers in ({**signed, HEADER: KEY + "x"}, signed, {HEADER: KEY}, {HEADER: KEY, "DPoP": signed["DPoP"]}):
        assert _send(route, headers).status_code == 401
    assert provider.get_requests() == []


# --- Without it -----------------------------------------------------------------------------


@every_route
def test_the_header_alone_is_enough(route, provider):
    assert _send(route, {HEADER: f" {KEY} "}).status_code == 200
    assert _send(route, {HEADER: KEY + "x"}).status_code == 401
    assert _send(route, {HEADER: ""}).status_code == 401
    for request in provider.get_requests():
        assert _credentials(request) == [PROVIDER_KEY]
        assert HEADER.lower() not in request.headers


@every_route
def test_every_right_comes_from_one_key_when_two_are_sent(route, provider, monkeypatch):
    """The key in X-Shield-Virtual-Key decides the role, the provider key and the limit."""
    _roles(monkeypatch, **{KEY: {"UPSTREAM_API_KEY": ROLE_KEY}, OTHER: {"UPSTREAM_API_KEY": OTHER_ROLE_KEY}})
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    taken = []

    async def acquire(key, **kwargs):
        taken.append(key.partition(":")[0])
        return True

    monkeypatch.setattr(rate_limiter, "acquire", acquire)
    for first, second, provider_key in ((KEY, OTHER, ROLE_KEY), (OTHER, KEY, OTHER_ROLE_KEY)):
        for name, value in (("Authorization", f"Bearer {second}"), ("x-api-key", second)):
            taken.clear()
            assert _send(route, {HEADER: first, name: value}).status_code == 200
            assert taken == [get_virtual_key_id(first)]
            if route in PROVIDER_ROUTES:
                sent = provider.get_requests()[-1]
                assert _credentials(sent) == [provider_key]
                assert second not in str(sent.headers.raw)


@every_route
def test_a_wrong_value_is_refused_like_any_wrong_key_whatever_else_is_sent(route, provider, caplog):
    """Nobody can try out another key next to one that works, and no key is swapped for another."""
    def answer(headers):
        guard_router._limit_log_last.clear()
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            response = _send(route, headers)
        refused = [line for line in caplog.messages if "refused a request with 401" in line]
        seen = {k: v for k, v in response.headers.items() if k != "x-request-id"}
        return (response.status_code, response.content, seen), refused

    wrong_key, _ = answer({"Authorization": "Bearer not-a-key"})
    assert wrong_key[0] == 401
    for name, value in (("Authorization", f"Bearer {OTHER}"), ("x-api-key", OTHER), ("Authorization", "Bearer a.signed.token")):
        refusal, (line,) = answer({HEADER: "not-a-key", name: value})
        assert refusal == wrong_key
        assert "x-shield-virtual-key is not in VALID_VIRTUAL_KEYS" in line
        assert "not-a-key" not in line and value not in line
    assert provider.get_requests() == []


def test_mcp_has_the_same_rule():
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    headers = {HEADER: "not-a-key", "Authorization": f"Bearer {OTHER}"}
    assert client.post("/v1/mcp", headers=headers, json=body).status_code == 401


@every_route
@pytest.mark.parametrize("empty", ["", "  "])
def test_an_empty_value_counts_as_not_sent(route, empty, provider, monkeypatch):
    _roles(monkeypatch, **{KEY: {"UPSTREAM_API_KEY": ROLE_KEY}, OTHER: {"UPSTREAM_API_KEY": OTHER_ROLE_KEY}})
    for extra in ({}, {HEADER: empty}):
        assert _send(route, {"Authorization": f"Bearer {OTHER}", **extra}).status_code == 200
    sent = provider.get_requests()
    assert all(_credentials(r) == [OTHER_ROLE_KEY] for r in sent)
    own_to_a_request = ("traceparent", "x-request-id")
    assert len({str(sorted((k, v) for k, v in r.headers.items() if k not in own_to_a_request)) for r in sent}) <= 1


# --- Next to a client's own provider key ----------------------------------------------------

OWN = "sk-proj-" + "a1" * 12


def test_a_provider_shaped_value_in_the_header_opens_nothing(provider, monkeypatch):
    """ENABLE_OPEN_BYOK_PASSTHROUGH is for a key that goes to the provider; this header never does."""
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    assert _send("chat", {HEADER: OWN}).status_code == 401
    assert _send("chat", {HEADER: "not-a-key", "Authorization": f"Bearer {OWN}"}).status_code == 401
    assert _send("chat", {"Authorization": f"Bearer {OWN}"}).status_code == 200
    (sent,) = provider.get_requests()
    assert _credentials(sent) == [OWN]


@pytest.mark.parametrize("name, value", [("Authorization", f"Bearer {OWN}"), ("x-api-key", OWN)])
def test_a_proxy_key_is_used_before_the_clients_own_provider_key(name, value, provider, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    assert _send("chat", {HEADER: KEY, name: value}).status_code == 200
    assert [_credentials(request) for request in provider.get_requests()] == [[PROVIDER_KEY]]

    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    refused = _send("chat", {HEADER: KEY, name: value})
    assert refused.status_code == 400
    assert "Leave X-Shield-Virtual-Key out" in refused.json()["error"]["message"]
    missing = _send("chat", {HEADER: KEY})
    assert missing.status_code == 400 and missing.json()["error"]["code"] == "provider_key_missing"
    assert len(provider.get_requests()) == 1


def test_a_host_that_may_not_get_the_proxys_key_is_refused(provider, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)
    headers = {"Authorization": f"Bearer {OWN}", "X-Upstream-Base-Url": "https://93.184.216.34/v1"}
    assert _send("chat", headers).status_code == 200
    refused = _send("chat", {**headers, HEADER: KEY})
    assert refused.status_code == 403 and "your own provider key" in refused.json()["error"]["message"]
    assert [_credentials(request) for request in provider.get_requests()] == [[OWN]]


# --- OVERRIDE_CLIENT_AUTH, an egress gateway, retries and a failover --------------------------


@pytest.mark.parametrize("route", ["chat", "guard redact"])
def test_the_key_keeps_its_role_under_override_client_auth(route, provider, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    _roles(monkeypatch, **{KEY: STRICT, "default_role": {}})
    assert _send(route, {HEADER: KEY}).status_code == 401  # its role asks for a token
    assert _send(route, {**_signed(route), HEADER: KEY}).status_code == 200


@pytest.mark.parametrize("provider_key", [PROVIDER_KEY, None])
@pytest.mark.parametrize("route", ["chat", "guard redact"])
def test_a_wrong_value_is_an_anonymous_caller_under_override_client_auth(route, provider_key, provider, monkeypatch):
    """As on /v1/mcp: no key is read from another header, and none is passed on."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", provider_key)
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    _roles(monkeypatch, **{OTHER: STRICT, "default_role": {}})
    taken = []

    async def acquire(key, **kwargs):
        taken.append(key)
        return True

    monkeypatch.setattr(rate_limiter, "acquire", acquire)
    assert _send(route, {HEADER: "not-a-key", "Authorization": f"Bearer {OTHER}", "x-api-key": OTHER}).status_code == 200
    assert taken == ["anonymous"]
    for request in provider.get_requests():
        assert _credentials(request) == ([provider_key] if provider_key else [])


@pytest.mark.parametrize("fallback_key", ["provider-key-fallback", None])
@pytest.mark.parametrize("route", ["chat", "chat stream"])
def test_a_retry_and_a_failover_carry_neither_the_key_nor_the_token(route, fallback_key, httpx_mock, monkeypatch):
    for name, value in (
        ("ENABLE_RETRY_FAILOVER", True), ("MAX_RETRIES", 1),
        ("FALLBACK_BASE_URL", "https://fallback.example.com/v1"), ("FALLBACK_API_KEY", fallback_key),
    ):
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(status_code=503)
    httpx_mock.add_response(status_code=503)
    httpx_mock.add_response(json={"id": "x", "choices": []})
    headers = {HEADER: KEY, "Authorization": "Bearer a.signed.token", "x-api-key": OTHER}
    assert _send(route, headers).status_code == 200
    sent = httpx_mock.get_requests()
    assert [request.url.host for request in sent][-1] == "fallback.example.com" and len(sent) == 3
    for request in sent:
        everything = f"{request.url} {request.headers.raw}".encode() + request.content
        for secret in (KEY, OTHER, "a.signed.token"):
            assert secret.encode() not in everything
    assert [_credentials(request) for request in sent[:2]] == [[PROVIDER_KEY]] * 2


@pytest.mark.parametrize("forward", [False, True])
def test_the_token_does_not_reach_the_egress_gateway(forward, provider, monkeypatch):
    for name, value in (("AIR_GAPPED_MODE", True), ("EGRESS_GATEWAY_URL", "http://10.0.0.5:8080"), ("FORWARD_CLIENT_AUTH", forward)):
        monkeypatch.setattr(settings, name, value)
    assert _send("chat", {HEADER: KEY, "Authorization": "Bearer a.signed.token"}).status_code == 200
    (sent,) = provider.get_requests()
    assert sent.headers.get("authorization") == (f"Bearer {PROVIDER_KEY}" if forward else None)


# --- The agent identity page ----------------------------------------------------------------


def test_the_example_on_the_agent_identity_page_works_as_written(provider, monkeypatch, tmp_path):
    page = PAGE.read_text(encoding="utf-8")
    (policy,) = [block for block in re.findall(r"```yaml\n(.*?)```", page, re.S) if "virtual_keys:" in block]
    (command,) = re.findall(r"```bash\n(curl .*?)```", page, re.S)
    (key,) = yaml.safe_load(policy)["virtual_keys"]
    path = re.search(r"https://shield\.example\.com(/\S+)", command)[1]
    names = re.findall(r'-H "([^:]+): ([^"]*)"', command)
    (tmp_path / "policies.yaml").write_text(policy.replace("https://issuer.example.com", ISSUER), encoding="utf-8")
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))
    for private in ("_policies_mtime", "_policies_path", "_policies_digest"):
        monkeypatch.setattr(settings, private, getattr(settings, private))
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://shield.example.com")
    settings.reload_policies(force=True)
    signed = signed_headers(htm="POST", htu=f"https://shield.example.com{path}")
    headers = {
        name: value.replace("$AGENT_TOKEN", signed["Authorization"][7:]).replace("$DPOP_PROOF", signed["DPoP"])
        for name, value in names
    }
    assert headers[HEADER] == key and "$" not in str(headers)
    body = re.search(r"-d '(.*?)'", command, re.S)[1]
    assert client.post(path, headers=headers, content=body).status_code == 200
    del headers["DPoP"]
    assert client.post(path, headers=headers, content=body).status_code == 401
