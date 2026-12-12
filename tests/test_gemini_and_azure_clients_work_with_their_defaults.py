"""Gemini and Azure clients work through the proxy with their default settings.

- google-genai calls the Gemini API under `/v1/` by default (its `api_version`). The proxy took
  `v1/` off every path on a Gemini upstream, for OpenAI SDKs pointed at Google's
  OpenAI-compatible endpoint, so the native call reached `/models/...` and got 404. A Gemini
  native route now keeps the version the client sent; every other path is built as before.
- `api-key` is a key header everywhere the other key headers are: the CORS preflight answer
  and `/v1/guard/*` authentication named only `Authorization`, `x-api-key` and `x-goog-api-key`.
- Azure AI Foundry hosts (`*.services.ai.azure.com`) read the key from `api-key` on the Azure
  OpenAI routes (`/openai/...`), like the other Azure OpenAI hosts.
"""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app, build_target_url
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.header_scan import is_credential_header

client = TestClient(app)

GEMINI = "https://generativelanguage.googleapis.com"
FOUNDRY = "https://my-foundry.services.ai.azure.com"
GEMINI_BODY = {"contents": [{"role": "user", "parts": [{"text": "Email jane.doe@example.com today"}]}]}
GEMINI_REPLY = {"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP", "index": 0}]}
CHAT_BODY = {"model": "m", "messages": [{"role": "user", "content": "hello"}]}
CHAT_REPLY = {"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
# Built at run time: key-shaped literals are not written into the repository.
GOOGLE_PROVIDER_KEY = "AI" + "za" + "SyProviderHeldTestKey0123456789abcd"
GOOGLE_CLIENT_KEY = "AI" + "za" + "SyClientOwnTestKey00123456789abcdef"
AZURE_PROVIDER_KEY = "0f1e2d3c" + "4b5a6978" + "8796a5b4" + "c3d2e1f0"
VIRTUAL_KEY = "vk-" + "defaults-test-key-123"
WRONG_KEY = "vk-" + "not-a-configured-key"
KEY_HEADERS = ("authorization", "x-api-key", "x-goog-api-key", "api-key")


@pytest.fixture
def virtual_keys(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)


def _credentials(request) -> dict:
    return {name: request.headers[name] for name in KEY_HEADERS if name in request.headers}


# 1. google-genai's default api_version (v1).


@pytest.mark.parametrize("version", ["v1", "v1beta"])
@pytest.mark.parametrize("method", ["generateContent", "streamGenerateContent?alt=sse"])
@pytest.mark.parametrize("own_key", [False, True], ids=["virtual-key", "own-key"])
def test_a_gemini_generate_call_keeps_its_version(httpx_mock, monkeypatch, virtual_keys, version, method, own_key):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", own_key)
    path = f"/{version}/models/gemini-2.5-flash:{method}"
    if method.startswith("stream"):
        httpx_mock.add_response(method="POST", url=f"{GEMINI}{path}", headers={"content-type": "text/event-stream"},
                                content=b'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"index":0}]}\r\n\r\n')
    else:
        httpx_mock.add_response(method="POST", url=f"{GEMINI}{path}", json=GEMINI_REPLY)

    response = client.post(path, headers={"x-goog-api-key": GOOGLE_CLIENT_KEY if own_key else VIRTUAL_KEY}, json=GEMINI_BODY)

    assert response.status_code == 200, response.text
    [sent] = httpx_mock.get_requests()
    assert str(sent.url) == f"{GEMINI}{path}"
    assert _credentials(sent) == {"x-goog-api-key": GOOGLE_CLIENT_KEY if own_key else GOOGLE_PROVIDER_KEY}
    assert "jane.doe@example.com" not in sent.content.decode()


@pytest.mark.parametrize("version", ["v1", "v1beta"])
def test_a_client_base_url_ending_in_v1_keeps_working(httpx_mock, monkeypatch, virtual_keys, version):
    """google-genai with base_url http://proxy/v1 sends /v1/<version>/models/...: v1/ is taken off once."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    upstream_path = f"/{version}/models/gemini-2.5-flash:generateContent"
    httpx_mock.add_response(method="POST", url=f"{GEMINI}{upstream_path}", json=GEMINI_REPLY)

    response = client.post(f"/v1{upstream_path}", headers={"x-goog-api-key": VIRTUAL_KEY}, json=GEMINI_BODY)

    assert response.status_code == 200, response.text
    [sent] = httpx_mock.get_requests()
    assert str(sent.url) == f"{GEMINI}{upstream_path}"


@pytest.mark.parametrize("http_method, path", [
    ("POST", "/v1/models/gemini-2.5-flash:countTokens"),
    ("POST", "/v1/models/text-embedding-004:embedContent"),
    ("POST", "/v1/models/text-embedding-004:batchEmbedContents"),
    ("GET", "/v1/models"),
    ("GET", "/v1/models/gemini-2.5-flash"),
])
def test_other_gemini_native_routes_keep_v1(httpx_mock, monkeypatch, virtual_keys, http_method, path):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    httpx_mock.add_response(method=http_method, url=f"{GEMINI}{path}", json={"totalTokens": 3})

    response = client.request(http_method, path, headers={"x-goog-api-key": VIRTUAL_KEY},
                              json=GEMINI_BODY if http_method == "POST" else None)

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}


@pytest.mark.parametrize("http_method, path, forwarded", [
    ("POST", "/v1/chat/completions", "/v1beta/openai/chat/completions"),
    ("POST", "/v1/embeddings", "/v1beta/openai/embeddings"),
    ("GET", "/v1/models", "/v1beta/openai/models"),
    ("GET", "/v1/models/gemini-2.5-flash", "/v1beta/openai/models/gemini-2.5-flash"),
])
def test_openai_clients_on_googles_openai_endpoint_are_unchanged(httpx_mock, monkeypatch, virtual_keys,
                                                                  http_method, path, forwarded):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"{GEMINI}/v1beta/openai")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    httpx_mock.add_response(method=http_method, url=f"{GEMINI}{forwarded}", json=CHAT_REPLY)

    response = client.request(http_method, path, headers={"Authorization": f"Bearer {VIRTUAL_KEY}"},
                              json=CHAT_BODY if http_method == "POST" else None)

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"authorization": f"Bearer {GOOGLE_PROVIDER_KEY}"}


@pytest.mark.parametrize("base, path, expected", [
    # Native Gemini routes keep v1 on the Gemini API.
    (GEMINI, "v1/models/g:generateContent", f"{GEMINI}/v1/models/g:generateContent"),
    (GEMINI, "v1/tunedModels/t:generateContent", f"{GEMINI}/v1/tunedModels/t:generateContent"),
    (f"{GEMINI}/", "v1/models", f"{GEMINI}/v1/models"),
    # Everything else is built as before.
    (GEMINI, "v1/chat/completions", f"{GEMINI}/chat/completions"),
    (GEMINI, "v1/models/g/extra", f"{GEMINI}/models/g/extra"),
    (GEMINI, "v1/models/g:unknownMethod", f"{GEMINI}/models/g:unknownMethod"),
    (GEMINI, "v1beta/models/g:generateContent", f"{GEMINI}/v1beta/models/g:generateContent"),
    # A client base URL ending in /v1 (the OpenAI-style proxy URL) adds v1/ before the version.
    (GEMINI, "v1/v1beta/models/g:generateContent", f"{GEMINI}/v1beta/models/g:generateContent"),
    (GEMINI, "v1/v1/models/g:streamGenerateContent", f"{GEMINI}/v1/models/g:streamGenerateContent"),
    (GEMINI, "v1/v1beta/models", f"{GEMINI}/v1beta/models"),
    (f"{GEMINI}/v1beta/openai", "v1/models/g:generateContent", f"{GEMINI}/v1beta/openai/models/g:generateContent"),
    ("https://gw.example.com/generativelanguage/openai", "v1/models/g:generateContent",
     "https://gw.example.com/generativelanguage/openai/models/g:generateContent"),
    (f"{GEMINI}/v1", "v1/models/g:generateContent", f"{GEMINI}/v1/models/g:generateContent"),
    (f"{GEMINI}/v1beta", "v1/models/g:generateContent", f"{GEMINI}/v1beta/models/g:generateContent"),
    (f"{GEMINI}/v1alpha/", "v1/models", f"{GEMINI}/v1alpha/models"),
    ("https://api.openai.com/v1", "v1/models", "https://api.openai.com/v1/models"),
    ("https://api.openai.com", "v1/models/g:generateContent", "https://api.openai.com/v1/models/g:generateContent"),
])
def test_build_target_url_rule(base, path, expected):
    assert build_target_url(base, path) == expected


# 2. api-key is a key header everywhere the other key headers are.


def test_cors_preflight_allows_every_key_header(monkeypatch):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", "https://app.example.com")

    response = client.options("/v1/chat/completions", headers={
        "Origin": "https://app.example.com", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "api-key, content-type"})

    assert response.status_code == 204
    allowed = {h.strip().lower() for h in response.headers["access-control-allow-headers"].split(",")}
    assert set(KEY_HEADERS) <= allowed


@pytest.mark.parametrize("name", KEY_HEADERS)
def test_guard_reads_a_key_from_every_key_header(monkeypatch, caplog, virtual_keys, name):
    caplog.set_level(logging.DEBUG)
    value = f"Bearer {VIRTUAL_KEY}" if name == "authorization" else VIRTUAL_KEY
    wrong = f"Bearer {WRONG_KEY}" if name == "authorization" else WRONG_KEY

    accepted = client.post("/v1/guard/redact", headers={name: value, "X-Session-ID": "g-1"},
                           json={"texts": ["Email jane.doe@example.com"]})
    refused = client.post("/v1/guard/redact", headers={name: wrong, "X-Session-ID": "g-1"}, json={"texts": ["x"]})
    no_key = client.post("/v1/guard/redact", headers={"X-Session-ID": "g-1"}, json={"texts": ["x"]})

    assert accepted.status_code == 200, accepted.text
    assert "jane.doe@example.com" not in accepted.text
    assert refused.status_code == 401 and refused.json() == no_key.json()
    logged = " ".join(r.getMessage() + str(r.__dict__) for r in caplog.records)
    assert VIRTUAL_KEY not in logged and WRONG_KEY not in logged
    assert WRONG_KEY not in refused.text


def test_every_key_header_is_a_credential_for_the_header_scan():
    """One list of key headers on the request path; the header scan neither scans nor logs them."""
    from llm_shield_proxy.api import upstream_credential

    assert upstream_credential.KEY_HEADERS == KEY_HEADERS
    assert all(is_credential_header(name) for name in KEY_HEADERS)


@pytest.mark.parametrize("name", KEY_HEADERS)
def test_air_gapped_mode_drops_every_key_header(httpx_mock, monkeypatch, name):
    monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    monkeypatch.setattr(settings, "FORWARD_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "http://10.0.0.5:8080")
    httpx_mock.add_response(method="POST", url="http://10.0.0.5:8080/v1/chat/completions", json=CHAT_REPLY)

    response = client.post("/v1/chat/completions", headers={name: "client-" + "credential-value"}, json=CHAT_BODY)

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {}


@pytest.mark.parametrize("name", KEY_HEADERS[1:])
def test_a_proxy_held_key_replaces_a_key_in_every_header(httpx_mock, monkeypatch, virtual_keys, name):
    """The client authenticates in Authorization and carries a stray key in another key header:
    only the provider key, in the header the provider reads, goes up."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    httpx_mock.add_response(method="POST", json=GEMINI_REPLY)
    stray = "stray-" + "client-value"

    response = client.post("/v1/models/g:generateContent",
                           headers={"authorization": f"Bearer {VIRTUAL_KEY}", name: stray}, json=GEMINI_BODY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}
    assert stray not in str(sent.headers.raw)


# 3. Azure AI Foundry hosts read the key from api-key on the Azure OpenAI routes.


@pytest.mark.parametrize("case", ["authorization", "api-key", "key-header-authorization", "own-entra-token"])
def test_foundry_openai_route_gets_the_key_in_api_key(httpx_mock, monkeypatch, virtual_keys, case):
    """The provider key goes in api-key. UPSTREAM_KEY_HEADER=authorization brings back Bearer, and
    a client's own Bearer token (an Entra token) passes through unchanged."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"{FOUNDRY}/openai/v1")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)
    httpx_mock.add_response(method="POST", url=f"{FOUNDRY}/openai/v1/chat/completions", json=CHAT_REPLY)
    sent_as, value, expected = "authorization", f"Bearer {VIRTUAL_KEY}", {"api-key": AZURE_PROVIDER_KEY}
    if case == "api-key":
        sent_as, value = "api-key", VIRTUAL_KEY
    elif case == "key-header-authorization":
        monkeypatch.setattr(settings, "UPSTREAM_KEY_HEADER", "authorization")
        expected = {"authorization": f"Bearer {AZURE_PROVIDER_KEY}"}
    elif case == "own-entra-token":
        entra_token = "eyJ" + "hbGciOiJSUzI1NiJ9.e30.test-signature"
        monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
        monkeypatch.setattr(settings, "BYOK_KEY_PREFIXES", "eyJ")
        value = f"Bearer {entra_token}"
        expected = {"authorization": value}

    response = client.post("/v1/chat/completions", headers={sent_as: value}, json=CHAT_BODY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == expected
    assert VIRTUAL_KEY not in str(sent.headers.raw)


def test_foundry_other_routes_keep_bearer(httpx_mock, monkeypatch, virtual_keys):
    """Only the /openai/ routes are known to read api-key on these hosts; the rest is as before."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", FOUNDRY)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)
    httpx_mock.add_response(method="POST", url=f"{FOUNDRY}/models/chat/completions", json=CHAT_REPLY)

    response = client.post("/models/chat/completions", headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT_BODY)

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"authorization": f"Bearer {AZURE_PROVIDER_KEY}"}


@pytest.mark.parametrize("upstream", ["gemini-v1", "foundry"])
def test_no_credential_in_logs_or_error_body(httpx_mock, monkeypatch, caplog, virtual_keys, upstream):
    """The provider answers 400 quoting the key it got; neither key reaches a log line or the client."""
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)
    provider_key = GOOGLE_PROVIDER_KEY if upstream == "gemini-v1" else AZURE_PROVIDER_KEY
    httpx_mock.add_response(method="POST", status_code=400, json={"error": {"message": f"API key not valid: {provider_key}"}})
    if upstream == "gemini-v1":
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
        response = client.post("/v1/models/g:generateContent", headers={"x-goog-api-key": VIRTUAL_KEY}, json=GEMINI_BODY)
    else:
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"{FOUNDRY}/openai/v1")
        response = client.post("/v1/chat/completions", headers={"api-key": VIRTUAL_KEY}, json=CHAT_BODY)

    assert response.status_code == 400
    logged = " ".join(r.getMessage() + str(r.__dict__) for r in caplog.records)
    for key in (provider_key, VIRTUAL_KEY):
        assert key not in response.text
        assert key not in logged
