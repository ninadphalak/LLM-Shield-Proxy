"""Gemini and Azure clients work through the proxy with their default settings.

- google-genai calls the Gemini API under `/v1/` by default (its `api_version`). The proxy took
  `v1/` off every path on a Gemini upstream, for OpenAI SDKs pointed at Google's
  OpenAI-compatible endpoint, so the native call reached `/models/...` and got 404. A Gemini
  native route now keeps the version the client sent; every other path is built as before.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app, build_target_url
from llm_shield_proxy.core.config import settings

client = TestClient(app)

GEMINI = "https://generativelanguage.googleapis.com"
GEMINI_BODY = {"contents": [{"role": "user", "parts": [{"text": "Email jane.doe@example.com today"}]}]}
GEMINI_REPLY = {"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP", "index": 0}]}
CHAT_BODY = {"model": "m", "messages": [{"role": "user", "content": "hello"}]}
CHAT_REPLY = {"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
# Built at run time: key-shaped literals are not written into the repository.
GOOGLE_PROVIDER_KEY = "AI" + "za" + "SyProviderHeldTestKey0123456789abcd"
GOOGLE_CLIENT_KEY = "AI" + "za" + "SyClientOwnTestKey00123456789abcdef"
VIRTUAL_KEY = "vk-" + "defaults-test-key-123"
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
    (f"{GEMINI}/v1beta/openai", "v1/models/g:generateContent", f"{GEMINI}/v1beta/openai/models/g:generateContent"),
    (f"{GEMINI}/v1", "v1/models/g:generateContent", f"{GEMINI}/v1/models/g:generateContent"),
    ("https://api.openai.com/v1", "v1/models", "https://api.openai.com/v1/models"),
    ("https://api.openai.com", "v1/models/g:generateContent", "https://api.openai.com/v1/models/g:generateContent"),
])
def test_build_target_url_rule(base, path, expected):
    assert build_target_url(base, path) == expected
