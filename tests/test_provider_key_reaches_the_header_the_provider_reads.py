"""The provider key arrives in the header that provider reads.

Google's Gemini API reads an API key from `x-goog-api-key` (or `?key=`), Azure OpenAI from
`api-key`. The proxy sent the key it holds (a virtual key's provider key, or the key
OVERRIDE_CLIENT_AUTH injects) as `Authorization: Bearer`, which neither accepts as an API
key. A client's own key in `api-key` was not read at all (401), and a Gemini key in `?key=`
was dropped with the query. Every other upstream keeps `Authorization: Bearer`.
"""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

GEMINI = "https://generativelanguage.googleapis.com"
AZURE = "https://my-resource.openai.azure.com"
GEMINI_PATH = "/v1beta/models/gemini-2.5-flash:generateContent"
AZURE_PATH = "/openai/deployments/my-deploy/chat/completions"
GEMINI_BODY = {"contents": [{"role": "user", "parts": [{"text": "hello"}]}]}
CHAT_BODY = {"messages": [{"role": "user", "content": "hello"}]}
GEMINI_REPLY = {"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP", "index": 0}]}
CHAT_REPLY = {"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
# Built at run time: key-shaped literals are not written into the repository.
GOOGLE_PROVIDER_KEY = "AI" + "za" + "SyProviderHeldTestKey0123456789abcd"
GOOGLE_CLIENT_KEY = "AI" + "za" + "SyClientOwnTestKey00123456789abcdef"
AZURE_PROVIDER_KEY = "0f1e2d3c" + "4b5a6978" + "8796a5b4" + "c3d2e1f0"
AZURE_CLIENT_KEY = "azk" + "-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
VIRTUAL_KEY = "vk-" + "client-test-key-123"
WRONG_KEY = "vk-" + "not-a-configured-key"
CREDENTIAL_NAMES = ("authorization", "x-api-key", "x-goog-api-key", "api-key")


@pytest.fixture
def virtual_keys(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)


def _credentials(request) -> dict:
    return {name: request.headers[name] for name in CREDENTIAL_NAMES if name in request.headers}


def _gemini(monkeypatch, httpx_mock, headers, url_path=GEMINI_PATH, base=GEMINI, reply=True):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
    if reply:
        httpx_mock.add_response(method="POST", json=GEMINI_REPLY)
    return client.post(url_path, headers=headers, json=GEMINI_BODY)


def _azure(monkeypatch, httpx_mock, headers, reply=True):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", AZURE)
    if reply:
        httpx_mock.add_response(method="POST", json=CHAT_REPLY)
    return client.post(f"{AZURE_PATH}?api-version=2024-10-21", headers=headers, json=CHAT_BODY)


# Gemini native: a virtual key, the configured provider key, the client's own key.


@pytest.mark.parametrize("sent_as", ["x-goog-api-key", "authorization"])
def test_gemini_virtual_key_sends_the_provider_key_in_x_goog_api_key(httpx_mock, monkeypatch, virtual_keys, sent_as):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    value = VIRTUAL_KEY if sent_as == "x-goog-api-key" else f"Bearer {VIRTUAL_KEY}"

    response = _gemini(monkeypatch, httpx_mock, {sent_as: value})

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}
    assert VIRTUAL_KEY not in str(sent.headers.raw) and VIRTUAL_KEY not in str(sent.url)


def test_gemini_configured_provider_key_goes_in_x_goog_api_key(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", GOOGLE_PROVIDER_KEY)

    response = _gemini(monkeypatch, httpx_mock, {"x-goog-api-key": GOOGLE_CLIENT_KEY})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}


def test_gemini_client_own_key_passes_through_in_x_goog_api_key(httpx_mock, monkeypatch):
    response = _gemini(monkeypatch, httpx_mock, {"x-goog-api-key": GOOGLE_CLIENT_KEY})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"x-goog-api-key": GOOGLE_CLIENT_KEY}


def test_a_gemini_route_on_another_host_gets_x_goog_api_key(httpx_mock, monkeypatch, virtual_keys):
    """A gateway or a local stand-in in front of Google: the path says it is the Gemini API."""
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", GOOGLE_PROVIDER_KEY)

    response = _gemini(monkeypatch, httpx_mock, {"x-goog-api-key": VIRTUAL_KEY}, base="https://gateway.example.com")

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}


def test_gemini_openai_compatible_endpoint_keeps_bearer(httpx_mock, monkeypatch, virtual_keys):
    """Google's OpenAI-compatible endpoint reads `Authorization: Bearer`, as before."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", f"{GEMINI}/v1beta/openai")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    httpx_mock.add_response(method="POST", url=f"{GEMINI}/v1beta/openai/chat/completions", json=CHAT_REPLY)

    response = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {VIRTUAL_KEY}"},
                           json={"model": "gemini-2.5-flash", **CHAT_BODY})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"authorization": f"Bearer {GOOGLE_PROVIDER_KEY}"}


def test_the_setting_brings_back_bearer_for_gemini(httpx_mock, monkeypatch, virtual_keys):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    monkeypatch.setattr(settings, "UPSTREAM_KEY_HEADER", "authorization")

    _gemini(monkeypatch, httpx_mock, {"x-goog-api-key": VIRTUAL_KEY})

    assert _credentials(httpx_mock.get_requests()[0]) == {"authorization": f"Bearer {GOOGLE_PROVIDER_KEY}"}


@pytest.mark.parametrize("base", ["https://us-central1-aiplatform.googleapis.com",
                                  "https://us-central1-aiplatform-psc1.p.googleapis.com"])
def test_vertex_ai_keeps_bearer(httpx_mock, monkeypatch, virtual_keys, base):
    """Vertex AI takes an OAuth access token as Bearer; its requests are unchanged, also on a
    Private Service Connect or gateway host (the path names a project and a location)."""
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "ya29." + "test-access-token")
    path = "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent"

    response = _gemini(monkeypatch, httpx_mock, {"Authorization": f"Bearer {VIRTUAL_KEY}"}, url_path=path, base=base)

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"authorization": "Bearer ya29.test-access-token"}


# Gemini: a key in `?key=` is taken out of the query and used as if sent in x-goog-api-key.


@pytest.mark.parametrize("query", [f"key={VIRTUAL_KEY}", f"key={VIRTUAL_KEY}&key={WRONG_KEY}"])
def test_gemini_query_virtual_key_is_used_and_never_forwarded(httpx_mock, monkeypatch, virtual_keys, query):
    """The first `key` counts; no `key` pair is forwarded."""
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)

    response = _gemini(monkeypatch, httpx_mock, {}, url_path=f"{GEMINI_PATH}?{query}")

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}
    assert "key=" not in str(sent.url)


def test_gemini_query_own_key_passes_through_in_the_header(httpx_mock, monkeypatch):
    path = f"/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse&key={GOOGLE_CLIENT_KEY}"
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)
    sse = b'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP","index":0}]}\r\n\r\n'
    httpx_mock.add_response(method="POST", headers={"content-type": "text/event-stream"}, content=sse)

    response = client.post(path, json=GEMINI_BODY)

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == {"x-goog-api-key": GOOGLE_CLIENT_KEY}
    assert str(sent.url) == f"{GEMINI}/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"


def test_a_header_key_wins_over_a_query_key(httpx_mock, monkeypatch, virtual_keys):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)

    response = _gemini(monkeypatch, httpx_mock, {"x-goog-api-key": VIRTUAL_KEY}, url_path=f"{GEMINI_PATH}?key={WRONG_KEY}")

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == {"x-goog-api-key": GOOGLE_PROVIDER_KEY}
    assert WRONG_KEY not in str(sent.url)


def test_the_setting_drops_a_query_key_unused_as_before(monkeypatch, virtual_keys):
    monkeypatch.setattr(settings, "UPSTREAM_KEY_HEADER", "authorization")

    response = client.post(f"{GEMINI_PATH}?key={VIRTUAL_KEY}", json=GEMINI_BODY)

    assert response.status_code == 401


@pytest.mark.parametrize("tail", ["%0D%0Ax-injected:%20yes", "%00", "%E2%82%AC"])
def test_a_query_key_that_cannot_be_a_header_value_is_not_used(httpx_mock, monkeypatch, caplog, tail):
    """A control or non-ASCII character in `?key=`: no key, the normal 401, the key in no log record."""
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI)

    response = client.post(f"{GEMINI_PATH}?key={GOOGLE_CLIENT_KEY}{tail}", json=GEMINI_BODY)
    no_key = client.post(GEMINI_PATH, json=GEMINI_BODY)

    assert response.status_code == 401 and response.json() == no_key.json()
    assert httpx_mock.get_requests() == []
    records = [r for r in caplog.records if "http://testserver" not in r.getMessage()]
    assert GOOGLE_CLIENT_KEY not in " ".join(r.getMessage() + str(r.__dict__) for r in records)


# Azure OpenAI.


@pytest.mark.parametrize("sent_as", ["api-key", "authorization"])
def test_azure_virtual_key_sends_the_provider_key_in_api_key(httpx_mock, monkeypatch, virtual_keys, sent_as):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)
    value = VIRTUAL_KEY if sent_as == "api-key" else f"Bearer {VIRTUAL_KEY}"

    response = _azure(monkeypatch, httpx_mock, {sent_as: value})

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _credentials(sent) == {"api-key": AZURE_PROVIDER_KEY}
    assert VIRTUAL_KEY not in str(sent.headers.raw)
    assert str(sent.url) == f"{AZURE}{AZURE_PATH}?api-version=2024-10-21"


def test_azure_configured_provider_key_goes_in_api_key(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)

    response = _azure(monkeypatch, httpx_mock, {"api-key": AZURE_CLIENT_KEY})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"api-key": AZURE_PROVIDER_KEY}


def test_azure_client_own_key_passes_through_in_api_key(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "BYOK_KEY_PREFIXES", "azk-")

    response = _azure(monkeypatch, httpx_mock, {"api-key": AZURE_CLIENT_KEY})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[0]) == {"api-key": AZURE_CLIENT_KEY}


def test_azure_host_rule_covers_cognitiveservices_and_the_deployments_path(httpx_mock, monkeypatch, virtual_keys):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)
    for base, path in (("https://my-resource.cognitiveservices.azure.com", "/openai/v1/chat/completions"),
                       ("https://apim.example.com", AZURE_PATH)):
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
        httpx_mock.add_response(method="POST", url=f"{base}{path}", json=CHAT_REPLY)
        response = client.post(path, headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT_BODY)
        assert response.status_code == 200, response.text
        assert _credentials(httpx_mock.get_requests()[-1]) == {"api-key": AZURE_PROVIDER_KEY}


@pytest.mark.parametrize("stream", [False, True])
def test_failover_to_azure_puts_the_fallback_key_in_api_key(httpx_mock, monkeypatch, virtual_keys, stream):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-" + "primary-test-key")
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", AZURE)
    monkeypatch.setattr(settings, "FALLBACK_API_KEY", AZURE_PROVIDER_KEY)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://primary.example.com")
    httpx_mock.add_response(method="POST", url=f"https://primary.example.com{AZURE_PATH}", status_code=503, json={})
    sse = b'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[]}\n\ndata: [DONE]\n\n'
    httpx_mock.add_response(method="POST", url=f"{AZURE}{AZURE_PATH}", **(
        {"headers": {"content-type": "text/event-stream"}, "content": sse} if stream else {"json": CHAT_REPLY}))

    response = client.post(AZURE_PATH, headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json={**CHAT_BODY, "stream": stream})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[-1]) == {"api-key": AZURE_PROVIDER_KEY}


@pytest.mark.parametrize("stream", [False, True])
def test_failover_reads_the_fallback_url_for_the_header(httpx_mock, monkeypatch, virtual_keys, stream):
    """Google's OpenAI-compatible endpoint as the fallback: its path has /openai/, so Bearer."""
    for name, value in (("UPSTREAM_API_KEY", "sk-" + "primary-test-key"), ("ENABLE_RETRY_FAILOVER", True), ("MAX_RETRIES", 0),
                        ("FALLBACK_BASE_URL", f"{GEMINI}/v1beta/openai"), ("FALLBACK_API_KEY", GOOGLE_PROVIDER_KEY),
                        ("UPSTREAM_BASE_URL", "https://primary.example.com")):
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(method="POST", url="https://primary.example.com/v1/chat/completions", status_code=503, json={})
    sse = b'data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[]}\n\ndata: [DONE]\n\n'
    httpx_mock.add_response(method="POST", url=f"{GEMINI}/v1beta/openai/chat/completions", **(
        {"headers": {"content-type": "text/event-stream"}, "content": sse} if stream else {"json": CHAT_REPLY}))

    response = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json={**CHAT_BODY, "stream": stream})

    assert response.status_code == 200, response.text
    assert _credentials(httpx_mock.get_requests()[-1]) == {"authorization": f"Bearer {GOOGLE_PROVIDER_KEY}"}


# A wrong key is refused the same way in every header, and no key is written anywhere.


def test_a_wrong_key_is_refused_alike_in_every_header(monkeypatch, virtual_keys):
    answers = [
        client.post(GEMINI_PATH, headers=headers, json=GEMINI_BODY)
        for headers in ({"Authorization": f"Bearer {WRONG_KEY}"}, {"x-goog-api-key": WRONG_KEY}, {"api-key": WRONG_KEY})
    ]
    answers.append(client.post(f"{GEMINI_PATH}?key={WRONG_KEY}", json=GEMINI_BODY))

    assert {a.status_code for a in answers} == {401}
    assert all(a.json() == answers[0].json() for a in answers)
    assert not any(WRONG_KEY in a.text for a in answers)


@pytest.mark.parametrize("upstream", ["gemini", "azure"])
def test_no_credential_in_logs_audit_or_error_body(httpx_mock, monkeypatch, caplog, virtual_keys, upstream):
    """The provider answers 400 quoting the key it got; neither key reaches a log line or the client."""
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", GOOGLE_PROVIDER_KEY)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", AZURE_PROVIDER_KEY)
    provider_key = GOOGLE_PROVIDER_KEY if upstream == "gemini" else AZURE_PROVIDER_KEY
    httpx_mock.add_response(method="POST", status_code=400, json={"error": {"message": f"API key not valid: {provider_key}"}})

    if upstream == "gemini":
        response = _gemini(monkeypatch, httpx_mock, {}, url_path=f"{GEMINI_PATH}?key={VIRTUAL_KEY}", reply=False)
    else:
        response = _azure(monkeypatch, httpx_mock, {"api-key": VIRTUAL_KEY}, reply=False)

    assert response.status_code == 400
    # The test client's own request line (http://testserver/...?key=) is the caller's log, not the proxy's.
    records = [r for r in caplog.records if "http://testserver" not in r.getMessage()]
    logged = " ".join(r.getMessage() + str(r.__dict__) for r in records)
    for key in (provider_key, VIRTUAL_KEY):
        assert key not in response.text
        assert key not in logged
