"""A guard call to a wrong path is answered 404 and never reaches the provider.

A gateway whose base URL wrongly ends in /v1 calls /v1/v1/guard/redact. That path used
to fall into the provider catch-all: a confusing 500 without a provider key, and with
one the guard body (the text to redact) went to the provider.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from httpx import AsyncClient, MockTransport, Response

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

# Built at run time: a value the proxy redacts.
EMAIL = "wrong.base" + "@" + "example.com"
HEADERS = {"X-Session-ID": "guard-wrong-base", "Authorization": "Bearer dev-key"}

WRONG_PATHS = [
    "/v1/v1/guard/redact",
    "/v1/v1/guard/rehydrate",
    "/v1/v1/guard/rehydrate/stream",
    "/api/v1/guard/redact",
    "/v1/guard/redact/",
    "/v1/guard/unknown",
    # A stray slash or another letter case is the same mistake.
    "//v1/guard/redact",
    "/v1//guard/redact",
    "/v1/v1//guard/redact",
    "/v1//v1/guard/redact",
    "/V1/guard/redact",
    "/v1/Guard/rehydrate",
    "/V1/V1/GUARD/REDACT",
]


@pytest.fixture
def provider(monkeypatch):
    """A stub provider that records every request it receives."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    seen: list[str] = []

    def handle(request):
        seen.append(request.url.path + " " + request.content.decode("utf-8", "replace"))
        return Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})

    with patch("llm_shield_proxy.api.main.get_http_client") as get_client:
        get_client.return_value = AsyncClient(transport=MockTransport(handle))
        yield seen


@pytest.mark.parametrize("with_key", [False, True], ids=["no-provider-key", "provider-key"])
@pytest.mark.parametrize("path", WRONG_PATHS)
@pytest.mark.parametrize("method", ["POST", "GET"])
def test_a_wrong_guard_path_is_a_404_that_names_the_base_url(provider, monkeypatch, with_key, path, method):
    if with_key:
        monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "stub-" + "provider-key")
    else:
        monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
        monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    client = TestClient(app)
    # A full URL, so a path that starts with // is not read as a host name.
    response = client.request(method, "http://testserver" + path, headers=HEADERS, json={"texts": [f"mail {EMAIL}"]})
    assert response.status_code == 404, response.text
    body = response.json()["error"]
    assert body["type"] == "not_found_error"
    assert "without /v1" in body["message"]
    assert EMAIL not in response.text
    assert provider == []


def test_the_real_guard_routes_are_unchanged(provider):
    client = TestClient(app)
    redacted = client.post("/v1/guard/redact", headers=HEADERS, json={"texts": [f"mail {EMAIL}"]})
    assert redacted.status_code == 200
    assert EMAIL not in redacted.text
    restored = client.post("/v1/guard/rehydrate", headers=HEADERS, json=redacted.json())
    assert restored.json() == {"texts": [f"mail {EMAIL}"]}
    assert provider == []


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/guardrails", "/v1/models/guard/v1/chat"])
def test_a_provider_path_still_reaches_the_provider(provider, monkeypatch, path):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "stub-" + "provider-key")
    client = TestClient(app)
    response = client.post(
        path,
        headers=HEADERS,
        json={"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
    )
    assert response.status_code == 200, response.text
    assert len(provider) == 1
    assert provider[0].startswith(path + " ")
    assert EMAIL not in provider[0]


@pytest.mark.parametrize("path", ["/v1/guard/redact", "/v1/guard/rehydrate", "/v1/guard/rehydrate/stream"])
def test_a_real_guard_route_with_another_method_is_a_405(provider, monkeypatch, path):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "stub-" + "provider-key")
    response = TestClient(app).get(path, headers=HEADERS)
    assert response.status_code == 405
    assert response.headers["allow"] == "POST"
    assert provider == []
