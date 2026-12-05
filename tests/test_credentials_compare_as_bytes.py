"""Every credential check compares UTF-8 bytes in constant time.

`hmac.compare_digest` raises TypeError for a `str` with a non-ASCII character. On the
provider routes and the guard API that turned a request carrying such a key into an
unauthenticated HTTP 500 and a CRITICAL audit event. The /metrics token was compared
with `!=`, which is not constant time.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.webhook import webhook_router
from llm_shield_proxy.core.config import settings

client = TestClient(app, raise_server_exceptions=False)
NON_ASCII = "Bearer vk-\xe9t\xe9".encode("latin-1")


@pytest.fixture(autouse=True)
def configured_key(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-good")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-good"}))
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)


@pytest.mark.parametrize(
    "path, body",
    [
        ("/v1/chat/completions", {"model": "m", "messages": []}),
        ("/v1/guard/redact", {"texts": ["hello"]}),
        ("/v1/guard/rehydrate", {"texts": ["hello"]}),
        ("/v1/guard/rehydrate/stream", {"text": "hello", "carry": ""}),
        ("/v1/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    ],
)
def test_a_non_ascii_key_is_a_401_not_a_500(path, body, caplog):
    with caplog.at_level("CRITICAL", logger="llm_shield.audit"):
        response = client.post(path, headers=[(b"authorization", NON_ASCII)], json=body)
    assert response.status_code == 401
    assert "UNHANDLED_EXCEPTION" not in caplog.text


def test_the_configured_key_still_authenticates_on_the_guard_api():
    response = client.post("/v1/guard/redact", headers={"Authorization": "Bearer vk-good"}, json={"texts": ["hi"]})
    assert response.status_code == 200


@pytest.fixture
def metrics_token(monkeypatch):
    monkeypatch.setattr(settings, "METRICS_BEARER_TOKEN", "metrics-secret-token")


@pytest.mark.parametrize(
    "authorization, status",
    [
        (b"Bearer metrics-secret-token", 200),
        (b"Bearer metrics-secret-tokeX", 401),
        (b"", 401),
        ("Bearer m\xe9trics".encode("latin-1"), 401),
    ],
)
def test_the_metrics_token(metrics_token, authorization, status):
    response = client.get("/metrics", headers=[(b"authorization", authorization)])
    assert response.status_code == status


def test_the_webhook_token_with_a_non_ascii_value_is_a_401(monkeypatch):
    monkeypatch.setattr(settings, "K8S_WEBHOOK_AUTH_TOKEN", "webhook-secret")
    webhook_app = FastAPI()
    webhook_app.include_router(webhook_router)
    webhook_client = TestClient(webhook_app, raise_server_exceptions=False)
    response = webhook_client.post(
        "/v1/k8s/mutate", headers=[(b"x-webhook-token", "w\xe9bhook".encode("latin-1"))], json={}
    )
    assert response.status_code == 401
