"""The settings on the page about keeping data in the EU send each request where the page says.

No request here reaches a provider: the replies are stand-ins. The tests check the address the
proxy calls, the header that carries the key, and that the email address in the text is replaced.
They do not check what a provider does with the request.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings

client = TestClient(app)

PAGE = Path(__file__).resolve().parents[1] / "website/docs/compliance/keep-data-in-the-eu.md"
VIRTUAL_KEY = "vk-" + "eu-page-test-key-123"
PROVIDER_KEY = "provider-" + "held-test-key-0123456789"
CALLER_TOKEN = "ya29." + "caller-own-test-token-0123456789"
KEY_HEADERS = ("authorization", "x-api-key", "x-goog-api-key", "api-key")
EMAIL = "jana.novakova@example.com"
TEXT = f"Write to {EMAIL} today"
CHAT = {"model": "m", "messages": [{"role": "user", "content": TEXT}]}
CHAT_REPLY = {"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
RESPONSES = {"model": "m", "input": TEXT}
RESPONSES_REPLY = {"id": "resp_1", "object": "response", "status": "completed", "model": "m",
                   "output": [{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
                               "content": [{"type": "output_text", "text": "ok", "annotations": []}]}]}
CONVERSE = {"messages": [{"role": "user", "content": [{"text": TEXT}]}]}
CONVERSE_REPLY = {"output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}}, "stopReason": "end_turn",
                  "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2}}
GEMINI = {"contents": [{"role": "user", "parts": [{"text": TEXT}]}]}
GEMINI_REPLY = {"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP", "index": 0}]}

OPENAI_EU = "https://eu.api.openai.com"
AZURE = "https://my-resource.openai.azure.com"
BEDROCK = "https://bedrock-runtime.eu-central-1.amazonaws.com"
VERTEX_EU = "https://aiplatform.eu.rep.googleapis.com"
VERTEX_REGION = "https://europe-west1-aiplatform.googleapis.com"


@pytest.fixture(autouse=True)
def one_provider(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)


@pytest.mark.parametrize("base_url, path, header, body, reply", [
    (OPENAI_EU, "/v1/chat/completions", "authorization", CHAT, CHAT_REPLY),
    (OPENAI_EU, "/v1/responses", "authorization", RESPONSES, RESPONSES_REPLY),
    (AZURE, "/openai/v1/chat/completions", "api-key", CHAT, CHAT_REPLY),
    (AZURE, "/openai/v1/responses", "api-key", RESPONSES, RESPONSES_REPLY),
    (BEDROCK, "/openai/v1/chat/completions", "authorization", CHAT, CHAT_REPLY),
    (BEDROCK, "/model/eu.vendor.model-v1:0/converse", "authorization", CONVERSE, CONVERSE_REPLY),
], ids=["openai-chat", "openai-responses", "azure-chat", "azure-responses", "bedrock-chat", "bedrock-converse"])
def test_a_request_goes_to_the_eu_address(httpx_mock, monkeypatch, base_url, path, header, body, reply):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base_url)
    httpx_mock.add_response(method="POST", json=reply)

    response = client.post(path, headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json=body)

    assert response.status_code == 200, response.text
    [sent] = httpx_mock.get_requests()
    assert str(sent.url) == base_url + path
    value = f"Bearer {PROVIDER_KEY}" if header == "authorization" else PROVIDER_KEY
    assert {name: sent.headers[name] for name in KEY_HEADERS if name in sent.headers} == {header: value}
    assert EMAIL not in sent.content.decode()


@pytest.mark.parametrize("base_url, location", [(VERTEX_EU, "eu"), (VERTEX_REGION, "europe-west1")], ids=["eu", "region"])
def test_a_google_cloud_request_keeps_the_callers_token(httpx_mock, monkeypatch, base_url, location):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base_url)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    monkeypatch.setattr(settings, "BYOK_KEY_PREFIXES", "ya29.")
    httpx_mock.add_response(method="POST", json=GEMINI_REPLY)
    path = f"/v1/projects/my-project/locations/{location}/publishers/google/models/gemini-model:generateContent"

    response = client.post(path, headers={"Authorization": f"Bearer {CALLER_TOKEN}"}, json=GEMINI)

    assert response.status_code == 200, response.text
    [sent] = httpx_mock.get_requests()
    assert str(sent.url) == base_url + path
    assert {name: sent.headers[name] for name in KEY_HEADERS if name in sent.headers} == {"authorization": f"Bearer {CALLER_TOKEN}"}
    assert EMAIL not in sent.content.decode()


def test_openai_api_key_is_not_sent_to_the_eu_address(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI_EU)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", None)
    monkeypatch.setattr(settings, "OPENAI_API_KEY", PROVIDER_KEY)

    response = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "provider_key_missing"
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("path", ["/v1/messages", "/v1beta/models/gemini-model:generateContent"])
def test_a_path_of_another_provider_goes_to_the_eu_address_too(httpx_mock, monkeypatch, path):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI_EU)
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", PROVIDER_KEY)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", PROVIDER_KEY)
    httpx_mock.add_response(method="POST", json=CHAT_REPLY)

    client.post(path, headers={"Authorization": f"Bearer {VIRTUAL_KEY}"}, json=CHAT)

    assert [sent.url.host for sent in httpx_mock.get_requests()] == ["eu.api.openai.com"]


@pytest.mark.parametrize("header", ["X-Upstream-Base-Url", "X-Shield-Fallback-Url"])
def test_a_client_cannot_pick_another_address(httpx_mock, monkeypatch, header):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI_EU)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    httpx_mock.add_response(method="POST", json=CHAT_REPLY)

    client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {VIRTUAL_KEY}", header: "https://api.openai.com"}, json=CHAT)

    assert [sent.url.host for sent in httpx_mock.get_requests()] == ["eu.api.openai.com"]


def test_the_defaults_the_page_names():
    defaults = {name: field.default for name, field in Settings.model_fields.items()}
    assert defaults["ALLOW_CLIENT_UPSTREAM_OVERRIDE"] is False
    assert defaults["TELEMETRY_ENABLED"] is False
    assert defaults["NER_PLUGIN_ALLOW_PUBLIC_HOST"] is False
    for name in ("FALLBACK_BASE_URL", "TELEMETRY_ENDPOINT_URL", "NER_PLUGIN_URL", "REDIS_URL", "VAULT_ADDR", "OPA_URL"):
        assert not defaults[name], name


def test_the_page_lists_the_addresses_tested_here_as_not_tested():
    rows = [line for line in PAGE.read_text(encoding="utf-8").splitlines() if line.startswith("| ") and "`https://" in line]
    listed = {line.split("`")[1]: line.rstrip(" |").split("|")[-1].strip() for line in rows}
    assert listed == dict.fromkeys(
        [OPENAI_EU, "https://<resource>.openai.azure.com", BEDROCK, VERTEX_EU, VERTEX_REGION], "not tested")
