"""Values that only look like a detected type, checked at the HTTP boundary.

The detection scorecard's clean texts showed which ordinary text the proxy rewrote. These
rule covers one of them: the user and private host of a database URL read as an email. Version
and build numbers are not covered: "version 10.20.30.40" may name a real host, and a number
glued to a dotted build number may be a real phone.
Each rule here has a test that the lookalike reaches the provider unchanged and a test that
the real value of the same shape is still replaced.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _forwarded(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


# --- Lookalikes reach the provider unchanged ---------------------------------------------------

LOOKALIKES = [
    "DATABASE_URL=postgres://app@db.internal:5432/orders",
    "BROKER_URL=amqp://worker@queue.local:5672/",
]


@pytest.mark.parametrize("text", LOOKALIKES)
def test_a_lookalike_reaches_the_provider_unchanged(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


# --- The real values of the same shapes are still replaced -------------------------------------

STILL_REPLACED = {
    "an IP address after another word": ("Connect to 10.20.30.40 now.", "10.20.30.40"),
    "an IP address after 'server'": ("server 4.2.1.0 is down", "4.2.1.0"),
    "an IP address after 'version'": ("the server is running version 10.20.30.40", "10.20.30.40"),
    "an IP address after 'firmware'": ("The firmware 10.20.30.40 build is stable.", "10.20.30.40"),
    "an email in a URL with no port": ("see https://alice.smith@example.com/x", "alice.smith@example.com"),
    "an email": ("mail alice.smith@example.com today", "alice.smith@example.com"),
    "a phone": ("call 415-555-0134 now", "415-555-0134"),
    "a phone with a country code": ("call +1 415 555 0134 now", "+1 415 555 0134"),
    "a phone with one dash": ("Call support at 212555-1234 today.", "212555-1234"),
    "a UK phone with one dash": ("try 0207946-0958 for the UK office.", "0207946-0958"),
    "a phone with one dot": ("Call support at 212555.1234 today.", "212555.1234"),
    "a phone after a dotted number": ("Reference 2024.212555.1234 in your reply.", "212555.1234"),
    "an email on a public domain in a URL with a port": (
        "SMTP_URL=smtp://alice.smith@gmail.com:587",
        "alice.smith@gmail.com",
    ),
}


@pytest.mark.parametrize("name", sorted(STILL_REPLACED))
def test_the_real_value_of_the_same_shape_is_still_replaced(name, httpx_mock):
    text, value = STILL_REPLACED[name]
    assert value not in _forwarded(text, httpx_mock)


def test_redact_lookalikes_replaces_them_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    for text in LOOKALIKES:
        assert _forwarded(text, httpx_mock) != text, text
