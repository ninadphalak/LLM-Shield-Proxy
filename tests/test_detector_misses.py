"""Values the Tier 1 detectors used to miss, checked at the HTTP boundary.

Each test sends a request through the proxy (or the guard API) to a stub provider and reads
what the provider received, or what the client received when the value comes from the
provider. Each fix has a test that proves the value no longer leaks and a test that
ordinary traffic of the same shape is unchanged.
"""

from __future__ import annotations

import base64
import json
import random

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
GUARD = {"X-Session-ID": "detector-misses", "Authorization": "Bearer dev-key"}

client = TestClient(app)


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    """Placeholders rather than synthetic values, so a test can read the entity type."""
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)


def _forwarded(text: str, httpx_mock) -> str:
    """The message text the stub provider received."""
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


def _guard_redacted(text: str, monkeypatch) -> str:
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    response = client.post("/v1/guard/redact", headers=GUARD, json={"texts": [text]})
    assert response.status_code == 200, response.text
    return response.json()["texts"][0]


def _reply_seen_by_client(reply_text: str, httpx_mock, monkeypatch) -> str:
    """A provider reply carrying `reply_text`, with response redaction on."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    httpx_mock.add_response(
        method="POST",
        url=OPENAI_CHAT,
        json={"choices": [{"index": 0, "message": {"role": "assistant", "content": reply_text}}]},
    )
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "list them"}]},
    )
    assert response.status_code == 200, response.text
    return response.json()["choices"][0]["message"]["content"]


# --- Long lists joined without spaces --------------------------------------------------
#
# A run of more than 8,192 characters from the base64 alphabet used to have only its first
# and last 256 characters scanned, whatever it contained. Digits, dashes, slashes and
# underscores are in that alphabet, so a list of SSNs or phone numbers joined by dashes or
# slashes, with empty cells at both ends, reached the provider whole.


def _joined_list(separator: str, size: int = 100 * 1024) -> tuple[str, str]:
    """`size` characters of SSNs joined by `separator`, empty cells at both ends."""
    edge = separator.join(["n/a"] * 80)
    values = [f"219-09-{1000 + i % 9000:04d}" for i in range(size // 12)]
    middle = values[len(values) // 2]
    text = separator.join([edge, *values, edge])
    assert text.index(middle) > 8192 and len(text) - text.index(middle) > 8192
    return text, middle


@pytest.mark.parametrize("separator", ["-", "/"], ids=["dash", "slash"])
def test_a_value_inside_a_long_joined_list_never_reaches_the_provider(separator, httpx_mock):
    text, middle = _joined_list(separator)

    sent = _forwarded(text, httpx_mock)

    assert middle not in sent


def test_the_guard_api_redacts_inside_a_long_joined_list(monkeypatch):
    text, middle = _joined_list("-", size=20 * 1024)

    redacted = _guard_redacted(text, monkeypatch)

    assert middle not in redacted


def test_a_value_inside_a_long_joined_list_in_a_reply_is_redacted(httpx_mock, monkeypatch):
    text, middle = _joined_list("-", size=20 * 1024)

    seen = _reply_seen_by_client(text, httpx_mock, monkeypatch)

    assert middle not in seen


def test_the_interior_of_a_binary_attachment_is_forwarded_unchanged(httpx_mock):
    """Encoded binary keeps its treatment: the interior is not scanned as text."""
    blob = base64.b64encode(random.Random(7).randbytes(12_000)).decode()
    interior = blob[1000:-1000]

    sent = _forwarded(f"attachment {blob} end", httpx_mock)

    assert interior in sent
