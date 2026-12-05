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
import re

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


# --- SSNs joined by a dash or a space -------------------------------------------------
#
# The card pattern accepts a dash or a space between any two digits, so two SSNs joined that
# way (18 digits) were redacted as one CREDIT_CARD. Nothing leaked, but the provider was told
# a card number was there, and with synthetic masking it received a fake card.


@pytest.mark.parametrize("separator", ["-", " "], ids=["dash", "space"])
def test_ssns_joined_by_a_dash_or_space_are_each_redacted_as_an_ssn(separator, httpx_mock):
    sent = _forwarded(separator.join(["219-09-1000", "219-09-1001", "219-09-1002"]), httpx_mock)

    assert re.fullmatch(re.escape(separator).join([r"\[SSN_\d+\]"] * 3), sent), sent


def test_a_card_number_written_in_groups_is_still_a_card(httpx_mock):
    sent = _forwarded("pay with 4556-7375-8689-9855 or 4556 7375 8689 9855", httpx_mock)

    assert re.fullmatch(r"pay with \[CREDIT_CARD_\d+\] or \[CREDIT_CARD_\d+\]", sent), sent


# --- Phone extensions ------------------------------------------------------------------
#
# "415-555-2671x204" was not redacted at all: the letter after the last digit failed the
# right boundary. With " ext. 204" the number was redacted and the extension was left.


@pytest.mark.parametrize("number", ["415-555-2671x204", "(415) 555-2671 ext. 204", "+1 415 555 2671 Ext 204"])
def test_a_phone_number_with_an_extension_is_redacted_whole(number, httpx_mock):
    sent = _forwarded(f"call {number} today", httpx_mock)

    assert re.fullmatch(r"call \[PHONE_\d+\] today", sent), sent


def test_screen_sizes_are_not_phone_numbers(httpx_mock):
    text = "a 1920x1080 or 3840x2160 display, 1024x768 fallback"

    assert _forwarded(text, httpx_mock) == text


# --- International phone numbers -------------------------------------------------------
#
# The PHONE pattern knew only the 3-3-4 grouping. A number written the way most countries
# write it reached the provider whole ("+33 1 42 68 53 07", "+49 30 901820",
# "+91 98765 43210") or with its country and area code left in ("+44 20" of
# "+44 20 7946 0958").


@pytest.mark.parametrize(
    "number",
    [
        "+44 20 7946 0958",
        "+44 (0)20 7946 0958",
        "+33 1 42 68 53 07",
        "+49 30 901820",
        "+91 98765 43210",
        "+61 4 1234 5678",
        "+81 3-1234-5678",
        "+55 11 91234-5678",
        "+86 138 0013 8000",
        "+7 495 123-45-67",
    ],
)
def test_an_international_phone_number_is_redacted_whole(number, httpx_mock):
    sent = _forwarded(f"call {number} today", httpx_mock)

    assert re.fullmatch(r"call \[PHONE_\d+\] today", sent), sent


def test_short_signed_numbers_are_not_phone_numbers(httpx_mock):
    text = "diff +12 -3, score +5 points, C++ 17, x +1 2 3, offsets +0.25 0.5 0.75 and +1.5 2.0 3.25 4.75"

    assert _forwarded(text, httpx_mock) == text


# --- Provider keys and GitHub tokens with newer prefixes -----------------------------
#
# Tier 1 knew only the legacy "sk-" key and the classic "ghp_" GitHub token. OpenAI project
# and service-account keys, Anthropic keys, and GitHub OAuth, app and refresh tokens reached
# the provider unless the Tier 2 entropy check happened to flag them.

TOKENS = {
    "openai project key": "sk-proj-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3_rS5tU7vW9xY1zA3",
    "openai service account key": "sk-svcacct-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3_rS5",
    "anthropic key": "sk-ant-api03-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3-rS5tU7-AAAA",
    "github oauth token": "gh" + "o_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github server token": "gh" + "s_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github user token": "gh" + "u_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github refresh token": "gh" + "r_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
}


@pytest.mark.parametrize("name", sorted(TOKENS))
def test_a_provider_key_or_github_token_never_reaches_the_provider_with_tier1_alone(name, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)

    sent = _forwarded(f'export TOKEN="{TOKENS[name]}"', httpx_mock)

    assert TOKENS[name] not in sent
    assert re.fullmatch(r'export TOKEN="\[(AWS_API_KEY|GITHUB_PAT)_\d+\]"', sent), sent


def test_words_with_the_same_prefixes_are_not_tokens(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    text = "see sk-proj-readme, sk-ant-docs, gho_short and the ghs_ prefix"

    assert _forwarded(text, httpx_mock) == text
