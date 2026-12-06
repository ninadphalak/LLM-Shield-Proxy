"""Values the Tier 1 detectors used to miss, checked at the HTTP boundary.

Each test sends a request through the proxy (or the guard API) to a stub provider and reads
what the provider received, or what the client received when the value comes from the
provider. Each fix has a test that proves the value no longer leaks and a test that
ordinary traffic of the same shape is unchanged. Key-shaped values are built from parts at
run time, so the source holds no credential-shaped string.
"""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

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


# --- More dash characters ---------------------------------------------------------------
#
# SSN, PHONE and CREDIT_CARD accepted "-", U+2010 to U+2014 and the minus sign. A number
# written with a horizontal bar (U+2015), a hyphen bullet (U+2043), a modifier-letter minus
# (U+02D7) or the katakana prolonged sound mark (U+30FC, which Japanese input methods often
# produce for a dash) reached the provider.


@pytest.mark.parametrize("dash", ["―", "⁃", "˗", "ー"])
def test_an_ssn_written_with_another_dash_character_never_reaches_the_provider(dash, httpx_mock):
    sent = _forwarded(f"ssn 536{dash}22{dash}8147", httpx_mock)

    assert re.fullmatch(r"ssn \[SSN_\d+\]", sent), sent


@pytest.mark.parametrize("dash", ["―", "ー"])
def test_a_phone_number_written_with_another_dash_character_never_reaches_the_provider(dash, httpx_mock):
    sent = _forwarded(f"call 415{dash}555{dash}2671 today", httpx_mock)

    assert re.fullmatch(r"call \[PHONE_\d+\] today", sent), sent


def test_japanese_text_with_the_prolonged_sound_mark_is_forwarded_unchanged(httpx_mock):
    text = "コーヒーを 2 杯、チーム 10 人"

    assert _forwarded(text, httpx_mock) == text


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


def test_digits_after_an_ssn_that_were_part_of_a_card_match_stay_redacted(httpx_mock):
    """The SSN is typed first; the card's digits past it are still replaced."""
    sent = _forwarded("ssn 536-22-8147-1234 and 536-22-8147 1234 5678 end", httpx_mock)

    assert "1234" not in sent and "5678" not in sent, sent
    assert re.fullmatch(r"ssn \[SSN_\d+\]\[CREDIT_CARD_\d+\] and \[SSN_\d+\]\[CREDIT_CARD_\d+\] end", sent), sent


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

