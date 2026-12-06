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
