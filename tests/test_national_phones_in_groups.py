"""A national phone number in groups is found when a word says it is one, at the HTTP boundary."""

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
def default_settings(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _forwarded_message(message: dict, httpx_mock) -> dict:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}, message]}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]


def _forwarded(text: str, httpx_mock) -> str:
    return _forwarded_message({"role": "user", "content": text}, httpx_mock)["content"]


NATIONAL = {
    "France": "01 42 68 53 07", "France, dots": "01.42.68.53.07", "Germany": "030 901820", "Germany, slash": "030/901820",
    "Germany, mobile": "0151 23456789", "Australia": "0412 345 678", "Belgium": "0475 12 34 56", "Switzerland": "079 123 45 67",
    "Sweden": "070-123 45 67",
}


@pytest.mark.parametrize("country", sorted(NATIONAL))
@pytest.mark.parametrize("form", ["Tel: {}", "Tel. {}, office 12", "Mobile: {}", "Call me on {}.", "Nom;T\u00e9l\u00e9phone\nAna;{}\n"])
def test_a_national_number_in_groups_after_its_label_is_replaced(form, country, httpx_mock):
    assert _forwarded(form.format(NATIONAL[country]), httpx_mock) == form.format("[PHONE_1]")


@pytest.mark.parametrize(
    "text",
    [
        "Row 01 42 68 53 07, lot 030 901820 and 0412 345 678",
        "a\t01 42 68\t53 07\n02 11 22 33 44\n",
        "Call on 01.02.2026 at 10:30, or on 03 04 2026",
        "Mobile traffic 0.412 345",
    ],
)
def test_groups_of_digits_with_no_label_or_no_trunk_zero_are_sent_unchanged(text, httpx_mock, monkeypatch):
    # The five pairs of a French number are found with no label when this is on: test_national_phone_numbers.py.
    monkeypatch.setattr(settings, "DETECT_NATIONAL_PHONES", False)
    assert _forwarded(text, httpx_mock) == text
