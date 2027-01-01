"""The digits after the point of a number are sent as written.

Python writes 0.1 + 0.2 as 0.30000000000000004. Of such numbers 38 in 100 had the digits after the point replaced as
a card or a phone number, so a model that read a table of results or a list of coordinates read other numbers.
"""

from __future__ import annotations

import json
import random

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

CARD = "4111111111111111"


def _sent(text):
    return pii_engine.redact_text(text, Vault(synthetic=False))


@pytest.mark.parametrize("write", [repr, lambda value: f"mean: {value!r} ms", lambda value: json.dumps({"a": [value, -value]})])
@pytest.mark.parametrize("scale", [1, 100, -90, 1e6])
def test_a_number_is_sent_as_written(write, scale):
    rng = random.Random(3)
    texts = [write(rng.random() * scale) for _ in range(300)]
    assert [_sent(text) for text in texts] == texts


@pytest.mark.parametrize(
    "text",
    [
        "lat 40.748440512345678, lng -73.98565412345678",
        "0.17387645482451206 0.3414148016424937 0.25158329759496567",
        "pi = 3.14159265358979323846264338327950288",
        f"p = 0.{CARD}",
    ],
)
def test_a_row_of_numbers_is_sent_as_written(text):
    assert _sent(text) == text


def test_redact_lookalikes_still_replaces_them(monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert _sent("0.30000000000000004") != "0.30000000000000004"


@pytest.mark.parametrize(
    "text",
    [
        f"Visa 12.{CARD}",
        f"no.{CARD}",
        f"v1.2.{CARD}",
        f"0.25158329759496567 {CARD}",
        "0.25158329759496567 4111 1111 1111 1111",
        "1.4111 1111 1111 1111",
        f"0.5 {CARD}",
        f"paid 12.50.{CARD}",
    ],
)
def test_a_card_is_still_replaced(text):
    sent = _sent(text)
    assert "1111" not in sent and "[CREDIT_CARD_1]" in sent


@pytest.mark.parametrize("text", ["1.415.555.0132", "0.5 415-555-0132", "call 1.415-555-0132"])
def test_a_phone_number_is_still_replaced(text):
    assert "0132" not in _sent(text)
