"""Receipts and support chats name a card by its last four digits. The made-up card ends in the same four, so an
answer about them is right. No other digit of the card goes out."""

import json

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault, _looks_like_card

CARDS = [
    "4111 1111 1111 1111", "4111111111111111", "4532-0151-1283-0366", "5555555555554444", "6011 1111 1111 1117",
    "378282246310005", "3782 822463 10005", "30569309025904", "4222222222222",
]


@pytest.fixture(autouse=True)
def _made_up_values(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)


def _digits(text: str) -> str:
    return "".join(filter(str.isdigit, text))


@pytest.mark.parametrize("card", CARDS)
def test_only_the_last_four_digits_stay(card):
    real = _digits(card)
    for session in range(200):
        made_up = Vault(synthetic=True, session_id=str(session)).get_or_create_token(card, "CREDIT_CARD")
        assert len(made_up) == 16 and made_up[-4:] == real[-4:] and _looks_like_card(made_up)
        assert made_up[-5] != real[-5]
        assert not any(real[:-4][at : at + 4] in made_up[:-4] for at in range(len(real) - 7))


def test_an_answer_with_the_last_four_digits_or_the_whole_card_is_right():
    vault = Vault(synthetic=True, session_id="receipt")
    body = {"messages": [{"role": "user", "content": "Receipt for the card 4532 0151 1283 0366, please."}]}
    sent = pii_engine.redact_payload(body, vault)["messages"][0]["content"]
    made_up = vault.original_to_token["4532 0151 1283 0366"]
    assert made_up in sent and "0151" not in json.dumps(sent)
    assert vault.rehydrate(f"Paid with **** {made_up[-4:]}.") == "Paid with **** 0366."
    assert vault.rehydrate(f"Card {made_up}.") == "Card 4532 0151 1283 0366."


@pytest.mark.parametrize("value", ["219-09-1000-219-09-1001", "4111 1111 1111 1112", "41 11111111 111111", "1234567812345678"])
def test_what_is_no_card_by_its_check_digit_or_its_groups_keeps_nothing(value):
    for session in range(50):
        made_up = Vault(synthetic=True, session_id=str(session)).get_or_create_token(value, "CREDIT_CARD")
        assert _digits(value)[-4:] not in _digits(made_up)


def test_two_cards_with_the_same_last_four_digits_stay_two():
    vault = Vault(synthetic=True, session_id="two")
    first = vault.get_or_create_token(CARDS[1], "CREDIT_CARD")
    other = next(f"45320151{n:04d}1111" for n in range(10_000) if _looks_like_card(f"45320151{n:04d}1111"))
    second = vault.get_or_create_token(other, "CREDIT_CARD")
    assert first != second and first[-4:] == second[-4:]
    assert vault.rehydrate(f"{first} {second}") == f"{CARDS[1]} {other}"
