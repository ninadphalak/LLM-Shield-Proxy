"""A synthetic stand-in for an IBAN is an IBAN of the same country.

Every IBAN used to reach the provider as a British one, so a model answered about the wrong country.
"""

from __future__ import annotations

import random
import re
import string

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import _IBAN_FORMATS, _iban_mod97_ok, pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_stand_ins_keep_the_shape import _post, _streamed_text

IBANS = [
    "DE89 3704 0044 0532 0130 00", "DE89370400440532013000", "PL61109010140000071219812874",
    "IT60 X054 2811 1010 0000 0123 456", "NL91ABNA0417164300", "GB29 NWBK 6016 1331 9268 19", "NO9386011117947",
]


@pytest.fixture(autouse=True, params=[False, True], ids=["", "reply redaction on"])
def synthetic(request, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", request.param)


def _written(value: str) -> str:
    """The form of an IBAN: 9 for a digit, X for a letter."""
    return re.sub(r"[A-Z]", "X", re.sub(r"[0-9]", "9", value))


def _reply(response, stream: bool) -> str:
    return _streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("iban", IBANS)
def test_an_iban_gets_another_iban_of_its_country_and_comes_back(iban, stream, httpx_mock):
    text = f"Pay to {iban} , please"
    sent, response = _post(text, httpx_mock, f"iban-{stream}", stream)

    stand_in, compact = sent.removeprefix("Pay to ").removesuffix(" , please"), iban.replace(" ", "")
    assert stand_in[:2] == iban[:2] and stand_in[4:] != compact[4:]
    assert _written(stand_in) == _written(compact) and _iban_mod97_ok(stand_in), sent
    assert _reply(response, stream) == text


# How a model writes a value it was given.
REWRITES = [
    "Pay {} now", "Pay `{}` now", "Pay **{}** now", "```\n{}\n```", 'Pay "{}" now', "Pay ({}), ok", "|IBAN|{}|\n",
    '{{"iban": "{}"}}', "Pay {}.", "KEY={}\n", "IBAN={}\n",
]


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("form", REWRITES)
def test_an_iban_comes_back_however_the_model_writes_it(form, stream, httpx_mock):
    """The model drops the spaces, and an amount or a date that stood after the IBAN."""
    after = ["", " 500", " 2025-01-31", " 01.02.2025"]
    for number, value in enumerate(iban + number for iban in IBANS[:2] for number in after):

        def reply(received):
            account = re.search(r"[A-Z]{2}\d{2}(?: ?[A-Z\d]{4}){4} ?\d{2}", received)
            written = form.format(account[0].replace(" ", "") if account else "?")
            return [{"content": c} for c in written] if stream else {"content": written}

        sent, response = _post(f"send {value} EUR", httpx_mock, f"rewrite-{number}-{stream}", stream, reply)
        assert re.fullmatch(r"send DE\d{20} EUR", sent), sent
        assert _reply(response, stream) == form.format(value), number


@pytest.mark.parametrize("grouped", [False, True], ids=["one run", "groups of four"])
def test_every_country_of_the_detector_gets_a_valid_iban_the_detector_finds(grouped):
    for country, (length, letters) in _IBAN_FORMATS.items():
        alphabet = string.digits + (string.ascii_uppercase if letters else "")
        iban = f"{country}42" + "".join(random.Random(length).choices(alphabet, k=length - 4))
        written = " ".join(re.findall(r".{1,4}", iban)) if grouped else iban
        stand_in = Vault(synthetic=True).get_or_create_token(written, "IBAN")
        assert stand_in[:2] == country and stand_in != iban and _written(stand_in) == _written(iban), (iban, stand_in)
        found = pii_engine.redact_text(f"see {stand_in} .", Vault(synthetic=False))
        assert _iban_mod97_ok(stand_in) and found == "see [IBAN_1] .", (iban, stand_in)


def test_two_ibans_get_two_stand_ins_and_one_iban_keeps_its_own(httpx_mock):
    a, b = IBANS[1], "DE02120300000000202051"
    words = _post(f"from {a} to {b} and {a}", httpx_mock, "iban-pairs")[0].split()

    assert words[1] == words[5] != words[3] and {words[1], words[3]}.isdisjoint({a, b})
    assert _post(f"show {a}", httpx_mock, "iban-pairs")[0] == f"show {words[1]}"


def test_no_account_digit_of_an_iban_is_kept():
    """Over many sessions each position takes every digit, and no stand-in holds four digits in a row of the original."""
    iban = IBANS[1]
    stand_ins = [Vault(session_id=str(n), synthetic=True).get_or_create_token(iban, "IBAN") for n in range(300)]

    assert all(len({s[i] for s in stand_ins}) == 10 for i in range(4, len(iban)))
    assert not any(iban[i : i + 4] in s[2:] for s in stand_ins for i in range(2, len(iban) - 3))


def test_a_json_escape_and_letter_case_are_no_part_of_the_stand_in():
    stand_in = Vault(synthetic=True).get_or_create_token("\\nde89370400440532013000", "IBAN")
    assert re.fullmatch(r"DE\d{20}", stand_in) and _iban_mod97_ok(stand_in), stand_in


def test_a_value_that_is_no_iban_of_a_known_country_gets_the_stand_in_of_its_type(monkeypatch):
    monkeypatch.setattr(vault_module, "_synthetic_for", lambda fake, entity_type, seed: "std")
    for value in ("ZZ89370400440532013000", "DE8937040044053201", "DE89370400440532013000 ab12", "not an iban"):
        assert vault_module._stand_in(None, "IBAN", 1, value) == "std", value
