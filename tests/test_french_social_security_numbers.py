"""A French social security number (NIR) is replaced and comes back.

Checked on what the provider receives and what the client gets, on two routes, streamed or not, in each
masking mode. The numbers are made up here, by the key rule written out again in this file.
"""

from __future__ import annotations

import itertools
import json
import random
import re
import time

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole
from tests.test_vat_numbers import _digits, _luhn, _tagged

LABELS = [
    "Num\u00e9ro de s\u00e9curit\u00e9 sociale :", "n\u00b0 de s\u00e9cu", "N\u00b0 SS", "NIR:", "num\u00e9ro d'assur\u00e9 s\u00e9curit\u00e9 sociale", "INSEE",
    "securite_sociale=", "NSS",
]


def _key(thirteen: str) -> int:
    corsica = {"2A": 1_000_000, "2B": 2_000_000}.get(thirteen[5:7], 0)
    digits = int(thirteen.replace("A", "0").replace("B", "0"))
    return 97 - (digits - corsica) % 97


def _nir(rng: random.Random, usual: bool = False) -> str:
    """`usual`: a man or a woman whose month of birth is known."""
    month = rng.randrange(1, 13) if usual or rng.random() < 0.7 else rng.randrange(20, 43)
    place = rng.choice([f"{rng.randrange(1, 96):02d}", "2A", "2B", "99"])
    number = f"{rng.choice('12' if usual else '12127')}{rng.randrange(100):02d}{month:02d}{place}{rng.randrange(1, 1000):03d}{rng.randrange(1, 1000):03d}"
    return f"{number}{_key(number):02d}"


def _in_groups(value: str) -> str:
    return re.sub(r"(.)(..)(..)(..)(...)(...)(..)", r"\1 \2 \3 \4 \5 \6 \7", value)


def _with_a_typo(value: str) -> str:
    return value[:-1] + str((int(value[-1]) + 1) % 10)


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def test_every_number_is_replaced_with_no_label():
    rng = random.Random(1)
    for _ in range(400):
        value = _nir(rng)
        for written in (value, _in_groups(value), f"{value[:13]} {value[13:]}"):
            if written[:13].isdigit() and not (value[0] in "12" and value[3] in "01"):
                assert _tagged(f"Please check {written}") != "Please check [FR_NIR]"
                continue  # such a one needs its groups or its label: see LIMITATIONS.md
            for text in (
                "Please check {} for the customer.", "({})", "{}", "{} 500 EUR", "ref={};", "first line\n{}\nlast line",
                '{{"person": "{}", "total": 1204500}}', "name,id,total\nAna,{},1204500\n", "| Ana | {} | 12 |",
                "x" + chr(92) + "n{} y",
            ):
                assert _tagged(text.format(written)) == text.format("[FR_NIR]"), text.format(written)


def test_a_number_with_a_wrong_key_or_none_is_replaced_after_its_label():
    rng = random.Random(2)
    for label, _ in itertools.product(LABELS, range(40)):
        value = _with_a_typo(_nir(rng))
        for written in (value, _in_groups(value), value[:13], _in_groups(value)[:-3], f"{value[:13]} cl\u00e9 {value[13:]}", f"{value[:13]}/{value[13:]}"):
            for text in (f"{label} {{}}, merci", f"Le {label.lower()} {{}}.", f"{label}\t{{}}\n"):
                assert _tagged(text.format(written)) == text.format("[FR_NIR]"), text.format(written)
    assert _tagged('{"nir": "1850578006084"} and 1850578006084') == '{"nir": "[FR_NIR]"} and [FR_NIR]'


@pytest.mark.parametrize("heading", ["NIR", "num\u00e9ro_s\u00e9curit\u00e9_sociale", "N\u00b0 SS", "nss"])
def test_a_heading_a_json_field_and_a_label_nearby_name_a_number(heading):
    for value in ("1850578006084", "1 85 05 78 006 084 37", "785057800608437"):
        for joint in (",", ";", "\t", " | "):
            text = joint.join(("name", heading, "total")) + "\n" + joint.join(("Ana", "{}", "120")) + "\n"
            assert _tagged(text.format(value)) == text.format("[FR_NIR]")
        sent = pii_engine.redact_payload({"input": {"person": {heading: value, "n": "120"}}}, Vault(synthetic=False))
        assert sent["input"] == {"person": {heading: "[FR_NIR_1]", "n": "120"}}
    odd = f"7850578006084{_key('7850578006084'):02d}"  # a provisional number, found by its label only
    assert _tagged(f"Le NIR de Paul est {odd}, dossier 185057800608437") == "Le NIR de Paul est [FR_NIR], dossier 185057800608437"


@pytest.mark.parametrize(
    ("kind", "text", "value"),
    [
        ("FR_NIR", "SS {}", "1850578006084"), ("FR_NIR", "NIR : {}", "1 85 05 78 006 084 37"), ("FR_NIR", "NSS {}", "185057800608437"),
        ("FR_NIR", "Le\nNIR de Paul est {}", "785057800608482"),
    ],
)
def test_a_label_after_an_escaped_line_end_names_a_number(kind, text, value):
    inner = json.dumps("Hello.\n" + text.format(value))
    for whole in (inner[1:-1], inner, f'{{"note": {inner}}}'):
        assert value not in _tagged(whole) and f"[{kind}]" in _tagged(whole), whole


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("route", ["chat/completions", "messages"])
@pytest.mark.parametrize("mode", MODES)
def test_nothing_of_a_number_is_sent_and_it_comes_back(httpx_mock, mode, route, stream):
    rng = random.Random(f"{mode}{route}{stream}")
    values = [_nir(rng, usual=True) for _ in range(4)]
    for text in (
        "Check " + " and ".join(map(_in_groups, values)) + ", please.",
        json.dumps({"people": [{"id": value, "rows": 1204500} for value in values]}),
        "name,number\n" + "".join(f"Ana,{value}\n" for value in values),
        " / ".join(f"NIR : {_with_a_typo(value)}" for value in values),
    ):
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        for value in values:
            # A synthetic stand-in can hold a few digits of another number by chance: there the whole number is looked for.
            size = len(value) if mode == "SYNTHETIC" else 7
            assert not any(value[at : at + size] in re.sub("[ .]", "", sent) for at in range(len(value) - size + 1)), sent
        assert mode in ("SCRUB", "HMAC") or back == text


@pytest.mark.parametrize(
    "text",
    [
        "Order 1850578006084, 185057800608436 and 1 85 05 78 006 084 36 have a wrong key.",
        "2026-12-21 10:11:12,123 INFO GET /report HTTP 200 1534 ms ts=1766311872123",
        "class 12, near-infrared (NIR) 1204500, process 1850578, ISS 1998, INSEE publishes 12 tables.",
        "1 85 05 78 006\n084 91",
        "Orders 1850578 00608491 and 185 0578006084 91, 1766311872123 36 ms",
    ],
)
def test_ordinary_text_holds_no_such_number(text):
    assert not [span for span in pii_engine.detect_spans(text) if span[2] == "FR_NIR"]


def test_few_numbers_of_fifteen_digits_have_the_shape_and_a_right_key():
    rng = random.Random(4)
    numbers = "\n".join(_digits(rng, 15) for _ in range(20_000))
    assert sum(span[2] == "FR_NIR" for span in pii_engine.detect_spans(numbers)) <= 15  # one in 4,000 is 5
    for size in (13, 14, 16, 17, 19):
        numbers = "\n".join(_digits(rng, size) for _ in range(1_500))
        assert not any(span[2] == "FR_NIR" for span in pii_engine.detect_spans(numbers))


def test_a_card_that_has_a_right_key_by_chance_stays_a_card():
    rng = random.Random(5)
    card = next(
        value
        for value in iter(lambda: "3782" + _digits(rng, 11), None)
        if _luhn(value) and int(value[13:]) == _key(value[:13]) and ("01" <= value[3:5] <= "12" or value[3] > "1")
    )
    assert _tagged(f"Pay with {card} now, or {card[:13]} {card[13:]}") == "Pay with [CREDIT_CARD] now, or [CREDIT_CARD]"


def test_the_two_ways_to_count_corsica_agree():
    rng = random.Random(6)
    for department in ("2A", "2B"):
        number = f"18505{department}{rng.randrange(10**6):06d}"
        assert _tagged(f"{number}{_key(number):02d} {number.lower()}{_key(number):02d}") == "[FR_NIR] [FR_NIR]"


def test_a_stand_in_is_nobodys_number():
    rng = random.Random(7)
    for seed in range(2_000):
        value = _nir(rng)
        made_up = vault_module._stand_in(None, "FR_NIR", seed, _in_groups(value))
        assert re.fullmatch(r"[12]\d{2}1[3-9]\d{10}", made_up) and int(made_up[13:]) != _key(made_up[:13])
        assert not _luhn(made_up)
    assert re.fullmatch(r"[12]\d{2}1[3-9]\d{8}", vault_module._stand_in(None, "FR_NIR", 1, "1 85 05 78 006 084"))
    assert re.fullmatch(r"\d{15}", vault_module._stand_in(None, "FR_NIR", 1, "a custom pattern's value"))


@pytest.mark.parametrize(("name", "value"), [("DETECT_EU_IDS", False), ("REDACTION_DISABLED_TYPES", "FR_NIR,PHONE,CREDIT_CARD,LONG_DIGIT_RUN"), ("REDACTION_ALLOW_VALUES", "185052A00608428")])
def test_it_can_be_turned_off_and_a_value_can_be_kept(monkeypatch, name, value):
    text = f"NIR 185052A006084{_key('185052A006084'):02d}"
    assert _tagged(text) == "NIR [FR_NIR]"
    monkeypatch.setattr(settings, name, value if name != "REDACTION_ALLOW_VALUES" else text[4:])
    assert _tagged(text) == text


def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    rng = random.Random(8)
    vault = Vault(session_id="nir")
    for _ in range(4):
        value, typo = _nir(rng), _with_a_typo(_nir(rng))
        text = f"The number is {_in_groups(value)} today. Num\u00e9ro de s\u00e9curit\u00e9 sociale : {typo}\nWrite to them in the first week, and tell the team when it is done."
        out = _whole(text, vault)
        assert out.count("FR_NIR_REDACTED") == 2 and typo[1:] not in out, out
        assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["185057800608436 ", "1 85 05 78 006 084 36 ", "1 85 05 ", "nir ss 1", "n de secu d_"])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name == "FR_NIR" and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
