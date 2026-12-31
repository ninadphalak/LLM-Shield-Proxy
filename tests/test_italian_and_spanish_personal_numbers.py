"""The codice fiscale of Italy and the DNI and NIE of Spain are replaced and come back.

Checked on what the provider receives and what the client gets, on two routes, streamed or not, in each
masking mode. The numbers are made up here, by check rules written out again in this file.
"""

from __future__ import annotations

import itertools
import json
import random
import re
import time
import uuid

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import national_ids
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole
from tests.test_vat_numbers import DNI as LETTERS
from tests.test_vat_numbers import _digits, _luhn, _tagged

ODD = dict(zip("0123456789", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21))) | dict(
    zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23))
)


def _letter(first_fifteen: str) -> str:
    even = lambda c: int(c) if c.isdigit() else ord(c) - 65  # noqa: E731
    return chr(65 + sum(even(c) if at % 2 else ODD[c] for at, c in enumerate(first_fifteen)) % 26)


def _codice_fiscale(rng: random.Random) -> str:
    # No "MBL" or "TEL" in a name: to the proxy that is a word for a phone, and the next number is one.
    code = list("".join(rng.choices("BDFGRSVZ", k=6)) + _digits(rng, 2) + rng.choice("ABCDEHLMPRST"))
    code += f"{rng.randrange(1, 32) + rng.choice((0, 40)):02d}" + rng.choice("ABCDEFGHILMZ") + _digits(rng, 3)
    # Two people with one code: letters in place of digits, from the last one on.
    for at in (14, 13, 12, 10, 9)[: rng.choice((0, 0, 0, 1, 2, 5))]:
        code[at] = "LMNPQRSTUV"[int(code[at])]
    made = "".join(code) + _letter("".join(code))
    return made if "RUT" not in made else _codice_fiscale(rng)  # the same, for an identity number


def _dni(rng: random.Random) -> str:
    digits = f"{rng.randrange(10**8):08d}"
    return digits + LETTERS[int(digits) % 23]


def _nie(rng: random.Random) -> str:
    first, digits = rng.randrange(3), f"{rng.randrange(10**7):07d}"
    return "XYZ"[first] + digits + LETTERS[int(f"{first}{digits}") % 23]


MAKERS = {"codice fiscale": _codice_fiscale, "DNI": _dni, "NIE": _nie}
TYPES = {"codice fiscale": "IT_CODICE_FISCALE", "DNI": "ES_DNI", "NIE": "ES_DNI"}
LABELS = {
    "codice fiscale": ["Codice fiscale:", "C.F.", "cod. fisc.", "CF:", "codice_fiscale="],
    "DNI": ["DNI:", "D.N.I.", "NIF", "DNI n.", "documento nacional de identidad:", "DNI/NIE"],
    "NIE": ["NIE:", "N.I.E.", "NIF", "nie="],
}
GROUPS = {
    "codice fiscale": lambda v: f"{v[:3]} {v[3:6]} {v[6:11]} {v[11:15]} {v[15]}",
    "DNI": lambda v: f"{v[:2]}.{v[2:5]}.{v[5:8]}-{v[8]}",
    "NIE": lambda v: f"{v[0]}-{v[1:8]}-{v[8]}",
}


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def _with_a_typo(value: str) -> str:
    return value[:-1] + ("A" if value[-1] != "A" else "B")


@pytest.mark.parametrize("kind", MAKERS)
def test_every_number_is_replaced_with_no_label(kind):
    rng = random.Random(kind)
    for _ in range(300):
        value = MAKERS[kind](rng)
        for written in (value, GROUPS[kind](value), *([value.lower()] if kind == "codice fiscale" else [])):
            for text in (
                "Please check {} for the customer.", "({})", "{}", "{} 500 EUR", "ref={};", "first line\n{}\nlast line",
                '{{"person": "{}", "total": 120}}', "name,id,total\nAna,{},1204500\n", "| Ana | {} | 12 |",
                "x" + chr(92) + "n{} y",
            ):
                assert _tagged(text.format(written)) == text.format(f"[{TYPES[kind]}]"), text.format(written)


@pytest.mark.parametrize("kind", MAKERS)
def test_a_number_with_a_wrong_letter_is_replaced_after_its_label(kind):
    rng = random.Random(kind)
    for label, _ in itertools.product(LABELS[kind], range(40)):
        value = _with_a_typo(MAKERS[kind](rng))
        for written in (value, GROUPS[kind](value), value.lower()):
            for text in (f"{label} {{}}, gracias", f"El {label.lower()} {{}}.", f"{label}\t{{}}\n"):
                assert _tagged(text.format(written)) == text.format(f"[{TYPES[kind]}]"), text.format(written)


@pytest.mark.parametrize(
    ("text", "sent"),
    [
        ("codice fiscale 01234567890", "codice fiscale [IT_CODICE_FISCALE]"),
        ("DNI 12345678 y pasaporte", "DNI [ES_DNI] y pasaporte"),
        ("DNI 12345678 A nombre de Ana", "DNI [ES_DNI] A nombre de Ana"),
        ("DNI 12345678 Z, Ana", "DNI [ES_DNI], Ana"),
        ("DNI: 1.234.567", "DNI: [ES_DNI]"),
        ('{"dni": "12345678"}', '{"dni": "[ES_DNI]"}'),
        ("DNI 12345678\nPay 12345678 now", "DNI [ES_DNI]\nPay [ES_DNI] now"),
        ("NIF ES12345678Z", "NIF [VAT_NUMBER]"),
    ],
)
def test_other_forms_after_a_label(text, sent):
    assert _tagged(text) == sent


@pytest.mark.parametrize(
    ("heading", "kind", "value"),
    [
        ("codice_fiscale", "IT_CODICE_FISCALE", "BDFGRS85T10A562X"), ("C.F.", "IT_CODICE_FISCALE", "01234567890"),
        ("DNI", "ES_DNI", "12345678A"), ("nif", "ES_DNI", "X1234567A"), ("dni/nie", "ES_DNI", "12345678"), ("NIE", "ES_DNI", "12345678a"),
    ],
)
def test_a_heading_a_json_field_and_a_label_nearby_name_a_number(heading, kind, value):
    for joint in (",", ";", "\t", " | "):
        text = joint.join(("name", heading, "total")) + "\n" + joint.join(("Ana", "{}", "120")) + "\n"
        assert _tagged(text.format(value)) == text.format(f"[{kind}]")
    sent = pii_engine.redact_payload({"input": {"person": {heading: value, "n": "120"}}}, Vault(synthetic=False))
    assert sent["input"] == {"person": {heading: f"[{kind}_1]", "n": "120"}}
    assert _tagged("El DNI de Ana es 12345678z, pedido 12345678a") == "El DNI de Ana es [ES_DNI], pedido 12345678a"


@pytest.mark.parametrize(
    ("kind", "text", "value"),
    [
        ("IT_CODICE_FISCALE", "CF: {}", "BDFGRS85T10A562X"), ("IT_CODICE_FISCALE", "Codice fiscale {}", "01234567890"),
        ("ES_DNI", "DNI {}", "12345678A"), ("ES_DNI", "NIE: {}", "x1234567a"), ("ES_DNI", "El\nDNI de Ana es {}", "12345678z"),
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
    values = {kind: make(rng) for kind, make in MAKERS.items()}
    for text in (
        "Check " + " and ".join(values.values()) + ", please.",
        json.dumps({"people": [{"id": value, "rows": 1204500} for value in values.values()]}),
        "kind,number\n" + "".join(f"{kind},{value}\n" for kind, value in values.items()),
        " / ".join(f"{LABELS[kind][0]} {_with_a_typo(value)}" for kind, value in values.items()),
    ):
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        for value in values.values():
            # A synthetic stand-in can hold a few digits of another number by chance: there the whole number is looked for.
            size = len(value) if mode == "SYNTHETIC" else 6
            assert not any(value[at : at + size] in sent for at in range(3) if at + size <= len(value)), sent
        assert mode in ("SCRUB", "HMAC") or back == text


ORDINARY = [
    "Order 85743650A, build 20261221, lot 12345678-A, 1234567Z and XJ1234567L.",
    "2026-12-21T10:11:12Z 20261221T101112Z INFO GET /report HTTP 200 1534 ms",
    "Never, nie 1234567; CF 1204500; cf. page 12345678; the DNI field is required (8 digits).",
    "UUID 12345678-ABCD-4abc-8def-1234567890ab and 0x12345678A, 12345678AB",
    "ABCDEF12A34B567C ABCDEF85T10A562X abcdef85t10a562x",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_holds_no_personal_number(text):
    assert not [span for span in pii_engine.detect_spans(text) if span[2] in TYPES.values()]


def test_codes_times_and_ids_hold_no_personal_number():
    rng = random.Random(5)
    capitals = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    made = [
        lambda: str(uuid.UUID(int=rng.getrandbits(128))), lambda: str(uuid.UUID(int=rng.getrandbits(128))).upper(),
        lambda: f"{rng.getrandbits(160):040x}", lambda: str(rng.randrange(10**6, 10**12)), lambda: f"{rng.getrandbits(36):09x}",
        lambda: rng.choice("ABCDEFGHJK") + str(rng.randrange(10**6, 10**8)) + rng.choice(capitals),
        lambda: str(rng.randrange(10**8, 10**11)) + rng.choice(capitals),
        lambda: "".join(rng.choices(capitals + "0123456789", k=16)),
    ]
    text = "\n".join(make() for _ in range(1_500) for make in made)
    assert not [span for span in pii_engine.detect_spans(text) if span[2] in TYPES.values()]


def test_a_part_number_of_the_same_shape_is_replaced_only_when_the_letter_is_right():
    rng = random.Random(3)
    codes = [f"{rng.randrange(10**8):08d}{rng.choice(LETTERS)}" for _ in range(6_000)]
    found = sum(span[2] == "ES_DNI" for span in pii_engine.detect_spans("\n".join(codes)))
    assert 0.03 < found / len(codes) < 0.06


def test_the_published_example_and_a_known_code_pass_the_check():
    # 12345678Z is the example of the Spanish Ministry of the Interior. The code is the one printed in most guides.
    assert _tagged("12345678Z MRTMTT91D08F205J") == "[ES_DNI] [IT_CODICE_FISCALE]"
    for last in "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        assert national_ids.codice_fiscale_letter("MRTMTT91D08F205") != last


@pytest.mark.parametrize("kind", MAKERS)
def test_a_stand_in_has_the_shape_and_a_wrong_letter(kind):
    rng = random.Random(kind)
    shape = {"codice fiscale": r"[A-Z]{6}\d\d[A-Z]\d\d[A-Z]\d{3}[A-Z]", "DNI": r"[1-9]\d{7}[A-Z]", "NIE": r"[XYZ]\d{7}[A-Z]"}[kind]
    for seed in range(1_500):
        value = MAKERS[kind](rng)
        made_up = vault_module._stand_in(None, TYPES[kind], seed, GROUPS[kind](value))
        assert re.fullmatch(shape, made_up) and made_up != value
        if kind == "codice fiscale":
            assert made_up[-1] != _letter(made_up[:15])
        else:
            assert made_up[-1] != LETTERS[int(made_up[:8].translate(str.maketrans("XYZ", "012"))) % 23]


def test_a_stand_in_of_other_forms():
    made = lambda kind, value: vault_module._stand_in(None, kind, 3, value)  # noqa: E731
    company = made("IT_CODICE_FISCALE", "01234567890")
    assert re.fullmatch(r"\d{11}", company) and not _luhn(company)
    assert re.fullmatch(r"\d{8}", made("ES_DNI", "12.345.678"))
    # A custom pattern can have the name of one of these types.
    assert re.fullmatch(r"\w{16}", made("IT_CODICE_FISCALE", "other")) and re.fullmatch(r"\w{9}", made("ES_DNI", "other"))


@pytest.mark.parametrize(("name", "value"), [("DETECT_EU_IDS", False), ("REDACTION_DISABLED_TYPES", "ES_DNI,IT_CODICE_FISCALE"), ("REDACTION_ALLOW_VALUES", "12345678Z,MRTMTT91D08F205J")])
def test_it_can_be_turned_off_and_a_value_can_be_kept(monkeypatch, name, value):
    text = "Ana is 12345678Z and Matteo has the codice fiscale MRTMTT91D08F205J."
    assert _tagged(text) == "Ana is [ES_DNI] and Matteo has the codice fiscale [IT_CODICE_FISCALE]."
    monkeypatch.setattr(settings, name, value)
    assert _tagged(text) == text


@pytest.mark.parametrize("kind", MAKERS)
def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch, kind):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    rng = random.Random(kind)
    vault = Vault(session_id="ids")
    value, typo = MAKERS[kind](rng), _with_a_typo(MAKERS[kind](rng))
    text = f"The number is {GROUPS[kind](value)} today. {LABELS[kind][0]} {typo}\nWrite to them in the first week, and tell the team when it is done."
    out = _whole(text, vault)
    assert out.count(f"{TYPES[kind]}_REDACTED") == 2 and typo[1:] not in out, out
    assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["12345678A ", "dni n 1 ", "12.345.", "ABCDEF85T10A562X ", "85T10 A", "cf c_f_ 1", "nie x-123"])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name in TYPES.values() and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
