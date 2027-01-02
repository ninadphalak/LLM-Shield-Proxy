"""VAT numbers of Germany, France, Italy, Spain, the Netherlands and Poland are replaced and come back.

Checked on what the provider receives and what the client gets, on two routes, streamed or not, in each
masking mode. The numbers are made up here, by check rules written out again in this file.
"""

from __future__ import annotations

import csv
import io
import itertools
import json
import random
import re
import time
import uuid

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vat_numbers
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole

DNI = "TRWAGMYFPDXBNJZSQVHLCKE"


def _digits(rng: random.Random, size: int) -> str:
    return rng.choice("123456789") + "".join(rng.choices("0123456789", k=size - 1))


def _luhn(digits: str) -> bool:
    return sum(sum(divmod(int(d) * (1 + at % 2), 10)) for at, d in enumerate(reversed(digits))) % 10 == 0


def _until(right, draw):
    return next(value for value in iter(draw, None) if right(value))


def _german(rng):
    def right(number):
        product = 10
        for digit in number[:8]:
            product = ((int(digit) + product) % 10 or 10) * 2 % 11
        return (11 - product) % 10 == int(number[8])

    return "DE" + _until(right, lambda: _digits(rng, 9))


def _french(rng):
    siren = _until(_luhn, lambda: _digits(rng, 9))
    key = f"{(12 + 3 * (int(siren) % 97)) % 97:02d}" if rng.random() < 0.8 else rng.choice(["AB", "K7", "4Z"])
    return f"FR{key}{siren}"


def _italian(rng):
    return "IT" + _until(_luhn, lambda: "0" + _digits(rng, 10))


def _spanish(rng):
    digits = _digits(rng, 8)
    foreigner = rng.randrange(3)
    company = rng.choice("ABEFGHJNPQRSUV") + _digits(rng, 7) + rng.choice("0123456789ABCDEFGHIJ")
    return "ES" + rng.choice(
        [company, digits + DNI[int(digits) % 23], "XYZ"[foreigner] + digits[:7] + DNI[int(f"{foreigner}{digits[:7]}") % 23]]
    )


def _dutch(rng):
    def right(number):
        old = sum(int(d) * w for d, w in zip(number, range(9, 1, -1))) % 11 == int(number[8])
        return old or int("2321" + number.replace("B", "11")) % 97 == 1

    return "NL" + _until(right, lambda: f"{_digits(rng, 9)}B{rng.randrange(2, 99):02d}")


def _polish(rng):
    def right(number):
        return sum(int(d) * w for d, w in zip(number, (6, 5, 7, 2, 3, 4, 5, 6, 7))) % 11 == int(number[9])

    return "PL" + _until(right, lambda: _digits(rng, 10))


MAKERS = {"DE": _german, "FR": _french, "IT": _italian, "ES": _spanish, "NL": _dutch, "PL": _polish}
LABELS = {
    "DE": ["USt-IdNr.:", "USt-ID", "Umsatzsteuer-Identifikationsnummer:", "Umsatzsteuer-ID"],
    "FR": ["N\u00b0 TVA :", "Num\u00e9ro de TVA", "TVA intracommunautaire :", "n\u00b0 de TVA intracom"],
    "IT": ["P. IVA", "P.IVA:", "Partita IVA n.", "partita iva", "P.IVA/C.F."],
    "ES": ["NIF-IVA:", "NIF:", "CIF", "N.I.F."],
    "NL": ["btw-id:", "btw-nummer", "BTW-identificatienummer:", "Btw nr."],
    "PL": ["VAT no.", "VAT number:", "VAT ID", "vat_number="],
}
# As the number is written with its country code.
GROUPS = {
    "DE": lambda v: f"{v[:2]} {v[2:5]} {v[5:8]} {v[8:]}",
    "FR": lambda v: f"{v[:2]} {v[2:4]} {v[4:7]} {v[7:10]} {v[10:]}",
    "IT": lambda v: f"{v[:2]} {v[2:]}",
    "ES": lambda v: f"{v[:2]}-{v[2:]}",
    "NL": lambda v: f"{v[:2]} {v[2:6]}.{v[6:8]}.{v[8:11]}.{v[11:12]}.{v[12:]}",
    "PL": lambda v: f"{v[:2]} {v[2:5]}-{v[5:8]}-{v[8:10]}-{v[10:]}",
}


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def _tagged(text: str) -> str:
    return re.sub(r"_\d+\]", "]", pii_engine.redact_text(text, Vault(synthetic=False)))


def _with_a_typo(value: str) -> str:
    """The last digit changed, so the check digit is wrong."""
    at = max(place for place, character in enumerate(value) if character.isdigit())
    return f"{value[:at]}{(int(value[at]) + 1) % 10}{value[at + 1:]}"


@pytest.mark.parametrize("country", MAKERS)
def test_every_number_is_replaced_with_no_label(country):
    rng = random.Random(country)
    for _ in range(300):
        value = MAKERS[country](rng)
        for written in (value, GROUPS[country](value)):
            for text in (
                "Please check {} for the customer.", "({})", "{}", "{} 500 EUR", "ref={};", "first line\n{}\nlast line",
                '{{"supplier": "{}", "total": 1204500}}', "supplier,vat,total\nAcme,{},1204500\n", "| Acme | {} | 12 |",
                "x" + chr(92) + "n{} y",
            ):
                assert _tagged(text.format(written)) == text.format("[VAT_NUMBER]"), text.format(written)


@pytest.mark.parametrize("country", MAKERS)
def test_a_number_with_a_typo_is_replaced_after_its_label(country):
    rng = random.Random(country)
    for label, _ in itertools.product(LABELS[country], range(40)):
        value = _with_a_typo(MAKERS[country](rng))
        for written in (value, GROUPS[country](value)):
            for text in (f"{label} {{}}, thank you", f"Our {label.lower()} {{}}.", f"{label}\t{{}}\n"):
                assert _tagged(text.format(written)) == text.format("[VAT_NUMBER]"), text.format(written)


def test_a_number_with_no_country_code_is_replaced_after_a_label_that_names_a_number():
    for text in (
        "P. IVA {01234567890}", "Partita IVA: {01234567890}", '{{"partita_iva": "{01234567890}"}}', "P.IVA e C.F.: {01234567890}",
        "USt-IdNr. {123456789}", "VAT number {123 456 789}", "CIF {B12345678}", "NIF: {B-1234567-8}", "btw-id {123456789B01}",
        "VAT no. {123456789} 12 pcs", "VAT no. {123456789} x 500", "N\u00b0 TVA {12345678901}", "customer_vat_id={123456789}",
    ):
        text = text.replace("{{", "<").replace("}}", ">")
        assert _tagged(re.sub("[{}]", "", text)) == re.sub(r"\{.*?\}", "[VAT_NUMBER]", text), text


@pytest.mark.parametrize(
    "heading",
    ["partita_iva", "P. IVA", "vat number", "VAT ID", "USt-IdNr.", "Company VAT no.", "NIF", '"Partita IVA"'],
)
def test_the_numbers_in_a_column_are_named_by_its_heading(heading):
    values = ["01234567890", "DE111111126", "123456789", "B12345678", "FR40303265046"]
    for joint in (",", ";", "\t", " | "):
        rows = [joint.join(row) for row in [("name", heading, "total"), *(("Acme", value, "1204500") for value in values)]]
        sent = [joint.join(("Acme", "[VAT_NUMBER]", "1204500"))] * len(values)
        assert _tagged("\n".join(rows)) == "\n".join([rows[0], *sent])
    assert _tagged(f"{heading}:\n01234567890\n") == f"{heading}:\n[VAT_NUMBER]\n"


@pytest.mark.parametrize("name", ["vat", "vatNumber", "partita_iva", "customerVatId", "nif", "ustIdNr", "btw-nummer"])
@pytest.mark.parametrize("value", ["01234567890", "123456789", "DE111111126", "B12345678"])
def test_a_number_is_named_by_its_json_field(name, value):
    payload = {"input": {"supplier": {name: value, "note": "ok"}, "total": "1204500"}}
    sent = pii_engine.redact_payload(payload, Vault(synthetic=False))
    if name == "vat" and value.isdigit():
        assert "VAT_NUMBER" not in json.dumps(sent)  # an amount, for all that the name says
    elif name != "vat":
        assert sent["input"] == {"supplier": {name: "[VAT_NUMBER_1]", "note": "ok"}, "total": "1204500"}


def test_a_number_is_named_by_the_question_it_answers(httpx_mock):
    from tests.test_an_email_with_other_letters_is_replaced_whole import client

    httpx_mock.add_response(json={"choices": []})
    turns = [{"role": "assistant", "content": "What is your VAT number?"}, {"role": "user", "content": "It is 01234567890."}]
    client.post("/v1/chat/completions", headers={"Authorization": "Bearer sk-" + "proj-vat-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
                json={"model": "gpt-4o", "messages": turns})
    assert json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["content"] == "It is [VAT_NUMBER_1]."


def test_a_label_a_few_words_away_names_a_number_with_a_right_check_digit():
    assert _tagged("The VAT number of Acme is 12345678903, order 76543210984.") == "The VAT number of Acme is [VAT_NUMBER], order 76543210984."
    assert _tagged("El NIF de Acme es B12345678") == "El NIF de Acme es [VAT_NUMBER]"
    assert _tagged("136695976 is their USt-IdNr. since 2020") == "[VAT_NUMBER] is their USt-IdNr. since 2020"
    assert _tagged("The VAT number is below.\nOrder 76543210984") == "The VAT number is below.\nOrder 76543210984"


@pytest.mark.parametrize("text", ["VAT number {}", "USt-IdNr. {}", "The\nVAT number of Acme is {}", "TVA no. {}", "IVA n. {}", "P. IVA {}"])
def test_a_label_after_an_escaped_line_end_names_a_number(text):
    for written in ("136695976", "DE 136 695 976"):
        inner = json.dumps(f"Hello.\n{text.format(written)}")
        for whole in (inner[1:-1], inner, f'{{"note": {inner}}}'):
            assert written not in _tagged(whole) and "[VAT_NUMBER]" in _tagged(whole), whole


def test_a_number_found_by_its_label_is_replaced_where_it_stands_alone(httpx_mock):
    sent, back = _ask(httpx_mock, "chat/completions", "P. IVA 01234567890\nPay 01234567890 now", "STRUCTURAL_TAG", False)
    assert sent == "P. IVA [VAT_NUMBER_1]\nPay [VAT_NUMBER_1] now"
    assert back == "P. IVA 01234567890\nPay 01234567890 now"


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("route", ["chat/completions", "messages"])
@pytest.mark.parametrize("mode", MODES)
def test_nothing_of_a_number_is_sent_and_it_comes_back(httpx_mock, mode, route, stream):
    rng = random.Random(f"{mode}{route}{stream}")
    values = {country: make(rng) for country, make in MAKERS.items()}
    rows = io.StringIO()
    csv.writer(rows, lineterminator="\n").writerows([["country", "vat_number"], *values.items()])
    for text in (
        "Check " + " and ".join(values.values()) + ", please.",
        json.dumps({"suppliers": [{"vat": value, "rows": 1204500} for value in values.values()]}),
        rows.getvalue(),
        " / ".join(f"{LABELS[country][0]} {_with_a_typo(value)}" for country, value in values.items()),
    ):
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        for value in values.values():
            assert not re.search(f"{value[4:10]}|{value[5:11]}", sent), sent
        assert mode in ("SCRUB", "HMAC") or back == text


ORDINARY = [
    "Order 857436502, build 20261221, ticket DE-1204, PO123456789 and INV12345678901.",
    "2026-12-21 10:11:12,123 INFO GET /report HTTP 200 1534 ms",
    "SKU AB123456789, part ES-2048, DE12, IT 2026, NL 120450, PL 5551234, FR 1204500, FR40",
    "country,q1,q2,q3\nDE,120,450,200\nIT,2024,1200,100\nPL,526,000,12\n",
    "DE\t120450000\nFR\t120450000\nIT\t12045000012\n",
    "VAT 120450000, IVA 21%, TVA 20 %: 1204500, BTW 21% over 123456789, USt 123456789",
    "The private motive was just, vivacious and conservative: 123456789.",
    "CIF Hamburg 12345678, nifty 1234567, justice 12345678901",
    "commit 4bae2c7d83f1e0a9b6c5d4e3f2a1b0c9d8e7f6a5 and sha256:" + "9f86d081884c7d65" * 4,
    "UID 123456789, ust 12, VAT number: pending, P. IVA: see page 12345",
    "DE000000000 DE123456789 IT12345678901 PL1234567890 FR12345678901",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_holds_no_vat_number(text):
    assert not [span for span in pii_engine.detect_spans(text) if span[2] == "VAT_NUMBER"]


def test_codes_times_and_ids_hold_no_vat_number():
    rng = random.Random(5)
    made = [
        lambda: str(uuid.UUID(int=rng.getrandbits(128))), lambda: f"{rng.getrandbits(160):040x}", lambda: str(rng.randrange(10**8, 10**13)),
        lambda: f"{rng.randrange(1_600_000_000, 1_800_000_000)}{rng.choice(['', '000', '.123'])}",
        lambda: "".join(rng.choices("ABCHKMQRSTUVWXYZ", k=rng.randrange(1, 4))) + str(rng.randrange(10**6, 10**12)),
        lambda: f"{rng.choice(['DE', 'IT', 'ES', 'FR', 'NL', 'PL'])}-{rng.randrange(10**3, 10**7)}",
    ]
    text = "\n".join(make() for _ in range(1_500) for make in made)
    assert not [span for span in pii_engine.detect_spans(text) if span[2] == "VAT_NUMBER"]


@pytest.mark.parametrize("country", ["DE", "IT", "PL", "FR"])
def test_a_part_number_of_the_same_shape_is_replaced_only_when_the_check_digit_is_right(country):
    rng = random.Random(country)
    size = {"DE": 9, "IT": 11, "PL": 10, "FR": 11}[country]
    codes = [country + _digits(rng, size) for _ in range(4_000)]
    found = sum(span[2] == "VAT_NUMBER" for span in pii_engine.detect_spans("\n".join(codes)))
    assert 0.07 < found / len(codes) < 0.13


@pytest.mark.parametrize(
    ("country", "number"),
    [  # The examples in the list of the Austrian Ministry of Finance, and one of the Spanish Ministry of the Interior.
        ("DE", "111111125"), ("IT", "00000010215"), ("NL", "010000446B01"), ("PL", "5260001246"), ("ES", "12345678Z"),
    ],
)  # fmt: skip
def test_the_published_examples_pass_the_check(country, number):
    assert vat_numbers.check_ok(country, number)
    if country != "NL":
        others = [last for last in ("0123456789" if number[-1].isdigit() else DNI) if last != number[-1]]
        assert not any(vat_numbers.check_ok(country, number[:-1] + last) for last in others)


def test_both_dutch_rules():
    assert vat_numbers._nl_check_ok("010000446B01") and vat_numbers._nl_check_ok("123456789B13")
    assert not vat_numbers._nl_check_ok("123456789B14")


@pytest.mark.parametrize("country", MAKERS)
def test_a_stand_in_has_the_shape_and_a_wrong_check_digit(country):
    rng = random.Random(country)
    for seed in range(1_500):
        value = MAKERS[country](rng)
        made_up = vault_module._stand_in(None, "VAT_NUMBER", seed, GROUPS[country](value))
        shape = "".join("9" if c.isdigit() else "A" for c in made_up)
        assert made_up[:2] == country and made_up != value
        assert len(made_up) == len(value) and (country == "FR" or shape == "".join("9" if c.isdigit() else "A" for c in value))
        number = made_up[2:]
        if country == "NL":
            assert not vat_numbers._nl_check_ok(number)
        elif country == "ES" and number[0] in "ABEFGHJNPQRSUVWCD":
            total = sum(int(d) if at % 2 else sum(divmod(2 * int(d), 10)) for at, d in enumerate(number[1:8]))
            assert number[8] not in (str(-total % 10), "JABCDEFGHI"[-total % 10])
        else:
            assert not vat_numbers.check_ok(country, number)


def test_a_stand_in_of_a_number_with_no_country_code_and_of_another_value():
    fake = vault_module.Faker()
    for value, shape in (("01234567890", r"[1-9]\d{10}"), ("123 456 789", r"[1-9]\d{8}"), ("B12345678", r"[A-W]\d{8}"), ("123456789B01", r"\d{9}B\d\d")):
        assert re.fullmatch(shape, vault_module._stand_in(fake, "VAT_NUMBER", 3, value)), value
    # A custom pattern can have the name of this type.
    assert re.fullmatch(r"DE\d{9}", vault_module._stand_in(fake, "VAT_NUMBER", 3, "no-such-number"))


@pytest.mark.parametrize(("name", "value"), [("DETECT_VAT_NUMBERS", False), ("REDACTION_DISABLED_TYPES", "VAT_NUMBER"), ("REDACTION_ALLOW_VALUES", "DE111111125,FR40303265045")])
def test_it_can_be_turned_off_and_a_value_can_be_kept(monkeypatch, name, value):
    text = "Our VAT number is DE111111125, theirs is FR40303265045."
    assert _tagged(text) == "Our VAT number is [VAT_NUMBER], theirs is [VAT_NUMBER]."
    monkeypatch.setattr(settings, name, value)
    assert _tagged(text) == text


@pytest.mark.parametrize("country", MAKERS)
def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch, country):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    rng = random.Random(country)
    vault = Vault(session_id="vat")
    value, typo = MAKERS[country](rng), _with_a_typo(MAKERS[country](rng))
    text = f"The number is {GROUPS[country](value)} today. {LABELS[country][0]} {typo}\nWrite to them in the first week, and tell the team when it is done."
    out = _whole(text, vault)
    assert out.count("VAT_NUMBER_REDACTED") == 2 and typo[3:] not in out, out
    assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["DE 111 111 126 ", "vat no ", "NL123456789", "p_iva_", "FR 1A 1.2 ", "ustva 1 ", "Just private 12 "])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name == "VAT_NUMBER" and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
