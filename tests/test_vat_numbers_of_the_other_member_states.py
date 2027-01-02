"""VAT numbers of the 21 EU member states that test_vat_numbers.py does not cover are replaced and come back.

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

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import remaining_vat_numbers as others
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole
from tests.test_vat_numbers import ORDINARY, _luhn, _tagged, _until, _with_a_typo


def _digits(rng: random.Random, size: int) -> str:
    return rng.choice("123456789") + "".join(rng.choices("0123456789", k=size - 1))


def _sum(number: str, weights: str) -> int:
    return sum(int(d) * w for d, w in zip(number, map(int, weights.split())))


def _maker(code, size, right, start=""):
    return lambda rng: code + _until(right, lambda: start + _digits(rng, size - len(start)))


def _austrian(rng):
    def right(n):
        return (10 - (sum(int(d) for d in n[0::2][:4]) + sum(sum(divmod(2 * int(d), 10)) for d in n[1:7:2]) + 4) % 10) % 10 == int(n[7])

    return "ATU" + _until(right, lambda: _digits(rng, 8))


def _croatian(rng):
    def right(n):
        rest = 10
        for d in n[:10]:
            rest = ((rest + int(d)) % 10 or 10) * 2 % 11
        return (rest + int(n[10])) % 10 == 1

    return "HR" + _until(right, lambda: _digits(rng, 11))


def _cypriot(rng):
    digits = "10" + _digits(rng, 6)
    odd = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21]
    total = sum(odd[int(d)] for d in digits[::2]) + sum(int(d) for d in digits[1::2])
    return f"CY{digits}{chr(65 + total % 26)}"


def _irish(rng):
    digits, group = _digits(rng, 7), rng.choice(["", "A", "B"])  # not H: "PH" is a word for a phone
    total = _sum(digits, "8 7 6 5 4 3 2") + 9 * " AB".index(group or " ")
    return f"IE{digits}{'WABCDEFGHIJKLMNOPQRSTUV'[total % 23]}{group}"


def _lithuanian(rng):
    def right(n):
        first = _sum(n, "1 2 3 4 5 6 7 8") % 11
        return n[7] == "1" and (first if first < 10 else _sum(n, "3 4 5 6 7 8 9 1") % 11 % 10) == int(n[8])

    return "LT" + _until(right, lambda: _digits(rng, 9))


MAKERS = {
    "AT": _austrian,
    "BE": lambda rng: (lambda n: f"BE{n}{97 - int(n) % 97:02d}")("0" + _digits(rng, 7)),
    "BG": _maker("BG", 9, lambda n: (_sum(n, "1 2 3 4 5 6 7 8") % 11 if _sum(n, "1 2 3 4 5 6 7 8") % 11 < 10 else _sum(n, "3 4 5 6 7 8 9 10") % 11 % 10) == int(n[8])),
    "CY": _cypriot,
    "CZ": _maker("CZ", 8, lambda n: n[0] != "9" and ((11 - _sum(n[:7], "8 7 6 5 4 3 2") % 11) % 11 or 1) % 10 == int(n[7])),
    "DK": _maker("DK", 8, lambda n: _sum(n, "2 7 6 5 4 3 2 1") % 11 == 0),
    "EE": _maker("EE", 9, lambda n: _sum(n, "3 7 1 3 7 1 3 7 1") % 10 == 0, "10"),
    "EL": _maker("EL", 9, lambda n: _sum(n, "256 128 64 32 16 8 4 2") % 11 % 10 == int(n[8])),
    "FI": _maker("FI", 8, lambda n: _sum(n, "7 9 10 5 8 4 2 1") % 11 == 0),
    "HR": _croatian,
    "HU": _maker("HU", 8, lambda n: _sum(n, "9 7 3 1 9 7 3 1") % 10 == 0),
    "IE": _irish,
    "LT": _lithuanian,
    "LU": lambda rng: (lambda n: f"LU{n}{int(n) % 89:02d}")(_digits(rng, 6)),
    "LV": _maker("LV", 11, lambda n: _sum(n, "9 1 4 8 3 10 2 5 7 6 1") % 11 == 3, "4"),
    "MT": _maker("MT", 8, lambda n: _sum(n, "3 4 6 7 8 9 10 1") % 37 == 0),
    "PT": _maker("PT", 9, lambda n: (11 - _sum(n, "9 8 7 6 5 4 3 2") % 11) % 11 % 10 == int(n[8])),
    "RO": _maker("RO", 8, lambda n: _sum("00" + n[:7], "7 5 3 2 1 7 5 3 2") * 10 % 11 % 10 == int(n[7])),
    "SE": lambda rng: "SE" + _until(_luhn, lambda: _digits(rng, 10)) + "01",
    "SI": _maker("SI", 8, lambda n: _sum(n, "8 7 6 5 4 3 2") % 11 != 0 and (11 - _sum(n, "8 7 6 5 4 3 2") % 11) % 10 == int(n[7])),
    "SK": _maker("SK", 10, lambda n: n[2] in "234789" and int(n) % 11 == 0),
}  # fmt: skip
# A word of the country before the number, which is then written without its country code in most of them.
LABELS = {
    "AT": ["UID-Nr.:", "UID"], "BE": ["Ondernemingsnummer", "KBO nr.", "num\u00e9ro d'entreprise :"], "BG": ["\u0414\u0414\u0421 No", "\u0418\u041d \u043f\u043e \u0417\u0414\u0414\u0421:", "\u0415\u0418\u041a"],
    "CY": ["VAT no.", "\u03a6\u03a0\u0391"], "CZ": ["DI\u010c:", "DIC:"], "DK": ["CVR-nr.", "CVR nr", "Momsnr.:"], "EE": ["KMKR nr", "KMKR number:"],
    "EL": ["\u0391\u03a6\u039c:", "\u0391.\u03a6.\u039c.", "\u03b1\u03c6\u03bc"], "FI": ["ALV-nro", "Y-tunnus:", "alv-numero"], "HR": ["OIB:", "PDV ID broj"], "HU": ["ad\u00f3sz\u00e1m:", "K\u00f6z\u00f6ss\u00e9gi ad\u00f3sz\u00e1m"],
    "IE": ["VAT number", "VAT no."], "LT": ["PVM kodas", "PVM mok\u0117tojo kodas:"], "LU": ["VAT number", "N\u00b0 TVA :"], "LV": ["PVN re\u0123. nr.", "PVN numurs:"],
    "MT": ["VAT no.", "VAT Reg. No."], "PT": ["NIPC:", "contribuinte n.o", "NIF"], "RO": ["CUI", "C.U.I.:", "Cod fiscal", "cod TVA"], "SE": ["Momsreg.nr", "Momsregistreringsnummer:", "momsnr"],
    "SI": ["ID za DDV:", "Dav\u010dna \u0161tevilka"], "SK": ["I\u010c DPH:", "DI\u010c"],
}  # fmt: skip
# As the number is written with its country code.
GROUPS = {
    "AT": lambda v: f"{v[:3]} {v[3:7]} {v[7:]}", "BE": lambda v: f"{v[:2]} {v[2:6]}.{v[6:9]}.{v[9:]}", "CY": lambda v: f"{v[:2]} {v[2:]}",
    "DK": lambda v: f"{v[:2]} {v[2:4]} {v[4:6]} {v[6:8]} {v[8:]}", "EL": lambda v: f"{v[:2]} {v[2:5]} {v[5:8]} {v[8:]}", "FI": lambda v: f"{v[:9]}-{v[9:]}",
    "IE": lambda v: f"{v[:2]} {v[2:]}", "MT": lambda v: f"{v[:2]} {v[2:6]}-{v[6:]}", "PT": lambda v: f"{v[:2]} {v[2:5]} {v[5:8]} {v[8:]}", "SE": lambda v: f"{v[:2]} {v[2:8]}-{v[8:12]} {v[12:]}",
    "SK": lambda v: f"{v[:2]} {v[2:6]} {v[6:9]} {v[9:]}",
}  # fmt: skip


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def _written(country, value):
    return (value, GROUPS.get(country, lambda v: f"{v[:2]} {v[2:]}")(value))


def test_every_member_state_is_covered():
    six = {"DE", "ES", "FR", "IT", "NL", "PL"}
    assert set(MAKERS) == set(LABELS) == set(others.OTHER_VAT_COUNTRIES) - {"GR"}
    assert len(six | set(MAKERS)) == 27 and not six & set(MAKERS)


@pytest.mark.parametrize("country", MAKERS)
def test_every_number_is_replaced_with_no_label(country):
    rng = random.Random(country)
    for _ in range(100):
        value = MAKERS[country](rng)
        for written in _written(country, value):
            for text in (
                "Please check {} for the customer.", "({})", "{}", "{} 500 EUR", "ref={};", "first line\n{}\nlast line",
                '{{"supplier": "{}", "total": 1204500}}', "supplier,vat,total\nAcme,{},1204500\n", "| Acme | {} | 12 |",
                "x" + chr(92) + "n{} y",
            ):
                assert _tagged(text.format(written)) == text.format("[VAT_NUMBER]"), text.format(written)


@pytest.mark.parametrize("country", MAKERS)
def test_a_number_with_a_typo_is_replaced_after_its_label(country):
    rng = random.Random(country)
    for label, _ in itertools.product(LABELS[country], range(25)):
        value = _with_a_typo(MAKERS[country](rng))
        for written in _written(country, value):
            for text in (f"{label} {{}}, thank you", f"Our {label.lower()} {{}}.", f"{label}\t{{}}\n"):
                assert _tagged(text.format(written)) == text.format("[VAT_NUMBER]"), text.format(written)


@pytest.mark.parametrize("country", [c for c in MAKERS if c not in ("CY", "IE")])
def test_a_number_with_no_country_code_is_replaced_after_its_label(country):
    rng = random.Random(country)
    for label, _ in itertools.product(LABELS[country], range(25)):
        value = MAKERS[country](rng)[2:]
        if country == "BE":
            value = f"{value[:4]}.{value[4:7]}.{value[7:]}"
        for text in (f"{label} {{}}, thank you", f"{label} {{}} 500 EUR", f"first line\\n{label} {{}}"):
            sent = _tagged(text.format(value))
            assert value not in sent and "[VAT_NUMBER]" in sent, text.format(value)


def test_other_ways_to_write_it():
    for text in (
        "Ad\u00f3sz\u00e1m: {12345678-2-42}", "Y-tunnus {1234567-8}", "BTW {0123.456.789}", "TVA BE {0123.456.789}", "CVR {12 34 56 78}", "ALV-numero {FI 1234567-8}",
        "\u03a4\u03bf \u0391\u03a6\u039c \u03bc\u03bf\u03c5 \u03b5\u03af\u03bd\u03b1\u03b9 {123456789}", "Min CVR er {12345678}", "OIB tvrtke je {12345678901}", '<"cui": "{RO123456}">', '<"DI\u010c": "{12345678}">',
        "VAT no. {1234567T}", "VAT number {12345678}", "customer_vat_id={12345678}", "GR{094259216}", "n.o de contribuinte {123 456 789}",
    ):
        text = text.replace("<", "{{").replace(">", "}}").replace("GR{", "{GR").replace("BE {0123", "{BE 0123")
        plain = re.sub("[{}]", "", text)
        assert _tagged(plain) == re.sub(r"\{.*?\}", "[VAT_NUMBER]", text.replace("{{", "").replace("}}", "")), text


@pytest.mark.parametrize("heading", ["OIB", "DI\u010c", "CUI", "cvr", "\u0391\u03a6\u039c", "VAT number", "UID-Nr.", "NIPC", "ad\u00f3sz\u00e1m", '"Cod fiscal"'])
def test_the_numbers_in_a_column_are_named_by_its_heading(heading):
    values = ["12345678", "ATU12345678", "BE0123456789", "123456789", "CZ1234567890"]
    for joint in (",", ";", "\t", " | "):
        rows = [joint.join(row) for row in [("name", heading, "total"), *(("Acme", value, "1204500") for value in values)]]
        sent = [joint.join(("Acme", "[VAT_NUMBER]", "1204500"))] * len(values)
        assert _tagged("\n".join(rows)) == "\n".join([rows[0], *sent])
    assert _tagged(f"{heading}:\n12345678\n") == f"{heading}:\n[VAT_NUMBER]\n"


@pytest.mark.parametrize("name", ["oib", "cvrNumber", "cui", "dic", "vatNumber", "customerVatId", "nipc", "cod_fiscal", "momsnr"])
@pytest.mark.parametrize("value", ["12345678", "ATU12345678", "RO12345678"])
def test_a_number_is_named_by_its_json_field(name, value):
    payload = {"input": {"supplier": {name: value, "note": "ok"}, "total": "1204500"}}
    sent = pii_engine.redact_payload(payload, Vault(synthetic=False))
    assert sent["input"] == {"supplier": {name: "[VAT_NUMBER_1]", "note": "ok"}, "total": "1204500"}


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
            assert value[2:] not in sent and _with_a_typo(value)[2:] not in sent, sent
        assert mode in ("SCRUB", "HMAC") or back == text


MORE_ORDINARY = [
    "Order 857436502 for SE, DK and FI: 12345678 pcs, SK 2026, LT 1204, MT4 12345, HR 2026-12-21, EE 100",
    "country,q1,q2\nAT,12045000,20\nBE,01234567,30\nRO,1204500,12\nSI,12045000,1\n",
    "totale 90.000 euro, di cui 12500000 euro di IVA, a cui 12345678",
    "moms 25 %, 12 500 000 kr. ALV 24 % 12345678. DPH 21 % z 12345678 K\u010d. PDV 25 % 12345678",
    "medical dictionary 12345678, valve 12345678, podcvr12345678, dic[12345678], dict: 12345678",
    "UID 123456789, uid=12345678, uid: 1234567890, \"uid\": \"12345678\"",
    "IBAN BE68 5390 0754 7034, DK50 0040 0440 1162 43, LU28 0019 4006 4475 0000, SI56 2633 0001 2039 086",
    "FI21 1234 5600 0007 85 AT61 1904 3002 3457 3201 RO49 AAAA 1B31 0075 9384 0000 SK31 1200 0000 1987 4263 7541",
    "SE1234567890 SK1234567890 BE0123456789 DK12345670 LU12345678 MT12345678 PT123456780 HR12345678901",
    "afm 12345678 scan, cui prodest 12345678, the CUI for 12345678 users, code 12345678",
]


@pytest.mark.parametrize("text", ORDINARY + MORE_ORDINARY)
def test_ordinary_text_holds_no_vat_number(text):
    assert not [span for span in pii_engine.detect_spans(text) if span[2] == "VAT_NUMBER"]


# Country codes and numbers of the right length at random: how often a part number is taken for one.
BY_CHANCE = {"BG": 0.13, "CZ": 0.11, "IE": 0.06, "CY": 0.05, "LU": 0.02, "BE": 0.02, "MT": 0.04, "LT": 0.02}


def _part_numbers(rng):
    """Every country code with one to fifteen digits, with and without the letters that some state writes."""
    for country in (*others.OTHER_VAT_COUNTRIES, "DE", "ES", "FR", "IT", "NL", "PL"):
        for size in range(1, 16):
            for form in ("{}", "{}A", "{}WA", "{}B01", *(["U{}"] if country == "AT" else [])):
                yield from (country + form.format("".join(rng.choices("0123456789", k=size))) for _ in range(12))


def test_a_part_number_of_any_length_never_stops_the_scan():
    """"BG12345678" has the length of no Bulgarian number, and the check of one read a digit that is not there:
    the whole request was refused."""
    vault = Vault()
    assert pii_engine.redact_text("Part BG12345678 is in stock.", vault) == "Part BG12345678 is in stock."
    for number in _part_numbers(random.Random(8)):
        assert pii_engine.redact_text(f"Part {number}, VAT no. {number}", vault).startswith("Part ")


def test_the_pattern_and_the_check_agree_on_the_length_of_a_number():
    for number in _part_numbers(random.Random(9)):
        if others.OTHER_VAT_WITH_COUNTRY_CODE.fullmatch(number):
            assert others._COMPACT_SHAPES[number[:2]].fullmatch(number[2:]), number


@pytest.mark.parametrize("country", MAKERS)
def test_a_part_number_of_the_same_shape_is_replaced_only_when_the_check_digit_is_right(country):
    rng = random.Random(country)
    shape = MAKERS[country](rng)
    codes = [
        country + "".join(
            one if at < 1 and country in ("AT", "BE") or (country == "SE" and at > 9)
            else rng.choice("0123456789" if one.isdigit() else "ABCDEFGHIJKLMNOPQRSTUV")
            for at, one in enumerate(shape[2:])
        )
        for _ in range(3_000)
    ]  # fmt: skip
    found = sum(span[2] == "VAT_NUMBER" for span in pii_engine.detect_spans("\n".join(codes)))
    assert found / len(codes) < BY_CHANCE.get(country, 0.13), found


@pytest.mark.parametrize(
    ("country", "number"),
    [  # The examples in the list of the Austrian Ministry of Finance.
        ("AT", "U10223006"), ("BE", "0776091951"), ("DK", "88146328"), ("EE", "100207415"), ("FI", "09853608"), ("HU", "21376414"),
        ("HU", "10597190"), ("IE", "8Z49289F"), ("IE", "3628739L"), ("IE", "3628739UA"), ("LT", "213179412"), ("LT", "290061371314"),
        ("LU", "10000356"), ("PT", "502757191"), ("SE", "556188840401"), ("SI", "15012557"), ("SK", "4030000007"),
    ],
)  # fmt: skip
def test_the_published_examples_pass_the_check(country, number):
    assert others._CHECKS[country](number)
    assert _tagged(f"See {country}{number}.") == "See [VAT_NUMBER]."


@pytest.mark.parametrize("country", MAKERS)
def test_a_stand_in_has_the_shape_and_a_wrong_check_digit(country):
    rng = random.Random(country)
    for seed in range(400):
        value = MAKERS[country](rng)
        for original in (*_written(country, value), value[2:]):
            made_up = vault_module._stand_in(None, "VAT_NUMBER", seed, original)
            compact = re.sub("[^0-9A-Z]", "", original)
            assert made_up != compact and len(made_up) == len(compact), (original, made_up)
            assert [c.isdigit() for c in made_up] == [c.isdigit() for c in compact], (original, made_up)
            if compact[:2] == country:
                assert made_up[:2] == country and not others._CHECKS[country](made_up[2:])
            else:
                assert not others._is_a_number_somewhere(made_up)


def test_a_stand_in_of_the_first_six_countries_is_made_as_before():
    from llm_shield_proxy.engines.vat_numbers import vat_stand_in

    for original in ("DE111111125", "FR40303265045", "B12345678", "123456789B01", "PL 526-000-12-46", "no-such-number"):
        assert vault_module._stand_in(None, "VAT_NUMBER", 7, original) == vat_stand_in(original, 7)


@pytest.mark.parametrize(
    ("name", "value"),
    [("DETECT_OTHER_EU_VAT_NUMBERS", False), ("DETECT_VAT_NUMBERS", False), ("REDACTION_DISABLED_TYPES", "VAT_NUMBER"), ("REDACTION_ALLOW_VALUES", "ATU10223006,12345678")],
)
def test_it_can_be_turned_off_and_a_value_can_be_kept(monkeypatch, name, value):
    text = "Our UID is ATU10223006, theirs is CVR 12345678."
    assert _tagged(text) == "Our UID is [VAT_NUMBER], theirs is CVR [VAT_NUMBER]."
    monkeypatch.setattr(settings, name, value)
    assert _tagged(text) == text
    if name == "DETECT_OTHER_EU_VAT_NUMBERS":
        assert _tagged("USt-IdNr. DE111111125") == "USt-IdNr. [VAT_NUMBER]"


@pytest.mark.parametrize("country", MAKERS)
def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch, country):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    rng = random.Random(country)
    vault = Vault(session_id="vat")
    value, typo = MAKERS[country](rng), _with_a_typo(MAKERS[country](rng))
    text = f"The number is {_written(country, value)[1]} today. {LABELS[country][0]} {typo}\nWrite to them in the first week, and tell the team when it is done."
    out = _whole(text, vault)
    assert out.count("VAT_NUMBER_REDACTED") == 2 and typo[3:] not in out, out
    assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["BE 0123.456.788 ", "oib no ", "SE556188840402", "cvr_cvr_", "uid 1 ", "dic: x 1 ", "vat of acme is 1 ", "\u0391\u03a6\u039c "])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name == "VAT_NUMBER" and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
