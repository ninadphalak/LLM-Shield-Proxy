"""A German Steuer-ID, a Dutch BSN, a Polish PESEL and a Polish NIP are replaced where a word names them, and
come back.

Checked on what the provider receives and what the client gets, on two routes, streamed or not, in each
masking mode. The numbers are made up here, by the check rules written out again in this file.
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
from tests.test_vat_numbers import _digits, _tagged

LABELS = {
    "DE_TAX_ID": [
        "Steuer-ID:", "Steuer ID", "Steueridentifikationsnummer", "Steuer-Identifikationsnummer:", "steuerliche Identifikationsnummer",
        "IdNr.", "Steuer-IdNr.:", "Identifikationsnummer", "steuer_id=",
    ],
    "NL_BSN": ["BSN", "BSN:", "burgerservicenummer", "Burgerservicenummer:", "BSN-nummer", "sofinummer", "klant_bsn="],
    "PL_PESEL": ["PESEL", "PESEL:", "nr PESEL", "Numer PESEL:", "pesel="],
    "VAT_NUMBER": ["NIP", "NIP:", "Nr NIP", "NIP nr", "Numer identyfikacji podatkowej:", "nip="],
}
FORMS = {
    "DE_TAX_ID": (r"\1\2\3\4", r"\1 \2 \3 \4"),
    "NL_BSN": (r"\1\2\3", r"\1.\2.\3", r"\1 \2 \3"),
    "PL_PESEL": (r"\1\2",),
    "VAT_NUMBER": (r"\1\2\3\4", r"\1-\2-\3-\4", r"\1 \2 \3 \4", r"PL \1-\2-\3-\4"),
}
GROUPS = {"DE_TAX_ID": "(..)(...)(...)(...)", "NL_BSN": "(...)(...)(...)", "PL_PESEL": "(.{6})(.{5})", "VAT_NUMBER": "(...)(...)(..)(..)"}


def _right(kind: str, number: str) -> bool:
    digits = [int(one) for one in number]
    if kind == "DE_TAX_ID":
        rest = 10
        for one in digits[:10]:
            rest = ((rest + one) % 10 or 10) * 2 % 11
        return (rest + digits[10]) % 10 == 1
    if kind == "NL_BSN":
        return sum(one * weight for one, weight in zip(digits, (9, 8, 7, 6, 5, 4, 3, 2, -1))) % 11 == 0
    if kind == "PL_PESEL":
        return sum(one * weight for one, weight in zip(digits, (1, 3, 7, 9, 1, 3, 7, 9, 1, 3, 1))) % 10 == 0
    return sum(one * weight for one, weight in zip(digits, (6, 5, 7, 2, 3, 4, 5, 6, 7))) % 11 == digits[9]


def _number(rng: random.Random, kind: str, right: bool = True) -> str:
    while True:
        if kind == "DE_TAX_ID":
            first = rng.sample("123456789", 9)
            first.insert(rng.randrange(2, 9), first[0])
            number = "".join(first) + _digits(rng, 1)
        elif kind == "PL_PESEL":
            number = f"{rng.randrange(100):02d}{rng.choice((0, 20)) + rng.randrange(1, 13):02d}{rng.randrange(1, 29):02d}{_digits(rng, 5)}"
        else:
            number = rng.choice("123456789") + _digits(rng, 8 if kind == "NL_BSN" else 9)
        if _right(kind, number) == right:
            return number


def _written(kind: str, number: str) -> list[str]:
    return [re.sub(GROUPS[kind], form, number) for form in FORMS[kind]]


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


@pytest.mark.parametrize("kind", LABELS)
def test_a_number_is_replaced_after_its_label_also_with_a_typo(kind):
    rng = random.Random(kind)
    for label, right in itertools.product(LABELS[kind], (True, False) * 6):
        for written in _written(kind, _number(rng, kind, right)):
            for text in (f"{label} {{}}, please", f"The {label.lower()} {{}}.", f"{label}\t{{}}\n", f"{label} {{}} 500 EUR"):
                assert _tagged(text.format(written)) == text.format(f"[{kind}]"), text.format(written)
    assert _tagged("BSN 12345672 en bsn: 1234.56.782") == "BSN [NL_BSN] en bsn: [NL_BSN]"


@pytest.mark.parametrize(
    ("kind", "heading"),
    [
        ("DE_TAX_ID", "Steuer-ID"), ("DE_TAX_ID", "steuerId"), ("DE_TAX_ID", "steueridentifikationsnummer"), ("NL_BSN", "BSN"),
        ("NL_BSN", "burgerservicenummer"), ("PL_PESEL", "pesel"), ("PL_PESEL", "Numer PESEL"), ("VAT_NUMBER", "NIP"), ("VAT_NUMBER", "nip_nr"),
    ],
)
def test_a_heading_a_json_field_a_question_and_a_label_nearby_name_a_number(httpx_mock, kind, heading):
    rng = random.Random(heading)
    for value in _written(kind, _number(rng, kind, False)):
        for joint in (",", ";", "\t", " | "):
            text = joint.join(("name", heading, "total")) + "\n" + joint.join(("Ana", "{}", "120")) + "\n"
            if heading != "steuerId":
                assert _tagged(text.format(value)) == text.format(f"[{kind}]")
        sent = pii_engine.redact_payload({"input": {"person": {heading: value, "n": "120"}}}, Vault(synthetic=False))
        assert sent["input"] == {"person": {heading: f"[{kind}_1]", "n": "120"}}
    right, wrong = _number(rng, kind), "7" + _number(rng, kind, False)[1:]
    while _right(kind, wrong):
        wrong = "7" + _number(rng, kind, False)[1:]
    if heading != "steuerId":
        assert _tagged(f"{heading} of Ana is {right}, order {wrong}").startswith(f"{heading} of Ana is [{kind}], order ")
        assert kind not in _tagged(f"{heading} of Ana is {wrong}")


@pytest.mark.parametrize(
    ("kind", "text", "value"),
    [
        ("NL_BSN", "BSN {}", "111.222.334"), ("PL_PESEL", "PESEL: {}", "44051401358"), ("VAT_NUMBER", "NIP {}", "526-000-12-47"),
        ("DE_TAX_ID", "Steuer-ID {}", "65 929 970 480"), ("NL_BSN", "De\nBSN van Jan is {}", "111222333"),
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
    values = [(kind, _number(rng, kind, right)) for kind in LABELS for right in (True, False)]
    for text in (
        "\n".join(f"{rng.choice(LABELS[kind])} {rng.choice(_written(kind, value))}" for kind, value in values),
        json.dumps({"people": [{LABELS[kind][0].strip(":"): value, "rows": 12} for kind, value in values]}),
        "\n\n".join(f"name,{LABELS[kind][0].strip(':')}\nAna,{value}" for kind, value in values) + "\n",
        " / ".join(f"{LABELS[kind][0]} {value}, again {value}" for kind, value in values),
    ):
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        for _kind, value in values:
            # A synthetic stand-in can hold a few digits of another number by chance: there the whole number is looked for.
            size = len(value) if mode == "SYNTHETIC" else 7
            assert not any(value[at : at + size] in re.sub("[ .-]", "", sent) for at in range(len(value) - size + 1)), sent
        assert mode in ("SCRUB", "HMAC") or back == text


@pytest.mark.parametrize(
    "text",
    [
        "Order 65929970489, 111222333, 44051401359 and 5260001246 have right check digits, and nothing says so.",
        "Die Steuer betrug 1204500 EUR, die Steuer-ID fehlt noch. Umsatz 12 345 678 901 EUR.",
        "2026-12-21 10:11:12,123 INFO GET /bsn/report HTTP 200 1534 ms ts=1766311872123",
        "NIP 5 of 12, a snippet of 1204500 rows and a turnip that costs more than that: 5260001246, sofia 111222333",
        "BSN\nOrder 5260001246 follows",
    ],
)
def test_ordinary_text_holds_no_such_number(text):
    assert not [span for span in pii_engine.detect_spans(text) if span[2] in LABELS]


def test_a_german_vat_label_does_not_name_a_tax_id():
    for label in ("USt-IdNr.", "USt-ID", "Umsatzsteuer-Identifikationsnummer", "Umsatzsteuer-ID"):
        assert _tagged(f"{label} 136695976") == f"{label} [VAT_NUMBER]"
        assert "DE_TAX_ID" not in _tagged(f"{label} 65929970489")


@pytest.mark.parametrize("kind", LABELS)
def test_a_stand_in_is_nobodys_number(kind):
    rng = random.Random(kind)
    size = {"DE_TAX_ID": 11, "NL_BSN": 9, "PL_PESEL": 11, "VAT_NUMBER": 10}[kind]
    for seed in range(1_000):
        made_up = vault_module._stand_in(None, kind, seed, _written(kind, _number(rng, kind))[seed % 2 - 1 if len(FORMS[kind]) > 1 else 0])
        made_up = made_up.removeprefix("PL")
        assert re.fullmatch(f"[1-9][0-9]{{{size - 1}}}", made_up) and not _right(kind, made_up), made_up
        assert kind != "PL_PESEL" or 13 <= int(made_up[2:4]) <= 19


@pytest.mark.parametrize("off", ["DETECT_EU_IDS", "REDACTION_DISABLED_TYPES", "REDACTION_ALLOW_VALUES"])
@pytest.mark.parametrize(
    ("kind", "text"),
    [("DE_TAX_ID", "Steuer-ID 65 929 970 489"), ("NL_BSN", "BSN 111.222.333"), ("VAT_NUMBER", "NIP 5260001246")],
)
def test_it_can_be_turned_off_and_a_value_can_be_kept(monkeypatch, off, kind, text):
    label, value = re.fullmatch(r"([A-Za-z-]+) (.+)", text).groups()
    assert _tagged(text) == f"{label} [{kind}]"
    monkeypatch.setattr(settings, off, {"DETECT_EU_IDS": False, "REDACTION_DISABLED_TYPES": f"{kind},PHONE,SSN", "REDACTION_ALLOW_VALUES": value}[off])
    assert _tagged(text) == text


def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    rng = random.Random(8)
    vault = Vault(session_id="citizen")
    for kind in LABELS:
        value = _number(rng, kind, False)
        text = f"I found it. {LABELS[kind][0]} {_written(kind, value)[-1]}\nWrite to them in the first week, and tell the team when it is done."
        out = _whole(text, vault)
        assert out.count(f"{kind}_REDACTED") == 1, out
        assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["BSN 12 ", "111222333 ", "steuer-id nr nr nr ", "NIP 526-000-12-4 ", "pesel ", "nip=1234567890 "])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name in LABELS and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
