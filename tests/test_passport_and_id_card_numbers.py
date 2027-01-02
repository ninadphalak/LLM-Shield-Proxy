"""The numbers of passports and identity cards of six European countries are replaced after their label.

Checked on what the provider receives and what the client gets, on two routes, streamed or not, in each
masking mode. The numbers are made up here.
"""

from __future__ import annotations

import csv
import io
import json
import random
import re
import time

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import id_documents
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask, client
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole

GERMAN = "CFGHJKLMNPRTVWXYZ0123456789"


def _made(form: str, rng: random.Random) -> str:
    """`form` with a digit for each 9, a capital letter for each A and one of a German number for each x."""
    kinds = {"9": "0123456789", "A": "ABCDEFGHJKLMNPRSTUVWXYZ", "x": GERMAN}
    return "".join(rng.choice(kinds[one]) if one in kinds else one for one in form)


PASSPORTS = {
    "DE": (["Reisepass-Nr.:", "Reisepassnummer", "Passnummer:", "Pass-Nr.", "Passport no."], ["Cxxxxxxx9", "Cxxxxxxx99D", "C9xx 9xxx9", "A9999999"]),
    "FR": (["Passeport n\u00b0", "Num\u00e9ro de passeport :", "passeport"], ["99AA99999", "99 AA 99999"]),
    "IT": (["Passaporto n.", "Numero passaporto:", "passaporto"], ["YA9999999", "YA 9999999"]),
    "ES": (["Pasaporte:", "N\u00famero de pasaporte", "pasaporte no"], ["AAA999999", "AA999999"]),
    "NL": (["Paspoortnummer:", "Paspoort nr.", "paspoort"], ["NAx9x9x99"]),
    "PL": (["Paszport nr", "Numer paszportu:", "Seria i numer paszportu"], ["AA9999999", "AA 9999999"]),
}  # fmt: skip
CARDS = {
    "DE": (["Personalausweisnummer:", "Personalausweis-Nr.", "Ausweisnummer", "ID card no."], ["Lxxxxxxx9", "Lxxxxxxx99D", "9999999999D"]),
    "FR": (["Carte d'identit\u00e9 n\u00b0", "CNI :", "carte nationale d'identit\u00e9"], ["999999999999", "9999 9999 9999", "X9Ax9A9x9"]),
    "IT": (["Carta d'identit\u00e0 n.", "Carta di identit\u00e0:", "CIE"], ["CA99999AA", "CA 99999 AA", "AA9999999"]),
    "ES": (["N\u00famero de soporte:", "soporte DNI", "IDESP"], ["AAA999999"]),
    "NL": (["Identiteitskaart nummer", "ID-kaart:", "identiteitsbewijs nr."], ["IAx9x9x99"]),
    "PL": (["Dow\u00f3d osobisty", "Nr dowodu:", "seria i numer dowodu osobistego"], ["AAA999999", "AAA 999999"]),
}  # fmt: skip
BOTH = [("PASSPORT_NUMBER", country, *PASSPORTS[country]) for country in PASSPORTS] + [("ID_CARD_NUMBER", country, *CARDS[country]) for country in CARDS]


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def _tagged(text: str) -> str:
    return re.sub(r"_\d+\]", "]", pii_engine.redact_text(text, Vault(synthetic=False)))


@pytest.mark.parametrize(("kind", "country", "labels", "forms"), BOTH)
def test_a_number_is_replaced_after_its_label(kind, country, labels, forms):
    rng = random.Random(kind + country)
    for label in labels:
        for form in forms * 12:
            value = _made(form, rng)
            for text in (f"{label} {{}}, thank you", f"Ana's {label.lower()} {{}}.", f"{label}\t{{}}\n", f"x\\n{label} {{}}", f"| {label} | {{}} | 12 |"):
                assert _tagged(text.format(value)) == text.format(f"[{kind}]"), text.format(value)


def test_other_ways_to_write_it():
    for text, kind in (
        ("Mein Reisepass ist {C01X00T47}", "PASSPORT_NUMBER"), ("passport number is {12AB34567}", "PASSPORT_NUMBER"), ("Passport (USA): {123456789}", "PASSPORT_NUMBER"),
        ("Pasaporte\nN\u00famero: {XKQ219843}\n", "PASSPORT_NUMBER"), ("Soort: paspoort\nDocumentnummer: {SPEC12014}", "PASSPORT_NUMBER"), ("passport_no={AB1234567}", "PASSPORT_NUMBER"),
        ("Reisepass von Anna Schmidt: {C01X00T47}", "PASSPORT_NUMBER"), ("mein ausweis nr {l01x00t47}", "ID_CARD_NUMBER"), ("carta d'identit\u00e0 (n. {CA12345AA})", "ID_CARD_NUMBER"),
        ("national ID card {987654321}", "ID_CARD_NUMBER"), ('"id_card_number": "{ABC123456}"', "ID_CARD_NUMBER"),
    ):  # fmt: skip
        assert _tagged(re.sub("[{}]", "", text)) == re.sub(r"\{.*?\}", f"[{kind}]", text), text


@pytest.mark.parametrize(
    ("heading", "kind"),
    [("passport_no", "PASSPORT_NUMBER"), ("Reisepassnummer", "PASSPORT_NUMBER"), ("paszport", "PASSPORT_NUMBER"), ("num\u00e9ro de passeport", "PASSPORT_NUMBER"),
     ("carta d'identit\u00e0", "ID_CARD_NUMBER"), ("CNI", "ID_CARD_NUMBER"), ("nr dowodu", "ID_CARD_NUMBER"), ("ID card number", "ID_CARD_NUMBER")],
)  # fmt: skip
def test_the_numbers_in_a_column_are_named_by_its_heading(heading, kind):
    values = ["C01X00T47", "12AB34567", "YA1234567", "123456789", "ABC 123456", "880692310285"]
    for joint in (",", ";", "\t", " | "):
        rows = [joint.join(row) for row in [("name", heading, "total"), *(("Ana", value, "1204500") for value in values)]]
        sent = [joint.join(("Ana", f"[{kind}]", "1204500"))] * len(values)
        assert _tagged("\n".join(rows)) == "\n".join([rows[0], *sent])


@pytest.mark.parametrize(
    ("name", "kind"),
    [("passportNumber", "PASSPORT_NUMBER"), ("passport", "PASSPORT_NUMBER"), ("numero_passaporto", "PASSPORT_NUMBER"), ("idCardNumber", "ID_CARD_NUMBER"), ("carta_identita", "ID_CARD_NUMBER"), ("nr_dowodu", "ID_CARD_NUMBER")],
)
def test_a_number_is_named_by_its_json_field(name, kind):
    for value in ("C01X00T47", "AB1234567", "123456789"):
        payload = {"input": {"guest": {name: value, "note": "ok"}, "total": "1204500"}}
        sent = pii_engine.redact_payload(payload, Vault(synthetic=False))
        assert sent["input"] == {"guest": {name: f"[{kind}_1]", "note": "ok"}, "total": "1204500"}


def test_a_number_is_named_by_the_question_it_answers(httpx_mock):
    httpx_mock.add_response(json={"choices": []})
    turns = [{"role": "assistant", "content": "What is your passport number?"}, {"role": "user", "content": "It is 12AB34567."}]
    client.post("/v1/chat/completions", headers={"Authorization": "Bearer sk-" + "proj-pass-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
                json={"model": "gpt-4o", "messages": turns})
    assert json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["content"] == "It is [PASSPORT_NUMBER_1]."


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("route", ["chat/completions", "messages"])
@pytest.mark.parametrize("mode", MODES)
def test_nothing_of_a_number_is_sent_and_it_comes_back(httpx_mock, mode, route, stream):
    rng = random.Random(f"{mode}{route}{stream}")
    named = [(labels[0], _made(forms[0], rng)) for _kind, _country, labels, forms in BOTH]
    rows = io.StringIO()
    csv.writer(rows, lineterminator="\n").writerows([["name", "passport_number"], *(("Ana", value) for _label, value in named)])
    for text in (
        "\n".join(f"{label} {value}" for label, value in named),
        json.dumps({"guests": [{"passport": value, "nights": 3} for _label, value in named]}),
        rows.getvalue(),
    ):
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        assert not [value for _label, value in named if value in sent], sent
        assert mode in ("SCRUB", "HMAC") or back == text


def test_a_number_found_by_its_label_is_replaced_where_it_stands_alone(httpx_mock):
    sent, back = _ask(httpx_mock, "chat/completions", "Passport no. 12AB34567\nBook 12AB34567 now", "STRUCTURAL_TAG", False)
    assert sent == "Passport no. [PASSPORT_NUMBER_1]\nBook [PASSPORT_NUMBER_1] now"
    assert back == "Passport no. 12AB34567\nBook 12AB34567 now"


ORDINARY = [
    "A passport costs 70 EUR, valid until 12.03.2036, form 2026-0001234, 25000 ID cards ordered",
    "npm i passport@0.7.0 passport-jwt@4.0.1, passport.js since 20111012, passport.authenticate('jwt')",
    "Bus pass 12, pass 123456 tests, passed 123456789 rows, password reset, compass 123456789, bypass AB123456",
    "ID card printer HDP5000X, SIM card 89490200001, graphics card RTX4090, card 3 of 12, specie AB123456",
    "Der Reisepass kostet 70 Euro. Bitte zahlen Sie bis 2026. Reisepass beantragen: Termin 14:30, Zimmer 204",
    "carte 12345, la carte bleue, identit\u00e9 visuelle 2026, documento 123, dow\u00f3d zakupu nr 12/2026",
    "order AB1234567, SKU C01X00T47, part 12AB34567 and lot ABC123456",
    '{"person": "43742801K", "persona": "AB1234567", "cien": "12AB34567"}, person 123456789, persons: AB1234567',
    "perspective 123456789, espresso AB1234567, society 123456789, download 123456789",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_holds_no_document_number(text):
    assert not [span for span in pii_engine.detect_spans(text) if span[2] in ("PASSPORT_NUMBER", "ID_CARD_NUMBER")]


@pytest.mark.parametrize(("kind", "country", "labels", "forms"), BOTH)
def test_a_stand_in_has_the_same_shape(kind, country, labels, forms):
    rng = random.Random(country)
    for seed in range(300):
        value = _made(forms[seed % len(forms)], rng)
        made_up = vault_module._stand_in(None, kind, seed, value)
        compact = value.replace(" ", "")
        assert made_up != compact and [c.isdigit() for c in made_up] == [c.isdigit() for c in compact]
    assert re.fullmatch("[A-Z0-9]{9}", id_documents.document_stand_in("", 3))


@pytest.mark.parametrize(("name", "value"), [("DETECT_ID_DOCUMENTS", False), ("REDACTION_DISABLED_TYPES", "PASSPORT_NUMBER,ID_CARD_NUMBER"), ("REDACTION_ALLOW_VALUES", "12AB34567,ABC123456")])
def test_it_can_be_turned_off_and_a_value_can_be_kept(monkeypatch, name, value):
    text = "Passport 12AB34567, ID card ABC123456."
    assert _tagged(text) == "Passport [PASSPORT_NUMBER], ID card [ID_CARD_NUMBER]."
    monkeypatch.setattr(settings, name, value)
    assert _tagged(text) == text


@pytest.mark.parametrize(("kind", "country", "labels", "forms"), BOTH)
def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch, kind, country, labels, forms):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault = Vault(session_id="documents")
    value = _made(forms[-1], random.Random(country))
    text = f"It is written there: {labels[0]} {value} today.\nWrite to them in the first week, and tell the team when it is done."
    out = _whole(text, vault)
    assert out.count(f"{kind}_REDACTED") == 1 and value not in out, out
    assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["passport no ", "Pass-Nr. C01X ", "id card (x) ", "carta d'identit\u00e0 n. AB12 ", "cni cni ", "dow\u00f3d a b is 1 ", "pass_pass_"])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name in ("PASSPORT_NUMBER", "ID_CARD_NUMBER") and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
