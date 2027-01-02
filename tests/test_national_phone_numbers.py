"""Phone numbers of six European countries, written with no country code, are replaced and come back.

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
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask, client
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def _tagged(text: str) -> str:
    return re.sub(r"_\d+\]", "]", pii_engine.redact_text(text, Vault(synthetic=False)))


def _made(form: str, rng: random.Random) -> str:
    """`form` with a digit from 1 to 9 for each #."""
    return re.sub("#", lambda _: rng.choice("123456789"), form)


# Found anywhere, by the groups alone.
ALONE = {
    "FR": ["06 ## ## ## ##", "01.##.##.##.##", "07-##-##-##-##", "04/##/##/##/##"],
    "ES": ["6## ## ## ##", "91 ### ## ##", "7##.##.##.##", "93-###-##-##"],
    "PL": ["22 ### ## ##", "(22) ### ## ##", "42 ###-##-##"],
    "DE": ["(030) ######", "(089) #### ####", "0151 ########", "0171/#######", "0176 - ### ## ###", "(06221) ####-##", "089 ## ## ## ##"],
    "NL": ["06-########", "06 ########", "06 - #### ####", "020 ### ## ##", "06-## ## ## ##"],
    "IT": ["(02) #######"],
}  # fmt: skip
# Found with a word near them.
WITH_A_WORD = {
    "FR": (["T\u00e9l. :", "T\u00e9l\u00e9phone", "Portable :", "Appelez-moi au"], ["0#########", "0# ########"]),
    "ES": (["Tel\u00e9fono:", "M\u00f3vil", "Ll\u00e1mame al", "Tfno."], ["6########", "9## ### ###", "6##.###.###", "(948) ######"]),
    "PL": (["Tel.", "Telefon:", "kom.", "Zadzwo\u0144 pod"], ["5########", "60# ### ###", "50#-###-###", "22 #######"]),
    "DE": (["Telefon:", "Handynummer", "Durchwahl", "Sie erreichen mich unter"], ["030 ######", "0221/######-0", "05251 ######", "0151########", "030/## ## ## - ##"]),
    "NL": (["Telefoonnummer:", "Tel.", "Mobiel", "Bel me op"], ["06########", "0172-######", "020-#######", "030-### ## ##"]),
    "IT": (["Cellulare:", "Tel.", "Telefono fisso", "Il mio numero \u00e8"], ["3## #######", "3#########", "02 ########", "055 ######", "3##/#######"]),
}  # fmt: skip


@pytest.mark.parametrize("country", ALONE)
def test_a_number_is_found_by_its_groups(country):
    rng = random.Random(country)
    for form in ALONE[country] * 40:
        value = _made(form, rng)
        if form.startswith("0") and [*value[::3]] == sorted(value[::3]):
            continue  # pairs in rising order (below)
        for text in ("Maria, {}, comes at noon", "{}", "| Maria | {} | 12 |", "name,x\nMaria,{}\n", '{{"x": "{}"}}', "first\n{}\nlast", "Nora {} (from 9h)"):
            assert _tagged(text.format(value)) == text.format("[PHONE]"), text.format(value)


@pytest.mark.parametrize("country", WITH_A_WORD)
def test_a_number_is_found_by_a_word_near_it(country):
    rng = random.Random(country)
    labels, forms = WITH_A_WORD[country]
    for label in labels:
        for form in (*forms, *ALONE[country]) * 8:
            value = _made(form, rng)
            for text in (f"{label} {{}}", f"Bonjour. {label} {{}}, merci", f"x\\n{label} {{}}"):
                assert _tagged(text.format(value)) == text.format("[PHONE]"), text.format(value)


@pytest.mark.parametrize("heading", ["telefono", "Tel\u00e9fono", "telefon", "T\u00e9l\u00e9phone", "mobiel", "cellulare", "Handynummer", "tlf", "numer telefonu"])
def test_the_numbers_in_a_column_are_named_by_its_heading(heading):
    values = ["601 234 567", "612345678", "030 901820", "347 1234567", "0612345678"]
    for joint in (",", ";", "\t", " | "):
        rows = [joint.join(row) for row in [("name", heading, "total"), *(("Ana", value, "1204500") for value in values)]]
        sent = [joint.join(("Ana", "[PHONE]", "1204500"))] * len(values)
        assert _tagged("\n".join(rows)) == "\n".join([rows[0], *sent])


@pytest.mark.parametrize("name", ["telefono", "telefon", "mobiel", "cellulare", "customerPhone"])
def test_a_number_is_named_by_its_json_field(name):
    payload = {"input": {"customer": {name: "601234567", "note": "ok"}, "total": "1204500"}}
    sent = pii_engine.redact_payload(payload, Vault(synthetic=False))
    assert sent["input"] == {"customer": {name: "[PHONE_1]", "note": "ok"}, "total": "1204500"}


def test_a_number_is_named_by_the_question_it_answers(httpx_mock):
    httpx_mock.add_response(json={"choices": []})
    turns = [{"role": "assistant", "content": "Jaki jest Pani numer telefonu?"}, {"role": "user", "content": "601 234 567, prosz\u0119"}]
    client.post("/v1/chat/completions", headers={"Authorization": "Bearer sk-" + "proj-phone-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
                json={"model": "gpt-4o", "messages": turns})
    assert json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["content"] == "[PHONE_1], prosz\u0119"


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("route", ["chat/completions", "messages"])
@pytest.mark.parametrize("mode", MODES)
def test_nothing_of_a_number_is_sent_and_it_comes_back(httpx_mock, mode, route, stream):
    rng = random.Random(f"{mode}{route}{stream}")
    alone = [_made(form, rng) for forms in ALONE.values() for form in forms[:1]]
    named = [(labels[0], _made(form, rng)) for labels, forms in WITH_A_WORD.values() for form in forms[:2]]
    rows = io.StringIO()
    csv.writer(rows, lineterminator="\n").writerows([["name", "telefon"], *(("Ana", value) for _label, value in named)])
    for text, values in (
        ("Call " + " or ".join(alone) + " today.", alone),
        (json.dumps({"contacts": [{"phone": value, "rows": 12} for _label, value in named]}), [value for _label, value in named]),
        (rows.getvalue(), [value for _label, value in named]),
        ("\n".join(f"{label} {value}" for label, value in named), [value for _label, value in named]),
    ):
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        for value in values:
            assert value not in sent and re.sub("[^0-9]", "", value) not in re.sub("[^0-9\n,]", "", sent), sent
        assert mode in ("SCRUB", "HMAC") or back == text


ORDINARY = [
    "tele 612345678, Tele 612 345 678 im Regal",
    "Umsatz 612 345 678 EUR, 120 450 000 Einwohner, 1 204 500 kr, 12.345.678,90",
    "Bestellung 0612 34 56 78, Rechnung 06 12 34 56 78, Seriennummer 0151 23456789, Ordine 612 34 56 78",
    "Lotto: 03 12 25 34 41, Zahlen 01 02 03 04 05, 05 11 19 38 47",
    "01.02.2026 10:30, am 03.04.2026 11 Uhr, 2026-01-02 03:04, 24.12. 08:30 - 12:45",
    "12 612 34 56 78 90 and 612 34 56 78,5 and 612 34 56 78 kg",
    "xterm -fn -misc-fixed-medium-r-normal--14-130-75-75-c-70-iso10646-1",
    "ISBN 0-306-40615-2, EAN 40063, article 0123456789, job 0123456789012",
    "Der Vertrag kostet 601 234 567 im Jahr. Il prezzo fisso 347 123 456 euro",
    "Galaxy S24 256 GB, 5000 minutes, 0,612 345 678, 48.137 154 11.576 124",
    "Linie 06 12 34, Bus 100 200, 3:0 (2:0), 52 08 47 N 13 24 36 E",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_is_left_alone(monkeypatch, text):
    spans = pii_engine.detect_spans(text)
    monkeypatch.setattr(settings, "DETECT_NATIONAL_PHONES", False)
    assert spans == pii_engine.detect_spans(text)


def test_rows_of_numbers_are_rarely_taken_for_a_phone():
    rng = random.Random(6)
    rows = [" ".join(str(rng.randrange(10, 1000)) for _ in range(rng.randrange(4, 9))) for _ in range(4_000)]
    assert sum(span[2] == "PHONE" for at in range(0, 4_000, 50) for span in pii_engine.detect_spans("\n".join(rows[at : at + 50]))) <= 6


@pytest.mark.parametrize("country", ALONE)
def test_a_stand_in_is_written_the_same_way_and_is_another_number(country):
    rng = random.Random(country)
    for seed in range(200):
        for form in (*ALONE[country], *WITH_A_WORD[country][1]):
            value = _made(form, rng)
            made_up = vault_module._stand_in(vault_module.Faker(), "PHONE", seed, value)
            assert made_up != value
            assert re.sub("[0-9]", "9", made_up) == re.sub("[0-9]", "9", value), (value, made_up)
        if seed == 40:
            break


def test_it_can_be_turned_off(monkeypatch):
    text = "Cell. 347 12 34 567 or 612 34 56 78, kom. 601 234 567, +33 6 12 34 56 78, tel. 01 42 68 53 07"
    assert _tagged(text) == "Cell. [PHONE] or [PHONE], kom. [PHONE], [PHONE], tel. [PHONE]"
    monkeypatch.setattr(settings, "DETECT_NATIONAL_PHONES", False)
    sent = _tagged(text)
    assert "612 34 56 78, kom. 601 234 567, [PHONE], tel. [PHONE]" in sent


def test_a_number_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault = Vault(session_id="phones")
    for value in ("06 12 34 98 78", "612 34 56 78", "22 634 56 78", "(030) 901820", "0151 23456789", "06-12345678"):
        text = f"The number is {value} today.\nWrite to them in the first week, and tell the team when it is done."
        out = _whole(text, vault)
        assert out.count("PHONE_REDACTED") == 1 and value not in out, out
        assert _differ(text, vault, _splits(text, 40)) == []


@pytest.mark.parametrize("piece", ["06 12 34 56 ", "0151 1234 ", "tel 01 ", "(0301) 12-", "612 345 67 ", "dzwo\u0144 ", "0123-4567 / "])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    def seconds(size):
        started = time.perf_counter()
        pii_engine.detect_spans(piece * (size // len(piece)))
        return time.perf_counter() - started

    seconds(1_000)
    assert seconds(200_000) < 15
