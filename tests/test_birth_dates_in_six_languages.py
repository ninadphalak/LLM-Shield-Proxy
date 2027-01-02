"""A date of birth after its label in German, French, Italian, Spanish, Dutch or Polish is replaced, and comes back.

Checked on what the provider receives and what the client gets, on two routes, streamed or not, in each
masking mode. All dates are made up.
"""

from __future__ import annotations

import itertools
import json
import random
import re
import time

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import _differ
from tests.test_an_email_with_other_letters_is_replaced_whole import MODES, _ask
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _whole

LABELS = {
    "de": ["Geburtsdatum:", "Geb.-Datum", "Geburtstag:", "geboren am", "geb. am", "geb.", "geboren in Bad T\u00f6lz am", "geburtsdatum="],
    "fr": ["Date de naissance :", "n\u00e9 le", "n\u00e9e le", "n\u00e9(e) le", "N\u00c9E LE", "n\u00e9e \u00e0 Aix-en-Provence le", "date_naissance="],
    "it": ["Data di nascita:", "nato il", "nata il", "nato/a il", "nato a Reggio Emilia (RE) il", "NATA A ROMA IL", "data_nascita="],
    "es": ["Fecha de nacimiento:", "nacido el", "nacida el", "naci\u00f3 el", "nacida en Las Palmas el", "F. nac.:", "fecha_nacimiento="],
    "nl": ["Geboortedatum:", "geboren op", "geb. op", "geboren te Den Haag op", "geboortedatum="],
    "pl": ["Data urodzenia:", "urodzony", "urodzona dnia", "ur.", "urodzi\u0142a si\u0119 w Nowym S\u0105czu", "data ur.", "data_urodzenia="],
}
MONTHS = {
    "de": "Januar Februar M\u00e4rz April Mai Juni Juli August September Oktober November Dezember",
    "fr": "janvier f\u00e9vrier mars avril mai juin juillet ao\u00fbt septembre octobre novembre d\u00e9cembre",
    "it": "gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre dicembre",
    "es": "enero febrero marzo abril mayo junio julio agosto septiembre octubre noviembre diciembre",
    "nl": "januari februari maart april mei juni juli augustus september oktober november december",
    "pl": "stycznia lutego marca kwietnia maja czerwca lipca sierpnia wrze\u015bnia pa\u017adziernika listopada grudnia",
}
IN_WORDS = {"de": "{}. {} {}", "fr": "{} {} {}", "it": "{} {} {}", "es": "{} de {} de {}", "nl": "{} {} {}", "pl": "{} {} {}"}


def _tagged(text: str) -> str:
    return re.sub(r"_\d+\]", "]", pii_engine.redact_text(text, Vault(synthetic=False)))


def _written(language: str, day: int, month: int, year: int) -> list[str]:
    name = MONTHS[language].split()[month - 1]
    return [
        IN_WORDS[language].format(day, name, year), IN_WORDS[language].format(day, name.upper(), year), f"{day:02d}.{month:02d}.{year}",
        f"{day}/{month}/{year}", f"{day:02d}-{month:02d}-{year % 100:02d}", f"{year}-{month:02d}-{day:02d}", f"{day}. {month}. {year}",
    ]


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


@pytest.mark.parametrize("language", LABELS)
def test_a_date_after_its_label_is_replaced_and_the_label_stays(language):
    rng = random.Random(language)
    for label, month in itertools.product(LABELS[language], range(1, 13)):
        for written in _written(language, rng.randrange(1, 29), month, rng.randrange(1920, 2015)):
            for text in (f"{label} {{}}, Mario Rossi", f"Text\n{label} {{}}\nText", f"({label} {{}})"):
                assert _tagged(text.format(written)) == text.format("[DATE_OF_BIRTH]"), text.format(written)


@pytest.mark.parametrize(
    ("text", "date"),
    [
        ("Sie wurde am 12. M\u00e4rz 1980 in Bad T\u00f6lz geboren.", "12. M\u00e4rz 1980"),
        ("Er ist am 12.03.1980 geboren", "12.03.1980"),
        ("Hij is op 12 mei 1980 te Breda geboren.", "12 mei 1980"),
        ("n\u00e9 le 1er mars 1980 \u00e0 Paris", "1er mars 1980"),
        ("ur. 12 marca 1980 r. w Krakowie", "12 marca 1980"),
        ("Geburtsdatum (TT.MM.JJJJ): 12.03.1980", "12.03.1980"),
        ("| Data di nascita | 12 marzo 1980 |", "12 marzo 1980"),
        ('{"fecha_nacimiento": "1980-03-12", "total": 12}', "1980-03-12"),
        ('{"note": "n\\u00e9e le 12 ao\\u00fbt 1980"}', "12 ao\\u00fbt 1980"),
        ("Son p\u00e8re est n\u00e9 le 3 d\u00e9c. 1951", "3 d\u00e9c. 1951"),
    ],
)
def test_other_ways_to_write_it(text, date):
    assert _tagged(text) == text.replace(date, "[DATE_OF_BIRTH]")


@pytest.mark.parametrize("label", [label for labels in LABELS.values() for label in labels])
def test_a_label_after_an_escaped_line_end_names_a_date(label):
    inner = json.dumps(f"Hello.\n{label} 12.03.1980")
    for whole in (inner[1:-1], inner, f'{{"note": {inner}}}'):
        assert "1980" not in _tagged(whole), whole


@pytest.mark.parametrize(
    "text",
    [
        "Rechnung vom 12. M\u00e4rz 2020, Lieferung am 14.03.2020. Geboren wurde die Idee 2019.",
        "La NATO il 12 marzo 2020 ha deciso, e la NATO a Roma il 14 marzo 2020 anche.",
        "Il ne le sait pas. Le fils a\u00een\u00e9 le 12/03/2020 a pay\u00e9. Une journ\u00e9e le 12/03/2020.",
        "Factura del 12 de marzo de 2020, nacional el 3 de abril de 2020.",
        "De factuur van 12 maart 2020 en de geboorte van een plan.",
        "Faktura z 12 marca 2020, termin 14.03.2020, literatura. 12.03.2020",
        "Geburtsdatum: 32.13.1980, n\u00e9 le 45 mars 1980, nato il 12/03/1580, data urodzenia: 40. 13. 1980",
        "Geburtsdatum fehlt. Date de naissance manquante. Data di nascita mancante, 1204500 righe.",
    ],
)
def test_an_ordinary_date_is_sent_as_written(text):
    assert _tagged(text) == text


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("route", ["chat/completions", "messages"])
@pytest.mark.parametrize("mode", MODES)
def test_no_date_is_sent_and_it_comes_back(httpx_mock, mode, route, stream):
    rng = random.Random(f"{mode}{route}{stream}")
    dates = {language: _written(language, 27, rng.randrange(1, 13), 1931)[rng.randrange(4)] for language in LABELS}
    text = "\n".join(f"{rng.choice(LABELS[language])} {date}" for language, date in dates.items())
    for asked in (text, json.dumps({"notes": text.split("\n")})):
        sent, back = _ask(httpx_mock, route, asked, mode, stream)
        assert not any(date in sent for date in dates.values()), sent
        assert mode in ("SCRUB", "HMAC") or back == asked


def test_it_can_be_turned_off(monkeypatch):
    monkeypatch.setattr(settings, "DETECT_DATES_OF_BIRTH", False)
    assert _tagged("Geburtsdatum: 12. M\u00e4rz 1980") == "Geburtsdatum: 12. M\u00e4rz 1980"


def test_a_date_the_model_writes_is_hidden_and_a_stream_equals_the_whole_reply(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault = Vault(session_id="birth")
    for language, labels in LABELS.items():
        text = f"I found it. {labels[0]} {_written(language, 27, 8, 1931)[0]}, and nothing else.\nWrite to them in the first week, and tell the team when it is done."
        out = _whole(text, vault)
        assert "DATE_OF_BIRTH_REDACTED" in out and "1931" not in out, out
        assert _differ(text, vault, _splits(text, 40)) == []
    text = "Sie wurde am 12. M\u00e4rz 1980 in Bad T\u00f6lz geboren. Write to them in the first week, and tell the team when it is done."
    assert "1980" not in _whole(text, vault)
    assert _differ(text, vault, _splits(text, 60)) == []


@pytest.mark.parametrize("piece", ["geboren in Bad ", "12.03.1980 in Bad ", "12. M\u00e4rz 1980 ", "n\u00e9 \u00e0 a a a a ", "nato a Roma ", "1 geboren ", "ur. 12 ", "0" * 9 + " "])
def test_a_long_text_takes_time_that_grows_with_it(piece):
    text = piece * (1_000_000 // len(piece))
    started = time.perf_counter()
    for name, pattern in pii_engine._global_strict_profile.tier1_patterns:
        if name == "DATE_OF_BIRTH" and pattern._possible(text):
            assert sum(1 for _ in pattern.finditer(text)) >= 0
    assert time.perf_counter() - started < 5
