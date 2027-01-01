"""The digits after the point of a number are sent as written.

Python writes 0.1 + 0.2 as 0.30000000000000004. Of such numbers 38 in 100 had the digits after the point replaced as
a card or a phone number, so a model that read a table of results or a list of coordinates read other numbers.
"""

from __future__ import annotations

import json
import random

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import _lookalike, pii_engine
from llm_shield_proxy.engines.vault import Vault

CARD = "4111111111111111"


def _sent(text):
    return pii_engine.redact_text(text, Vault(synthetic=False))


@pytest.mark.parametrize("write", [repr, lambda value: f"mean: {value!r} ms", lambda value: json.dumps({"a": [value, -value]})])
@pytest.mark.parametrize("scale", [1, 100, -90, 1e6])
def test_a_number_is_sent_as_written(write, scale):
    rng = random.Random(3)
    texts = [write(rng.random() * scale) for _ in range(300)]
    assert [_sent(text) for text in texts] == texts


@pytest.mark.parametrize(
    "text",
    [
        "lat 40.748440512345678, lng -73.98565412345678",
        "0.17387645482451206 0.3414148016424937 0.25158329759496567",
        "pi = 3.14159265358979323846264338327950288",
        f"p = 0.{CARD}",
        "--card: oklch(0.0158 110.5501);",
        'd="M1340.44 358.756 1341.53 358.372 1342.11 357.604"',
        "0.43818443E-02 -0.20024558E-03  .21609061E+01",
        ".4155550132 -.4155550132",
        f'"a","b"\n0,{CARD[:4]}.5550132415,-0.{CARD}\n',
    ],
)
def test_a_row_of_numbers_is_sent_as_written(text):
    assert _sent(text) == text


ROWS = {
    "csv": lambda rows: "a,b,c\n" + "\n".join(map(",".join, rows)),
    "csv with an index": lambda rows: ",a,b,c\n" + "\n".join(f"{at},{','.join(row)}" for at, row in enumerate(rows)),
    "json": lambda rows: "[" + ",".join(f"[{','.join(row)}]" for row in rows) + "]",
    "tabs": lambda rows: "\n".join(map("\t".join, rows)),
    "semicolons and decimal commas": lambda rows: "\n".join(";".join(row).replace(".", ",") for row in rows),
    "tabs and decimal commas": lambda rows: "\r\n".join("\t".join(row).replace(".", ",") for row in rows),
    "quoted cells with decimal commas": lambda rows: "\n".join(";".join(f'"{cell}"' for cell in row).replace(".", ",") for row in rows),
}


@pytest.mark.parametrize("name", ROWS)
@pytest.mark.parametrize("write", [repr, "{:.15f}".format, "{:.12f}".format, "{:.15e}".format, "{:.9f}".format])
@pytest.mark.parametrize("scale", [1, 1000, -90])
def test_a_table_of_numbers_is_sent_as_written(name, write, scale):
    rng = random.Random(5)
    text = ROWS[name]([[write(rng.random() * scale) for _ in range(3)] for _ in range(100)])
    assert _sent(text).split("\n") == text.split("\n")


def test_redact_lookalikes_still_replaces_them(monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert _sent("0.30000000000000004") != "0.30000000000000004"


@pytest.mark.parametrize(
    "text",
    [
        f"Visa 12.{CARD}",
        f"no.{CARD}",
        f"v1.2.{CARD}",
        f"0.25158329759496567 {CARD}",
        "0.25158329759496567 4111 1111 1111 1111",
        "1.4111 1111 1111 1111",
        f"0.5 {CARD}",
        f"paid 12.50.{CARD}",
        # A comma between two cells is no decimal comma.
        f"7,{CARD}",
        f"id,number\n1,{CARD}\n2,{CARD}",
        f"7,{CARD},Ana",
        f"1;2,{CARD},3",
        f"total 7,{CARD}; paid",
        f"card;7,{CARD};x",
        f"0.5,{CARD}",
    ],
)
def test_a_card_is_still_replaced(text):
    sent = _sent(text)
    assert "1111" not in sent and "[CREDIT_CARD_1]" in sent


@pytest.mark.parametrize("text", ["1.415.555.0132", "0.5 415-555-0132", "call 1.415-555-0132", "0.5,4155550132", "7,4155550132", "0.0158 4155550132",
                                  "0.0158 415-555-0132", "tel 0.0158 110.5501 0132", "1;2,4155550132,5"])
def test_a_phone_number_is_still_replaced(text):
    assert "0132" not in _sent(text)


@pytest.mark.parametrize(
    "text, value, lookalike",
    [
        ("  .43818443E-02 -0.20024558E-03", "20024558E", True),
        ("0.5,20024558E,Ana", "20024558E", False),
        ("DNI 20024558E-3", "20024558E", False),
    ],
)
def test_an_exponent_is_no_letter_of_a_spanish_id(text, value, lookalike):
    start = text.index(value)
    assert _lookalike(text, (start, start + len(value), "ES_DNI", value)) is lookalike


@pytest.mark.parametrize("value", ["4111111111111111", "4155550123"])
@pytest.mark.parametrize("text", ["11\tid,number\n12\t1,{}\n13\t2,x", "     3\t1037,{}", "1\t1,{}\r\n2\t2,x\r\n"])
def test_a_line_number_of_a_listing_is_no_column(value, text):
    """An agent reads "1,4155550123" as line 12 of a file: "12\\t1,4155550123" is no table with a decimal comma."""
    sent = pii_engine.redact_text(text.format(value), Vault(synthetic=True, session_id="s"))
    assert value not in sent


@pytest.mark.parametrize("text", ["12\t0,62811234567890", "12\t-1,62811234567890", "a\t3,62811234567890", "12\t1,62811234567890\t2,5"])
def test_a_decimal_comma_beside_a_number_is_sent_as_written(text):
    assert pii_engine.redact_text(text, Vault(synthetic=True, session_id="s")) == text
