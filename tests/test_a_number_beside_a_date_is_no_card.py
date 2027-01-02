"""A number beside a date is no card, and a date is no part of a phone.

`tar -tv` and `ls --time-style=long-iso` write "5835 2026-01-01 08:44", and `git blame` writes "+0100 1228)" before a line
of a long file. Four in ten such lines had digits enough for a card or a phone, and the model read another size and
another date.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

ROWS = [
    "-rw-r--r-- root/root {n} 2026-04-19 07:01 a/b.py",
    "-rw-r--r-- 1 root root {n} 2026-04-19 07:01 plan.json",
    "{n} 2026-04-19 ok",
    "2026-04-19 {n}",
    "2026-04-19 3150 9305",
    "2026-04-19 07:01:30 3150 9305",
    "row {n} 2026-04-19 2026-05-01 {n}",
]
BLAME = ["1f82a1ee (Ana 2026-03-17 19:55:30 +0100 1228) x", "1f82a1ee (Ana 2026-03-17 19:55:30 -0330 12283) x"]


@pytest.mark.parametrize("row", ROWS)
@pytest.mark.parametrize("digits", range(1, 10))
def test_the_row_is_sent_as_written(row, digits):
    for number in {("4648728314")[:digits], ("1077342095")[:digits], ("3114412409")[:digits]}:
        text = "\n".join([row.replace("{n}", number)] * 3)
        assert pii_engine.detect_spans(text) == [], text


@pytest.mark.parametrize("line", BLAME)
def test_a_line_of_git_blame_is_sent_as_written(line):
    assert pii_engine.detect_spans(line) == []


@pytest.mark.parametrize(
    "text, value",
    [
        ("(555) 123-4567 2026-01-01 08:00", "(555) 123-4567"),
        ("+14155550132 2026-01-01", "+14155550132"),
        ("2026-01-01 415-555-0132", "415-555-0132"),
        ("2026-01-01 08:44 +49 30 12345678", "+49 30 12345678"),
        ("08:44:10 +49 30 12345678", "+49 30 12345678"),
        ("2026-01-01 0171 2345678", "0171 2345678"),
        ("phone 2345 6789 2026-01-01", "2345 6789"),
        ("2026-01-01 phone 2345 6789", "2345 6789"),
        ("tel 1234567 2026-01-01", "1234567"),
        ("4111111111111111 2026-01-01", "4111111111111111"),
        ("4111 1111 1111 1111 2026-01-01", "4111 1111 1111 1111"),
        ("2026-01-01 4111111111111111", "4111111111111111"),
        ("2026-12-21 3782 822463 10005", "3782 822463 10005"),
        ("2026-01-15 4111 1111 1111 1111 9.99", "4111 1111 1111 1111"),
        ("2026-01-01 4111-1111-1111-1111 2026-01-02", "4111-1111-1111-1111"),
        ("ssn 123-45-6789 2026-01-01", "123-45-6789"),
        ("ssn 123456789 2026-01-01", "123456789"),
    ],
)
def test_a_value_beside_a_date_is_still_found_whole(text, value):
    found = [span[3] for span in pii_engine.detect_spans(text)]
    assert any(value in part for part in found), found


def test_the_setting_replaces_them_as_before(monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert pii_engine.detect_spans("root 4648728 2026-04-19 07:01 a")
