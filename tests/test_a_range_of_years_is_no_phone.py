"""The years of a job in a résumé are no phone number.

"2019–2023" with the long dash that Word writes was always replaced as a phone, and "2019-2023" was when a word such as
"mobile" or "security" stood near. The model read "Senior Engineer, 8423–9120".
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.engines.pii_engine import pii_engine


@pytest.mark.parametrize("dash", ["-", "\u2013", "\u2014", "\u2011"])
@pytest.mark.parametrize(
    "line",
    [
        "2019{}2023: Senior Engineer",
        "Senior Engineer, Acme (2019{}2023)",
        "2019{}2023 Mobile developer, phone apps",
        "Security analyst 2016{}2020, card payments",
        "Copyright (C) 1999{}2004, 2006 Ana",
        "the wars of 1914{}1918 and 1939{}1945",
        "Saison 2023{}2024",
        "1564{}1616",
    ],
)
def test_years_are_sent_as_written(line, dash):
    assert pii_engine.detect_spans(line.replace("{}", dash)) == []


@pytest.mark.parametrize("line", ["pages 1234–1240", "open 0900–1700", "from 1200–1500 to 2000–2500 kcal", "1920–2560 px"])
def test_two_groups_of_four_digits_are_judged_alike_with_any_dash(line):
    assert pii_engine.detect_spans(line) == []


@pytest.mark.parametrize(
    "line, phone",
    [
        ("Tel: 2019-2023", "2019-2023"),
        ("phone 2019–2023", "2019–2023"),
        ("Tel. (2019-2023)", "2019-2023"),
        ("mobile, Hong Kong: 2345–6789", "2345–6789"),
        ("phone 2023-2019", "2023-2019"),
        ("2019–2023 in Berlin, tel 030 12345678", "030 12345678"),
    ],
)
def test_a_phone_next_to_its_word_is_still_found(line, phone):
    assert any(phone in span[3] for span in pii_engine.detect_spans(line))
