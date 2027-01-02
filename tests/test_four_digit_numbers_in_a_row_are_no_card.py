"""Four years in a row, or the four-digit numbers of a table, are no card and no phone.

"2021 2022 2023 2024", the heads of a table that somebody copied from a report, was always replaced as one card number:
each half of it has the form of a phone in Hong Kong, and that kept the card shape over both.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.engines.pii_engine import pii_engine


@pytest.mark.parametrize("first", [1950, 1996, 2014, 2021])
@pytest.mark.parametrize("count", range(2, 13))
def test_years_are_sent_as_written(first, count):
    years = " ".join(str(first + at) for at in range(count))
    lines = [f"Revenue {years}", f"Card payments {years}", f"{years} Mobile"] if count > 2 else [f"Revenue {years}"]
    for text in lines:
        assert pii_engine.detect_spans(text) == [], text


@pytest.mark.parametrize(
    "row",
    [
        "1204 3391 8120 1351 7212",
        "0000000 7f45 4c46 0201 0100 0000 0000 0000 0000",
    ],
)
def test_a_row_of_four_digit_numbers_is_sent_as_written(row):
    assert pii_engine.detect_spans(row) == []


@pytest.mark.parametrize(
    "row, value",
    [
        ("4111 1111 1111 1111", "4111 1111 1111 1111"),
        ("4111 1111 1111 1112", "4111 1111 1111 1112"),
        ("card 1234 5678 9012 3456", "1234 5678 9012 3456"),
        ("2024 4111 1111 1111 1111", "4111 1111 1111 1111"),
        ("1204 3391 8120 4111 1111 1111 1111 2210", "4111 1111 1111 1111"),
        ("2021 2022 5105 1051 0510 5100 2023", "5105 1051 0510 5100"),
        ("tel 2345 6789", "2345 6789"),
        ("tel 2345 6789 2345 6788 2345 6787 2345 6786", "2345 6789 2345 6788"),
        ("Aadhaar 2345 6789 0124", "2345 6789 0124"),
        ("ref 1234 5678 9012 3456", "1234 5678 9012 3456"),
    ],
)
def test_a_card_or_a_phone_with_its_word_is_still_found(row, value):
    found = [span[3] for span in pii_engine.detect_spans(row)]
    assert any(value in part for part in found), found
