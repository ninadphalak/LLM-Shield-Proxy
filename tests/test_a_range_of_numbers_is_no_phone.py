"""A range of numbers is no phone number.

"Write 500-1000 words" has the shape of a phone number without its area code, so nearly every range from a number of
three digits to one of four was replaced, and the model was asked to "write 348-8741 words".
"""

from __future__ import annotations

import random

import pytest

from llm_shield_proxy.engines.pii_engine import pii_engine

COUNTED = [
    "Write an essay of {} words.",
    "{} words",
    "a {}-word essay about phone cases",
    "Requires {} MB of RAM",
    "eat {} kcal a day",
    "({} characters)",
    "between {} people came",
    "ein Text mit {} W\u00f6rtern",
    "un texte de {} mots",
    "{} ms, {}px and {} %",
    "read pages {} first",
    "see pp. {} and lines {}",
    "It costs ${} a month",
    "Budget: \u20ac{}",
    "{}\u20ac",
]


@pytest.mark.parametrize("dash", ["-", "\u2013", "\u2011"])
@pytest.mark.parametrize("text", COUNTED)
def test_a_range_that_says_what_it_counts_is_sent_as_written(text, dash):
    rng = random.Random(4)
    for _ in range(60):
        first = rng.randrange(100, 1000)
        numbers = f"{first}{dash}{rng.randrange(1000, 10000)}"
        assert pii_engine.detect_spans(text.replace("{}", numbers)) == []


@pytest.mark.parametrize("dash", ["-", "\u2013"])
@pytest.mark.parametrize(
    "text", ["500{}1000", "Budget: 800{}1200", "100{}1500", "145{}2210", "Chapter 3 (910{}1000)", "3000{}5000, please", "10{}2000000", "50000{}3000000"]
)
def test_round_numbers_and_numbers_no_phone_starts_with_are_sent_as_written(text, dash):
    assert pii_engine.detect_spans(text.replace("{}", dash)) == []


@pytest.mark.parametrize("text", ["size 5263041597 bytes", "4238404229 light years", "17179869184 KB", "2025550132 views so far"])
def test_a_number_that_says_what_it_counts_is_sent_as_written(text):
    assert pii_engine.detect_spans(text) == []


@pytest.mark.parametrize(
    ("text", "phone"),
    [
        ("Bob 555-0132", "555-0132"),
        ("Bob 555\u20130132", "555\u20130132"),
        ("my number is 800-1200", "800-1200"),
        ("Tel: 450-1200", "450-1200"),
        ("call 555-1234 days only", "555-1234"),
        ("Ana, 212-5551234", "212-5551234"),
        ("1-800-1000", "800-1000"),
        ("(415) 555-1000", "555-1000"),
        ("415-555-1000 words", "415-555-1000"),
        ("030-1234000", "030-1234000"),
        ("+49-1234000", "49-1234000"),
        ("2025550132 is my number", "2025550132"),
        ("call 2025550132 days only", "2025550132"),
        ("+12025550132 days only", "2025550132"),
        ("2000-1000 and 555-7812", "555-7812"),
    ],
)
def test_a_phone_number_is_still_replaced(text, phone):
    assert any(phone in span[3] for span in pii_engine.detect_spans(text))
