"""A value right after a JSON escape is found whole; a value after any other backslash too.

JSON text (tool-call `arguments`, the FAIL_OPEN pass over the serialized body, streamed tool
arguments) writes a newline as a backslash and "n". The left boundary of the Tier 1 patterns
took that "n" for a word character before the value: an SSN, IP address or AWS key right after
it was not found at all, and an email took the "n" into its span, which broke the escape. A
value must be found whole there, without the escape letter. A backslash that is not an escape
(a Windows path, a UNC share, prose) must not cost the value its first character.

Engine level. The same paths at the HTTP boundary are in test_value_after_json_escape_http.py.
Backslashes are built with chr(92) so no tool or editor can collapse them.
"""

from __future__ import annotations

import os
import tempfile

import pytest
import yaml

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pe
from llm_shield_proxy.engines.pii_engine import PIIEngine, pii_engine

BS = chr(92)

# (text the detector sees, the value that must be found exactly)
AFTER_AN_ESCAPE = {
    "newline-email": ("Hi," + BS + "njohn@example.com", "john@example.com"),
    "tab-email": (BS + "tjohn@example.com", "john@example.com"),
    "crlf-email": (BS + "r" + BS + "njohn@example.com", "john@example.com"),
    "newline-ssn": ("SSN:" + BS + "n123-45-6789", "123-45-6789"),
    "newline-phone": ("call" + BS + "n415-555-2671", "415-555-2671"),
    "newline-ip": ("host" + BS + "n10.0.0.5", "10.0.0.5"),
    "newline-aws-key": ("key" + BS + "nAKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    "newline-iban": ("iban" + BS + "nGB82WEST12345698765432", "GB82WEST12345698765432"),
    "u-escape-phone": ("Tel:" + BS + "u00a0415-555-2671", "415-555-2671"),
    "u-escape-email": ("Caf" + BS + "u00e9john@example.com", "john@example.com"),
    "escaped-quote-email": ("say " + BS + '"john@example.com' + BS + '"', "john@example.com"),
}

AFTER_A_PLAIN_BACKSLASH = {
    "backslash-email": (BS + "john@example.com", "john@example.com"),
    "escaped-backslash-email": (BS + BS + "john@example.com", "john@example.com"),
    "unc-ip": (BS + BS + "192.168.1.20" + BS + "share", "192.168.1.20"),
    "path-ip": ("C:" + BS + "logs" + BS + "192.168.1.20.log", "192.168.1.20"),
    "path-ssn": ("C:" + BS + "export" + BS + "123-45-6789.pdf", "123-45-6789"),
    "path-aws-key": ("C:" + BS + "keys" + BS + "AKIAIOSFODNN7EXAMPLE.txt", "AKIAIOSFODNN7EXAMPLE"),
    "path-card": ("C:" + BS + "x" + BS + "4111111111111111.csv", "4111111111111111"),
    "path-iban": ("C:" + BS + "x" + BS + "GB82WEST12345698765432.pdf", "GB82WEST12345698765432"),
    "path-u-not-escape": ("C:" + BS + "Users" + BS + "ulrich@example.com", "ulrich@example.com"),
    "markdown-underscore": ("escaped " + BS + "_john@example.com", "_john@example.com"),
}

# The Tier 1 patterns that check the boundary after their first characters.
INLINE_BOUNDARY_AFTER_AN_ESCAPE = {
    "newline-spaced-ssn": ("SSN:" + BS + "n123 45 6789", ["123 45 6789"]),
    "newline-international-phone": ("tel" + BS + "n+44 20 7946 0958", ["+44 20 7946 0958"]),
}


def _found(text: str) -> list[str]:
    return [span[3] for span in pii_engine.detect_spans(text, metered=False)]


@pytest.mark.parametrize("text,value", list(AFTER_AN_ESCAPE.values()), ids=list(AFTER_AN_ESCAPE))
def test_a_value_after_an_escape_is_found_whole_and_the_escape_is_kept(text, value):
    assert _found(text) == [value]


@pytest.mark.parametrize("text,value", list(AFTER_A_PLAIN_BACKSLASH.values()), ids=list(AFTER_A_PLAIN_BACKSLASH))
def test_a_value_after_a_plain_backslash_keeps_its_first_character(text, value):
    assert _found(text) == [value]


def test_a_word_character_before_a_value_still_blocks_it():
    # The boundary's old job: "xjohn" is not "john", "ab123-45-6789" holds no SSN.
    assert _found("xjohn@example.com") == ["xjohn@example.com"]
    assert _found("ab123-45-6789") == []
    # With a backslash in the text, which turns the escape-aware patterns on.
    assert _found("C:" + BS + "x ab123-45-6789") == []
    # An escaped backslash then "n" is not an escape: the "n" is a letter of the value.
    assert _found(BS + BS + "njohn@example.com") == ["njohn@example.com"]


@pytest.mark.parametrize(
    "text,values", list(INLINE_BOUNDARY_AFTER_AN_ESCAPE.values()), ids=list(INLINE_BOUNDARY_AFTER_AN_ESCAPE)
)
def test_the_patterns_with_their_own_boundary_find_a_value_after_an_escape(text, values):
    found = _found(text)
    assert found == values
    assert all(not value.startswith("n") for value in found)


def test_a_high_entropy_token_after_an_escape_leaves_the_escape_letter_out(monkeypatch):
    """Tier 2 took the "n" of the escape into the token, so the escape was replaced with it."""
    token = "Zx8Qp2Lm9Vt4Rk7Wn3Yb6Hc1Jd5"
    engine = PIIEngine(enable_tier2=True, enable_tier3=False)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)

    spans = engine.detect_spans("token:" + BS + "n" + token, metered=False)

    assert [(span[2], span[3]) for span in spans] == [("SECRET_KEY", token)]


def test_every_built_in_pattern_with_a_boundary_has_an_escape_aware_form():
    for name, pattern in pe.TIER1_PATTERNS + [("SECRET_KEY", pe.CANDIDATE_SECRET_PATTERN)]:
        regex = pattern.regex if isinstance(pattern, pe._Gated) else pattern
        twin = pe._escape_aware(regex)
        if name == "SSH_PRIVATE_KEY":
            assert twin is regex
        else:
            assert twin is not regex, name


def test_text_without_a_backslash_is_scanned_with_the_patterns_as_they_were():
    usable = pe._patterns_that_can_match(pe.TIER1_PATTERNS, "SSN 123-45-6789 +44 20 7946 0958")
    plain = [pattern.regex if isinstance(pattern, pe._Gated) else pattern for _name, pattern in pe.TIER1_PATTERNS]
    assert all(pattern in plain for _name, pattern in usable)


def test_a_custom_re2_pattern_is_scanned_as_written_in_text_with_a_backslash():
    pytest.importorskip("re2")
    custom_yaml = {"custom_patterns": [{"name": "EMPLOYEE_ID", "pattern": r"EMP-\d{5}"}]}
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".yaml") as handle:
        yaml.dump(custom_yaml, handle)
        path = handle.name
    original = settings.CUSTOM_REGEX_PATH
    try:
        settings.CUSTOM_REGEX_PATH = path
        engine = PIIEngine(enable_tier2=False, enable_tier3=False)
        spans = engine.detect_spans("id" + BS + "nEMP-12345 and SSN:" + BS + "n123-45-6789", metered=False)
    finally:
        settings.CUSTOM_REGEX_PATH = original
        os.remove(path)

    assert sorted((span[2], span[3]) for span in spans) == [("EMPLOYEE_ID", "EMP-12345"), ("SSN", "123-45-6789")]


def test_the_escape_aware_forms_are_cached_once_per_built_in_pattern():
    size = len(pe._ESCAPE_AWARE_TWINS)
    for _round in range(3):
        for _name, pattern in pe.tier1_patterns():
            pe._escape_aware(pattern.regex if isinstance(pattern, pe._Gated) else pattern)
        pii_engine.detect_spans("id" + BS + "n123-45-6789", metered=False)

    assert len(pe._ESCAPE_AWARE_TWINS) == size
