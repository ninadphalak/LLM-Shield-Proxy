"""A value right after a JSON escape is found whole; a value after any other backslash too.

JSON text (tool-call `arguments`, the FAIL_OPEN pass over the serialized body, streamed tool
arguments) writes a newline as a backslash and "n". The left boundary of the Tier 1 patterns
took that "n" for a word character before the value: an SSN, IP address or AWS key right after
it was not found at all, and an email took the "n" into its span, which broke the escape.

Now a value that cannot start on the escape letter (a digit, an uppercase letter) is found
without the escape. A value that can start on it (an email, a Tier 2 token) is found from the
backslash: the same characters may be a path in decoded text ("C:\\temp\\nancy@example.com",
"CORP\\u1234@corp.example.com"), so the whole value is replaced with the escape before it. A
backslash that is not an escape (a Windows path, a UNC share, prose) costs the value nothing.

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

# (text the detector sees, the text that must be found exactly)
AFTER_AN_ESCAPE = {
    "newline-ssn": ("SSN:" + BS + "n123-45-6789", "123-45-6789"),
    "newline-phone": ("call" + BS + "n415-555-2671", "415-555-2671"),
    "newline-ip": ("host" + BS + "n10.0.0.5", "10.0.0.5"),
    "newline-aws-key": ("key" + BS + "nAKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    "newline-iban": ("iban" + BS + "nGB82WEST12345698765432", "GB82WEST12345698765432"),
    "u-escape-phone": ("Tel:" + BS + "u00a0415-555-2671", "415-555-2671"),
    "escaped-quote-email": ("say " + BS + '"john@example.com' + BS + '"', "john@example.com"),
    # A value that can start on the escape letter: found from the backslash.
    "newline-email": ("Hi," + BS + "njohn@example.com", BS + "njohn@example.com"),
    "tab-email": (BS + "tjohn@example.com", BS + "tjohn@example.com"),
    "crlf-email": (BS + "r" + BS + "njohn@example.com", BS + "njohn@example.com"),
    "u-escape-email": ("Caf" + BS + "u00e9john@example.com", BS + "u00e9john@example.com"),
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

# Decoded text that reads like an escape: no character of the value may be left out.
LOOKS_LIKE_AN_ESCAPE = {
    "path-n": ("C:" + BS + "temp" + BS + "nancy@example.com", BS + "nancy@example.com"),
    "path-t": (BS + BS + "fileserver" + BS + "finance" + BS + "tom@example.com", BS + "tom@example.com"),
    "domain-u-hex": ("login CORP" + BS + "u1234@corp.example.com", BS + "u1234@corp.example.com"),
    "path-u-hex-word": ("C:" + BS + "Users" + BS + "uface@example.com" + BS + "AppData", BS + "uface@example.com"),
    "path-u-hex-longer": ("H:" + BS + "u1234567@anu.edu.au" + BS + "notes.txt", BS + "u1234567@anu.edu.au"),
    "one-letter-local-part": ("path " + BS + "n@example.com", BS + "n@example.com"),
}

# The Tier 1 patterns that check the boundary after their first characters.
INLINE_BOUNDARY_AFTER_AN_ESCAPE = {
    "newline-spaced-ssn": ("SSN:" + BS + "n123 45 6789", ["123 45 6789"]),
    "newline-international-phone": ("tel" + BS + "n+44 20 7946 0958", ["+44 20 7946 0958"]),
}


def _found(text: str) -> list[str]:
    return [span[3] for span in pii_engine.detect_spans(text, metered=False)]


@pytest.mark.parametrize("text,value", list(AFTER_AN_ESCAPE.values()), ids=list(AFTER_AN_ESCAPE))
def test_a_value_after_an_escape_is_found_whole(text, value):
    assert _found(text) == [value]


@pytest.mark.parametrize("text,value", list(AFTER_A_PLAIN_BACKSLASH.values()), ids=list(AFTER_A_PLAIN_BACKSLASH))
def test_a_value_after_a_plain_backslash_keeps_its_first_character(text, value):
    assert _found(text) == [value]


@pytest.mark.parametrize("text,value", list(LOOKS_LIKE_AN_ESCAPE.values()), ids=list(LOOKS_LIKE_AN_ESCAPE))
def test_a_value_after_what_reads_like_an_escape_is_found_with_the_backslash(text, value):
    assert _found(text) == [value]


def test_a_word_character_before_a_value_still_blocks_it():
    # The boundary's old job: "xjohn" is not "john", "ab123-45-6789" holds no SSN.
    assert _found("xjohn@example.com") == ["xjohn@example.com"]
    assert _found("ab123-45-6789") == []
    # With a backslash in the text, which turns the escape-aware patterns on.
    assert _found("C:" + BS + "x ab123-45-6789") == []


def test_after_an_escaped_backslash_a_value_is_found_whatever_the_letter_is():
    """JSON text writes the "\\n" of source code with two backslashes, and a path too. The engine takes the
    letter with a value that can start on it; keep_escapes tells the two apart."""
    assert _found(BS + BS + "njohn@example.com") == ["njohn@example.com"]
    assert _found(BS + BS + "n123-45-6789") == ["123-45-6789"]
    assert _found(BS * 4 + "n415-555-2671") == ["415-555-2671"]
    assert _found(BS + BS + "u1234@example.com") == ["u1234@example.com"]


@pytest.mark.parametrize(
    "text,values", list(INLINE_BOUNDARY_AFTER_AN_ESCAPE.values()), ids=list(INLINE_BOUNDARY_AFTER_AN_ESCAPE)
)
def test_the_patterns_with_their_own_boundary_find_a_value_after_an_escape(text, values):
    assert _found(text) == values


def test_a_high_entropy_token_after_an_escape_is_covered_whole(monkeypatch):
    """Tier 2 is judged on the token as it was, and the span runs from the backslash."""
    token = "Zx8Qp2Lm9Vt4Rk7Wn3Yb6Hc1Jd5"
    engine = PIIEngine(enable_tier2=True, enable_tier3=False)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)

    spans = engine.detect_spans("token:" + BS + "n" + token, metered=False)

    assert [(span[2], span[3]) for span in spans] == [("SECRET_KEY", BS + "n" + token)]


def test_an_allowed_value_after_an_escape_is_still_allowed(monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "john@example.com")
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    assert engine.detect_spans("Hi," + BS + "njohn@example.com", metered=False) == []
    assert [span[3] for span in engine.detect_spans("Hi," + BS + "nmary@example.com", metered=False)] == [
        BS + "nmary@example.com"
    ]


def test_every_built_in_pattern_with_a_boundary_has_an_escape_aware_form():
    for name, pattern in pe.TIER1_PATTERNS + [("SECRET_KEY", pe.CANDIDATE_SECRET_PATTERN)]:
        regex = pattern.regex if isinstance(pattern, pe._Gated) else pattern
        twin = pe._escape_aware(regex)
        # A private key has no left boundary. A URL password, a value after a label and an email address
        # with letters outside ASCII are read in Python, which reads JSON escapes itself
        # (tests/test_passwords_in_urls.py, tests/test_labeled_secrets.py,
        # tests/test_an_email_with_other_letters_is_replaced_whole.py), and so is a European address
        # (tests/test_european_addresses.py).
        if name in ("SSH_PRIVATE_KEY", "PASSWORD") or isinstance(pattern, (pe._LabeledFinder, pe._EmailFinder, pe._EuropeanAddresses)):
            assert twin is regex
        else:
            assert twin is not regex, name


def test_text_without_a_backslash_is_scanned_with_the_patterns_as_they_were():
    usable = pe._patterns_that_can_match(pe.TIER1_PATTERNS, "SSN 123-45-6789 +44 20 7946 0958")
    plain = [pattern.regex if isinstance(pattern, pe._Gated) else pattern for _name, pattern in pe.TIER1_PATTERNS]
    assert all(pattern in plain for _name, pattern in usable)


def _engine_with_a_custom_pattern(text: str):
    custom_yaml = {"custom_patterns": [{"name": "EMPLOYEE_ID", "pattern": r"EMP-\d{5}"}]}
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".yaml") as handle:
        yaml.dump(custom_yaml, handle)
        path = handle.name
    original = settings.CUSTOM_REGEX_PATH
    try:
        settings.CUSTOM_REGEX_PATH = path
        engine = PIIEngine(enable_tier2=False, enable_tier3=False)
        return engine.detect_spans(text, metered=False)
    finally:
        settings.CUSTOM_REGEX_PATH = original
        os.remove(path)


def test_a_custom_re2_pattern_is_scanned_as_written_in_text_with_a_backslash():
    pytest.importorskip("re2")
    spans = _engine_with_a_custom_pattern("id" + BS + "nEMP-12345 and SSN:" + BS + "n123-45-6789")

    assert sorted((span[2], span[3]) for span in spans) == [("EMPLOYEE_ID", "EMP-12345"), ("SSN", "123-45-6789")]


def test_custom_re2_patterns_are_not_cached():
    """A reload compiles the custom patterns again; caching them would grow the cache each time."""
    pytest.importorskip("re2")
    sizes = (len(pe._ESCAPE_AWARE_TWINS), len(pe._ON_AN_ESCAPE_FORMS))
    for _round in range(3):
        _engine_with_a_custom_pattern("id" + BS + "nEMP-12345")

    assert (len(pe._ESCAPE_AWARE_TWINS), len(pe._ON_AN_ESCAPE_FORMS)) == sizes


def test_the_escape_aware_forms_are_cached_once_per_built_in_pattern():
    sizes = (len(pe._ESCAPE_AWARE_TWINS), len(pe._ON_AN_ESCAPE_FORMS))
    for _round in range(3):
        for _name, pattern in pe.tier1_patterns():
            regex = pattern.regex if isinstance(pattern, pe._Gated) else pattern
            pe._escape_aware(regex)
            pe._on_an_escape(regex)
        pii_engine.detect_spans("id" + BS + "n123-45-6789", metered=False)

    assert (len(pe._ESCAPE_AWARE_TWINS), len(pe._ON_AN_ESCAPE_FORMS)) == sizes


class _UnhashablePattern:
    """Stands in for a custom (RE2) pattern object: not hashable, its text holds the boundary."""

    __hash__ = None  # type: ignore[assignment]

    def __init__(self) -> None:
        self.pattern = pe._ASCII_LEFT_BOUNDARY + r"EMP-\d{5}"
        self.flags = 0

    def __eq__(self, other: object) -> bool:
        return self is other


def test_a_pattern_that_is_not_a_built_in_is_used_as_written_and_not_cached():
    custom = _UnhashablePattern()
    sizes = (len(pe._ESCAPE_AWARE_TWINS), len(pe._ON_AN_ESCAPE_FORMS))

    usable = pe._patterns_that_can_match([("EMPLOYEE_ID", custom)], "id" + BS + "nEMP-12345")

    assert usable == [("EMPLOYEE_ID", custom)]
    assert (len(pe._ESCAPE_AWARE_TWINS), len(pe._ON_AN_ESCAPE_FORMS)) == sizes
