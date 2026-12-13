"""Enterprise 3-Tier PII Detection & Redaction Engine.

Implements a high-throughput multi-tier detection cascade:
- Tier 1: Microsecond pre-compiled DFA regular expressions for structured secrets & numbers.
- Tier 2: Shannon Entropy filter (tau_H >= 4.5 bits/symbol) for unformatted raw cryptographic keys.
- Tier 3: Contextual Named Entity Recognition (NER) via a loaded ONNX model, or nothing at all.
"""

from __future__ import annotations

import base64
import bisect
import contextvars
import difflib
import html
import ipaddress
import logging
import math
import os
import re
import types
import typing
import unicodedata
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import accumulate
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import unquote

import yaml
from pydantic import BaseModel

from llm_shield_proxy.core.config import DEFAULT_PROTECTED_PAYLOAD_KEYS, request_policy_ctx, settings
from llm_shield_proxy.core.config_schema import CustomRegexConfig
from llm_shield_proxy.engines import redaction_choices, scan_cache, syntax_hashes
from llm_shield_proxy.engines.confusables import CONFUSABLE_TO_ASCII
from llm_shield_proxy.engines.redaction_choices import ENCODED_TYPES, NEVER_ALLOWED_TYPES
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.observability.tracing import tracer

try:
    import re2  # type: ignore
except ImportError:
    re2 = None

logger = logging.getLogger(__name__)


@dataclass
class CompiledProfile:
    name: str
    tier1_patterns: List[Tuple[str, Any]] = field(default_factory=list)
    tier3_ner_entities: Set[str] = field(default_factory=set)


# Characters that render as nothing and so hide a value from every pattern while the
# client still displays the real thing.
INVISIBLE_CHARS_PATTERN: re.Pattern[str] = re.compile(
    "["
    "\u00AD"  # soft hyphen
    "\u034F"  # combining grapheme joiner
    "\u061C"  # Arabic letter mark
    "\u115F\u1160"  # Hangul choseong/jungseong fillers
    "\u17B4\u17B5"  # Khmer inherent vowels, invisible
    "\u180E"  # Mongolian vowel separator, a format character with no glyph
    # NOT U+180B-U+180D. Those are Mongolian Free Variation Selectors and they SELECT
    # GLYPH VARIANTS in ordinary Mongolian text. This class is deleted from what gets
    # FORWARDED, so including them silently rewrote real Mongolian input before it
    # reached the provider. Same rule that keeps U+FE0F and U+2800 out: invisible is
    # not sufficient, the character must also have no role in ordinary prose.
    "\u200B-\u200F"  # zero-width space through RTL mark
    "\u202A-\u202E"  # bidi embedding and override
    "\u2060-\u206F"  # word joiner, invisible operators, deprecated format chars
    "\u3164"  # Hangul filler
    "\uFEFF"  # zero-width no-break space
    "\uFFA0"  # halfwidth Hangul filler
    "\U000e0000-\U000e007f"  # tag block, the classic ASCII smuggler
    "]"
)

# Candidate base64 patterns for obfuscated PII smuggling.
BASE64_CANDIDATE_PATTERN: re.Pattern[str] = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{8,}={0,2}(?![A-Za-z0-9+/=_-])")
MAX_BASE64_INSPECTION_CHARS = 8_192
BASE64_BOUNDARY_SCAN_CHARS = 256
# How many times a candidate is decoded before giving up.
MAX_BASE64_DECODE_DEPTH = 3

# Percent-encoding hides PII from every Tier 1 pattern.
PERCENT_ESCAPE_PATTERN: re.Pattern[str] = re.compile(r"%[0-9A-Fa-f]{2}")
MAX_PERCENT_INSPECTION_CHARS = 8_192
# A run longer than the limit is not skipped. Its edges are still decoded.
PERCENT_BOUNDARY_SCAN_CHARS = 256
# Finds runs of non-delimiter characters in one C-level pass.
PERCENT_RUN_PATTERN: re.Pattern[str] = re.compile(r"[^\s\"'<>{}\[\],;()]+")

# Cross-script look-alikes, from the UTS #39 confusables table.
_CONFUSABLE_TRANSLATION = str.maketrans(CONFUSABLE_TO_ASCII)

# HTML entities hide structured PII.
HTML_ENTITY_PATTERN: re.Pattern[str] = re.compile(
    r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
)
MAX_ENTITY_INSPECTION_CHARS = 8_192
# A run longer than the limit is not skipped. Its edges are still decoded.
ENTITY_BOUNDARY_SCAN_CHARS = 256
# The same 256-char edge probe, for a blob in a field no policy claims.
BLOB_BOUNDARY_SCAN_CHARS = 256
# Deliberately NOT `_PERCENT_RUN_DELIMITERS`.
_ENTITY_RUN_DELIMITERS = frozenset(" \t\r\n\f\v\"'<>{}[](),")

# Indirect prompt injection override patterns in tool / retrieval contexts
INDIRECT_PROMPT_INJECTION_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)\b(?:system\s+override|ignore\s+all\s+previous\s+instructions|<\|im_start\|>system|<\|im_end\|>)\b"
)

# Characters written as the dash in a number: hyphen-minus, the Unicode hyphens and dashes
# U+2010 to U+2015, modifier-letter minus, hyphen bullet, minus sign, and the katakana
# prolonged sound mark that Japanese input methods often produce for a dash. NFKC has
# already folded the small and full-width hyphen forms to "-". The 1.8.0 patterns keep the
# 1.8.0 set (_DASH_1_8); the four characters added since are read by forms of their own
# (_wide_dash_forms).
_DASH_1_8 = r"[-\u2010-\u2014\u2212]"
_DASH = r"[-\u02d7\u2010-\u2015\u2043\u2212\u30fc]"
_DASHES_ADDED = ("\u02d7", "\u2015", "\u2043", "\u30fc")

# ASCII-only boundary assertions.

_ASCII_LEFT_BOUNDARY = r"(?<![A-Za-z0-9_])"
_ASCII_RIGHT_BOUNDARY = r"(?![A-Za-z0-9_])"
# The two Tier 1 patterns that check the left boundary after their first characters, and the
# Tier 2 candidate, whose token also holds "-", "+" and "=".
_SPACED_SSN_LEFT_BOUNDARY = r"(?<![A-Za-z0-9_][0-8]\d{2})"
_INTL_PHONE_LEFT_BOUNDARY = r"(?<![A-Za-z0-9_]\+)"
_ENTROPY_CANDIDATE_LEFT_BOUNDARY = r"(?<![A-Za-z0-9_\-+=])"

# JSON text writes a newline as a backslash and "n". Tool-call arguments, the FAIL_OPEN pass
# over the serialized body and streamed tool arguments are such text. There, the letter of an
# escape (backslash + b, f, n, r or t, or backslash + u and four hex digits, the backslash not
# itself escaped) is not a word character before a value, and a value does not start on it.
# Any other backslash is a boundary, as above: "C:\export\123-45-6789.pdf" still holds an SSN.
# These forms cost more per character, so they are used only on text that holds a backslash
# (_escape_aware).
#
# Decoded text can hold the same characters without being JSON: "C:\temp\nancy@example.com",
# "CORP\u1234@corp.example.com". So each pattern is also scanned in a form that matches only
# where the pattern as it was would start on such an escape letter, and the match includes the
# backslash (_on_an_escape). The value is then replaced whole, with the escape before it; in
# JSON text the escape goes into the placeholder, which holds no backslash, so the JSON stays
# valid and restoring the value puts the escape back.
# What follows the backslash of an escape. _WORD_CHAR_NOT_ENDING_AN_ESCAPE spells it out again,
# one lookbehind per width (a lookbehind has a fixed width): change the two together.
_ESCAPE_BODY = r"(?:[bfnrt]|u[0-9A-Fa-f]{4})"
_WORD_CHAR_NOT_ENDING_AN_ESCAPE = r"(?<!(?<!\\)\\[bfnrt])(?<!(?<!\\)\\u[0-9A-Fa-f]{4})"
_NOT_ON_AN_ESCAPE_LETTER = r"(?<!(?<!\\)\\(?=" + _ESCAPE_BODY + "))"
# A single backslash (the character before it is not a backslash), then an escape letter.
# Written with the backslash first, so a scan skips ahead from one backslash to the next.
_AT_AN_ESCAPE = r"\\(?<!\\\\)(?=" + _ESCAPE_BODY + ")"
_ESCAPE_AWARE_REWRITES: Tuple[Tuple[str, str], ...] = (
    (
        _ASCII_LEFT_BOUNDARY,
        r"(?<![A-Za-z0-9_]" + _WORD_CHAR_NOT_ENDING_AN_ESCAPE + ")" + _NOT_ON_AN_ESCAPE_LETTER,
    ),
    (_SPACED_SSN_LEFT_BOUNDARY, r"(?<![A-Za-z0-9_]" + _WORD_CHAR_NOT_ENDING_AN_ESCAPE + r"[0-8]\d{2})"),
    (_INTL_PHONE_LEFT_BOUNDARY, r"(?<![A-Za-z0-9_]" + _WORD_CHAR_NOT_ENDING_AN_ESCAPE + r"\+)"),
    (
        _ENTROPY_CANDIDATE_LEFT_BOUNDARY,
        r"(?<![A-Za-z0-9_\-+=]" + _WORD_CHAR_NOT_ENDING_AN_ESCAPE + ")" + _NOT_ON_AN_ESCAPE_LETTER,
    ),
)

# ---------------------------------------------------------------------------
# Structural validation of Tier 1 matches.
# ---------------------------------------------------------------------------

# Selected public payment-network identifiers.
_CARD_IIN_PREFIXES = (
    "4",                                     # Visa
    "34", "37",                              # American Express
    "30", "36", "38", "39",                  # Diners Club
    "35",                                    # JCB
    "51", "52", "53", "54", "55",            # Mastercard
    "6011", "62", "64", "65",                # Discover / UnionPay / Maestro
)
_CARD_MASTERCARD_2_SERIES = (222100, 272099)
# ISO/IEC 7812-1 permits a PAN of up to 19 digits.
_CARD_MIN_DIGITS = 13
_CARD_MAX_DIGITS = 19


def _luhn_ok(digits: str) -> bool:
    total = 0
    for index, character in enumerate(reversed(digits)):
        value = ord(character) - 48
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _is_payment_iin(digits: str) -> bool:
    if digits.startswith(_CARD_IIN_PREFIXES):
        return True
    if len(digits) >= 6:
        head = int(digits[:6])
        if _CARD_MASTERCARD_2_SERIES[0] <= head <= _CARD_MASTERCARD_2_SERIES[1]:
            return True
    return False


# IBAN length per country code (ISO 13616, SWIFT IBAN registry, including the territories
# that use their parent's format), and whether the national part may contain letters.
_IBAN_FORMATS: Dict[str, Tuple[int, bool]] = {
    "AD": (24, True), "AE": (23, False), "AL": (28, True), "AT": (20, False), "AX": (18, False),
    "AZ": (28, True), "BA": (20, False), "BE": (16, False), "BG": (22, True), "BH": (22, True),
    "BI": (27, False), "BL": (27, True), "BR": (29, True), "BY": (28, True), "CH": (21, True),
    "CR": (22, False), "CY": (28, True), "CZ": (24, False), "DE": (22, False), "DJ": (27, False),
    "DK": (18, False), "DO": (28, True), "EE": (20, False), "EG": (29, False), "ES": (24, False),
    "FI": (18, False), "FK": (18, True), "FO": (18, False), "FR": (27, True), "GB": (22, True),
    "GE": (22, True), "GF": (27, True), "GG": (22, True), "GI": (23, True), "GL": (18, False),
    "GP": (27, True), "GR": (27, True), "GT": (28, True), "HN": (28, True), "HR": (21, False),
    "HU": (28, False), "IE": (22, True), "IL": (23, False), "IM": (22, True), "IQ": (23, True),
    "IS": (26, False), "IT": (27, True), "JE": (22, True), "JO": (30, True), "KW": (30, True),
    "KZ": (20, True), "LB": (28, True), "LC": (32, True), "LI": (21, True), "LT": (20, False),
    "LU": (20, True), "LV": (21, True), "LY": (25, False), "MC": (27, True), "MD": (24, True),
    "ME": (22, False), "MF": (27, True), "MK": (19, True), "MN": (20, False), "MQ": (27, True),
    "MR": (27, False), "MT": (31, True), "MU": (30, True), "NC": (27, True), "NI": (28, True),
    "NL": (18, True), "NO": (15, False), "OM": (23, True), "PF": (27, True), "PK": (24, True),
    "PL": (28, False), "PM": (27, True), "PS": (29, True), "PT": (25, False), "QA": (29, True),
    "RE": (27, True), "RO": (24, True), "RS": (22, False), "RU": (33, True), "SA": (24, True),
    "SC": (31, True), "SD": (18, False), "SE": (24, False), "SI": (19, False), "SK": (24, False),
    "SM": (27, True), "SO": (23, False), "ST": (25, False), "SV": (28, True), "TF": (27, True),
    "TL": (23, False), "TN": (24, False), "TR": (26, True), "UA": (29, True), "VA": (22, False),
    "VG": (24, True), "WF": (27, True), "XK": (20, False), "YE": (30, True), "YT": (27, True),
}


def _iban_pattern() -> str:
    """Every registered IBAN at its country's exact length, uppercase, written either
    without spaces or in the printed form (groups of four, one space between groups)."""
    groups: Dict[Tuple[int, bool], List[str]] = {}
    for country, shape in _IBAN_FORMATS.items():
        groups.setdefault(shape, []).append(country)
    alternatives = []
    for (length, alphanumeric), countries in sorted(groups.items()):
        char = "[0-9A-Z]" if alphanumeric else r"\d"
        whole_groups, remainder = divmod(length - 4, 4)
        body = f"(?: ?{char}{{4}}){{{whole_groups}}}"
        if remainder:
            body += f" ?{char}{{{remainder}}}"
        alternatives.append(f"(?:{'|'.join(sorted(countries))})\\d{{2}}{body}")
    return "(?:" + "|".join(alternatives) + ")"


def _iban_mod97_ok(value: str) -> bool:
    compact = value.replace(" ", "")
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(character, 36)) for character in rearranged)) % 97 == 1


def classify_tier1_match(entity_type: str, matched: str) -> Tuple[bool, str]:
    """Return (keep_the_span, confidence)."""
    if entity_type == "IBAN":
        # MOD-97 raises confidence only: a real IBAN with one mistyped character fails the
        # check and must still be redacted.
        return True, "high" if _iban_mod97_ok(matched) else "medium"

    if entity_type == "CREDIT_CARD":
        digits = "".join(character for character in matched if character.isdigit())
        if not _CARD_MIN_DIGITS <= len(digits) <= _CARD_MAX_DIGITS:
            return True, "medium"
        issuer = _is_payment_iin(digits)
        checksum = _luhn_ok(digits)
        if issuer and checksum:
            return True, "high"
        # Every regex-shaped card is redacted.
        return True, "medium"

    return True, "medium"


_PHONE_1_8 = r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[.\s]?" + _DASH_1_8 + r"?(?:\d{3}[.\s]?" + _DASH_1_8 + r"?)?\d{4}"
# An extension is part of the number: "x204", "ext. 204", "extension 204".
_PHONE_EXTENSION = r" ?(?:[xX]|[eE][xX][tT]\.?|[eE]xtension) ?\d{1,6}"

# Tier 1 Pre-Compiled Regex Patterns, as in 1.8.0. A format added since is a pattern of its
# own in _TIER1_ADDED_FORMATS below, next to these rather than a new branch inside one of
# them (see TIER1_PATTERNS).
_TIER1_BASE_PATTERNS: List[Tuple[str, Any]] = [
    (
        # The repetition limits stop a denial of service.
        "EMAIL",
        re.compile(
            _ASCII_LEFT_BOUNDARY
            + r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}"
            + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    ("SSN", re.compile(
        _ASCII_LEFT_BOUNDARY + r"\d{3}" + _DASH_1_8 + r"\d{2}" + _DASH_1_8 + r"\d{4}" + _ASCII_RIGHT_BOUNDARY
    )),
    (
        "PHONE",
        re.compile(_ASCII_LEFT_BOUNDARY + _PHONE_1_8 + _ASCII_RIGHT_BOUNDARY),
    ),
    ("CREDIT_CARD", re.compile(
        _ASCII_LEFT_BOUNDARY + r"(?:\d[ ]?" + _DASH_1_8 + r"?){13,19}" + _ASCII_RIGHT_BOUNDARY
    )),
    (
        # A digit run longer than any card.
        "LONG_DIGIT_RUN",
        re.compile(_ASCII_LEFT_BOUNDARY + r"\d{20,}" + _ASCII_RIGHT_BOUNDARY),
    ),
    (
        "IP_ADDRESS",
        re.compile(
            _ASCII_LEFT_BOUNDARY
            + r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
            + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    (
        "AWS_API_KEY",
        re.compile(
            _ASCII_LEFT_BOUNDARY
            + r"(?:sk-[a-zA-Z0-9]{32,48}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})"
            + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    (
        "GITHUB_PAT",
        re.compile(
            _ASCII_LEFT_BOUNDARY + r"(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]+)" + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    (
        "SLACK_TOKEN",
        re.compile(
            _ASCII_LEFT_BOUNDARY
            + r"x(?:ox[baprse]|app)-(?:[0-9a-zA-Z]+-)+[0-9a-zA-Z]+"
            + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    (
        "SSH_PRIVATE_KEY",
        re.compile(r"-----BEGIN.*?PRIVATE KEY-----", re.DOTALL),
    ),
    (
        "JWT_TOKEN",
        re.compile(
            _ASCII_LEFT_BOUNDARY
            + r"ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*"
            + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    ("MRN", re.compile(_ASCII_LEFT_BOUNDARY + r"\d{3}-\d{2}-\d{2}[A-Za-z0-9]" + _ASCII_RIGHT_BOUNDARY)),
    # HMRC National Insurance number. The prefix excludes D, F, I, Q, U and V in both
    # positions and O in the second, then rejects the seven reserved pairs. Uppercase is
    # required and the separator is captured once and backreferenced: a case-insensitive
    # pattern with independently optional separators matches ordinary English prose,
    # because 12 of the 23 most common two-letter words are valid prefixes, so
    # "the meeting is on 10 29 38 c" would be rewritten mid-conversation.
    (
        "UK_NINO",
        re.compile(
            _ASCII_LEFT_BOUNDARY
            + r"(?!(?:GB|BG|NK|KN|TN|NT|ZZ))[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]([ -]?)\d{2}\1\d{2}\1\d{2}\1[A-D]"
            + _ASCII_RIGHT_BOUNDARY
        ),
    ),
    # International bank account number. The shape is the precision control: a registered
    # country code, two check digits and that country's exact length, digits only where
    # the country allows no letters. Uppercase only, as with UK_NINO, so prose such as
    # "be12 the best teams" is never rewritten. It starts before any card-shaped digit run
    # inside it, so the earliest-start rule gives the whole value to this span.
    ("IBAN", re.compile(_ASCII_LEFT_BOUNDARY + _iban_pattern() + _ASCII_RIGHT_BOUNDARY)),
]


class _Gated:
    """A Tier 1 pattern that is scanned only in text holding one of `needs`.

    Each format added since 1.8.0 can match only where a certain character or prefix
    occurs: "+" for an international phone number, "sk-" for the newer provider keys. A substring test, done in C, skips the scan of text
    without one, so such text costs what it cost on 1.8.0. Acts as the compiled pattern
    for the calls the engine makes.
    """

    __slots__ = ("regex", "needs", "pattern", "flags")

    def __init__(self, regex: re.Pattern[str], needs: Tuple[str, ...], source: Optional[str] = None) -> None:
        self.regex = regex
        self.needs = needs
        # `source` is the pattern written with the usual boundaries, when `regex` is the
        # same pattern rewritten to start with a character or a character class, which a scan
        # skips ahead to.
        self.pattern = source or regex.pattern
        self.flags = regex.flags

    def _possible(self, text: str) -> bool:
        for need in self.needs:
            if need in text:
                return True
        return False

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        return self.regex.finditer(text) if self._possible(text) else iter(())

    def search(self, text: str) -> Optional[re.Match[str]]:
        return self.regex.search(text) if self._possible(text) else None

    def fullmatch(self, text: str) -> Optional[re.Match[str]]:
        return self.regex.fullmatch(text) if self._possible(text) else None


class _Anchored(_Gated):
    """A pattern looked for only next to `anchor`, the cheap shape every match ends with.

    For each anchor match, `regex` is run over the `back` characters before it, and a match
    that ends where the anchor ends is kept. Text with no anchor costs one scan for it.
    """

    __slots__ = ("full", "anchor", "back")

    def __init__(self, regex: re.Pattern[str], needs: Tuple[str, ...], anchor: re.Pattern[str], back: int) -> None:
        super().__init__(regex, needs)
        self.full, self.anchor, self.back = regex, anchor, back
        self.regex = self  # type: ignore[assignment]  # scanned through finditer below

    def _matches(self, text: str) -> List[re.Match[str]]:
        found: List[re.Match[str]] = []
        for anchor in self.anchor.finditer(text):
            end = anchor.end()
            for match in self.full.finditer(text, max(0, anchor.start() - self.back), end + 1):
                if match.end() == end:
                    found.append(match)
        return found

    def finditer(self, text: str) -> Iterator[re.Match[str]]:  # type: ignore[override]
        return iter(self._matches(text)) if self._possible(text) else iter(())

    def search(self, text: str) -> Optional[re.Match[str]]:  # type: ignore[override]
        return next(self.finditer(text), None)

    def fullmatch(self, text: str) -> Optional[re.Match[str]]:
        return self.full.fullmatch(text)


class _Found:
    """The part of a match that a _Checked pattern keeps, read as a match is read."""

    __slots__ = ("_text", "_start", "_end")

    def __init__(self, text: str, start: int, end: int) -> None:
        self._text, self._start, self._end = text, start, end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def span(self) -> Tuple[int, int]:
        return self._start, self._end

    def group(self, _index: int = 0) -> str:
        return self._text[self._start : self._end]


class _Checked(_Gated):
    """A pattern whose matches must also pass `check`, a test a regex cannot make.

    `check` gets the matched text and returns the part to keep, as (start, end) within it,
    or None to drop the match. `gate` is a pattern every kept match contains, which a scan
    finds quickly (it starts with a literal character): text without it is not scanned. The
    gate is checked once per text, by _patterns_that_can_match; finditer scans as asked.
    """

    __slots__ = ("full", "check", "gate")

    def __init__(
        self,
        regex: re.Pattern[str],
        needs: Tuple[str, ...],
        check: Callable[[str], Optional[Tuple[int, int]]],
        gate: re.Pattern[str],
    ) -> None:
        super().__init__(regex, needs)
        self.full, self.check, self.gate = regex, check, gate
        self.regex = self  # type: ignore[assignment]  # scanned through finditer below

    def _possible(self, text: str) -> bool:
        return super()._possible(text) and self.gate.search(text) is not None

    def finditer(self, text: str) -> Iterator[_Found]:  # type: ignore[override]
        for match in self.full.finditer(text):
            kept = self.check(match.group(0))
            if kept is not None:
                yield _Found(text, match.start() + kept[0], match.start() + kept[1])

    def search(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        return next(self.finditer(text), None)

    def fullmatch(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        found = self.search(text)
        return found if found is not None and found.span() == (0, len(text)) else None


def _patterns_that_can_match(patterns: List[Tuple[str, Any]], text: str) -> List[Tuple[str, Any]]:
    """`patterns`, without the _Gated ones that cannot match anywhere in `text`.

    The gate is checked once for the whole text rather than once per scanned segment, and a
    pattern that passes is scanned as the compiled pattern itself.
    """
    usable: List[Tuple[str, Any]] = []
    escaped = "\\" in text
    for entity_type, pattern in patterns:
        if isinstance(pattern, _Gated):
            if not pattern._possible(text):
                continue
            pattern = pattern.regex
        if escaped:
            on_an_escape = _on_an_escape(pattern)
            if on_an_escape is not None:
                usable.append((entity_type, on_an_escape))
            pattern = _escape_aware(pattern)
        usable.append((entity_type, pattern))
    return usable


# Built-in pattern -> the same pattern with the boundaries of _ESCAPE_AWARE_REWRITES.
_ESCAPE_AWARE_TWINS: Dict[Any, Any] = {}


def _escape_aware(pattern: Any) -> Any:
    """`pattern` with the escape-aware left boundary, for text that holds a backslash.

    Compiled once per pattern. A pattern without one of the rewritten boundaries is returned
    as it is. So is a custom (RE2) pattern: it has boundaries of its own, and it is not looked
    up in the cache, which would need it to be hashable. The cache so holds one entry per
    built-in pattern: a compiled pattern compares equal to one compiled from the same text, so
    the copies a reload of the custom patterns makes (tier1_patterns) add none.
    """
    if not isinstance(pattern, (re.Pattern, _Anchored, _Checked)):
        return pattern
    twin = _ESCAPE_AWARE_TWINS.get(pattern)
    if twin is None:
        if isinstance(pattern, _Checked):
            full = _escape_aware(pattern.full)
            twin = pattern if full is pattern.full else _Checked(full, pattern.needs, pattern.check, pattern.gate)
        elif isinstance(pattern, _Anchored):
            full = _escape_aware(pattern.full)
            twin = pattern if full is pattern.full else _Anchored(full, pattern.needs, pattern.anchor, pattern.back)
        else:
            source = pattern.pattern
            for old, new in _ESCAPE_AWARE_REWRITES:
                source = source.replace(old, new)
            twin = pattern if source == pattern.pattern else re.compile(source, pattern.flags)
        _ESCAPE_AWARE_TWINS[pattern] = twin
    return twin


# Built-in pattern -> its form that matches only from a backslash before an escape letter, or None.
_ON_AN_ESCAPE_FORMS: Dict[Any, Any] = {}


def _on_an_escape(pattern: Any) -> Any:
    """The match `pattern` as it was makes when it starts on an escape letter, from the backslash.

    None for a pattern that does not start with the usual left boundary (the patterns that
    check it after a digit or "+" cannot start on a letter) and for a custom (RE2) pattern,
    which _escape_aware leaves as written. Cached as _escape_aware is.
    """
    if isinstance(pattern, _Checked):
        if pattern not in _ON_AN_ESCAPE_FORMS:
            form = _on_an_escape(pattern.full)
            _ON_AN_ESCAPE_FORMS[pattern] = None if form is None else _Checked(
                form, pattern.needs, _checked_past_the_escape(pattern.check), pattern.gate
            )
        return _ON_AN_ESCAPE_FORMS[pattern]
    if not isinstance(pattern, re.Pattern):
        return None
    if pattern not in _ON_AN_ESCAPE_FORMS:
        source = pattern.pattern
        form = None
        for boundary in (_ASCII_LEFT_BOUNDARY, _ENTROPY_CANDIDATE_LEFT_BOUNDARY):
            if source.startswith(boundary):
                form = re.compile(_AT_AN_ESCAPE + source[len(boundary):], pattern.flags)
                break
        _ON_AN_ESCAPE_FORMS[pattern] = form
    return _ON_AN_ESCAPE_FORMS[pattern]


def _without_the_escape(value: str) -> str:
    """`value` without the escape that a match of an _on_an_escape form starts with."""
    if value.startswith("\\u") and len(value) > 6:
        return value[6:]
    return value[2:] if value.startswith("\\") else value


def _checked_past_the_escape(
    check: Callable[[str], Optional[Tuple[int, int]]],
) -> Callable[[str], Optional[Tuple[int, int]]]:
    """`check` for a match that starts with an escape (_on_an_escape): the value after the
    escape is checked, and a value kept from its first character keeps the escape too."""

    def checked(value: str) -> Optional[Tuple[int, int]]:
        rest = _without_the_escape(value)
        kept = check(rest)
        if kept is None:
            return None
        skipped = len(value) - len(rest)
        return (0 if kept[0] == 0 else kept[0] + skipped), kept[1] + skipped

    return checked


# A whole escape: a single backslash, then b, f, n, r or t, or u and four hex digits.
_AN_ESCAPE = re.compile(_AT_AN_ESCAPE + _ESCAPE_BODY)

# Built-in pattern -> its escape-aware form with a whole escape written in front, or None.
_AFTER_AN_ESCAPE_FORMS: Dict[Any, Any] = {}


def _after_an_escape(pattern: Any) -> Any:
    """The escape-aware form of `pattern` (_escape_aware) right after a whole escape (_AN_ESCAPE).

    One search of it finds what the escape-aware form matches right after any escape. None for a
    pattern that _escape_aware leaves as it is, a custom (RE2) pattern included. Cached as
    _escape_aware is.
    """
    if not isinstance(pattern, re.Pattern):
        return None
    if pattern not in _AFTER_AN_ESCAPE_FORMS:
        twin = _escape_aware(pattern)
        _AFTER_AN_ESCAPE_FORMS[pattern] = (
            None if twin is pattern else re.compile(_AN_ESCAPE.pattern + "(?:" + twin.pattern + ")", twin.flags)
        )
    return _AFTER_AN_ESCAPE_FORMS[pattern]


def _found_in_decoded(decoded_text: str, patterns: List[Tuple[str, Any]]) -> bool:
    """Whether one of `patterns` matches the text a decoder produced (base64, percent, HTML entity).

    The patterns as written are searched first, as they always were, so nothing they find is
    lost. Text without a backslash stops there. In text with one, a value right after a JSON
    escape ("\\n123-45-6789") is then looked for with the escape-aware form that detect_spans
    uses on such text (_escape_aware). That form differs only in its left boundary, at the
    start of the pattern: where the patterns as written found nothing, it can match only
    right after an escape, so it is tried there alone (_after_an_escape) rather than over the
    whole text. The forms that match from the backslash (_on_an_escape) are not needed: they
    match only where a pattern as written does.
    """
    if any(pattern.search(decoded_text) for _entity_type, pattern in patterns):
        return True
    if "\\" not in decoded_text:
        return False
    forms = [form for _entity_type, pattern in patterns if (form := _after_an_escape(pattern)) is not None]
    return any(form.search(decoded_text) for form in forms)


# IPv6 addresses (RFC 4291 text forms: eight groups, "::" compression, an IPv4 tail such as
# "::ffff:192.0.2.1"). The pattern takes a whole run of hex digits, colons and dots that holds
# two colons near its start, and _ipv6_address decides. The run may not start next to a word
# character, nor right after "x." where x is a hex digit, a colon or a dot, nor after "::",
# ".:" or a hex group of one to four digits and ":", so a part of a longer colon run (a
# fingerprint, a hex dump) or of a dotted number is not read as an address on its own. After a
# group of five or more hex digits it can be: "deadbeef1:cafe::1" gives "cafe::1".
# What is replaced is the address itself: brackets, a port, a zone id ("%eth0") and a
# prefix length ("/64") stay as written. The run is bounded, so a scan is linear.
_IPV6_MAX_CHARS = 45  # "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
_IPV6_CANDIDATE = re.compile(
    _ASCII_LEFT_BOUNDARY
    + r"(?=[0-9A-Fa-f]{0,4}:[0-9A-Fa-f]{0,4}:)(?<![0-9A-Fa-f:.]\.)(?<![:.]:)"
    # Not after a group of one to four hex digits that stands alone ("aa:" in "aa:bb:cc"); a
    # word that ends in one is a label ("src:", "code:").
    + "".join(rf"(?<!(?<![0-9A-Za-z_])[0-9A-Fa-f]{{{k}}}:)" for k in range(1, 5))
    + r"[0-9A-Fa-f:.]{2,46}+(?![0-9A-Za-z_:.])"
)
# What every address _ipv6_address keeps holds: "::" next to a hex digit, seven colons with a
# group between each two, or six and an IPv4 tail. Text without it (prose, most code, logs of
# times and MAC addresses) is not scanned.
_IPV6_GATE = re.compile(
    r":(?::[0-9A-Fa-f]|(?<=[0-9A-Fa-f]::)"
    r"|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){4}:(?:[0-9A-Fa-f]{1,4}:|[0-9]{1,3}\.))"
)
_IPV6_LONG_GROUP = re.compile(r"[0-9A-Fa-f]{3}")
_IPV6_DIGIT = re.compile(r"[0-9]")


def _ipv6_address(run: str) -> Optional[Tuple[int, int]]:
    """The IPv6 address `run` holds, as (0, end), or None.

    One dot or a single colon at the end is punctuation after the address and is left out, and
    so is a port after an IPv4 tail ("::ffff:192.0.2.1:8080", as Node.js logs a client) or
    after a dot ("2001:db8::1.443", see below). Two addresses joined by one colon or dot
    are kept together.
    What remains must parse as an IPv6 address, hold a decimal digit and hold a group of three
    or four hex digits ("fe80::1", "2001:db8::", "::ffff:192.0.2.1"). So "::" and "::1" (no host),
    "1::2", "a::b" and "dead::beef" (scope operators, slices, ratios), groups of two hex
    digits only ("02:1a:2b:ff:fe:3c:4d:5e", an EUI-64 or a run of bytes) and "::" with at
    most two groups of decimal digits ("::100", "1000::", "100::2") are left alone.
    """
    end = len(run)
    if run.endswith("."):
        end -= 1
    if run.endswith(":", 0, end) and not run.endswith("::", 0, end):
        end -= 1
    whole = value = run[:end]
    if "." in value:
        head, _colon, port = value.rpartition(":")
        if "." in head and port.isdigit() and len(port) <= 5:
            value, end = head, len(head)
    if _is_ipv6_address(value):
        return 0, end
    # tcpdump and BSD netstat write the port after a dot: "2001:db8::1.443". The dot and the
    # port stay as written. An address with an IPv4 tail ("::ffff:192.0.2.1.443") is kept
    # whole, port included: the IPv4 rule reads "192.0.2.1.443" as one value, as in 1.9.
    # Decimal digits and a dot after "ffff:" start an IPv4 tail ("::ffff:1.2"), not a port.
    head, _dot, port = value.rpartition(".")
    if port.isdigit() and len(port) <= 5 and int(port) <= 65535 and _is_ipv6_address(head):
        if "." in head:
            return 0, end
        before, _colon, last = head.rpartition(":")
        if not (last.isdigit() and before[-4:].lower() == "ffff"):
            return 0, len(head)
    # Two addresses joined by one colon or dot ("2001:db8::a:2001:db8::b"): a run with two "::"
    # or more than eight groups that splits into two addresses is replaced whole, as one value.
    if whole.count("::") > 1 or whole.count(":") > 7:
        for index, character in enumerate(whole):
            if character in ":." and ":" not in (whole[index - 1 : index], whole[index + 1 : index + 2]):
                left, right = whole[:index], whole[index + 1 :]
                # Cheap test first: an address holds at most one "::", eight colons
                # ("1:2:3:4:5:6:7::") and no dot or the three of an IPv4 tail.
                if any(h.count("::") > 1 or h.count(":") > 8 or h.count(".") not in (0, 3) for h in (left, right)):
                    continue
                if _is_ipv6_address(left) and _is_ipv6_address(right):
                    return 0, len(whole)
    return None


def _is_ipv6_address(value: str) -> bool:
    """Whether `value` is an IPv6 address that _ipv6_address keeps (see there)."""
    # Cheap tests first: most runs are times, MAC addresses, slices and ratios.
    if "::" not in value and value.count(":") != (6 if "." in value else 7):
        return False
    if len(value) > _IPV6_MAX_CHARS or not _IPV6_LONG_GROUP.search(value) or not _IPV6_DIGIT.search(value):
        return False
    # "::" with one or two groups of decimal digits only is a slice ("[::100]", "[1000::]") or
    # the empty field of a passwd record ("103:104::"), not an address.
    groups = [group for group in value.split(":") if group]
    if "::" in value and len(groups) <= 2 and all(group.isdigit() for group in groups):
        return False
    if not settings.DETECT_IPV6_ADDRESSES:
        return False
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


# A password a person chose is short and low in entropy, so the entropy check never finds it.
# The password of a URL ("scheme://user:PASSWORD@host") is found by its place alone. A value
# in that place that is no literal (a variable, a template, a masked value) is left alone.
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "pass", "passphrase"})
_PASSWORD_MAX_CHARS = 256
# "://" (or ":\/\/", as some JSON writers escape it) with an "@" before the authority ends:
# only these are read in Python.
_URL_WITH_USER = re.compile(r":(?:\\?/){2}(?=[^\s/?#\"'<>`\\@]{0,512}@)")
_URL_AUTHORITY = re.compile(r"[^\s/?#\"'<>`\\]{1,513}")
_DIGEST_HOST = re.compile(r"(?:sha\d+|md5):")
_TEMPLATE = re.compile(r"\$\{|\{\{|\}\}|%(?![0-9A-Fa-f]{2})")
_MASKED = re.compile(r"[*xX\u2022#._-]+")
_PASSWORD_STAND_IN = re.compile(r"ref_[a-z2-9]{12}")  # the synthetic stand-in of this type
_PORT_THEN_LIST = re.compile(r"\d{1,5}[,;]")  # "host:443,ops@example.com": a port, not a password


def _url_password_value(value: str) -> bool:
    """Whether `value`, the password part of a URL, is a literal password."""
    if not 1 <= len(value) <= _PASSWORD_MAX_CHARS or value.lower() in _PASSWORD_WORDS:
        return False
    if value[0] in "$[" or "]" in value or "{" in value or _TEMPLATE.search(value):
        return False  # "${DB_PASS}", "$PW", "%s", "{password}", a stand-in in tags or crypto mode
    if _PORT_THEN_LIST.match(value):
        return False
    return not (_MASKED.fullmatch(value) or _PASSWORD_STAND_IN.fullmatch(value))


def _url_passwords(text: str) -> Iterator[Tuple[int, int]]:
    """The password of each "scheme://user:password@host" (the user may be empty)."""
    for anchor in _URL_WITH_USER.finditer(text):
        if not anchor.start() or not text[anchor.start() - 1].isalnum():
            continue
        authority = _URL_AUTHORITY.match(text, anchor.end())
        if authority is None or len(authority.group(0)) > 512:
            continue
        found = authority.group(0)
        at = found.rfind("@")
        colon = found.find(":", 0, at) if at > 0 else -1
        host = found[at + 1 : at + 2]
        if colon < 0 or not (host.isalnum() or host == "["):
            continue
        if _DIGEST_HOST.match(found, at + 1):  # "docker://python:3.12@sha256:..."
            continue
        if _url_password_value(found[colon + 1 : at]):
            yield anchor.end() + colon + 1, anchor.end() + at


class _PasswordFinder(_Gated):
    """A password format: `find` reads the text around each `anchor` in Python, as a regex
    alone cannot tell a literal from code. Scanned only while DETECT_PASSWORDS is on."""

    __slots__ = ("find",)

    def __init__(self, anchor: re.Pattern[str], needs: Tuple[str, ...], find: Callable[[str], Iterator[Tuple[int, int]]]) -> None:
        super().__init__(anchor, needs)
        self.find = find
        self.regex = self  # type: ignore[assignment]  # scanned through finditer below

    def _possible(self, text: str) -> bool:
        return bool(settings.DETECT_PASSWORDS) and super()._possible(text)

    def finditer(self, text: str) -> Iterator[_Found]:  # type: ignore[override]
        for start, end in self.find(text):
            yield _Found(text, start, end)

    def search(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        return next(self.finditer(text), None)

    def fullmatch(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        found = self.search(text)
        return found if found is not None and found.span() == (0, len(text)) else None


# Formats added since 1.8.0, each a pattern of its own next to the 1.8.0 pattern for its type.
_TIER1_ADDED_FORMATS: List[Tuple[str, Any]] = [
    (
        # A phone number with its extension ("415-555-2671x204", "(415) 555-2671 ext. 204").
        # The number was not redacted at all with "x204" glued to it, and with " ext. 204"
        # after it the extension was left.
        "PHONE",
        _Anchored(
            re.compile(_ASCII_LEFT_BOUNDARY + _PHONE_1_8 + _PHONE_EXTENSION + _ASCII_RIGHT_BOUNDARY),
            ("x", "X"),
            # The last digit of the number and the extension; the number starts at most 24
            # characters before that digit.
            re.compile(r"\d" + _PHONE_EXTENSION + _ASCII_RIGHT_BOUNDARY),
            24,
        ),
    ),
    # With single spaces. This shape also matches tables of ordinary numbers, so it must
    # pass the SSA's structural rules: no area 000, 666 or 900-999, no group 00, no serial
    # 0000.
    ("SSN", _Gated(
        re.compile(
            r"[0-8]\d{2}" + _SPACED_SSN_LEFT_BOUNDARY + r"(?<!000)(?<!666) (?!00)\d{2} (?!0000)\d{4}" + _ASCII_RIGHT_BOUNDARY
        ),
        (" ",),
        _ASCII_LEFT_BOUNDARY + r"(?!000|666|9)\d{3} (?!00)\d{2} (?!0000)\d{4}" + _ASCII_RIGHT_BOUNDARY,
    )),
    (
        # International format: "+", a country code, then groups of digits with one space
        # or dash between groups, as other countries write them: "+44 20 7946 0958",
        # "+33 1 42 68 53 07", "+49 30 901820", "+91 98765 43210", "+44 (0)20 7946 0958".
        # The lookahead requires 8 to 15 digits in all (E.164 allows at most 15). No country
        # code starts with 0, and a dot is not a separator here, so a list of signed
        # decimals ("+0.25 0.5 0.75") is not a phone number. The separator between groups is
        # mandatory, so a digit run has one parse and a failed match costs time linear in
        # its length.
        "PHONE",
        _Gated(
            re.compile(
                # The boundary is checked after the "+", so the scan skips ahead to each "+".
                r"\+" + _INTL_PHONE_LEFT_BOUNDARY + r"(?=(?:[ ()]{0,3}" + _DASH + r"?\d){8,15}(?!\d))[1-9]\d{0,3}"
                + r"(?:(?: |" + _DASH + r")(?:\(0\))?\(?\d{1,6}\)?){1,6}"
                + r"(?:" + _PHONE_EXTENSION + r")?"
                + _ASCII_RIGHT_BOUNDARY
            ),
            ("+",),
        ),
    ),
    (
        # OpenAI project, service-account and admin keys and Anthropic keys carry a prefix
        # and use "-" and "_" in the body. The body is bounded (real keys are well under 256
        # characters) so the rule cannot run on through a long run of text after a key, and
        # it stops before "-sk-", so keys joined by dashes are matched one by one rather than
        # the bound cutting one of them in two. It also stops before "-----BEGIN", so a
        # private key written right after it is matched whole by its own pattern.
        "AWS_API_KEY",
        _Gated(
            re.compile(
                _ASCII_LEFT_BOUNDARY
                + r"sk-(?:(?:proj|svcacct|admin)-|ant-(?:api|admin)\d{2}-)(?:(?!-sk-|-----BEGIN)[A-Za-z0-9_-]){20,256}"
                + _ASCII_RIGHT_BOUNDARY
            ),
            ("sk-",),
        ),
    ),
    (
        # GitHub OAuth (gho_), user-to-server (ghu_), server-to-server (ghs_) and refresh
        # (ghr_) tokens, in the same form as the classic personal token.
        "GITHUB_PAT",
        _Gated(
            re.compile(_ASCII_LEFT_BOUNDARY + r"gh[ousr]_[a-zA-Z0-9]{36}" + _ASCII_RIGHT_BOUNDARY),
            ("gho_", "ghu_", "ghs_", "ghr_"),
        ),
    ),
    (
        # The whole key, not just its first line. A complete block runs from BEGIN to the
        # matching END line; the body may hold base64, the encrypted-PEM header lines and
        # literal "\n" escapes from JSON text, and is capped at 16 KiB. Without an END line
        # the span takes the BEGIN line and the lines after it that are pure base64, with
        # blanks before or after, so a truncated key is covered and the prose after it is not.
        # A line followed by a line break may be of any length; the last line of the text,
        # with none after it, must be under 256 characters. A base64 run past the 8,192
        # ceiling is read only at its edges, and its first 256 characters reach this pattern
        # as such a last line: they stay out of the key, as in 1.8.0. Linear: no part of the
        # pattern can match "-----", and the line repeat is possessive. The 1.8.0 pattern
        # still runs, so whatever it matched
        # (the BEGIN line, or a block before the key) is still replaced.
        "SSH_PRIVATE_KEY",
        _Gated(
            re.compile(
                r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
                r"(?:"
                r"(?:[A-Za-z0-9+/=\s\\:,.]|-(?!----)){0,16384}"
                r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
                r"|(?:(?:\r?\n|\\r\\n|\\n)[ \t]*+"
                r"(?:[A-Za-z0-9+/=]++[ \t]*+(?=\r?\n|\\r\\n|\\n)|[A-Za-z0-9+/=]{1,255}+[ \t]*+$))*"
                r")"
            ),
            ("PRIVATE KEY",),
        ),
    ),
    # IPv6, the same type as IPv4, so a setting or a policy that names IP_ADDRESS covers both.
    ("IP_ADDRESS", _Checked(_IPV6_CANDIDATE, (":",), _ipv6_address, _IPV6_GATE)),
    # The password of a URL. Its own type, not SECRET_KEY: REDACTION_ALLOW_VALUES may keep a
    # listed password, but never a key.
    ("PASSWORD", _PasswordFinder(_URL_WITH_USER, ("://", ":\\/\\/"), _url_passwords)),
]

def _wide_dash_forms(patterns: List[Tuple[str, Any]]) -> List[Tuple[str, Any]]:
    """A form of each 1.8.0 SSN, PHONE and card pattern that also reads the dash characters
    added since (U+2015, U+2043, U+02D7, U+30FC), scanned only in text holding one."""
    forms: List[Tuple[str, Any]] = []
    for name, pattern in patterns:
        if isinstance(pattern, _Gated) or _DASH_1_8 not in pattern.pattern:
            continue
        forms.append((name, _Gated(re.compile(pattern.pattern.replace(_DASH_1_8, _DASH)), _DASHES_ADDED)))
    return forms


def tier1_patterns() -> List[Tuple[str, Any]]:
    """Every Tier 1 pattern, as (entity type, compiled pattern).

    An entity type may have more than one pattern. Each is scanned on its own and the
    resolver keeps every character any of them finds, so whatever 1.8.0 matched is still
    matched. The 1.8.0 patterns come last, so `dict(...)[type]` is the 1.8.0 one.
    """
    defined = _TIER1_ADDED_FORMATS + _TIER1_BASE_PATTERNS
    return _wide_dash_forms(defined) + defined


TIER1_PATTERNS: List[Tuple[str, Any]] = tier1_patterns()

# ---------------------------------------------------------------------------
# Tier 3: Contextual Named Entity Recognition.
# ---------------------------------------------------------------------------

# Entity types the Tier 3 model path can emit.
TIER3_NER_ENTITIES: Set[str] = {"PERSON"}

# The single wording for "names are not being redacted".
NER_DISABLED_WARNING = (
    "Name redaction is off. The Tier 3 NER model is not loaded, so people's names will "
    "not be redacted. Email addresses, card numbers, SSNs and other structured "
    "identifiers are still redacted normally. To redact names, set "
    "ENABLE_TIER3_ONNX_NER=true and point ONNX_MODEL_PATH at the model file."
)

# Candidate pattern for Shannon Entropy evaluation
# Candidate pattern for Shannon Entropy evaluation.
CANDIDATE_SECRET_PATTERN: re.Pattern[str] = re.compile(
    _ENTROPY_CANDIDATE_LEFT_BOUNDARY + r"[A-Za-z0-9_\-+=]{16,}(?![A-Za-z0-9_\-+=])"
)

# Compile the escape-aware forms now rather than on the first request with a backslash.
for _name, _pattern in TIER1_PATTERNS + [("SECRET_KEY", CANDIDATE_SECRET_PATTERN)]:
    _escape_aware(_pattern.regex if isinstance(_pattern, _Gated) else _pattern)
    _on_an_escape(_pattern.regex if isinstance(_pattern, _Gated) else _pattern)


# ---------------------------------------------------------------------------
# No span may stop in the middle of a digit run.
# ---------------------------------------------------------------------------

# Separators that may appear inside a single printed identifier.
_DIGIT_RUN_SEPARATORS = "-. "

# Keys and tokens hold no space, so their spans never grow over one, nor into a word: "<hash>
# 4bae2c7d83" used to become one span over the hash, the space and the "4". Phone, card and
# other number spans grow as in 1.8.0: the digits they take are the value's own.
_NO_SPACE_TYPES: frozenset[str] = frozenset(
    {"SECRET_KEY", "AWS_API_KEY", "GITHUB_PAT", "SLACK_TOKEN", "JWT_TOKEN", "SSH_PRIVATE_KEY", "PASSWORD"}
)


def _extend_span_over_digit_run(
    text: str, end: int, limit: int, *, spaces: bool = True, whole_words: bool = False
) -> int:
    """Grow a span rightwards while the digit run it ended in continues.

    ``limit`` is the start of the next accepted span (or the end of the text), so growth
    can never create an overlap or steal a neighbouring identifier. With ``whole_words``,
    a group after a separator is taken only when no letter or digit follows it ("_" does
    not count): a span that ends inside a word ("4bae2c7d83") leaves a stand-in glued to
    the rest of the word, which the reply cannot restore.
    """
    separators = _DIGIT_RUN_SEPARATORS if spaces else _DIGIT_RUN_SEPARATORS.replace(" ", "")
    while end < limit and text[end].isdigit():
        end += 1
    while end + 1 < limit and text[end] in separators and text[end + 1].isdigit():
        group_end = end + 1
        while group_end < limit and text[group_end].isdigit():
            group_end += 1
        if whole_words and group_end < limit and text[group_end].isalnum():
            break
        end = group_end
    return end


def _decode_base64_candidate(token: str) -> Optional[bytes]:
    """Decodes a base64 candidate in either alphabet, padded or not.

    The decode used to be a bare `b64decode(token, validate=True)`, which rejected
    two entirely ordinary spellings:

    - **Unpadded.** Encoders drop `=` routinely (JWT segments, URL parameters, a
      value that was `.rstrip("=")`-ed). `aaa@aaa.com` becomes `YWFhQGFhYS5jb20`,
      length 15, and `validate=True` raises on the length rather than decoding it.
    - **URL-safe**, which uses `-` and `_` where the standard alphabet uses `+`
      and `/`.

    Padding is restored arithmetically and the standard alphabet is tried first,
    since it is far more common. `validate=True` stays on in both cases: it is what
    stops ordinary prose from being decoded into noise and scanned.

    Returns the decoded bytes, or None if this is not base64 in either alphabet.
    """
    padded = token + "=" * (-len(token) % 4)
    for altchars in (None, b"-_"):
        try:
            return base64.b64decode(padded, altchars=altchars, validate=True)
        # nosec B112 - the swallow IS the logic. "Not valid base64 in this alphabet"
        # is the ordinary answer for most candidates, and the only way to ask is to
        # try the decode. A candidate that decodes in neither alphabet returns None
        # below and is dropped, so nothing is silently passed through.
        except Exception:  # noqa: BLE001  # nosec B112 - see above
            continue
    return None


def normalize_and_desmuggle(text: str) -> str:
    """Normalizes Unicode NFKC and strips zero-width/invisible characters used for smuggling."""
    if not text:
        return text
    normalized = unicodedata.normalize("NFKC", text)
    return INVISIBLE_CHARS_PATTERN.sub("", normalized)


def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon entropy in bits per character.

    Formula: H(S) = - sum(p(x) * log2(p(x)))

    Time Complexity: O(N) where N is the length of text.
    Space Complexity: O(U) where U is the number of unique characters.

    Args:
        text: Input string token.

    Returns:
        Shannon entropy in bits per character.
    """
    if not text:
        return 0.0

    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


# Keys whose subtrees redact_payload already walks by shape. Deep redaction skips
# them so a value is never redacted twice; redacting a synthetic placeholder would
# mint a second token and rehydration would restore the placeholder, not the original.
_TARGETED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {"messages", "prompt", "system", "input", "instructions", "tools", "functions"}
)

# Message text of the other provider shapes the proxy routes: Gemini (`contents`,
# `systemInstruction`, embedding `content` and `requests`), Cohere v1 (`message`,
# `chat_history`, `preamble`, `documents`, embed `texts`, rerank `query`) and Bedrock's
# native Titan body (`inputText`). Walked whatever ENABLE_DEEP_PAYLOAD_REDACTION says: that
# setting governs fields no shape claims, and these are messages. They are walked where and
# how the deep walk walked them, so with the setting on nothing changes but one-way-ness.
_PROVIDER_TEXT_KEYS: frozenset[str] = frozenset(
    {
        "contents", "systemInstruction", "system_instruction", "content", "requests",
        "message", "chat_history", "preamble", "documents", "texts", "query",
        "inputText",
    }
)

# The application's own instructions in those shapes, one-way like `system` and
# `instructions`: a model that echoes a placeholder from them gets the placeholder back.
_ONE_WAY_PROVIDER_TEXT_KEYS: frozenset[str] = frozenset({"systemInstruction", "system_instruction", "preamble"})

# Turns the application writes, not the caller. Their values are redacted one-way, like a
# tool description: a caller who gets the model to echo the placeholder must receive the
# placeholder, not the application's value.
_PRIVILEGED_ROLES: frozenset[str] = frozenset({"system", "developer"})


def _is_privileged_role(role: Any) -> bool:
    """Type-safe membership: a client can send `role` as a list, which is unhashable."""
    return isinstance(role, str) and role in _PRIVILEGED_ROLES


# Numbers are scanned on their decimal form, because a card number sent as a JSON integer
# is the same identifier as the string. Only structure-validated detectors apply to a
# number (see PIIEngine.detect_number): the PHONE and digit-run patterns match any 7+ digit
# integer, and turning ids, timestamps and schema bounds into strings broke tool schemas.
_MIN_SCANNED_NUMBER_DIGITS = 9

# Keys whose numeric values are never scanned: JSON Schema keywords (bounds, defaults,
# enumerations) and the containers that hold a tool or response schema. A number there is
# a constraint the provider validates, and rewriting it to a string breaks the schema.
_SCHEMA_NUMBER_KEYWORDS: frozenset[str] = frozenset(
    {
        "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
        "default", "const", "enum", "examples", "example",
        "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties",
        "minContains", "maxContains",
    }
)
_SCHEMA_CONTAINER_KEYS: frozenset[str] = frozenset(
    {
        "parameters", "input_schema", "inputSchema", "parametersJsonSchema", "output_schema",
        "outputSchema", "response_schema", "responseSchema", "responseJsonSchema", "json_schema",
        "schema", "requestedSchema",
    }
)
NO_NUMBER_SCAN_KEYS: frozenset[str] = _SCHEMA_NUMBER_KEYWORDS | _SCHEMA_CONTAINER_KEYS
_PATH_SEGMENT = re.compile(r"[^.\[\]]+")


def _path_scans_numbers(json_path: str) -> bool:
    """False when any key along a walk label is a schema keyword or schema container."""
    return not any(segment in NO_NUMBER_SCAN_KEYS for segment in _PATH_SEGMENT.findall(json_path))




# Detectors trusted on an object key. A key is not prose: a numeric-string map key, a date
# or a content hash matches PHONE, LONG_DIGIT_RUN or the entropy tier, and renaming it
# changes the application's data. Card numbers in keys must also pass IIN and Luhn. A URL
# password in an id or a media URL is sent as written: a provider fetching the URL needs it.
_LOW_CONFIDENCE_KEY_ENTITIES: frozenset[str] = frozenset(
    {
        "PHONE", "LONG_DIGIT_RUN", "IP_ADDRESS", "MRN", "SECRET_KEY", "PERSON", "PASSWORD",
        "BASE64_OBFUSCATED_PII", "PERCENT_OBFUSCATED_PII", "ENTITY_OBFUSCATED_PII",
    }
)


def _high_confidence(spans: List[Tuple[int, int, str, str]]) -> List[Tuple[int, int, str, str]]:
    """The spans trusted in an identifier: see _LOW_CONFIDENCE_KEY_ENTITIES."""
    return [
        span
        for span in spans
        if span[2] not in _LOW_CONFIDENCE_KEY_ENTITIES
        and (span[2] != "CREDIT_CARD" or classify_tier1_match("CREDIT_CARD", span[3])[1] == "high")
    ]


# Numeric request settings whose value is never an identifier, wherever they appear. A
# random `seed` is routinely 9+ digits and would otherwise read as a phone number.
_NUMERIC_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "seed", "max_tokens", "max_completion_tokens", "max_output_tokens", "budget_tokens",
        "n", "top_k", "top_logprobs", "dimensions", "created", "logprobs",
    }
)

# Values that are token ids, not text: `logit_bias` maps token ids to weights.
_TOKEN_ID_KEYS: frozenset[str] = frozenset({"logit_bias"})

# Object keys that are plainly field names (no '@', spaces, digit runs or non-ASCII) are
# not scanned; anything else is, because a key is forwarded just like a value.
_STRUCTURAL_KEY_PATTERN = re.compile(r"[A-Za-z_$][A-Za-z0-9_\-.$]{0,63}")
_KEY_DIGIT_RUN = re.compile(r"\d{4}")


# Paths whose integer elements are token ids (legacy `prompt`, embeddings `input`).
_TOKEN_ID_PATH = re.compile(r"(?:prompt|input)(?:\[\d+\])*")


def _is_numeric_setting(key: Any, value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and key in _NUMERIC_SETTING_KEYS


def _is_structural_key(key: Any) -> bool:
    return (
        not isinstance(key, str)
        or (_STRUCTURAL_KEY_PATTERN.fullmatch(key) is not None and _KEY_DIGIT_RUN.search(key) is None)
    )

# Anthropic document sources that hold text. Base64, url and file sources hold binary or a
# reference and pass through.
_TEXT_DOCUMENT_SOURCES: frozenset[str] = frozenset({"text", "content"})

# Tool definitions: redacted whatever ENABLE_DEEP_PAYLOAD_REDACTION says, because they are
# a known request shape, not an unrecognised field.
_TOOL_DEFINITION_KEYS: tuple[str, ...] = ("tools", "functions")

# Identifiers the application sets for its end user. Redacted one-way whatever the deep
# switch says: a reply that echoes the placeholder must not hand the identifier to its
# reader.
_END_USER_ID_KEYS: tuple[str, ...] = ("user", "safety_identifier")

# Inside a tool definition, the keywords that hold caller-authored prose. Values redacted
# out of them are one-way: the reply never gets them back. Everything else in a definition
# stays restorable, because `enum`, `const`, `default` and `examples` hold values the model
# sends back as tool arguments, and those are rehydrated.
_TOOL_PROSE_KEYS: frozenset[str] = frozenset({"description", "title"})

# JSON Schema keywords whose value maps names to subschemas. The keys of that map are
# property names, not keywords, so protected keys must not match them: a tool property
# called `type` or `format` is a subschema whose description is caller text like any
# other, and matching it by name skipped it wholesale.
_SCHEMA_NAME_MAPS: frozenset[str] = frozenset(
    {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"}
)

# JSON Schema keywords whose value is JSON data rather than schema. No key inside that data
# is structural, so the BUILT-IN protected keys do not apply there: an enum member
# `{"type": <email>}` is a value the model may send, and skipping its `type` would forward
# the email. Keys an operator protected, and policy skip keys, still hold -- those are an
# explicit promise that the value goes out unchanged, wherever it sits.
_SCHEMA_VALUE_KEYWORDS: frozenset[str] = frozenset({"enum", "const", "examples", "default"})


# Inside a message, content block or input item, every field the shape walk does not handle
# is scanned in full (see _redact_remaining_fields). Two kinds of DIRECT field are scanned
# differently; anything deeper is walked whatever its key is called, so `metadata.name` or
# `metadata.data` is ordinary data.
#
# A string under one of these keys: identifiers that link a tool result to its call or name a
# tool, and blobs the provider verifies byte for byte (a thinking `signature`,
# `redacted_thinking` `data`, `encrypted_content`). Rewriting a real one breaks the request,
# and their high entropy is what Tier 2 flags, so they get the reference scan
# (_redact_reference_field): encoded binary goes out unchanged, anything else is read by the
# structured detectors only.
_OPAQUE_MESSAGE_KEYS: frozenset[str] = frozenset(
    {
        "id", "tool_call_id", "tool_use_id", "call_id", "name", "signature", "thought_signature",
        "thoughtSignature", "data", "encrypted_content", "file_id",
    }
)

# Media payloads, by shape (see _is_media_field): the exact fields an image, audio or file
# part's payload has. Rewriting an image URL breaks the reference, and an inline file is a
# data: URI the blob policy rejects. A value with any other field, or a string that is not a
# URL, is not media and is walked like everything else.
_MEDIA_SHAPES: Dict[str, frozenset[str]] = {
    "image_url": frozenset({"url", "detail"}),
    "input_audio": frozenset({"data", "format"}),
    "file": frozenset({"file_data", "file_id", "filename"}),
    "source": frozenset({"type", "media_type", "data", "url", "file_id"}),
    "inlineData": frozenset({"mimeType", "data"}),
    "inline_data": frozenset({"mime_type", "data"}),
}

# Gemini's inline media part. Unlike the other shapes it sits inside `contents`, which the
# deep walk handles, so the deep walk recognises it too (see _deep_redact).
_INLINE_MEDIA_KEYS: frozenset[str] = frozenset({"inlineData", "inline_data"})

# Anthropic source types that hold media or a reference, and the field each must carry. A
# `text` or `content` source is a document's text, handled by _redact_document_block.
_MEDIA_SOURCE_NEEDS: Dict[str, str] = {"base64": "data", "url": "url", "file": "file_id"}

_MEDIA_URL_PREFIXES: tuple[str, ...] = ("data:", "http://", "https://")

# What a media payload's bytes look like: standard base64, padded to a multiple of four, at
# least 16 characters, mixing upper and lower case, line breaks allowed; or a data: URI. Text
# in a `data` field is not media, whatever the field around it says.
_BASE64_PAYLOAD = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def _looks_like_media_bytes(payload: str, has_pii: Optional[Callable[[str], bool]] = None) -> bool:
    if payload.startswith("data:"):
        return True
    compact = payload.replace("\r", "").replace("\n", "")
    if len(compact) < 16 or len(compact) % 4 or not _BASE64_PAYLOAD.fullmatch(compact):
        return False
    # Encoded bytes nearly always mix upper and lower case. A run of digits or of one case is
    # in the base64 alphabet too: it may be a card number, or short single-case media. Ask
    # the detectors: if they find nothing, it is media and goes out unchanged.
    if any(ch.isupper() for ch in compact) and any(ch.islower() for ch in compact):
        return True
    return has_pii is not None and not has_pii(compact)

# Media fields that hold the bytes themselves.
_MEDIA_BYTES_KEYS: frozenset[str] = frozenset({"data", "file_data"})

# Identifier keys whose STRING values get the reference scan at any depth of the scan, not
# only as a direct field: an `audio.id`, an annotation's `file_id`, a nested tool `call_id`.
# Rewriting a real one breaks the reference and a high-entropy id is what Tier 2 flags, so
# only the structured detectors read them. `name` and `data` are not here: below a direct
# field they are ordinary data (`metadata.name`), scanned in full.
# `thought_signature` is Gemini's: its OpenAI-compatible API carries it in a tool call's
# `extra_content.google`, and rejects a replayed call whose signature changed. Its own API
# writes `thoughtSignature` in a part.
_NESTED_REFERENCE_KEYS: frozenset[str] = frozenset(
    {"id", "call_id", "tool_call_id", "tool_use_id", "file_id", "thought_signature", "thoughtSignature"}
)

# A Gemini part's signature in `contents`, which the deep walk reads: the reference scan,
# not a scan as text, where the entropy tier changed real signatures.
_THOUGHT_SIGNATURE_KEYS: frozenset[str] = frozenset({"thoughtSignature", "thought_signature"})

# Fields that hold bytes. What is_binary() proves to be encoded binary goes out unchanged.
# Anything else in `data` or `file_data` is text and is scanned in full; anything else in a
# signature is read by the structured detectors only.
_BYTES_KEYS: frozenset[str] = frozenset(
    {"data", "file_data", "signature", "thought_signature", "thoughtSignature", "encrypted_content"}
)

# Handled keys whose string value no shape walk scans: a block's `type`, a message's `role`,
# a tool call's `id`, a function's `name`, an interpreter image's `url`, a document source's
# `media_type`. _redact_remaining_fields gives them the reference scan.
_REFERENCE_HANDLED_KEYS: frozenset[str] = frozenset({"role", "type", "id", "name", "url", "media_type"})

# A query pair of a URL, for the signed parameters a reference scan leaves alone.
_URL_QUERY_PAIR = re.compile(r"[?&]([^=&#]*)=([^&#]*)")

# A canonical UUID (8-4-4-4-12 hex digits). When its first three groups are all digits, the
# card pattern reads them as a card number written 8-4-4, and some of those also pass the
# IIN and Luhn checks. In an identifier the digit-run detectors are not trusted
# inside one that has a hex letter, as in request text (_without_hashes_and_ids). An id may
# put a prefix in front ("req-", "run_").
_UUID_IN_ID = re.compile(
    r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])"
)

# The reference-scan results of the request being walked, by (value, restorable, url): a role,
# a type tag or a tool call id repeats on every turn of a history. Set by redact_payload for
# one request; the same value in the same vault always gets the same stand-in.
_reference_memo: contextvars.ContextVar[Optional[Dict[Tuple[str, bool, bool], str]]] = contextvars.ContextVar(
    "pii_reference_memo", default=None
)
# The keys skipped whole for the request being walked (_explicit_keys), set by redact_payload.
_request_explicit_keys: contextvars.ContextVar[Optional[frozenset[str]]] = contextvars.ContextVar(
    "pii_request_explicit_keys", default=None
)

# Reference values in which the structured detectors found nothing, per pattern list (a
# reload builds new lists): their string hashes (SipHash under this process's random key),
# never the text. The ids of a conversation's history come back on every turn. Bounded: a set
# is emptied when full (_CLEAN_REFERENCE_LIMIT hashes per list), and all of them when more than
# _CLEAN_REFERENCE_LISTS pattern lists are in use.
_CLEAN_REFERENCES: Dict[int, Tuple[List[Tuple[str, Any]], Set[int]]] = {}
_CLEAN_REFERENCE_LIMIT = 16_384
_CLEAN_REFERENCE_LISTS = 8


_MEDIA_FIELD_PATTERNS: Dict[str, "re.Pattern[str]"] = {
    "format": re.compile(r"[A-Za-z0-9]{1,10}"),
    "media_type": re.compile(r"[A-Za-z0-9.+-]{1,40}/[A-Za-z0-9.+-]{1,60}"),
    "mimeType": re.compile(r"[A-Za-z0-9.+-]{1,40}/[A-Za-z0-9.+-]{1,60}"),
    "mime_type": re.compile(r"[A-Za-z0-9.+-]{1,40}/[A-Za-z0-9.+-]{1,60}"),
    "detail": re.compile(r"auto|low|high"),
    "file_id": re.compile(r"[A-Za-z0-9_-]{1,100}"),
    "type": re.compile(r"base64|url|file"),
}


def _is_media_value(field: str, item: str, has_pii: Optional[Callable[[str], bool]] = None) -> bool:
    """Every sub-field of a media payload must look like what it is, or the object is walked."""
    if field in _MEDIA_BYTES_KEYS:
        return _looks_like_media_bytes(item, has_pii)
    if field == "url":
        return item.startswith(_MEDIA_URL_PREFIXES) and not any(ch.isspace() for ch in item)
    if field == "filename":
        return True  # scanned separately by _redact_remaining_fields
    pattern = _MEDIA_FIELD_PATTERNS.get(field)
    return bool(pattern and pattern.fullmatch(item))


def _is_media_field(key: str, value: Any, has_pii: Optional[Callable[[str], bool]] = None) -> bool:
    """A direct field that is a media payload, judged by key AND the shape of every value."""
    shape = _MEDIA_SHAPES.get(key)
    if shape is None:
        return False
    if key == "image_url" and isinstance(value, str):
        return _is_media_value("url", value)
    if not isinstance(value, dict) or not value or not set(value) <= shape:
        return False
    if not all(isinstance(item, str) and _is_media_value(field, item, has_pii) for field, item in value.items()):
        return False
    if key == "image_url":
        return "url" in value
    if key == "source":
        # A source declares its kind and carries what that kind needs.
        needs = _MEDIA_SOURCE_NEEDS.get(value.get("type", ""))
        return needs is not None and needs in value
    if key in ("input_audio", "inlineData", "inline_data"):
        return "data" in value
    return "file_data" in value or "file_id" in value


# Replayed model and caller text found by that scan. Scanned whole whatever its length: past
# the blob ceiling only a string's edges are inspected, and a long reasoning trace is text,
# not an attachment.
_REPLAYED_TEXT_KEYS: frozenset[str] = frozenset(
    {"reasoning_content", "reasoning", "refusal", "thinking", "transcript", "cited_text", "text"}
)

# What the message walk in redact_payload handles by shape.
_MESSAGE_HANDLED_KEYS: frozenset[str] = frozenset(
    {"role", "content", "name", "tool_calls", "function_call", "messages"}
)

# Handled keys whose value is a string when a client follows the API. A shape walk only
# touches the string form, so an object or list under one of them is scanned by
# _redact_remaining_fields instead of being skipped as handled.
_TEXT_VALUED_HANDLED_KEYS: frozenset[str] = frozenset({"role", "type", "text", "name", "id", "title", "context", "url"})

# What the message walk handles by shape inside one `tool_calls` entry, and inside its
# `custom` object. Every other field of either is scanned.
_TOOL_CALL_HANDLED_KEYS: frozenset[str] = frozenset({"id", "type", "function", "custom"})
_CUSTOM_TOOL_CALL_HANDLED_KEYS: frozenset[str] = frozenset({"name", "input"})
_FUNCTION_HANDLED_KEYS: frozenset[str] = frozenset({"name", "arguments"})
_INTERPRETER_OUTPUT_HANDLED_KEYS: frozenset[str] = frozenset({"type", "logs", "url"})
_DOCUMENT_SOURCE_HANDLED_KEYS: frozenset[str] = frozenset({"type", "media_type", "data", "content"})

# What the content-block walks handle by shape. A document's `title` and `context` belong
# here too; they are added for document blocks only.
_BLOCK_HANDLED_KEYS: frozenset[str] = frozenset({"type", "text", "input", "content"})

# What _redact_text_blocks handles by shape: only the text.
_TEXT_BLOCK_HANDLED_KEYS: frozenset[str] = frozenset({"type", "text"})

# What _redact_input_item handles by shape.
_INPUT_ITEM_HANDLED_KEYS: frozenset[str] = frozenset(
    {"role", "type", "content", "summary", "arguments", "output", "input", "code", "outputs"}
)


def _block_handled_keys(block: Dict[str, Any]) -> frozenset[str]:
    """The keys of one content block the shape walk handled."""
    if block.get("type") == "document":
        return _BLOCK_HANDLED_KEYS | {"title", "context", "source"}
    return _BLOCK_HANDLED_KEYS


def _protected_inside_schema_data(protected: frozenset[str]) -> frozenset[str]:
    """`protected` minus the built-in structural keys nobody also listed explicitly.

    A built-in key an operator put in PAYLOAD_PROTECTED_KEYS, or a role put in its
    `payload_skip_keys`, is an explicit promise and still holds.
    """
    explicit = settings.payload_operator_protected_keys_set | _policy_skip_keys()
    return protected - (DEFAULT_PROTECTED_PAYLOAD_KEYS - explicit)


def _skips_whole_value(key: Any, value: Any, protected: frozenset[str]) -> bool:
    """True when the value under a protected key goes out unchanged, unscanned.

    A built-in structural key such as `format` normally holds a word ("json", "float").
    When it holds an object or a list instead, that is data: Anthropic's
    `output_config.format`, the Responses API's `text.format` and Ollama's `format` hold a
    whole JSON schema there, so it is walked like any other value. A key an operator listed
    in PAYLOAD_PROTECTED_KEYS, or a role in `payload_skip_keys`, is skipped whatever it holds.
    """
    if key not in protected:
        return False
    if not isinstance(value, (dict, list)) or key not in DEFAULT_PROTECTED_PAYLOAD_KEYS:
        return True
    return key in settings.payload_operator_protected_keys_set or key in _policy_skip_keys()


def _explicit_keys() -> frozenset[str]:
    """The keys an operator put in PAYLOAD_PROTECTED_KEYS or a role in `payload_skip_keys`.

    Read once per request (redact_payload sets _request_explicit_keys): the settings and the
    role do not change while one request is walked.
    """
    cached = _request_explicit_keys.get()
    if cached is not None:
        return cached
    return settings.payload_operator_protected_keys_set | _policy_skip_keys()


def _is_named_structure(key: Any, value: Any, explicit: Optional[frozenset[str]] = None) -> bool:
    """A string under a built-in structural key (`model`, `type`, `format`) nobody listed.

    It is not skipped: it gets the reference scan (_redact_reference), so an email or key
    written there is replaced. A key an operator put in
    PAYLOAD_PROTECTED_KEYS, or a role in `payload_skip_keys` (`explicit`, read when not
    given), is still skipped whole.
    """
    if not isinstance(value, str) or key not in DEFAULT_PROTECTED_PAYLOAD_KEYS:
        return False
    return key not in (_explicit_keys() if explicit is None else explicit)


def _token_minter(vault: Any, restorable: bool) -> Callable[[str, str], str]:
    """The vault method that mints a token, restorable or one-way.

    A vault that cannot mint one-way tokens gets a fixed marker rather than a
    restorable token.
    """
    if restorable:
        return vault.get_or_create_token
    return getattr(vault, "get_or_create_one_way_token", None) or (lambda _value, _type: "[REDACTED]")


_Span = Tuple[int, int, str, str]


def _with_uncovered_parts(text: str, kept: List[_Span], dropped: List[_Span]) -> List[_Span]:
    """`kept` plus the parts of `dropped` spans that no kept span covers, in text order.

    `kept` are disjoint and sorted; each dropped span overlaps one of them. Each part keeps
    its own span's type. Where parts of two dropped spans overlap, the earlier one wins and
    the later keeps what is past it. A part with no letter or digit (the dash between two
    SSNs that a card match also covered) is left out: it carries no value.

    So the kept spans, their types and their order are what the resolver always chose,
    and every letter or digit any detector found is replaced as well. The work is linear in
    the number of spans: a dropped span is checked against the kept spans it overlaps.
    """
    starts = [span[0] for span in kept]
    parts: List[Tuple[int, int, str]] = []
    for start, end, entity_type, _matched in dropped:
        cursor = start
        index = max(0, bisect.bisect_right(starts, start) - 1)
        while cursor < end and index < len(kept):
            kept_start, kept_end = kept[index][0], kept[index][1]
            if kept_start >= end:
                break
            if kept_start > cursor:
                parts.append((cursor, kept_start, entity_type))
            cursor = max(cursor, kept_end)
            index += 1
        if cursor < end:
            parts.append((cursor, end, entity_type))
    if not parts:
        return kept
    parts.sort(key=lambda part: (part[0], -(part[1] - part[0])))
    found: List[_Span] = []
    last_end = -1
    for start, end, entity_type in parts:
        start = max(start, last_end)
        if end <= start:
            continue
        last_end = end
        piece = text[start:end]
        if any(character.isalnum() for character in piece):
            found.append((start, end, entity_type, piece))
    return sorted(kept + found, key=lambda span: span[0])


def _spans_for_vault(spans: List[Tuple[int, int, str, str]], text: str, vault: Any) -> List[Tuple[int, int, str, str]]:
    """`spans`, with spans that touch joined into one when `vault` mints bare stand-ins.

    A synthetic stand-in has no brackets ("Maya", "AKIA..."), and a reply is restored only
    where a stand-in is not part of a longer word. Two stand-ins with nothing between them
    read as one word, so neither came back. One stand-in for both restores the text whole.
    A touching pair is common: the part of an overlapping span that no kept span covers
    starts where the kept span ends (see _with_uncovered_parts). The joined span keeps the
    earlier span's type.
    """
    if getattr(vault, "synthetic", False) is not True:
        return spans
    joined: List[Tuple[int, int, str, str]] = []
    for span in spans:
        if joined and span[0] == joined[-1][1]:
            start, _end, entity_type, _matched = joined[-1]
            joined[-1] = (start, span[1], entity_type, text[start : span[1]])
        else:
            joined.append(span)
    return joined


def _without_hashes_and_ids(text: str, raw_spans: List[_Span]) -> List[_Span]:
    """`raw_spans` without what the entropy and digit-run detectors found inside a hash whose
    syntax says it is one ("sha256:<hex>", "commit <hex>", see syntax_hashes) or inside a
    UUID. Only a span wholly inside one is left out. SYNTAX_HASHES=redact keeps the hashes
    as before."""
    found = {span[2] for span in raw_spans}
    if found & syntax_hashes.ID_EXEMPT_TYPES:
        raw_spans = syntax_hashes.without_regions(
            raw_spans, syntax_hashes.uuid_regions(text), syntax_hashes.ID_EXEMPT_TYPES
        )
    if found & syntax_hashes.HASH_EXEMPT_TYPES and settings.SYNTAX_HASHES == "keep":
        raw_spans = syntax_hashes.without_regions(
            raw_spans, syntax_hashes.syntax_hash_regions(text), syntax_hashes.HASH_EXEMPT_TYPES
        )
    return raw_spans


def _resolve_overlaps(text: str, raw_spans: List[_Span], formats_of_1_8: bool) -> List[_Span]:
    """The spans to replace, in text order, from every detection (see below)."""
    # Resolve overlapping spans: the earliest start wins, then the longest span. A span
    # that overlaps a kept one used to be dropped whole, and the part of it past the
    # kept span reached the provider: an entropy token ending inside an email
    # ("<token>-alice.smith@example.com") hid the email. That part is now kept too
    # (see _with_uncovered_parts).
    #
    # One exception to "the longest first": where an SSN and a card start at the same
    # character, the SSN goes first. The card pattern allows a dash or a space between
    # any two digits, so SSNs joined that way ("219-09-1000-219-09-1001", 18 digits)
    # were taken in pairs as one CREDIT_CARD. The card's digits past the SSN stay
    # covered: they are the part past a kept span.
    #
    # A PASSWORD span goes after a span of another type with the same start and end, so a
    # URL password that is also an address, a number or a key keeps the type it had before.
    ssn_starts = set() if formats_of_1_8 else {span[0] for span in raw_spans if span[2] == "SSN"}
    raw_spans.sort(
        key=lambda s: (s[0], s[2] == "CREDIT_CARD" and s[0] in ssn_starts, -(s[1] - s[0]), s[2] == "PASSWORD")
    )
    non_overlapping: List[Tuple[int, int, str, str]] = []
    dropped: List[Tuple[int, int, str, str]] = []
    last_end = -1

    for span in raw_spans:
        start, end, entity_type, matched_text = span
        if start >= last_end:
            non_overlapping.append(span)
            last_end = end
        elif end > last_end and not formats_of_1_8:
            dropped.append(span)
    if dropped:
        non_overlapping = _with_uncovered_parts(text, non_overlapping, dropped)

    # A span that ends on a digit while the run continues is a partial match. An IPv6
    # address before a dot is whole: the digits after the dot are a port (_ipv6_address). A
    # custom IP_ADDRESS pattern that ends there still grows, as it did before.
    completed: List[Tuple[int, int, str, str]] = []
    for index, (start, end, entity_type, matched_text) in enumerate(non_overlapping):
        if end > start and text[end - 1].isdigit() and not (
            entity_type == "IP_ADDRESS"
            and ":" in matched_text
            and text[end : end + 1] == "."
            and _is_ipv6_address(_without_the_escape(matched_text))
        ):
            limit = non_overlapping[index + 1][0] if index + 1 < len(non_overlapping) else len(text)
            if formats_of_1_8:
                grown = _extend_span_over_digit_run(text, end, limit)
            else:
                key = entity_type in _NO_SPACE_TYPES
                grown = _extend_span_over_digit_run(text, end, limit, spaces=not key, whole_words=key)
            if grown != end:
                end, matched_text = grown, text[start:grown]
        completed.append((start, end, entity_type, matched_text))

    return completed


def _without_allowed_values(
    spans: List[_Span], raw_spans: List[_Span], allow: "redaction_choices.AllowList", metered: bool
) -> List[_Span]:
    """`spans` without those REDACTION_ALLOW_VALUES keeps (see redaction_choices).

    A span is kept out only when its whole text is allowed and every detection that touches
    its characters lies within its bounds and has a type an entry may keep. So a detection that
    holds an allowed value, overlaps one or grew past one is replaced whole, with the allowed
    value, and a key or an encoded run never is kept. `raw_spans` is sorted by start
    (_resolve_overlaps sorted it). Per span: a set lookup, then two bisections and the
    detections that start inside it (an allowed value is at most a few hundred characters).
    """
    starts: List[int] = []
    reach: List[int] = []
    kept: List[_Span] = []
    allowed: Counter[str] = Counter()
    for span in spans:
        start, end, entity_type, value = span
        if entity_type in NEVER_ALLOWED_TYPES or not _allows(allow, value):
            kept.append(span)
            continue
        if not starts:
            starts = [raw[0] for raw in raw_spans]
            reach = list(accumulate((raw[1] for raw in raw_spans), max))  # furthest end so far
        first = bisect.bisect_left(starts, start)
        inside = range(first, bisect.bisect_left(starts, end))
        if (first > 0 and reach[first - 1] > start) or any(
            raw_spans[i][1] > end or raw_spans[i][2] in NEVER_ALLOWED_TYPES for i in inside
        ):
            kept.append(span)
            continue
        allowed[entity_type] += 1
    budget = _scan_budget.get()
    if allowed and metered and budget is not None:
        budget.allowed.update(allowed)
    return kept


def _allows(allow: "redaction_choices.AllowList", value: str) -> bool:
    """Whether REDACTION_ALLOW_VALUES keeps `value`. A value matched from the backslash of an
    escape (_on_an_escape) is also judged without the backslash, as it was matched before, and
    without the whole escape."""
    if allow.allows(value):
        return True
    if not value.startswith("\\"):
        return False
    return allow.allows(value[1:]) or allow.allows(_without_the_escape(value))


def allowed_counts() -> Dict[str, int]:
    """Detections REDACTION_ALLOW_VALUES kept in this request's text, per type (numbers only)."""
    budget = _scan_budget.get()
    return dict(sorted(budget.allowed.items())) if budget is not None else {}


def safe_json_path(json_path: str) -> str:
    """A JSON path as an audit record or an error body may carry it.

    The path is built from the client's object keys, and a key can be an identifier (an
    email used as a map key). Each detection under the header rules is written as `[key]`.
    A path that cannot be scanned is not written at all.
    """
    from llm_shield_proxy.engines.header_scan import replace_identifier_spans

    try:
        return replace_identifier_spans(json_path, "[key]")
    except ScanBudgetExceeded:
        raise
    except Exception:  # noqa: BLE001
        return "[path not recorded]"


class UnmappedBlobError(ValueError):
    """A blob was found in a field no policy claims, under UNMAPPED_BLOB_POLICY=block.

    Carries the JSON path (keys with personal data written as `[key]`) so the operator can
    add it to `payload_skip_keys` rather than guessing which field tripped.
    """

    def __init__(self, json_path: str, size_bytes: int) -> None:
        json_path = safe_json_path(json_path)
        self.json_path = json_path
        self.size_bytes = size_bytes
        super().__init__(f"Unmapped blob at {json_path} ({size_bytes} bytes)")


# What an attachment looks like when it is not in a field known to hold one: a base64
# `data:` URI, or base64 that encodes binary. Text detectors cannot match inside either,
# which is why the blob ceiling exists. Being in the base64 alphabet is not enough: digits,
# dashes and line breaks are in it, so a column of card numbers, SSNs or phone numbers one
# per line would pass. Anything the checks in _encodes_binary are not sure of is text, and
# is scanned in full; the per-request scan budget bounds what that costs.
_BASE64_DATA_URI = re.compile(r"data:[^,;\s]{0,128}(?:;[^,;\s]{1,128}){0,8};base64,", re.IGNORECASE)
_BASE64_STANDARD = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_BASE64_URLSAFE = re.compile(r"[A-Za-z0-9_-]+={0,2}")
_HAS_UPPER = re.compile(r"[A-Z]")
_HAS_LOWER = re.compile(r"[a-z]")
_DIGIT_BYTES = b"0123456789"
# Encoded random bytes are about 16 percent digits (10 of 64 symbols). Lists of numbers are
# mostly digits.
_MAX_BLOB_DIGIT_SHARE = 0.30
# Wrapped base64 (MIME, PEM) uses one line length, a multiple of 4, normally 64 or 76.
_MIN_BLOB_LINE_LENGTH = 40
# Decoded windows: printable ASCII past this share means the base64 encodes text.
_BLOB_SAMPLE_CHARS = 4096
_MAX_BLOB_PRINTABLE_SHARE = 0.75
_PRINTABLE_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _is_base64_data_uri(value: str) -> bool:
    return value[:5].lower() == "data:" and _BASE64_DATA_URI.match(value) is not None


def _base64_alphabet(compact: str) -> Optional[bool]:
    """False for standard base64, True for URL-safe, None for neither."""
    if _BASE64_STANDARD.fullmatch(compact):
        return False
    if _BASE64_URLSAFE.fullmatch(compact):
        return True
    return None


def _data_uri_payload(value: str) -> Optional[Tuple[str, str]]:
    """(prefix through the comma, payload with line breaks removed) of a base64 data: URI."""
    if not _is_base64_data_uri(value):
        return None
    comma = value.index(",")
    return value[: comma + 1], value[comma + 1 :].replace("\r", "").replace("\n", "")


def _is_binary_data_uri(value: str) -> bool:
    """A base64 data: URI whose payload is strict base64 that encodes binary (an image, a PDF).

    Only that is an attachment. A data: prefix in front of text, or base64 of text, is text.
    See _classify_data_uri for the rule.
    """
    parts = _data_uri_payload(value)
    if parts is None or not parts[1]:
        return False
    return _classify_data_uri(*parts)[0] in ("file", "binary")


# The first bytes of common file formats. A payload that starts with one is a file and is
# never scanned as text: a PDF's structure and cross-reference table are ASCII, so a small PDF is
# mostly printable, and scanning it as text turned byte offsets into card and phone matches.
# Signatures made only of printable characters are as long as the format allows, so ordinary
# text rarely starts with one.
_FILE_SIGNATURES: tuple[bytes, ...] = (
    b"%PDF-",
    b"%!PS",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
    b"PK\x03\x04",  # ZIP, and so DOCX, XLSX, PPTX, ODF, EPUB, JAR
    b"PK\x05\x06",  # empty ZIP
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # OLE2: DOC, XLS, PPT, MSG
    b"OggS\x00",
    b"\x1a\x45\xdf\xa3",  # EBML: WebM, MKV
    b"II*\x00",  # TIFF
    b"MM\x00*",
    b"\x1f\x8b",  # gzip
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\xfd7zXZ\x00",  # xz
    b"\x28\xb5\x2f\xfd",  # zstd
    b"\x00asm",  # WebAssembly
    b"SQLite format 3\x00",
)
_FILE_HEAD_CHARS = 352  # base64 characters decoded to read a signature: 264 bytes (tar)


def _starts_with_file_signature(head: bytes) -> bool:
    """True when `head`, the first bytes of a payload, start like a known file format."""
    if head.startswith(_FILE_SIGNATURES):
        return True
    if head[:4] == b"RIFF" and head[8:12] in (b"WAVE", b"AVI ", b"WEBP"):
        return True
    if head[4:8] == b"ftyp":  # MP4, MOV, M4A, HEIC, AVIF, 3GP
        return True
    if head[257:262] == b"ustar":  # tar
        return True
    if head[:3] == b"ID3" and len(head) >= 5 and head[3] in (2, 3, 4) and head[4] < 0xFF:
        return True
    # MPEG audio frame sync (MP3, AAC ADTS). Layer I is left out: FF FE is a UTF-16 BOM.
    if len(head) >= 2 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0 and (head[1] >> 1) & 3 != 3:
        return True
    if head[:4] == b"fLaC" and len(head) >= 5 and head[4] & 0x7F == 0:  # STREAMINFO block first
        return True
    if head[:2] == b"BM" and len(head) >= 14 and head[6:10] == b"\x00\x00\x00\x00":  # BMP
        return True
    return head[:3] == b"BZh" and head[3:4].isdigit() and head[4:10] in (b"1AY&SY", b"\x17rE8P\x90")


# A known file outside a media field is checked on the text in its first and last bytes, not
# on its base64: decoding the end of a PDF read its cross-reference table as a card number.
_FILE_SCAN_BYTES = 4096
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t]{6,}")
_FILE_TEXT_PHONE = re.compile(r"(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4}")
_FILE_TEXT_IPV4 = re.compile(r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)")
_FILE_TEXT_CARD = re.compile(r"\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?")


def _file_text(payload: str) -> Optional[str]:
    """Printable runs of 6 or more characters in the first and last 4 KB of a known file.

    One run per line. None when `payload` is not base64 of a known file format.
    """
    urlsafe = _base64_alphabet(payload)
    if urlsafe is None:
        return None
    window = (_FILE_SCAN_BYTES + 2) // 3 * 4
    head = _decode_base64(payload[:window], urlsafe)
    if head is None or not _starts_with_file_signature(head):
        return None
    start = max(0, len(payload) - window)
    tail = _decode_base64(payload[start - start % 4 :], urlsafe) or b""
    return "\n".join(run.decode("ascii") for run in _PRINTABLE_RUN.findall(head + b"\n" + tail))


# Tier 1 types not counted in a file's text: digit runs are everywhere in a file, and the
# decoders read a PDF's numbers as encoded values. SECRET_KEY and PERSON come only from the
# tiers this check does not run.
_FILE_TEXT_IGNORED_ENTITIES: frozenset[str] = frozenset(
    {"LONG_DIGIT_RUN", "SECRET_KEY", "PERSON", "BASE64_OBFUSCATED_PII", "PERCENT_OBFUSCATED_PII", "ENTITY_OBFUSCATED_PII"}
)


def _file_text_span_counts(span: Tuple[int, int, str, str], text: str) -> bool:
    """A Tier 1 span in a file's text (`text`) that is worth replacing the file for.

    A file's text is full of numbers: cross-reference offsets, dates, coordinates, number
    arrays. So a card counts only written as one run or in groups of four, with a payment
    IIN and a valid Luhn digit; a phone only written like one (555-0134 after an area code,
    with a separator); an IPv4 address only as exactly four octets of 0-255 that no dot or
    digit touches and no `v` precedes (not a longer dotted run or a version). Every other Tier 1
    type counts as the detector matches it, MRN included.
    """
    start, end, entity_type, matched = span[0], span[1], span[2], span[3].strip()
    if entity_type in _FILE_TEXT_IGNORED_ENTITIES:
        return False
    if entity_type == "PHONE":
        return _FILE_TEXT_PHONE.fullmatch(matched) is not None
    if entity_type == "CREDIT_CARD":
        return (
            _FILE_TEXT_CARD.fullmatch(matched) is not None
            and classify_tier1_match("CREDIT_CARD", matched)[1] == "high"
        )
    if entity_type == "IP_ADDRESS" and "." in matched:
        before, after = text[max(0, start - 1) : start], text[end : end + 1]
        if before in (".", "v", "V") or before.isdigit() or after == "." or after.isdigit():
            return False
        return _FILE_TEXT_IPV4.fullmatch(matched) is not None
    return True


def _decode_base64(chunk: str, urlsafe: bool) -> Optional[bytes]:
    """`chunk` decoded, padding added; None when it is not valid base64."""
    try:
        return base64.b64decode(chunk + "=" * (-len(chunk) % 4), altchars=b"-_" if urlsafe else None, validate=True)
    except ValueError:
        return None


def _declares_text(prefix: str) -> bool:
    """A data: URI prefix naming a text/* media type, or none (RFC 2397 then means text/plain)."""
    media_type = prefix[5:].split(";", 1)[0].split(",", 1)[0].strip().lower()
    return not media_type or media_type.startswith("text/")


def _classify_data_uri(prefix: str, payload: str) -> Tuple[str, Optional[str], str]:
    """What a base64 data: URI holds: (kind, decoded text, codec).

    - "plain": the payload is not valid base64. The string is the only content; it is text.
    - "file": the payload starts with a known file signature. Never scanned as text; a blob.
    - "text": a text/* type (or none) whose bytes are UTF-8, UTF-16 with a byte order mark,
      or else Latin-1, which decodes any bytes; or any other type whose bytes are mostly
      printable and valid UTF-8.
    - "binary": anything else. Not proven to be text.
    """
    urlsafe = _base64_alphabet(payload)
    if urlsafe is None:
        return "plain", None, ""
    head = _decode_base64(payload[:_FILE_HEAD_CHARS], urlsafe)
    if head is not None and _starts_with_file_signature(head):
        return "file", None, ""
    declared_text = _declares_text(prefix)
    if not declared_text and _encodes_binary(payload, urlsafe):
        return "binary", None, ""
    raw = _decode_base64(payload, urlsafe)
    if raw is None:
        return "plain", None, ""
    try:
        return "text", raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    if not declared_text:
        return "binary", None, ""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return "text", raw.decode("utf-16"), "utf-16"
        except UnicodeDecodeError:
            pass
    return "text", raw.decode("latin-1"), "latin-1"


def _uniform_lines(value: str) -> bool:
    """Wrapped base64 has one line length (a multiple of 4), except a shorter last line."""
    lines = value.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 2:
        return True
    width = len(lines[0])
    if width < _MIN_BLOB_LINE_LENGTH or width % 4:
        return False
    return all(len(line) == width for line in lines[:-1]) and 0 < len(lines[-1]) <= width


def _encodes_binary(compact: str, urlsafe: bool) -> bool:
    """Sample windows decode, and the bytes are not mostly printable text."""
    padded = len(compact) % 4
    if padded == 1:
        return False  # no base64 string has this length
    body = compact.rstrip("=")
    starts = {0, (len(body) // 2) // 4 * 4, max(0, (len(body) - _BLOB_SAMPLE_CHARS) // 4 * 4)}
    decoded = bytearray()
    for start in sorted(starts):
        window = body[start : start + _BLOB_SAMPLE_CHARS]
        window = window[: len(window) // 4 * 4]
        if not window:
            continue
        try:
            decoded += base64.b64decode(window, altchars=b"-_" if urlsafe else None, validate=True)
        except ValueError:
            return False
    if not decoded:
        return False
    printable = sum(1 for byte in decoded if byte in _PRINTABLE_BYTES)
    return printable / len(decoded) <= _MAX_BLOB_PRINTABLE_SHARE


# Base64 shorter than this is not proven binary by its bytes alone: 96 bytes is the size of a
# key or a token, not of a file. A known file signature proves it at any length.
_MIN_BINARY_CHARS = 128


def is_binary(value: str) -> bool:
    """True when `value` is encoded binary (an image, audio, a file, a signature), not text.

    The one test for a field that holds bytes. A base64 `data:` URI whose payload is a known
    file format or binary (_classify_data_uri). Plain base64 that starts with a known file
    signature, at any length. Plain base64 of at least _MIN_BINARY_CHARS characters that
    behaves like encoded binary (_encodes_binary_run). Anything else is text.
    """
    if _is_base64_data_uri(value):
        return _is_binary_data_uri(value)
    compact = value.replace("\r", "").replace("\n", "")
    urlsafe = _base64_alphabet(compact)
    if urlsafe is None:
        return False
    head = _decode_base64(compact[:_FILE_HEAD_CHARS], urlsafe)
    if head is not None and _starts_with_file_signature(head):
        return True
    return len(compact) >= _MIN_BINARY_CHARS and _encodes_binary_run(value)


def _is_blob(value: str, max_string_length: int) -> bool:
    """True for a string the walk treats as an attachment rather than as text.

    A base64 `data:` URI whose payload encodes binary, at any length. A `data:` prefix in
    front of anything else does not make a blob. Otherwise only a string past `max_string_length`
    that behaves like encoded binary (_encodes_binary_run).
    """
    if _is_base64_data_uri(value):
        return _is_binary_data_uri(value)
    return len(value) > max_string_length and _encodes_binary_run(value)


def _encodes_binary_run(value: str) -> bool:
    """Plain base64 that behaves like encoded binary.

    One base64 alphabet throughout, both letter cases and at most 30 percent digits, uniform
    line lengths if wrapped, a valid base64 length, and sample windows that decode to bytes
    that are not mostly printable text.
    """
    wrapped = "\n" in value or "\r" in value
    if wrapped and not _uniform_lines(value):
        return False
    compact = value.replace("\r", "").replace("\n", "") if wrapped else value
    if _BASE64_STANDARD.fullmatch(compact):
        urlsafe = False
    elif _BASE64_URLSAFE.fullmatch(compact):
        urlsafe = True
    else:
        return False
    if not (_HAS_UPPER.search(compact) and _HAS_LOWER.search(compact)):
        return False
    ascii_bytes = compact.encode("ascii")  # the alphabet check above guarantees ASCII
    digits = len(ascii_bytes) - len(ascii_bytes.translate(None, _DIGIT_BYTES))
    if digits > _MAX_BLOB_DIGIT_SHARE * len(compact):
        return False
    return _encodes_binary(compact, urlsafe)


class ScanBudgetExceeded(ValueError):
    """A request carries more text than PAYLOAD_MAX_SCAN_CHARS allows one request to scan.

    The request is refused rather than forwarded with part of its text unscanned.
    """

    def __init__(self, limit: int) -> None:
        self.limit = limit
        super().__init__(f"Request text exceeds the scan budget of {limit} characters")


class _ScanBudget:
    """Characters one request may still pass through the detectors.

    The limit is read at the first charge, not when the budget is opened: a budget is
    opened where the request enters, before its virtual key is known, and a per-key
    PAYLOAD_MAX_SCAN_CHARS only applies once the key's policy is in context.
    """

    __slots__ = ("_limit", "spent", "allowed")

    def __init__(self) -> None:
        self._limit: Optional[int] = None
        self.spent = 0
        self.allowed: Counter[str] = Counter()  # REDACTION_ALLOW_VALUES detections kept, per type

    @property
    def limit(self) -> int:
        if self._limit is None:
            self._limit = int(settings.PAYLOAD_MAX_SCAN_CHARS)
        return self._limit

    def charge(self, characters: int) -> None:
        self.spent += characters
        if self.spent > self.limit:
            raise ScanBudgetExceeded(self.limit)


_scan_budget: contextvars.ContextVar[Optional[_ScanBudget]] = contextvars.ContextVar("pii_scan_budget", default=None)


@contextmanager
def request_scan_budget(separate: bool = False, limit: Optional[int] = None) -> Iterator[None]:
    """Bounds the detector work of one request to PAYLOAD_MAX_SCAN_CHARS characters.

    Opened where a request enters (the HTTP middleware, the ext_proc body handler). Inside
    an open budget this does nothing, so nested walks of the same request share it.
    `separate` opens a new one regardless: the FAIL_OPEN fallback is a second pass over the
    same request and is bounded on its own. `limit` sets that budget's size instead of
    PAYLOAD_MAX_SCAN_CHARS (the start-up check of REDACTION_ALLOW_VALUES entries).

    Every scan of request text is charged whether or not a budget is open: a scan with no
    budget open is bounded by a budget of its own (see `PIIEngine.detect_spans`).
    """
    if _scan_budget.get() is not None and not separate:
        yield
        return
    budget = _ScanBudget()
    budget._limit = limit  # None: PAYLOAD_MAX_SCAN_CHARS, read at the first charge
    token = _scan_budget.set(budget)
    try:
        yield
    finally:
        _scan_budget.reset(token)


def check_scan_budget(characters: int) -> None:
    """Raises ScanBudgetExceeded now if `characters` more would not fit the request's budget.

    Charges nothing. For a caller that forwards in parts (a JSON-RPC batch, one call at a
    time) and must refuse before the first part leaves, not when a later part is scanned.
    """
    budget = _scan_budget.get() or _ScanBudget()
    if budget.spent + characters > budget.limit:
        raise ScanBudgetExceeded(budget.limit)


def scan_budget_error_message(limit: int) -> str:
    """The client-facing text of a scan_budget_exceeded refusal, the same on every path."""
    return (
        f"The request carries more text than the proxy scans for one request "
        f"(PAYLOAD_MAX_SCAN_CHARS={limit}). Send less text per request, or "
        "raise PAYLOAD_MAX_SCAN_CHARS for this key."
    )


def _policy_skip_keys() -> frozenset[str]:
    """Keys the active virtual key's policy claims, so deep redaction leaves them alone."""
    policy = request_policy_ctx.get() or {}
    declared = policy.get("payload_skip_keys")
    if isinstance(declared, str):
        declared = [part.strip() for part in declared.split(",")]
    if not isinstance(declared, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(str(key) for key in declared if str(key).strip())


def _custom_patterns_problem(path: str, detail: str) -> str:
    return f"Custom patterns file {path} (CUSTOM_REGEX_PATH): {detail}."


def _custom_patterns_sections_problem(path: str, data: Any) -> str:
    """An empty file, a top level that is not a mapping, or a section name the file can't have."""
    sections = ", ".join(CustomRegexConfig.model_fields)
    if data is None:
        return _custom_patterns_problem(path, f"the file is empty; it needs one of {sections}")
    if not isinstance(data, dict):
        return _custom_patterns_problem(path, "the top level is not a mapping")
    for number, key in enumerate(data, start=1):
        if key in CustomRegexConfig.model_fields:
            continue
        # The key itself is never shown: a tenant_mappings line indented one level too
        # little puts a client key here. A misspelt section name gets the right one.
        close = difflib.get_close_matches(str(key).lower(), list(CustomRegexConfig.model_fields), n=1, cutoff=0.8)
        hint = f" (did you mean {close[0]}?)" if close else ""
        return _custom_patterns_problem(path, f"top-level key number {number} is not one of {sections}{hint}")
    if not data:
        return _custom_patterns_problem(path, f"the file has none of {sections}")
    return ""


def _why_custom_patterns_failed(exc: Exception) -> str:
    """Where the file is wrong, by line or entry, never quoting it."""
    if isinstance(exc, yaml.MarkedYAMLError):
        mark = exc.problem_mark or exc.context_mark
        return f"not valid YAML (line {mark.line + 1})" if mark else "not valid YAML"
    if isinstance(exc, OSError):
        return f"could not be read ({type(exc).__name__})"
    if isinstance(exc, TypeError):
        return "the top level is not a mapping"
    try:
        first = exc.errors(include_input=False)[0]  # type: ignore[attr-defined]
    except Exception:  # nosec B110 noqa: S110 - not a validation error: name its type only
        return f"could not be loaded ({type(exc).__name__})"
    from llm_shield_proxy.core.startup_checks import validation_message

    return f"{_where_in_patterns_file(first.get('loc', ()))}: {validation_message(first)}"


def _where_in_patterns_file(loc: Any) -> str:
    """The place a validation error points at, in words taken from the schema only.

    Shown: a field name the schema defines, and a list position as "entry N" or "item N".
    Never shown: a mapping key (a tenant_mappings key is a client key) or any value. A part
    that is not known to be one of the safe kinds ends the description there.
    """
    words: List[str] = []
    node: Any = CustomRegexConfig
    parts = list(loc)
    for position, part in enumerate(parts):
        origin = typing.get_origin(node)
        if origin in (typing.Union, types.UnionType):
            choices = [arg for arg in typing.get_args(node) if arg is not type(None)]
            node = choices[0] if len(choices) == 1 else None
            origin = typing.get_origin(node)
        if isinstance(node, type) and issubclass(node, BaseModel):
            if not (isinstance(part, str) and part in node.model_fields):
                break
            words.append(part)
            node = node.model_fields[part].annotation
        elif origin is list and isinstance(part, int) and not isinstance(part, bool):
            words.append(f"{'entry' if len(words) == 1 else 'item'} {part + 1}")
            node = typing.get_args(node)[0]
        elif origin is dict:
            key_side = position + 1 < len(parts) and parts[position + 1] == "[key]"
            return f"a {' '.join(words)} {'key' if key_side else 'entry'}"
        else:
            break
    return " ".join(words) or "the file"


class PIIEngine:
    """3-Tier Cascade PII Redaction and Secret Neutralization Engine.

    - Tier 1: Microsecond regex for structured identifiers.
    - Tier 2: Shannon Entropy filter for high-entropy secrets and keys.
    - Tier 3: Contextual Named Entity Recognition via a loaded ONNX model.
    """

    def __init__(
        self,
        enable_tier2: bool = True,
        enable_tier3: bool = True,
        entropy_threshold: Optional[float] = None,
    ) -> None:
        self.enable_tier2: bool = enable_tier2
        self.enable_tier3: bool = enable_tier3
        self.entropy_threshold: float = (
            entropy_threshold if entropy_threshold is not None else settings.SHANNON_ENTROPY_THRESHOLD
        )
        self._onnx_session: Optional[Any] = None
        self._tokenizer: Optional[Any] = None
        self._compiled_profiles: Dict[str, CompiledProfile] = {}
        self._tenant_mappings: Dict[str, str] = {}
        self._global_strict_profile: CompiledProfile = CompiledProfile(name="global_strict")

        self._init_onnx_model()
        self._init_custom_regex()

    def _init_onnx_model(self) -> None:
        """Lazy-loads ONNX runtime session and Tokenizer if configured and available."""
        if not (self.enable_tier3 and settings.ENABLE_TIER3_ONNX_NER and settings.ONNX_MODEL_PATH):
            return

        try:
            import os

            import onnxruntime as ort  # type: ignore
            from tokenizers import Tokenizer  # type: ignore

            self._onnx_session = ort.InferenceSession(
                settings.ONNX_MODEL_PATH,
                providers=["CPUExecutionProvider"],
            )

            model_dir = os.path.dirname(settings.ONNX_MODEL_PATH)
            tokenizer_path = os.path.join(model_dir, "tokenizer.json")
            if os.path.exists(tokenizer_path):
                self._tokenizer = Tokenizer.from_file(tokenizer_path)
            else:
                logger.warning("ONNX tokenizer.json not found in model directory. Tier 3 will fallback to regex.")
                self._tokenizer = None
        except Exception as exc:
            logger.error("Failed to initialize ONNX NER pipeline: %s", exc)
            self._onnx_session = None
            self._tokenizer = None

    def _init_custom_regex(self) -> None:
        """Loads and compiles BYOR (Bring Your Own Regex) patterns via re2 and builds Policy Profiles."""
        self._compiled_profiles.clear()
        self._tenant_mappings.clear()

        builtin_tier1 = tier1_patterns()
        all_tier1 = list(builtin_tier1)
        all_tier3 = set(TIER3_NER_ENTITIES)
        # Read by the start-up check (core/startup_checks.py), which refuses to start or warns.
        # Neither names a pattern's text or quotes the file: a pattern can be sensitive.
        self.custom_regex_problem = ""
        self.custom_pattern_names: List[str] = []
        path = settings.CUSTOM_REGEX_PATH

        if path and not os.path.exists(path):
            self.custom_regex_problem = _custom_patterns_problem(path, "the file does not exist")
        elif path:
            if re2 is None:
                self.custom_regex_problem = _custom_patterns_problem(
                    path, "google-re2 is not installed (pip install google-re2)"
                )
            else:
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        yaml_data = yaml.safe_load(f)

                    # An empty file or a misspelt section name used to load as "no patterns"
                    # with no line at all. Unknown sections are reported, the known ones load.
                    self.custom_regex_problem = _custom_patterns_sections_problem(path, yaml_data)
                    if isinstance(yaml_data, dict):
                        yaml_data = {k: v for k, v in yaml_data.items() if k in CustomRegexConfig.model_fields}
                    config = CustomRegexConfig(**(yaml_data or {}))  # not a mapping: TypeError below
                    # RE2's defaults, except that it does not print a rejected pattern to stderr.
                    options = re2.Options()
                    options.log_errors = False

                    custom_compiled = []
                    for index, custom_pattern in enumerate(config.custom_patterns, start=1):
                        # Compile with RE2 to avoid backtracking-based regular-expression behavior.
                        try:
                            compiled = re2.compile(custom_pattern.pattern, options)
                        except Exception:
                            self.custom_regex_problem = self.custom_regex_problem or _custom_patterns_problem(
                                path, f"entry {index} ({custom_pattern.name}) is not a pattern RE2 accepts"
                            )
                            continue
                        all_tier1.append((custom_pattern.name, compiled))
                        custom_compiled.append((custom_pattern, compiled))
                        self.custom_pattern_names.append(custom_pattern.name)

                    # Every pattern of a built-in type; a custom pattern with the same name
                    # replaces them, and of two custom patterns with one name the last wins.
                    tier1_lookup: Dict[str, List[Any]] = {}
                    for name, pattern in builtin_tier1:
                        tier1_lookup.setdefault(name, []).append(pattern)
                    for custom_pattern, compiled in custom_compiled:
                        tier1_lookup[custom_pattern.name] = [compiled]

                    for profile_config in config.profiles:
                        profile = CompiledProfile(name=profile_config.name)
                        for t1_name in profile_config.tier1_regex:
                            for pattern in tier1_lookup.get(t1_name, []):
                                profile.tier1_patterns.append((t1_name, pattern))
                        profile.tier3_ner_entities = set(profile_config.tier2_ner)
                        self._compiled_profiles[profile.name] = profile

                    self._tenant_mappings = config.tenant_mappings

                    logger.info(
                        "Successfully loaded custom regex patterns and %d profiles from %s",
                        len(self._compiled_profiles),
                        settings.CUSTOM_REGEX_PATH,
                    )
                except Exception as exc:
                    self.custom_regex_problem = _custom_patterns_problem(path, _why_custom_patterns_failed(exc))
        if self.custom_regex_problem:
            from llm_shield_proxy.core.startup_checks import load_problem_found

            load_problem_found(self.custom_regex_problem)  # logged only by commands that serve no traffic

        self._global_strict_profile = CompiledProfile(
            name="global_strict", tier1_patterns=all_tier1, tier3_ner_entities=all_tier3
        )
        # Every type name a detection can carry: what REDACTION_DISABLED_TYPES may list.
        self.entity_types: frozenset[str] = (
            frozenset(name for name, _pattern in all_tier1) | {"SECRET_KEY"} | ENCODED_TYPES | all_tier3
        )

        # Fires at construction and on every policy hot-reload.
        self._warn_if_ner_is_declared_but_unbacked()

    @property
    def name_redaction_active(self) -> bool:
        """True only when a Tier 3 NER model is actually loaded and usable."""
        return bool(self.enable_tier3 and self._onnx_session and self._tokenizer)

    def describe_ner_coverage(self) -> Dict[str, Any]:
        """Report whether name (PERSON) redaction is actually in force, and for whom."""
        expecting = sorted(
            profile.name
            for profile in (
                list(self._compiled_profiles.values()) + [self._global_strict_profile]
            )
            if profile.tier3_ner_entities
        )
        active = self.name_redaction_active
        return {
            "name_redaction_active": active,
            "model_loaded": bool(self._onnx_session and self._tokenizer),
            "tier3_enabled": bool(self.enable_tier3),
            "model_path": settings.ONNX_MODEL_PATH or None,
            "declared_entities": sorted(TIER3_NER_ENTITIES),
            "profiles_expecting_ner": expecting,
            "unbacked_profiles": [] if active else expecting,
            "reason": None
            if active
            else (
                "no ONNX NER model is loaded; there is no heuristic fallback, so no "
                "PERSON spans are produced for any profile"
            ),
        }

    def _warn_if_ner_is_declared_but_unbacked(self) -> None:
        """Log once per (re)compile if a profile expects PERSON and no model can supply it."""
        coverage = self.describe_ner_coverage()
        if coverage["name_redaction_active"] or not coverage["unbacked_profiles"]:
            return
        logger.warning(NER_DISABLED_WARNING)

    def get_profile(self, virtual_key_id: str) -> CompiledProfile:
        """Retrieves active profile for the given tenant virtual_key_id in O(1) time."""
        profile_name = self._tenant_mappings.get(virtual_key_id)
        if profile_name:
            return self._compiled_profiles.get(profile_name, self._global_strict_profile)
        return self._global_strict_profile

    def detect_spans(
        self,
        text: str,
        active_profile: Optional[CompiledProfile] = None,
        *,
        metered: bool = True,
        tier1_only: bool = False,
        formats_of_1_8: bool = False,
        operator_choices: bool = True,
    ) -> List[Tuple[int, int, str, str]]:
        """Returns entity spans detected by the enabled 3-tier cascade.

        Time Complexity: O(N * P) where N is text length and P is pattern count.
        Space Complexity: O(K) where K is number of matched spans.

        Args:
            text: Input raw string to analyze.
            active_profile: The compiled policy profile for the current tenant.
            metered: False only for text that is not request text (a provider reply),
                which other limits bound. Request text is always charged: to the
                request's budget when one is open, else to a budget for this call alone.
                Hashes and UUIDs are left alone (see _without_hashes_and_ids) in request
                text only.
            tier1_only: True runs Tier 1 and the base64, percent and HTML-entity decoders
                only, not the entropy tier or NER. For text where those two fire on what
                is not personal data: request headers (ids, hashes) and the edges of an
                encoded attachment (random base64).
            formats_of_1_8: True finds exactly what 1.8.0 found: the 1.8.0 Tier 1 patterns
                only, and a span that overlaps an earlier one is dropped. In text that holds
                a backslash they read a value right after a JSON escape, as every Tier 1
                pattern does there (_escape_aware). For decisions
                about encoded data that must not change (see _handle_unmapped_blob and the
                media-field check in redact_payload), and for identifiers: JSON object keys
                (detect_key_spans), request headers, session ids, MCP tool names and JSON
                paths (header_scan._scan_piece).
            operator_choices: False ignores REDACTION_DISABLED_TYPES and REDACTION_ALLOW_VALUES.
                They apply to text values and replies only: never with `tier1_only` or
                `formats_of_1_8` (identifiers, encoded-data decisions, the query credential check).
                The reference fields apply them themselves (_reference_spans).

        Returns:
            List of non-overlapping spans: (start_index, end_index, entity_type, matched_text)

        Raises:
            ScanBudgetExceeded: metered text past PAYLOAD_MAX_SCAN_CHARS.
        """
        if not text:
            return []

        if metered:
            (_scan_budget.get() or _ScanBudget()).charge(len(text))

        raw_spans: List[Tuple[int, int, str, str]] = []

        if active_profile is None:
            active_profile = self._global_strict_profile
        # The formats of 1.8.0 are the patterns that are not _Gated (custom patterns
        # included). The decoders below read encoded text with these only: a format added
        # since is found in text, and encoded data is judged as 1.8.0 judged it. Decoded
        # text that holds a backslash is also read after a JSON escape (_found_in_decoded).
        patterns_of_1_8 = [entry for entry in active_profile.tier1_patterns if not isinstance(entry[1], _Gated)]
        tier1_patterns = patterns_of_1_8 if formats_of_1_8 else active_profile.tier1_patterns

        # Locate encoded bodies once.
        base64_candidates: List[Tuple[int, int, str]] = []
        excluded_interiors: List[Tuple[int, int]] = []
        for match in BASE64_CANDIDATE_PATTERN.finditer(text):
            start, end = match.span()
            if end - start > MAX_BASE64_INSPECTION_CHARS:
                interior_start = start + BASE64_BOUNDARY_SCAN_CHARS
                interior_end = end - BASE64_BOUNDARY_SCAN_CHARS
                if interior_start < interior_end:
                    excluded_interiors.append((interior_start, interior_end))

                # Decode each guard on its own.
                blob = match.group(0)
                tail_offset = len(blob) - BASE64_BOUNDARY_SCAN_CHARS
                tail_offset -= tail_offset % 4
                for guard_start, guard_text in (
                    (start, blob[:BASE64_BOUNDARY_SCAN_CHARS]),
                    (start + tail_offset, blob[tail_offset:]),
                ):
                    if len(guard_text) >= 8:
                        base64_candidates.append(
                            (guard_start, guard_start + len(guard_text), guard_text)
                        )
                continue
            base64_candidates.append((start, end, match.group(0)))

        scan_segments: List[Tuple[int, str]] = []
        if excluded_interiors:
            cursor = 0
            for start, end in excluded_interiors:
                if cursor < start:
                    scan_segments.append((cursor, text[cursor:start]))
                cursor = max(cursor, end)
            if cursor < len(text):
                scan_segments.append((cursor, text[cursor:]))
        else:
            scan_segments.append((0, text))

        # Tier 1: Structured DFA Regex Scanning (including Tier 1.5 Custom Patterns). The whole
        # text, a long run's interior too: the ceilings above bound decoding and the entropy
        # tier, not the structured patterns, which found nothing in the middle of a path or
        # token list over 8,192 characters.
        with tracer.start_as_current_span("regex_tier"):
            for entity_type, pattern in _patterns_that_can_match(tier1_patterns, text):
                for match in pattern.finditer(text):
                    matched_text = match.group(0)
                    # classify_tier1_match is deliberately NOT called here.
                    raw_spans.append((match.start(), match.end(), entity_type, matched_text))

        # Tier 1b: the same patterns over a confusables-folded copy.
        if not text.isascii():
            folded = text.translate(_CONFUSABLE_TRANSLATION)
            if len(folded) == len(text) and folded != text:
                for entity_type, pattern in _patterns_that_can_match(tier1_patterns, folded):
                    for match in pattern.finditer(folded):
                        raw_spans.append((match.start(), match.end(), entity_type, text[match.start():match.end()]))

        # Tier 2: Shannon Entropy Analysis (Detects unformatted API keys, hashes, secret tokens)
        if self.enable_tier2 and settings.ENABLE_TIER2_ENTROPY and not tier1_only:
            candidates = [CANDIDATE_SECRET_PATTERN]
            if "\\" in text:
                candidates = [_escape_aware(CANDIDATE_SECRET_PATTERN), _on_an_escape(CANDIDATE_SECRET_PATTERN)]
            for offset, segment in scan_segments:
                for match in (found for candidate in candidates for found in candidate.finditer(segment)):
                    token = match.group(0)
                    if token.startswith("\\"):
                        # From the backslash of an escape: judged as the token was, without it.
                        token = token[1:]
                    if len(token) >= settings.SHANNON_MIN_LENGTH:
                        entropy = calculate_shannon_entropy(token)
                        is_hex = all(c in "0123456789abcdefABCDEF" for c in token)
                        # Standard Base64/alphanumeric secrets (>= 4.5 bits) or high-entropy Hex tokens (>= 3.4 bits on >= 24 chars)
                        if entropy >= self.entropy_threshold or (
                            is_hex and len(token) >= 24 and entropy >= 3.4
                        ):
                            raw_spans.append(
                                (
                                    offset + match.start(),
                                    offset + match.end(),
                                    "SECRET_KEY",
                                    match.group(0),
                                )
                            )

        # Obfuscated Base64 Candidate Inspection
        for start, end, token in base64_candidates:
            probe = token
            for _ in range(MAX_BASE64_DECODE_DEPTH):
                decoded_bytes = _decode_base64_candidate(probe)
                if decoded_bytes is None:
                    break
                decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
                if len(decoded_text) < 6:
                    break

                if _found_in_decoded(decoded_text, patterns_of_1_8):
                    # The span stays the whole source run, as it was.
                    raw_spans.append((start, end, "BASE64_OBFUSCATED_PII", token))
                    break

                # Nothing found.
                nested = decoded_text.strip()
                if not BASE64_CANDIDATE_PATTERN.fullmatch(nested):
                    break
                probe = nested

        # Obfuscated Percent-Encoded Candidate Inspection.
        for run in PERCENT_RUN_PATTERN.finditer(text):
            token = run.group(0)
            # Two C-level rejections before any Python work.
            if "%" not in token or not PERCENT_ESCAPE_PATTERN.search(token):
                continue
            start, end = run.span()
            if end - start > MAX_PERCENT_INSPECTION_CHARS:
                # Decode the edges only.
                probes = (
                    token[:PERCENT_BOUNDARY_SCAN_CHARS],
                    token[-PERCENT_BOUNDARY_SCAN_CHARS:],
                )
            else:
                probes = (token,)
            for probe in probes:
                try:
                    decoded_text = unquote(probe, errors="ignore")
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Percent candidate decode failed: %s", type(exc).__name__)
                    continue
                # Nothing actually decoded, so Tier 1 already saw this text as-is.
                if decoded_text == probe or len(decoded_text) < 6:
                    continue
                if _found_in_decoded(decoded_text, patterns_of_1_8):
                    raw_spans.append((start, end, "PERCENT_OBFUSCATED_PII", token))
                    break

        # Obfuscated HTML-Entity Candidate Inspection.
        run_end = -1
        for entity in HTML_ENTITY_PATTERN.finditer(text):
            if entity.start() < run_end:
                continue  # already inside a run this loop captured
            start = entity.start()
            while start > 0 and text[start - 1] not in _ENTITY_RUN_DELIMITERS:
                start -= 1
            end = entity.end()
            while end < len(text) and text[end] not in _ENTITY_RUN_DELIMITERS:
                end += 1
            run_end = end
            token = text[start:end]
            if end - start > MAX_ENTITY_INSPECTION_CHARS:
                # Decode the edges only, rather than skipping the run.
                probes = (
                    token[:ENTITY_BOUNDARY_SCAN_CHARS],
                    token[-ENTITY_BOUNDARY_SCAN_CHARS:],
                )
            else:
                probes = (token,)
            for probe in probes:
                try:
                    decoded_text = html.unescape(probe)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("HTML entity candidate decode failed: %s", type(exc).__name__)
                    continue
                # Nothing actually decoded, so Tier 1 already saw this text as-is.
                if decoded_text == probe or len(decoded_text) < 6:
                    continue
                if _found_in_decoded(decoded_text, patterns_of_1_8):
                    raw_spans.append((start, end, "ENTITY_OBFUSCATED_PII", token))
                    break

        # Tier 3: Contextual Named Entity Recognition (Person, Location, Org).
        # Model-backed only. With no session loaded this block does nothing and no PERSON
        # span is produced; see the comment block above TIER3_NER_ENTITIES for why there
        # is no regex fallback, and describe_ner_coverage() for how the gap is surfaced.
        if self.enable_tier3 and self._onnx_session and self._tokenizer and not tier1_only:
            with tracer.start_as_current_span("onnx_tier"):
                try:
                    import numpy as np  # type: ignore

                    encoded = self._tokenizer.encode(text)
                    input_ids = np.array([encoded.ids], dtype=np.int64)
                    attention_mask = np.array([encoded.attention_mask], dtype=np.int64)

                    ort_inputs = {
                        self._onnx_session.get_inputs()[0].name: input_ids,
                        self._onnx_session.get_inputs()[1].name: attention_mask,
                    }
                    logits = self._onnx_session.run(None, ort_inputs)[0]
                    predictions = np.argmax(logits, axis=2)[0]

                    current_entity = None
                    current_start = -1

                    for idx, pred_id in enumerate(predictions):
                        # Simplified label parsing (assuming id > 0 means a named entity for now)
                        if pred_id > 0:
                            if current_entity is None:
                                current_entity = "PERSON"
                                current_start = idx
                        else:
                            if current_entity is not None:
                                offsets = encoded.offsets
                                if current_start < len(offsets) and idx - 1 < len(offsets):
                                    start_char = offsets[current_start][0]
                                    end_char = offsets[idx - 1][1]
                                    if start_char < end_char:
                                        match_text = text[start_char:end_char]
                                        if current_entity in active_profile.tier3_ner_entities:
                                            raw_spans.append(
                                                (start_char, end_char, current_entity, match_text)
                                            )
                                current_entity = None
                except Exception as exc:
                    # There is nothing to fall back to, and that is the point. A failed
                    # inference means name redaction did not happen for this request; say
                    # so at warning level rather than substituting a heuristic that would
                    # make the gap invisible.
                    logger.warning(
                        "Tier 3 ONNX inference failed; NO name (PERSON) spans were produced "
                        "for this request and none were approximated (%s)",
                        type(exc).__name__,
                    )
                    scan_cache.scan_incomplete()  # never repeat this result from the cache

        # Request text only: a reply scan reads a held window of a stream, too short for the
        # key-word check, so replies are read as in 1.8.0, streamed or not.
        if metered and not formats_of_1_8:
            raw_spans = _without_hashes_and_ids(text, raw_spans)
        choices = None
        if operator_choices and not (tier1_only or formats_of_1_8):
            choices = redaction_choices.current(
                settings.REDACTION_ALLOW_VALUES, settings.REDACTION_DISABLED_TYPES, self.entity_types
            )
        if choices is None:
            return _resolve_overlaps(text, raw_spans, formats_of_1_8)
        # The operator's choices, in this one place. A type turned off leaves before the overlap
        # rule, so a detection of another type that overlaps it is kept whole.
        if choices.disabled:
            raw_spans = [span for span in raw_spans if span[2] not in choices.disabled]
        spans = _resolve_overlaps(text, raw_spans, formats_of_1_8)
        if choices.allow:
            spans = _without_allowed_values(spans, raw_spans, choices.allow, metered)
        return spans

    def redact_text(
        self,
        text: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        restorable: bool = True,
        *,
        metered: bool = True,
    ) -> str:
        """Redacts PII spans in text and registers deterministic mappings in the Vault.

        Time Complexity: O(N + K) where N is text length and K is number of matches.
        Space Complexity: O(N) for reconstructed redacted text.

        Args:
            text: Input string to redact.
            vault: Session-scoped Vault to store mappings.
            active_profile: The compiled policy profile for the current tenant.
            restorable: False for text whose values the reply must never get back. The
                vault then mints a token no rehydration path restores. A vault that
                cannot do that gets a fixed marker rather than a restorable token.
            metered: see `detect_spans`. False only for text that is not request text.

        Returns:
            Redacted text containing placeholders or synthetic replacements.

        Raises:
            ScanBudgetExceeded: metered text past PAYLOAD_MAX_SCAN_CHARS.
        """
        return self.redact_text_counted(text, vault, active_profile, restorable, metered=metered)[0]

    def redact_text_counted(
        self,
        text: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        restorable: bool = True,
        *,
        metered: bool = True,
    ) -> Tuple[str, int]:
        """`redact_text`, also returning how many values were replaced.

        For a caller that needs the count as well: detecting first and redacting after
        would scan the text, and charge the request's scan budget, twice.
        """
        if not text:
            return text, 0

        # De-smuggle zero-width Unicode characters and normalize NFKC
        working_text = normalize_and_desmuggle(text)

        if metered:
            spans = self._request_text_spans(working_text, active_profile)
        else:
            spans = self.detect_spans(working_text, active_profile, metered=metered)
        if not spans:
            return working_text, 0
        spans = _spans_for_vault(spans, working_text, vault)

        mint = _token_minter(vault, restorable)

        # Tokens are minted right to left, as they always were, so numbering is unchanged.
        # The text is then built from pieces in one pass: splicing each token into a list
        # of characters was quadratic in the number of matches, and 1 MB of dense matches
        # took tens of seconds.
        tokens = [mint(matched_text, entity_type) for _start, _end, entity_type, matched_text in reversed(spans)]
        tokens.reverse()
        pieces: List[str] = []
        cursor = 0
        for (start, end, _entity_type, _matched_text), token in zip(spans, tokens):
            pieces.append(working_text[cursor:start])
            pieces.append(token)
            cursor = end
        pieces.append(working_text[cursor:])
        return "".join(pieces), len(spans)

    def _request_text_spans(
        self, text: str, active_profile: Optional[CompiledProfile]
    ) -> List[Tuple[int, int, str, str]]:
        """`detect_spans` of request text, through the session's scan cache when one is open.

        The cache is used only while the detector state is the one the key was made from:
        after a settings reload during the walk, nothing is read or stored for the rest of
        the request. A hit charges the scan budget and replays the REDACTION_ALLOW_VALUES
        counts as the scan would, so a request refused without the cache is refused with it.
        The matched text is read from `text`, which the key covers. A scan is stored only
        when it ran in full and every span's text is `text[start:end]`.
        """
        scope = scan_cache.current()
        if scope is None or active_profile is not scope.profile or len(text) < scan_cache.MIN_CHARS:
            return self.detect_spans(text, active_profile)
        if not scope.unchanged():
            scan_cache.skipped("reload")
            return self.detect_spans(text, active_profile)
        key = scope.key(text)
        budget = _scan_budget.get() or _ScanBudget()
        hit = scope.cache.get(key)
        if hit is not None:
            budget.charge(len(text))
            offsets, allowed = hit
            budget.allowed.update(dict(allowed))
            return [(start, end, entity_type, text[start:end]) for start, end, entity_type in offsets]
        before = budget.allowed.copy()
        scope.incomplete = False
        spans = self.detect_spans(text, active_profile)
        if scope.incomplete:
            scan_cache.skipped("incomplete")
            return spans
        if not scope.unchanged():
            scan_cache.skipped("reload")
            return spans
        if any(matched != text[start:end] for start, end, _type, matched in spans):
            scan_cache.skipped("mismatch")
            return spans
        allowed = budget.allowed - before
        scope.cache.put(key, tuple(span[:3] for span in spans), tuple(sorted(allowed.items())))
        return spans

    def redact_payload(
        self,
        payload: Dict[str, Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        depth: int = 0,
        max_depth: int = 20,
    ) -> Dict[str, Any]:
        """Recursively traverses LLM payload dictionary and redacts string content.

        Args:
            payload: Request JSON dictionary.
            vault: Session-scoped Vault.
            active_profile: The compiled policy profile for the current tenant.
            depth: Current traversal recursion depth.
            max_depth: Maximum permitted JSON nesting depth before raising ValueError.

        Returns:
            A deep-redacted copy of the request payload.

        Raises:
            ScanBudgetExceeded: the request carries more text than PAYLOAD_MAX_SCAN_CHARS.
        """
        with request_scan_budget():
            # One reference-scan result per distinct value in this request (_redact_reference).
            memo = _reference_memo.set({}) if _reference_memo.get() is None else None
            explicit = _request_explicit_keys.set(_explicit_keys()) if memo is not None else None
            try:
                return self._redact_payload(payload, vault, active_profile, depth, max_depth)
            finally:
                if explicit is not None:
                    _request_explicit_keys.reset(explicit)
                if memo is not None:
                    _reference_memo.reset(memo)

    def _redact_payload(
        self,
        payload: Dict[str, Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
    ) -> Dict[str, Any]:
        """The request walk behind redact_payload, inside the request's scan budget."""
        if depth > max_depth:
            raise ValueError("Maximum payload nesting depth exceeded")

        if not isinstance(payload, dict):
            return payload

        new_payload = payload.copy()

        # Redact OpenAI / Anthropic messages array
        if "messages" in new_payload and isinstance(new_payload["messages"], list):
            redacted_messages = []
            for msg in new_payload["messages"]:
                if isinstance(msg, dict):
                    if "messages" in msg:
                        redacted_messages.append(
                            self.redact_payload(msg, vault, active_profile, depth=depth + 1, max_depth=max_depth)
                        )
                        continue

                    msg_copy = msg.copy()
                    role = msg_copy.get("role", "")
                    restorable = not _is_privileged_role(role)

                    # 1. Redact message content (string or multi-part content blocks)
                    if "content" in msg_copy and isinstance(msg_copy["content"], str):
                        content_str = msg_copy["content"]
                        # Indirect Prompt Injection Defense in tool responses
                        if role in ("tool", "function"):
                            content_str = INDIRECT_PROMPT_INJECTION_PATTERN.sub(
                                "[SYSTEM_OVERRIDE_BLOCKED]", content_str
                            )
                        msg_copy["content"] = self.redact_text(
                            content_str, vault, active_profile, restorable=restorable
                        )
                    elif "content" in msg_copy and isinstance(msg_copy["content"], list):
                        msg_copy["content"] = [
                            self._redact_message_block(
                                block, vault, active_profile, role, restorable, depth + 2, max_depth
                            )
                            for block in msg_copy["content"]
                        ]
                    elif isinstance(msg_copy.get("content"), dict):
                        # One block where a list was expected. A provider rejects it, but
                        # only after the body has arrived, so it is scanned like a block.
                        msg_copy["content"] = self._redact_message_block(
                            msg_copy["content"], vault, active_profile, role, restorable, depth + 2, max_depth
                        )
                    elif msg_copy.get("content") is not None:
                        # A number (or other scalar) where text was expected is scanned too.
                        msg_copy["content"] = self._redact_unexpected(
                            msg_copy["content"], vault, active_profile, depth + 2, max_depth, "messages.content", restorable
                        )

                    # 2. Redact message participant name if present
                    if "name" in msg_copy and isinstance(msg_copy["name"], str):
                        raw_name = msg_copy["name"]
                        spaced_name = raw_name.replace("_", " ")
                        redacted_spaced = self.redact_text(
                            spaced_name, vault, active_profile, restorable=restorable
                        )
                        if redacted_spaced != spaced_name:
                            msg_copy["name"] = redacted_spaced.replace(" ", "_")
                        elif raw_name and raw_name[0].isupper():
                            mint = _token_minter(vault, restorable)
                            msg_copy["name"] = mint(raw_name, "PERSON").replace(" ", "_")

                    # 3. Redact OpenAI tool_calls in multi-turn agent history. `tool_calls` and
                    # `function_call` are handled keys, so whatever shape they have is scanned
                    # here or not at all.
                    if "tool_calls" in msg_copy:
                        tool_calls = msg_copy["tool_calls"]
                        if isinstance(tool_calls, list):
                            msg_copy["tool_calls"] = [
                                self._redact_tool_call(tc, vault, active_profile, depth + 2, max_depth)
                                for tc in tool_calls
                            ]
                        else:
                            # One call where a list was expected, or another type.
                            msg_copy["tool_calls"] = self._redact_tool_call(
                                tool_calls, vault, active_profile, depth + 2, max_depth
                            )

                    # 4. Redact legacy OpenAI function_call
                    if "function_call" in msg_copy:
                        msg_copy["function_call"] = self._redact_function_object(
                            msg_copy["function_call"], vault, active_profile, depth + 2, max_depth,
                            "messages.function_call",
                        )

                    # 5. Everything else a client replays: `reasoning_content`, `refusal`,
                    # `audio.transcript` and whatever a provider adds next.
                    self._redact_remaining_fields(
                        msg_copy, _MESSAGE_HANDLED_KEYS, vault, active_profile,
                        depth + 1, max_depth, "messages", restorable, references=frozenset(),
                    )

                    redacted_messages.append(msg_copy)
                else:
                    redacted_messages.append(
                        self._redact_unexpected(msg, vault, active_profile, depth + 1, max_depth, "messages")
                    )
            new_payload["messages"] = redacted_messages
        elif new_payload.get("messages") is not None:
            # `messages` is skipped by deep redaction, so a value of any other type is
            # scanned here or not at all.
            new_payload["messages"] = self._redact_unexpected(
                new_payload["messages"], vault, active_profile, depth + 1, max_depth, "messages"
            )

        # Redact legacy OpenAI prompt field
        if "prompt" in new_payload:
            if isinstance(new_payload["prompt"], str):
                new_payload["prompt"] = self.redact_text(new_payload["prompt"], vault, active_profile)
            elif isinstance(new_payload["prompt"], list):
                # Token-id lists hold only integers, which the fallback leaves alone.
                new_payload["prompt"] = [
                    self.redact_text(p, vault, active_profile)
                    if isinstance(p, str)
                    else self._redact_unexpected(p, vault, active_profile, depth + 1, max_depth, "prompt")
                    for p in new_payload["prompt"]
                ]
            elif isinstance(new_payload["prompt"], dict):
                new_payload["prompt"] = self._redact_prompt_object(
                    new_payload["prompt"], vault, active_profile, depth + 1, max_depth
                )

        # Redact system prompt if separated at top level. One-way: see _PRIVILEGED_ROLES.
        if "system" in new_payload:
            if isinstance(new_payload["system"], str):
                new_payload["system"] = self.redact_text(
                    new_payload["system"], vault, active_profile, restorable=False
                )
            elif isinstance(new_payload["system"], list):
                new_payload["system"] = self._redact_text_blocks(
                    new_payload["system"], vault, active_profile, restorable=False
                )
            else:
                new_payload["system"] = self._redact_unexpected(
                    new_payload["system"], vault, active_profile, depth + 1, max_depth, "system", restorable=False
                )

        # Redact the Responses API instructions field, one-way like `system`.
        if "instructions" in new_payload:
            if isinstance(new_payload["instructions"], str):
                new_payload["instructions"] = self.redact_text(
                    new_payload["instructions"], vault, active_profile, restorable=False
                )
            elif isinstance(new_payload["instructions"], list):
                new_payload["instructions"] = [
                    self._redact_input_item(item, vault, active_profile, restorable=False)
                    for item in new_payload["instructions"]
                ]
            else:
                new_payload["instructions"] = self._redact_unexpected(
                    new_payload["instructions"], vault, active_profile, depth + 1, max_depth, "instructions",
                    restorable=False,
                )

        # Redact embeddings / moderation / responses input field
        if "input" in new_payload:
            if isinstance(new_payload["input"], str):
                new_payload["input"] = self.redact_text(new_payload["input"], vault, active_profile)
            elif isinstance(new_payload["input"], list):
                new_payload["input"] = [
                    self.redact_text(item, vault, active_profile)
                    if isinstance(item, str)
                    else self._redact_input_item(item, vault, active_profile)
                    for item in new_payload["input"]
                ]
            elif isinstance(new_payload["input"], dict):
                new_payload["input"] = self._redact_input_item(new_payload["input"], vault, active_profile)

        protected = settings.payload_protected_keys_set | _policy_skip_keys()
        ceiling = settings.PAYLOAD_MAX_REDACT_STRING_LENGTH

        # Tool definitions. Their prose is redacted one-way; see _TOOL_PROSE_KEYS. No blob
        # handling (None): it exists to skip base64 attachments, and a definition is text.
        # With it, a description past the ceiling had only its edges scanned, and one that
        # began "data:" was forwarded unscanned as if it were a media URI.
        for key in _TOOL_DEFINITION_KEYS:
            if key in new_payload and key not in protected:
                new_payload[key] = self._deep_redact(
                    new_payload[key],
                    vault,
                    active_profile,
                    protected,
                    None,
                    depth + 1,
                    max_depth,
                    key,
                    one_way_keys=_TOOL_PROSE_KEYS,
                    scan_numbers=False,  # schemas: bounds, defaults and enums are not PII
                )

        # End-user identifiers; see _END_USER_ID_KEYS. Only a detected value is replaced,
        # so an opaque id such as "user-123" goes through as sent. Nothing checks the
        # field's type, so an object or list is walked one-way too.
        for key in _END_USER_ID_KEYS:
            if key in new_payload and key not in protected:
                new_payload[key] = self._deep_redact(
                    new_payload[key], vault, active_profile, protected, ceiling, depth + 1, max_depth, key,
                    restorable=False,
                )

        # A gateway such as LiteLLM merges `extra_body` into the provider request, so it
        # can carry the same fields as the top level, `system` and `tools` included. Walk
        # it as a request of its own, or deep redaction would put that application text
        # into the restorable vault.
        if isinstance(new_payload.get("extra_body"), dict) and "extra_body" not in protected:
            new_payload["extra_body"] = self.redact_payload(
                new_payload["extra_body"], vault, active_profile, depth=depth + 1, max_depth=max_depth
            )

        # Everything else still reaches the provider verbatim. Walk those too: the other
        # providers' message text always, everything else unless the deep walk is off. One
        # loop in payload order, so token numbering is what it was with the deep walk on.
        deep = settings.ENABLE_DEEP_PAYLOAD_REDACTION
        for key in list(new_payload):
            if key in _TARGETED_PAYLOAD_KEYS or key == "extra_body":
                continue
            if _skips_whole_value(key, new_payload[key], protected):
                if deep and _is_named_structure(key, new_payload[key]):
                    new_payload[key] = self._redact_reference_field(key, new_payload[key], vault, active_profile)
                continue
            if key in _END_USER_ID_KEYS:
                continue
            if not deep and key not in _PROVIDER_TEXT_KEYS:
                continue
            if _is_numeric_setting(key, new_payload[key]):
                continue
            new_payload[key] = self._deep_redact(
                new_payload[key], vault, active_profile, protected, ceiling, depth + 1, max_depth, key,
                restorable=key not in _ONE_WAY_PROVIDER_TEXT_KEYS,
                scan_numbers=key not in NO_NUMBER_SCAN_KEYS,
                reference_keys=_THOUGHT_SIGNATURE_KEYS,
            )
        if deep:
            # A key is forwarded like a value, so an identifier used as a key is scanned.
            new_payload = self._rename_pii_keys(
                new_payload, _TARGETED_PAYLOAD_KEYS | protected, vault, active_profile
            )

        return new_payload

    def _redact_number(
        self,
        value: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool = True,
    ) -> Any:
        """Scans an integer (or integral float) leaf on its decimal form.

        A card number sent as 4111111111111111 is the same identifier as the string, so
        a detected number is replaced by the redacted text. Anything else is unchanged,
        type included.
        """
        found = self.detect_number(value, active_profile)
        if found is None:
            return value
        text, entity_type = found
        return _token_minter(vault, restorable)(text, entity_type)

    def detect_number(
        self, value: Any, active_profile: Optional[CompiledProfile] = None
    ) -> Optional[Tuple[str, str]]:
        """(decimal text, entity type) when an integer leaf is a validated identifier.

        Only a checksum-validated detector runs on a number: a 13-19 digit value with a
        payment IIN and a valid Luhn check digit (CREDIT_CARD). SSN, PHONE and the generic
        digit-run patterns never do: as bare integers they are indistinguishable from
        ordinary 9+ digit ids (account, order, GitHub ids), and rewriting those would
        break tool calls. Bools, negatives and non-integral floats are not identifiers.
        """
        if isinstance(value, bool):
            return None
        if isinstance(value, float):
            if not value.is_integer() or abs(value) >= 1e21:
                return None
            value = int(value)
        if not isinstance(value, int) or value < 0:
            return None
        text = str(value)
        if len(text) < _MIN_SCANNED_NUMBER_DIGITS:
            return None
        enabled = {name for name, _pattern in (active_profile or self._global_strict_profile).tier1_patterns}
        if (
            "CREDIT_CARD" in enabled
            and _CARD_MIN_DIGITS <= len(text) <= _CARD_MAX_DIGITS
            and _is_payment_iin(text)
            and _luhn_ok(text)
        ):
            return text, "CREDIT_CARD"
        return None

    def detect_key_spans(
        self, key: str, active_profile: Optional[CompiledProfile] = None
    ) -> Tuple[str, List[Tuple[int, int, str, str]]]:
        """(normalized key, high-confidence spans in it); see _LOW_CONFIDENCE_KEY_ENTITIES.

        A key is an identifier, not text: it is read with the 1.8.0 formats and the 1.8.0 overlap
        rule (formats_of_1_8), so a key is redacted exactly as 1.8.0 redacted it.
        """
        working = normalize_and_desmuggle(key)
        return working, _high_confidence(self.detect_spans(working, active_profile, formats_of_1_8=True))

    def _redact_reference(
        self,
        value: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool = True,
        url: bool = False,
    ) -> str:
        """An identifier, type tag, model name or signature, read by the structured detectors only.

        Close to the rule detect_key_spans applies to object keys: the Tier 1 formats (the ones
        added since 1.8.0 too, see _reference_spans), high confidence only, a card only with a
        payment IIN and a valid Luhn digit, and as a bare digit run only when it is the whole
        value. No entropy tier, no name model. A string in which nothing is found goes out byte
        for byte. In a URL (`url`) the values of signed query parameters and the
        credentials url_scan forwards in a request URL are left as sent, as on the request URL.
        """
        if not value:
            return value
        memo = _reference_memo.get()
        if memo is not None and (value, restorable, url) in memo:
            return memo[(value, restorable, url)]
        # NFKC and the invisible-character list leave ASCII as it is.
        working = value if value.isascii() else normalize_and_desmuggle(value)
        spans = self._reference_spans(working, active_profile)
        if spans and "-" in working:
            uuids = [
                match.span() for match in _UUID_IN_ID.finditer(working) if not match.group(0).replace("-", "").isdigit()
            ]
            if uuids:
                spans = syntax_hashes.without_regions(spans, uuids, syntax_hashes.ID_EXEMPT_TYPES)
        if spans:
            # A card written as a bare digit run counts only as the whole value, as in a header:
            # inside a longer value it is a numeric id (a Vertex endpoint, a path segment).
            spans = [
                span for span in spans
                if span[2] != "CREDIT_CARD" or not span[3].isdigit() or (span[0], span[1]) == (0, len(working))
            ]
        if spans and url:
            from llm_shield_proxy.engines.url_scan import SIGNED_URL_PARAMETERS, URL_CREDENTIAL_ENTITIES

            signed = [
                pair.span(2)
                for pair in _URL_QUERY_PAIR.finditer(working)
                if unquote(pair.group(1)).lower() in SIGNED_URL_PARAMETERS
            ]
            spans = [
                span
                for span in spans
                if span[2] not in URL_CREDENTIAL_ENTITIES
                and not any(start < span[1] and span[0] < end for start, end in signed)
            ]
        result = value
        if spans:
            mint = _token_minter(vault, restorable)
            result = working
            for start, end, entity_type, matched_text in reversed(spans):
                result = result[:start] + mint(matched_text, entity_type) + result[end:]
        if memo is not None:
            memo[(value, restorable, url)] = result
        return result

    def _reference_spans(self, working: str, active_profile: Optional[CompiledProfile]) -> List[_Span]:
        """The Tier 1 spans _high_confidence keeps, with the 1.8.0 overlap rule.

        Every Tier 1 pattern of the types an identifier keeps, the formats added since 1.8.0
        included (OpenAI and Anthropic keys, GitHub app tokens): each of those is gated on its
        prefix, so an id without it costs a substring test. Over the text and its
        confusables-folded copy. The decoders are not run: every type they report is dropped in
        an identifier, and a dropped span could only hide a kept one. A value found clean before
        with the same patterns is not scanned again (_CLEAN_REFERENCES); it is still charged to
        the request's scan budget, so a refusal does not depend on what was seen before.
        """
        (_scan_budget.get() or _ScanBudget()).charge(len(working))
        profile_patterns = (active_profile or self._global_strict_profile).tier1_patterns
        clean = _CLEAN_REFERENCES.get(id(profile_patterns))
        if clean is None or clean[0] is not profile_patterns:
            if len(_CLEAN_REFERENCES) >= _CLEAN_REFERENCE_LISTS:
                _CLEAN_REFERENCES.clear()
            clean = _CLEAN_REFERENCES[id(profile_patterns)] = (profile_patterns, set())
        digest = hash(working)
        if digest in clean[1]:
            return []
        # The types an identifier drops are not looked for: a span of theirs could only hide a kept one.
        patterns = [entry for entry in profile_patterns if entry[0] not in _LOW_CONFIDENCE_KEY_ENTITIES]
        raw_spans: List[_Span] = [
            (match.start(), match.end(), entity_type, match.group(0))
            for entity_type, pattern in _patterns_that_can_match(patterns, working)
            for match in pattern.finditer(working)
        ]
        if not working.isascii():
            folded = working.translate(_CONFUSABLE_TRANSLATION)
            if len(folded) == len(working) and folded != working:
                raw_spans += [
                    (match.start(), match.end(), entity_type, working[match.start():match.end()])
                    for entity_type, pattern in _patterns_that_can_match(patterns, folded)
                    for match in pattern.finditer(folded)
                ]
        spans = _high_confidence(_resolve_overlaps(working, raw_spans, True)) if raw_spans else []
        if not spans:
            if len(clean[1]) >= _CLEAN_REFERENCE_LIMIT:
                clean[1].clear()
            clean[1].add(digest)
            return spans
        # REDACTION_DISABLED_TYPES and REDACTION_ALLOW_VALUES, as in text. Applied after the
        # memory above, which holds only values with no finding whatever the operator chose.
        choices = redaction_choices.current(
            settings.REDACTION_ALLOW_VALUES, settings.REDACTION_DISABLED_TYPES, self.entity_types
        )
        if choices is not None:
            if choices.disabled:
                raw_spans = [span for span in raw_spans if span[2] not in choices.disabled]
                spans = _high_confidence(_resolve_overlaps(working, raw_spans, True)) if raw_spans else []
            if choices.allow and spans:
                spans = _without_allowed_values(spans, raw_spans, choices.allow, True)
        return spans

    def _redact_reference_field(
        self,
        key: str,
        value: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool = True,
    ) -> str:
        """A string the walk once passed by the name of its key, scanned as REFERENCE_FIELD_SCAN says.

        `off` passes it, as 1.11.0 did. Otherwise bytes (_BYTES_KEYS, a `data:` URL) that
        is_binary() proves binary go out unchanged; `data`, `file_data` and a `data:` URL that
        are not are text, scanned in full; everything else gets _redact_reference.
        """
        if settings.REFERENCE_FIELD_SCAN == "off":
            return value
        data_url = key == "url" and value[:5].lower() == "data:"
        if (key in _BYTES_KEYS or data_url) and is_binary(value):
            return value
        if key in _MEDIA_BYTES_KEYS or data_url:
            if _is_base64_data_uri(value):
                return self._redact_data_uri(value, vault, active_profile, restorable, key, unclaimed=False)
            return self._redact_bytes_text(value, vault, active_profile, restorable)
        return self._redact_reference(value, vault, active_profile, restorable, url=key == "url")

    def _redact_bytes_text(
        self,
        value: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool,
    ) -> str:
        """`data` or `file_data` that is not encoded binary: text, as it stands or in base64.

        Base64 of UTF-8 text (a text/plain inline file) is decoded and scanned in full; what is
        found is replaced and the text encoded again in the same alphabet, so the field stays
        valid base64. A value written as it stands (a card number, a key) is found first by the
        structured detectors. Anything else is scanned in full as it stands.
        """
        compact = value.replace("\r", "").replace("\n", "")
        urlsafe = _base64_alphabet(compact)
        if urlsafe is not None:
            kind, decoded, _ = _classify_data_uri("data:application/octet-stream;base64,", compact)
            if kind == "text" and decoded:
                as_written = self._redact_reference(value, vault, active_profile, restorable)
                if as_written != value:
                    return as_written
                redacted, found = self.redact_text_counted(decoded, vault, active_profile, restorable)
                if not found:
                    return value
                return base64.b64encode(redacted.encode("utf-8"), altchars=b"-_" if urlsafe else None).decode("ascii")
        return self.redact_text(value, vault, active_profile, restorable=restorable)

    def _redact_media(
        self,
        key: str,
        value: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool = True,
    ) -> Any:
        """A media payload (_is_media_field), or a document's base64, url or file source.

        A file's name is scanned in full, as before. With REFERENCE_FIELD_SCAN=off nothing else
        is. Otherwise every field of the shape goes through _redact_reference_field (bytes that
        is_binary() proves binary stay as sent), and a field the shape does not name is scanned
        in full.
        """
        if isinstance(value, str):  # an `image_url` given as the URL itself
            return self._redact_reference_field("url", value, vault, active_profile, restorable)
        if not isinstance(value, dict):
            return value
        off = settings.REFERENCE_FIELD_SCAN == "off"
        shape = _MEDIA_SHAPES.get(key, frozenset())
        redacted: Dict[str, Any] = {}
        for field_name, item in value.items():
            if key == "file" and field_name == "filename" and isinstance(item, str):
                item = self.redact_text(item, vault, active_profile, restorable=restorable)
            elif off:
                pass
            elif field_name in shape and isinstance(item, str):
                item = self._redact_reference_field(field_name, item, vault, active_profile, restorable)
            else:
                item = self._redact_unexpected(item, vault, active_profile, 0, 20, f"{key}.{field_name}", restorable)
            redacted[field_name] = item
        return redacted

    def redact_key_text(
        self,
        key: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        restorable: bool = True,
    ) -> Tuple[str, int]:
        """(key with its high-confidence spans tokenised, span count); unchanged when none."""
        working, spans = self.detect_key_spans(key, active_profile)
        if not spans:
            return key, 0
        mint = _token_minter(vault, restorable)
        result = working
        for start, end, entity_type, matched_text in reversed(spans):
            result = result[:start] + mint(matched_text, entity_type) + result[end:]
        return result, len(spans)

    def _redact_key(
        self,
        key: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool = True,
    ) -> Any:
        """The key itself when it carries nothing detectable, else its redacted text."""
        if _is_structural_key(key):
            return key
        return self.redact_key_text(key, vault, active_profile, restorable)[0]

    def _rename_pii_keys(
        self,
        node: Dict[str, Any],
        skip: frozenset[str],
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool = True,
    ) -> Dict[str, Any]:
        """A copy of `node` whose keys outside `skip` are scanned; values are untouched."""
        renamed: Dict[str, Any] = {}
        changed = False
        for key, value in node.items():
            new_key = key if key in skip else self._redact_key(key, vault, active_profile, restorable)
            if new_key != key:
                changed = True
                while new_key in renamed or new_key in node:
                    new_key = f"{new_key}_"
            renamed[new_key] = value
        return renamed if changed else node

    def _redact_unexpected(
        self,
        value: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        json_path: str,
        restorable: bool = True,
    ) -> Any:
        """Scans a value the shape walk did not expect, instead of passing it through.

        The shape walk owns the keys in _TARGETED_PAYLOAD_KEYS and deep redaction skips
        them, so a value of a type the walk does not handle (a string where a block was
        expected, an object where a list was) is scanned here or reaches the provider in
        clear. A provider may reject the shape, but only after it has received the body.
        """
        if depth > max_depth:
            raise ValueError("Maximum payload nesting depth exceeded")
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            if _TOKEN_ID_PATH.fullmatch(json_path) or not _path_scans_numbers(json_path):
                return value  # token ids in `prompt` / embeddings `input`; schema numbers
            return self._redact_number(value, vault, active_profile, restorable)
        if isinstance(value, str):
            return self.redact_text(value, vault, active_profile, restorable=restorable)
        if isinstance(value, list):
            return [
                self._redact_unexpected(item, vault, active_profile, depth + 1, max_depth, f"{json_path}[{index}]", restorable)
                for index, item in enumerate(value)
            ]
        if isinstance(value, dict):
            # The same rules as any other field: media payloads by shape, opaque ids and
            # signatures, operator- and policy-protected keys all go out unchanged.
            copy = value.copy()
            self._redact_remaining_fields(
                copy, frozenset(), vault, active_profile, depth, max_depth, json_path, restorable,
                scan_numbers=_path_scans_numbers(json_path),
            )
            return copy
        return value

    def _redact_function_object(
        self,
        function: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        json_path: str,
    ) -> Any:
        """Redacts a `function` / `function_call` object: `arguments` text, then every other field.

        `arguments` is JSON text when a client follows the API, and is scanned as a string.
        An object or list there, or a `function` that is not an object, is scanned too.
        """
        if not isinstance(function, dict):
            return self._redact_unexpected(function, vault, active_profile, depth, max_depth, json_path)
        fn_copy = function.copy()
        arguments = fn_copy.get("arguments")
        if isinstance(arguments, str):
            fn_copy["arguments"] = self.redact_text(arguments, vault, active_profile)
        elif arguments is not None:
            fn_copy["arguments"] = self._redact_unexpected(
                arguments, vault, active_profile, depth + 1, max_depth, f"{json_path}.arguments"
            )
        self._redact_remaining_fields(
            fn_copy, _FUNCTION_HANDLED_KEYS, vault, active_profile, depth, max_depth, json_path
        )
        return fn_copy

    def _redact_tool_call(
        self,
        tool_call: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
    ) -> Any:
        """Redacts one entry of a message's `tool_calls`, a copy of it."""
        if not isinstance(tool_call, dict):
            return self._redact_unexpected(tool_call, vault, active_profile, depth, max_depth, "messages.tool_calls")
        tc_copy = tool_call.copy()
        if "function" in tc_copy:
            tc_copy["function"] = self._redact_function_object(
                tc_copy["function"], vault, active_profile, depth + 1, max_depth, "messages.tool_calls.function"
            )
        # A custom (free-form) tool call carries its text in `custom.input`, not in
        # `function.arguments`.
        if "custom" in tc_copy:
            custom = tc_copy["custom"]
            if isinstance(custom, dict):
                custom_copy = custom.copy()
                if isinstance(custom_copy.get("input"), str):
                    custom_copy["input"] = self.redact_text(custom_copy["input"], vault, active_profile)
                elif custom_copy.get("input") is not None:
                    custom_copy["input"] = self._redact_unexpected(
                        custom_copy["input"], vault, active_profile, depth + 2, max_depth, "messages.tool_calls.custom.input"
                    )
                self._redact_remaining_fields(
                    custom_copy, _CUSTOM_TOOL_CALL_HANDLED_KEYS, vault, active_profile,
                    depth + 1, max_depth, "messages.tool_calls.custom",
                )
                tc_copy["custom"] = custom_copy
            else:
                tc_copy["custom"] = self._redact_unexpected(
                    custom, vault, active_profile, depth + 1, max_depth, "messages.tool_calls.custom"
                )
        # Whatever kind of call comes next is scanned too.
        self._redact_remaining_fields(
            tc_copy, _TOOL_CALL_HANDLED_KEYS, vault, active_profile, depth, max_depth, "messages.tool_calls"
        )
        return tc_copy

    def _redact_message_block(
        self,
        block: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        role: str,
        restorable: bool,
        depth: int,
        max_depth: int,
    ) -> Any:
        """Redacts one content block of a chat message, a copy of it."""
        if not isinstance(block, dict):
            return self._redact_unexpected(block, vault, active_profile, depth, max_depth, "messages.content", restorable)
        block_copy = block.copy()
        if "text" in block_copy and isinstance(block_copy["text"], str):
            text_val = block_copy["text"]
            if role in ("tool", "function"):
                text_val = INDIRECT_PROMPT_INJECTION_PATTERN.sub("[SYSTEM_OVERRIDE_BLOCKED]", text_val)
            block_copy["text"] = self.redact_text(text_val, vault, active_profile, restorable=restorable)
        if block_copy.get("type") == "document":
            self._redact_document_block(block_copy, vault, active_profile, restorable)
        # A replayed tool call carries its arguments as a JSON object in `input`: `tool_use`,
        # and also `server_tool_use` (web search, code execution) and `mcp_tool_use`.
        # `input` is a handled key, so every block that has one is scanned here.
        if "input" in block_copy:
            block_copy["input"] = self._redact_tool_input(block_copy["input"], vault, active_profile)
        # An Anthropic tool_result nests its own content, as a string or as further blocks.
        if "content" in block_copy:
            block_copy["content"] = self._redact_nested_content(
                block_copy["content"], vault, active_profile, restorable=restorable
            )
        self._redact_remaining_fields(
            block_copy, _block_handled_keys(block_copy), vault, active_profile,
            depth, max_depth, "messages.content", restorable,
        )
        return block_copy

    def _redact_remaining_fields(
        self,
        node: Dict[str, Any],
        handled: frozenset[str],
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        json_path: str,
        restorable: bool = True,
        scan_numbers: bool = True,
        references: Optional[frozenset[str]] = None,
    ) -> None:
        """Scans, in place, every field of `node` the shape walk did not handle.

        The default is to scan, like `redact_model_originated_tree` on the reply path: a walk
        that follows known shapes forwards whatever field a provider adds next. Skipped:
        `handled` and operator- and policy-protected keys. Read by the structured detectors
        only (_redact_reference_field): a string under a built-in structural key, under a
        handled key in `references` (by default those of _REFERENCE_HANDLED_KEYS in `handled`;
        the caller passes the ones it scanned itself), under _OPAQUE_MESSAGE_KEYS, and the
        fields of a media payload (_redact_media). Below the direct fields every key is walked.
        Text under _REPLAYED_TEXT_KEYS is scanned whole; anything else past the blob ceiling
        gets the unmapped-blob treatment, as deep redaction does.
        """
        explicit = _explicit_keys()
        protected = DEFAULT_PROTECTED_PAYLOAD_KEYS | explicit
        if references is None:
            references = handled & _REFERENCE_HANDLED_KEYS
        for key, value in node.items():
            if _skips_whole_value(key, value, protected):
                if _is_named_structure(key, value, explicit):
                    node[key] = self._redact_reference_field(key, value, vault, active_profile, restorable)
                continue
            if _is_numeric_setting(key, value):
                continue
            if key in handled:
                if key in _TEXT_VALUED_HANDLED_KEYS and isinstance(value, (dict, list)):
                    node[key] = self._redact_unexpected(
                        value, vault, active_profile, depth + 1, max_depth, f"{json_path}.{key}", restorable
                    )
                elif key in references and isinstance(value, str):
                    node[key] = self._redact_reference_field(key, value, vault, active_profile, restorable)
                continue
            if _is_media_field(key, value, lambda text: bool(self.detect_spans(text, active_profile, formats_of_1_8=True))):
                node[key] = self._redact_media(key, value, vault, active_profile, restorable)
                continue
            if key in _OPAQUE_MESSAGE_KEYS and isinstance(value, str):
                node[key] = self._redact_reference_field(key, value, vault, active_profile, restorable)
                continue
            node[key] = self._deep_redact(
                value,
                vault,
                active_profile,
                protected,
                None if key in _REPLAYED_TEXT_KEYS and isinstance(value, str) else settings.PAYLOAD_MAX_REDACT_STRING_LENGTH,
                depth + 1,
                max_depth,
                f"{json_path}.{key}",
                restorable=restorable,
                text_keys=_REPLAYED_TEXT_KEYS,
                reference_keys=_NESTED_REFERENCE_KEYS,
                scan_numbers=scan_numbers and key not in NO_NUMBER_SCAN_KEYS,
            )
        # Keys are forwarded too: an identifier used as a field name is scanned.
        renamed = self._rename_pii_keys(node, protected | handled, vault, active_profile, restorable)
        if renamed is not node:
            node.clear()
            node.update(renamed)

    def _deep_redact(
        self,
        node: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        protected: frozenset[str],
        max_string_length: Optional[int],
        depth: int,
        max_depth: int,
        json_path: str = "",
        keys_are_names: bool = False,
        one_way_keys: frozenset[str] = frozenset(),
        restorable: bool = True,
        text_keys: frozenset[str] = frozenset(),
        reference_keys: frozenset[str] = frozenset(),
        scan_numbers: bool = True,
    ) -> Any:
        """Redacts every string beneath `node`, skipping structure and opaque blobs.

        `max_string_length` None means the subtree is text with no blobs in it: every
        string is scanned in full, whatever its length or prefix. Otherwise a string
        goes to the unmapped-blob policy only when _is_blob says it is an attachment (a
        base64 `data:` URI, or a base64 run past `max_string_length`); text of any length
        is scanned in full.

        `keys_are_names` marks a dict whose keys are property names (the value of a
        `_SCHEMA_NAME_MAPS` keyword) rather than keywords, so protected keys do not apply
        to them.

        Strings under a keyword in `one_way_keys` are redacted one-way (`restorable` is
        False below it). Inside schema data (`_SCHEMA_VALUE_KEYWORDS`) no key is a
        keyword, so none is one-way there.

        A string directly under a key in `text_keys` is scanned in full, past the blob
        ceiling too. A string directly under a key in `reference_keys` goes out unchanged;
        an object under the same name is walked.

        `scan_numbers` False (below a schema keyword or schema container, see
        NO_NUMBER_SCAN_KEYS) leaves every number in the subtree unchanged.
        """
        if depth > max_depth:
            raise ValueError("Maximum payload nesting depth exceeded")

        if isinstance(node, str):
            if _is_base64_data_uri(node):
                return self._redact_data_uri(
                    node, vault, active_profile, restorable, json_path, unclaimed=max_string_length is not None
                )
            if max_string_length is not None and _is_blob(node, max_string_length):
                return self._handle_unmapped_blob(node, json_path, active_profile)
            return self.redact_text(node, vault, active_profile, restorable=restorable)

        if isinstance(node, dict):
            redacted: Dict[str, Any] = {}
            for key, value in node.items():
                structural = not keys_are_names and _skips_whole_value(key, value, protected)
                if structural or (key in reference_keys and isinstance(value, str)):
                    new_value = (
                        self._redact_reference_field(key, value, vault, active_profile, restorable)
                        if not structural or _is_named_structure(key, value)
                        else value
                    )
                elif not keys_are_names and (key in _TOKEN_ID_KEYS or _is_numeric_setting(key, value)):
                    new_value = value
                elif (
                    not keys_are_names
                    and key in _INLINE_MEDIA_KEYS
                    and _is_media_field(key, value, lambda text: bool(self.detect_spans(text, active_profile, formats_of_1_8=True)))
                ):
                    new_value = self._redact_media(key, value, vault, active_profile, restorable)
                else:
                    new_value = self._deep_redact(
                        value,
                        vault,
                        active_profile,
                        (
                            _protected_inside_schema_data(protected)
                            if not keys_are_names and key in _SCHEMA_VALUE_KEYWORDS
                            else protected
                        ),
                        None if key in text_keys and isinstance(value, str) else max_string_length,
                        depth + 1,
                        max_depth,
                        f"{json_path}.{key}" if json_path else key,
                        keys_are_names=not keys_are_names and key in _SCHEMA_NAME_MAPS,
                        one_way_keys=(
                            frozenset()
                            if not keys_are_names and key in _SCHEMA_VALUE_KEYWORDS
                            else one_way_keys
                        ),
                        restorable=restorable and (keys_are_names or key not in one_way_keys),
                        text_keys=text_keys,
                        reference_keys=reference_keys,
                        scan_numbers=scan_numbers and (keys_are_names or key not in NO_NUMBER_SCAN_KEYS),
                    )
                # A key is forwarded like a value: an email or card number used as a key
                # (or as a schema property name) is scanned. Structural keywords are not.
                new_key = key if structural else self._redact_key(key, vault, active_profile, restorable)
                if new_key != key:
                    while new_key in redacted or new_key in node:
                        new_key = f"{new_key}_"
                redacted[new_key] = new_value
            return redacted

        if isinstance(node, list):
            return [
                self._deep_redact(
                    item,
                    vault,
                    active_profile,
                    protected,
                    max_string_length,
                    depth + 1,
                    max_depth,
                    f"{json_path}[{index}]",
                    one_way_keys=one_way_keys,
                    restorable=restorable,
                    text_keys=text_keys,
                    reference_keys=reference_keys,
                    scan_numbers=scan_numbers,
                )
                for index, item in enumerate(node)
            ]

        if isinstance(node, (int, float)) and scan_numbers:
            return self._redact_number(node, vault, active_profile, restorable)

        return node

    def _redact_data_uri(
        self,
        value: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool,
        json_path: str,
        unclaimed: bool = True,
    ) -> str:
        """A base64 data: URI outside a known media field, by what _classify_data_uri finds.

        - A payload that is not valid base64 is text and is scanned as it stands.
        - Where there is no blob handling (tool definitions, replayed text), anything that is
          not text is scanned as before: decoded if UTF-8, else as it stands. A file can be
          rewritten there, as on 1.7.3.
        - In an `unclaimed` field (one with blob handling), a file and other binary are blobs
          (_handle_unmapped_blob): the policy, the edge check and the audit record. A file is
          forwarded byte for byte unless the edge check finds a value.
        - Text is decoded and scanned in full. If anything is found the URI is rebuilt around
          the redacted text, in the same encoding; otherwise it goes out unchanged. Under
          UNMAPPED_BLOB_POLICY=block it is refused in an `unclaimed` field, as an attachment
          there is.
        """
        prefix, payload = _data_uri_payload(value) or ("", "")
        kind, decoded, codec = _classify_data_uri(prefix, payload)
        if kind == "plain":
            return self.redact_text(value, vault, active_profile, restorable=restorable)
        if not unclaimed and kind != "text":
            # No blob handling here (tool definitions, replayed text): scanned as before, a
            # file too. UTF-8 bytes are decoded and scanned; anything else is scanned as it
            # stands. Text with a file signature in front is still found.
            urlsafe = bool(_base64_alphabet(payload))
            try:
                decoded = (_decode_base64(payload, urlsafe) or b"\xff").decode("utf-8")
            except UnicodeDecodeError:
                return self.redact_text(value, vault, active_profile, restorable=restorable)
            kind, codec = "text", "utf-8"
        if kind in ("file", "binary"):
            # A blob: the policy, the edge check and the audit record, as for any other blob.
            # A file is never scanned whole as text.
            return self._handle_unmapped_blob(value, json_path, active_profile)
        if unclaimed and settings.UNMAPPED_BLOB_POLICY == "block":
            raise UnmappedBlobError(json_path or "<root>", len(value))
        redacted_prefix = self.redact_text(prefix, vault, active_profile, restorable=restorable)
        redacted_text, found = self.redact_text_counted(decoded or "", vault, active_profile, restorable)
        if not found:
            return value if redacted_prefix == normalize_and_desmuggle(prefix) else redacted_prefix + payload
        # Latin-1 cannot hold every character NFKC can produce (µ becomes Greek mu); those
        # become "?" in a file whose personal data was replaced anyway. UTF-16 is written
        # back with a byte order mark, in this machine's byte order.
        encoded = base64.b64encode(
            redacted_text.encode(codec, errors="replace"), altchars=b"-_" if _base64_alphabet(payload) else None
        )
        return redacted_prefix + encoded.decode("ascii")

    def _handle_unmapped_blob(
        self,
        blob: str,
        json_path: str,
        active_profile: Optional[CompiledProfile] = None,
    ) -> str:
        """Applies UNMAPPED_BLOB_POLICY to a blob in a field no policy claims.

        Only blobs arrive here: a base64 `data:` URI of binary data or of a known file
        format (see _redact_data_uri), or a base64 run longer than the ceiling (_is_blob). Text
        of any length is scanned in full instead.

        The blob's edges are inspected first to avoid skipping limits, which tells an
        attacker how much padding to add. Measured: a 12 KB base64 blob carrying an
        email at its head was caught before hitting the base64 character limit.
        The interior is not decoded; this bound avoids the cost of full inspection.

        A base64 `data:` URI goes through the same policy, edge probe and audit record.
        Media in a known media field never arrives here (see _is_media_field).
        """
        policy = settings.UNMAPPED_BLOB_POLICY
        if policy == "block":
            raise UnmappedBlobError(json_path or "<root>", len(blob))

        # `skip` is an explicit opt-out.
        if policy == "skip":
            return blob

        # A data: URI is probed on its payload, so the probe is aligned to base64 framing,
        # and on its prefix, which is text.
        parts = _data_uri_payload(blob)
        prefix, body = parts if parts is not None else ("", blob)
        # Align tail offset to the blob's 4-character framing (like oversized base64).
        # An unaligned slice decodes to a shifted smear, causing tail PII to be missed.
        tail_offset = max(0, len(body) - BLOB_BOUNDARY_SCAN_CHARS)
        tail_offset -= tail_offset % 4
        # Joined with a newline so a match cannot straddle the seam.
        probe = prefix + "\n" + body[:BLOB_BOUNDARY_SCAN_CHARS] + "\n" + body[tail_offset:]

        # A known file: the prefix and the text in its first and last 4 KB (a JPEG comment,
        # PDF metadata), with the trusted Tier 1 patterns only (_file_text_span_counts).
        file_text = _file_text(body) if parts is not None else None
        if file_text is not None:
            probe = prefix + "\n" + file_text

        # Tier 1 and the decoders only. The entropy tier fires on random base64 every time,
        # so with it a real image or PDF was always replaced by the marker below; the name
        # model is trained on prose, not on base64.
        try:
            # What 1.8.0 found: no format added since changes what happens to a blob.
            spans = self.detect_spans(probe, active_profile, tier1_only=True, formats_of_1_8=True)
            if file_text is not None:
                spans = [span for span in spans if _file_text_span_counts(span, probe)]
            edge_scan = "pii_found" if spans else "clean"
        except ScanBudgetExceeded:
            raise  # a deliberate limit: the request is refused, not forwarded past it
        except Exception:  # noqa: BLE001  # nosec B110
            # A probe failure must not take down the request.
            # No path in the log: object keys along it can carry the very data being scanned.
            logger.warning("Unmapped-blob edge scan failed")
            edge_scan = "failed"

        AuditLogger.log_unmapped_blob(
            json_path=safe_json_path(json_path or "<root>"),
            size_bytes=len(blob),
            # Different events for telemetry.
            edge_scan=edge_scan,
        )

        if edge_scan == "pii_found":
            # Return a FIXED marker. Minting a vault token would hash and retain the
            # entire blob in plaintext in Redis, making the payload size bound pointless.
            return "[UNMAPPED_BLOB_PII_REDACTED]"

        return blob

    def _redact_nested_content(
        self,
        content: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        max_depth: int = 8,
        restorable: bool = True,
    ) -> Any:
        """Redacts a tool_result's own content, a string or further blocks.

        `restorable` is False inside a system or developer turn, for every level below it.

        Nesting past `max_depth` raises rather than stopping: the blocks below the bound
        would otherwise reach the provider unredacted. The error is the same one the
        payload walk raises, which the API turns into a 400.
        """
        if isinstance(content, str):
            return self.redact_text(content, vault, active_profile, restorable=restorable)
        if isinstance(content, dict):
            # One block where a list was expected: scanned as a one-block list.
            return self._redact_nested_content([content], vault, active_profile, max_depth, restorable)[0]
        if not isinstance(content, list):
            return self._redact_unexpected(content, vault, active_profile, 0, 20, "tool_result.content", restorable)

        root: List[Any] = [block.copy() if isinstance(block, dict) else block for block in content]
        pending: List[Tuple[List[Any], int]] = [(root, 0)]
        cursor = 0
        while cursor < len(pending):
            blocks, depth = pending[cursor]
            cursor += 1
            for position, block in enumerate(blocks):
                if not isinstance(block, dict):
                    blocks[position] = self._redact_unexpected(
                        block, vault, active_profile, 0, 20, "tool_result.content", restorable
                    )
                    continue
                if isinstance(block.get("text"), str):
                    block["text"] = self.redact_text(block["text"], vault, active_profile, restorable=restorable)
                if block.get("type") == "document":
                    self._redact_document_block(block, vault, active_profile, restorable)
                if "input" in block:
                    block["input"] = self._redact_tool_input(block["input"], vault, active_profile)
                self._redact_remaining_fields(
                    block, _block_handled_keys(block), vault, active_profile, 0, 20, "tool_result.content",
                    restorable,
                )
                nested = block.get("content")
                if isinstance(nested, dict):
                    # One block where a list was expected. Walked through a one-element
                    # holder so the object keeps its shape; the walk edits it in place.
                    if depth + 1 >= max_depth:
                        raise ValueError("Maximum payload nesting depth exceeded")
                    single = nested.copy()
                    block["content"] = single
                    pending.append(([single], depth + 1))
                elif isinstance(nested, str):
                    block["content"] = self.redact_text(nested, vault, active_profile, restorable=restorable)
                elif isinstance(nested, list) and nested:
                    if depth + 1 >= max_depth:
                        raise ValueError("Maximum payload nesting depth exceeded")
                    copied = [item.copy() if isinstance(item, dict) else item for item in nested]
                    block["content"] = copied
                    pending.append((copied, depth + 1))
                blocks[position] = block
        return root

    def _redact_text_blocks(
        self,
        blocks: List[Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        restorable: bool = True,
    ) -> List[Any]:
        """Redacts the `text` of every content block, then the block's other fields."""
        redacted: List[Any] = []
        for block in blocks:
            if not isinstance(block, dict):
                redacted.append(self._redact_unexpected(block, vault, active_profile, 0, 20, "content", restorable))
                continue
            block_copy = block.copy()
            if isinstance(block_copy.get("text"), str):
                block_copy["text"] = self.redact_text(
                    block_copy["text"], vault, active_profile, restorable=restorable
                )
            self._redact_remaining_fields(
                block_copy, _TEXT_BLOCK_HANDLED_KEYS, vault, active_profile, 0, 20, "content", restorable
            )
            redacted.append(block_copy)
        return redacted

    def _redact_input_item(
        self,
        item: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        restorable: bool = True,
    ) -> Any:
        """Redacts one Responses API input item.

        A system or developer item is one-way whatever `restorable` says; see
        _PRIVILEGED_ROLES.
        """
        if isinstance(item, str):
            return self.redact_text(item, vault, active_profile, restorable=restorable)
        if not isinstance(item, dict):
            return self._redact_unexpected(item, vault, active_profile, 0, 20, "input", restorable)

        item_copy = item.copy()
        restorable = restorable and not _is_privileged_role(item_copy.get("role"))
        content = item_copy.get("content")
        if isinstance(content, str):
            item_copy["content"] = self.redact_text(content, vault, active_profile, restorable=restorable)
        elif isinstance(content, list):
            item_copy["content"] = self._redact_text_blocks(content, vault, active_profile, restorable)
        elif isinstance(content, dict):
            item_copy["content"] = self._redact_text_blocks([content], vault, active_profile, restorable)[0]

        # A replayed reasoning item quotes the conversation in its summary parts.
        summary = item_copy.get("summary")
        if isinstance(summary, list):
            item_copy["summary"] = self._redact_text_blocks(summary, vault, active_profile, restorable)
        elif summary is not None:
            item_copy["summary"] = self._redact_unexpected(summary, vault, active_profile, 0, 20, "input.summary", restorable)

        # function_call / mcp_call hold `arguments`, their outputs `output`, a
        # custom_tool_call holds its free-form `input`, and a code_interpreter_call its
        # `code`.
        for tool_field in ("arguments", "output", "input", "code"):
            if isinstance(item_copy.get(tool_field), str):
                item_copy[tool_field] = self.redact_text(
                    item_copy[tool_field], vault, active_profile, restorable=restorable
                )
            elif isinstance(item_copy.get(tool_field), list) and tool_field == "output":
                # A function_call_output can return a list of input_text / input_image parts.
                item_copy["output"] = self._redact_text_blocks(item_copy["output"], vault, active_profile, restorable)
            elif item_copy.get(tool_field) is not None:
                # These are handled keys, so an object or list here is scanned or not at all.
                item_copy[tool_field] = self._redact_unexpected(
                    item_copy[tool_field], vault, active_profile, 0, 20, f"input.{tool_field}", restorable
                )

        # A replayed code_interpreter_call carries what its code printed.
        outputs = item_copy.get("outputs")
        if outputs is not None and not isinstance(outputs, list):
            item_copy["outputs"] = self._redact_unexpected(outputs, vault, active_profile, 0, 20, "input.outputs", restorable)
        elif isinstance(outputs, list):
            item_copy["outputs"] = [
                self._redact_interpreter_output(entry, vault, active_profile, restorable) for entry in outputs
            ]

        self._redact_remaining_fields(
            item_copy, _INPUT_ITEM_HANDLED_KEYS, vault, active_profile, 0, 20, "input", restorable
        )
        return item_copy

    def _redact_interpreter_output(
        self,
        entry: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool,
    ) -> Any:
        """Redacts one code interpreter output: `logs` text, then every other field.

        An image output's `url` is the provider's own file reference: it gets the reference
        scan, like an id.
        """
        if not isinstance(entry, dict):
            return self._redact_unexpected(entry, vault, active_profile, 0, 20, "input.outputs", restorable)
        entry_copy = entry.copy()
        logs = entry_copy.get("logs")
        if isinstance(logs, str):
            entry_copy["logs"] = self.redact_text(logs, vault, active_profile, restorable=restorable)
        elif logs is not None:
            entry_copy["logs"] = self._redact_unexpected(logs, vault, active_profile, 1, 20, "input.outputs.logs", restorable)
        self._redact_remaining_fields(
            entry_copy, _INTERPRETER_OUTPUT_HANDLED_KEYS, vault, active_profile, 0, 20, "input.outputs", restorable
        )
        return entry_copy

    def _redact_prompt_object(
        self,
        prompt: Dict[str, Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        depth: int = 0,
        max_depth: int = 20,
    ) -> Dict[str, Any]:
        """Redacts a Responses API prompt object's `variables`, which are the caller's values.

        A variable is a string or a typed part; only `input_text` parts carry text. The
        stored prompt's `id` and `version` pass through.
        """
        variables = prompt.get("variables")
        if variables is None:
            return prompt
        if not isinstance(variables, dict):
            return {
                **prompt,
                "variables": self._redact_unexpected(variables, vault, active_profile, depth + 1, max_depth, "prompt.variables"),
            }
        redacted: Dict[str, Any] = {}
        for name, value in variables.items():
            if isinstance(value, str):
                value = self.redact_text(value, vault, active_profile)
            else:
                # A typed part (`input_text`, `input_image`, `input_file`) or anything else:
                # every field is scanned, with the media-shape and opaque-id checks, so an
                # image URL or file id goes out unchanged and text of any shape is scanned.
                value = self._redact_unexpected(value, vault, active_profile, depth + 1, max_depth, "prompt.variables")
            redacted[name] = value
        return {**prompt, "variables": redacted}

    def _redact_document_block(
        self,
        block: Dict[str, Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        restorable: bool = True,
    ) -> None:
        """Redacts an Anthropic document block in place: its text source, `title` and `context`.

        A `text` source holds its text in `data`; a `content` source holds a string or
        text blocks. Other sources pass through; see _TEXT_DOCUMENT_SOURCES.
        """
        for prose_key in ("title", "context"):
            if isinstance(block.get(prose_key), str):
                block[prose_key] = self.redact_text(block[prose_key], vault, active_profile, restorable=restorable)

        source = block.get("source")
        if source is None:
            return
        if not isinstance(source, dict):
            block["source"] = self._redact_unexpected(source, vault, active_profile, 1, 20, "document.source", restorable)
            return
        if isinstance(source.get("type"), str) and source["type"] in _MEDIA_SOURCE_NEEDS:
            # base64, url and file sources hold binary or a reference: read like media.
            block["source"] = self._redact_media("source", source, vault, active_profile, restorable)
            return
        # A text or content source, or a type this walk does not know: its text is scanned.
        source = source.copy()
        data = source.get("data")
        if isinstance(data, str):
            source["data"] = self.redact_text(data, vault, active_profile, restorable=restorable)
        elif data is not None:
            source["data"] = self._redact_unexpected(data, vault, active_profile, 2, 20, "document.source.data", restorable)
        content = source.get("content")
        if isinstance(content, str):
            source["content"] = self.redact_text(content, vault, active_profile, restorable=restorable)
        elif isinstance(content, list):
            source["content"] = self._redact_text_blocks(content, vault, active_profile, restorable)
        elif isinstance(content, dict):
            source["content"] = self._redact_text_blocks([content], vault, active_profile, restorable)[0]
        self._redact_remaining_fields(
            source, _DOCUMENT_SOURCE_HANDLED_KEYS, vault, active_profile, 1, 20, "document.source", restorable
        )
        block["source"] = source

    def _redact_tool_input(
        self,
        tool_input: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        max_depth: int = 20,
    ) -> Any:
        """Redacts every string in a tool call's JSON `input`, whatever its keys are called.

        No keys are protected here. They are the tool's own argument names, so a key that
        happens to be called `type` or `format` still holds a caller value.
        """
        return self._deep_redact(
            tool_input,
            vault,
            active_profile,
            frozenset(),
            settings.PAYLOAD_MAX_REDACT_STRING_LENGTH,
            0,
            max_depth,
            "tool_use.input",
        )


pii_engine = PIIEngine()
