"""Enterprise 3-Tier PII Detection & Redaction Engine.

Implements a high-throughput multi-tier detection cascade:
- Tier 1: Microsecond pre-compiled DFA regular expressions for structured secrets & numbers.
- Tier 2: Shannon Entropy filter (tau_H >= 4.5 bits/symbol) for unformatted raw cryptographic keys.
- Tier 3: Contextual Named Entity Recognition (NER) via a loaded ONNX model, a name-detection
  service the operator runs (NER_PLUGIN_URL, engines/ner_plugin.py), both, or nothing at all.
"""

from __future__ import annotations

import base64
import bisect
import codecs
import contextvars
import dataclasses
import difflib
import functools
import html
import ipaddress
import itertools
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
from typing import Any, Callable, Collection, Dict, Iterable, Iterator, List, Optional, Set, Tuple
from urllib.parse import unquote, unquote_to_bytes

import yaml
from pydantic import BaseModel

import llm_shield_proxy.engines.european_addresses as european_addresses
from llm_shield_proxy.core.config import DEFAULT_PROTECTED_PAYLOAD_KEYS as DEFAULT_PROTECTED_PAYLOAD_KEYS
from llm_shield_proxy.core.config import request_policy_ctx as request_policy_ctx
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.config_schema import CustomRegexConfig
from llm_shield_proxy.core.written_text import between, changes
from llm_shield_proxy.engines import ner_plugin, onnx_names, redaction_choices, scan_cache, sent_values, syntax_hashes
from llm_shield_proxy.engines.citizen_numbers import (
    BSN,
    BSN_AFTER_LABEL,
    BSN_LABEL,
    BSN_NAME,
    BSN_PARTS,
    DE_TAX_ID,
    DE_TAX_ID_AFTER_LABEL,
    DE_TAX_ID_LABEL,
    DE_TAX_ID_NAME,
    DE_TAX_ID_PARTS,
    NIP,
    NIP_AFTER_LABEL,
    NIP_LABEL,
    NIP_NAME,
    NIP_PARTS,
    PESEL,
    PESEL_AFTER_LABEL,
    PESEL_LABEL,
    PESEL_NAME,
    PESEL_PARTS,
    bsn_after_label,
    bsn_ok,
    bsn_stand_in,
    de_tax_id_after_label,
    de_tax_id_ok,
    de_tax_id_stand_in,
    nip_after_label,
    pesel_after_label,
    pesel_ok,
    pesel_stand_in,
)
from llm_shield_proxy.engines.confusables import CONFUSABLE_TO_ASCII
from llm_shield_proxy.engines.french_nir import (
    NIR,
    NIR_AFTER_LABEL,
    NIR_ANY,
    NIR_GATE,
    NIR_LABEL,
    NIR_LABEL_PARTS,
    NIR_NAME,
    nir,
    nir_after_label,
    nir_ok,
    nir_stand_in,
)
from llm_shield_proxy.engines.json_text import (
    DecodedCopy,
    before_an_escaped_quote,
    decoded_copy,
    is_json,
    joined,
    keep_escapes,
    keep_json,
    run_in_json,
    runs_in_json,
    written_in_json,
)
from llm_shield_proxy.engines.known_phone_forms import (
    ESCAPED_SPACE,
    MORE_PHONE_WORD_PARTS,
    MORE_PHONE_WORDS,
    NATIONAL_PHONE,
    NATIONAL_PHONE_GATE,
    national_phone,
    phones_near_a_word,
    says_another_kind,
)
from llm_shield_proxy.engines.known_values import KnownValues, ValueIndex, with_known
from llm_shield_proxy.engines.national_ids import (
    CODICE_FISCALE,
    CODICE_FISCALE_AFTER_LABEL,
    CODICE_FISCALE_ANY,
    CODICE_FISCALE_GATE,
    CODICE_FISCALE_LABEL,
    CODICE_FISCALE_NAME,
    DNI,
    DNI_AFTER_LABEL,
    DNI_ANY,
    DNI_GATE,
    DNI_LABEL,
    DNI_LABEL_PARTS,
    DNI_NAME,
    codice_fiscale,
    codice_fiscale_after_label,
    codice_fiscale_ok,
    codice_fiscale_stand_in,
    dni,
    dni_after_label,
    dni_ok,
    dni_stand_in,
)
from llm_shield_proxy.engines.redaction_choices import ENCODED_TYPES, NEVER_ALLOWED_TYPES
from llm_shield_proxy.engines.remaining_vat_numbers import (
    OTHER_VAT_AFTER_LABEL,
    OTHER_VAT_ANY,
    OTHER_VAT_COUNTRIES,
    OTHER_VAT_GATE,
    OTHER_VAT_LABEL,
    OTHER_VAT_LABEL_PARTS,
    OTHER_VAT_NAME,
    OTHER_VAT_WITH_COUNTRY_CODE,
    eu_vat_stand_in,
    other_vat_after_label,
    other_vat_check_ok,
    other_vat_with_country_code,
)
from llm_shield_proxy.engines.reply_urls import note_own_urls
from llm_shield_proxy.engines.same_value import ShortHashes, is_hash
from llm_shield_proxy.engines.vat_numbers import (
    VAT_AFTER_LABEL,
    VAT_ANY,
    VAT_COUNTRIES,
    VAT_GATE,
    VAT_LABEL,
    VAT_LABEL_PARTS,
    VAT_NAME,
    VAT_WITH_COUNTRY_CODE,
    vat_after_label,
    vat_check_ok,
    vat_stand_in,
    vat_with_country_code,
)
from llm_shield_proxy.engines.vault import COUNTRY_CODE, Vault, json_escape_ends_at, made_up_by
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.observability.tracing import tracer
from llm_shield_proxy.security.tied_values import (
    KEY_IN_A_HEADING,
    Listing,
    in_a_column,
    is_a_spaced_setting,
    value_after,
)
from llm_shield_proxy.security.written_passwords import find as find_written_passwords
from llm_shield_proxy.security.written_passwords import possible as may_hold_a_written_password

# isort: split
from llm_shield_proxy.engines import id_documents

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
# A joiner that is part of the writing: in an emoji of several, and in a word of Arabic, Persian, an Indian
# language, Burmese or Khmer. One between two such characters hides no text, as a run of them could.
_EMOJI = "\u2190-\u2bff\ufe0f\U0001f000-\U0001faff"
_JOINED_LETTERS = "\u0620-\u065f\u066e-\u06ef\u06fa-\u06ff\u0750-\u077f\u08a0-\u08ff\u0900-\u0dff\u1000-\u109f\u1780-\u17d3"
_WRITTEN_JOINER: re.Pattern[str] = re.compile(
    f"(?<=[{_EMOJI}])\u200d(?=[{_EMOJI}])"
    f"|(?<=[{_JOINED_LETTERS}])[\u200c\u200d](?=[{_JOINED_LETTERS}])"
    # The mark at the start of a file, which Visual Studio writes, at the start of its first line as an agent shows it: an edit
    # of a file without it does not fit. One alone hides no text.
    + "|(?:\\A|(?<=[\n\t\u2192+\"]))\ufeff(?=[\x20-\x7e])"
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
_PERCENT_RUN_DELIMITERS = r"\s\"'<>{}\[\],;()"
PERCENT_RUN_PATTERN: re.Pattern[str] = re.compile(f"[^{_PERCENT_RUN_DELIMITERS}]+")
_PERCENT_RUN_IN_JSON = run_in_json(_PERCENT_RUN_DELIMITERS)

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
_ENTITY_RUN_IN_JSON = run_in_json(r" \t\r\n\f\v\"'<>{}\[\](),")


def _percent_runs(text: str) -> Iterator[Tuple[int, int]]:
    """The runs of `text` that can hold a percent escape, in JSON text without the escapes around them."""
    if "%" not in text:
        return
    runs = runs_in_json(text, _PERCENT_RUN_IN_JSON)
    for start, end in runs or (run.span() for run in PERCENT_RUN_PATTERN.finditer(text)):
        yield start, before_an_escaped_quote(text, start, end)


def _entity_runs(text: str) -> Iterator[Tuple[int, int]]:
    """The runs of `text` around its HTML entities, in JSON text without the escapes around them."""
    if HTML_ENTITY_PATTERN.search(text) is None:
        return
    runs = runs_in_json(text, _ENTITY_RUN_IN_JSON)
    if runs is not None:
        yield from (run for run in runs if HTML_ENTITY_PATTERN.search(text, *run))
        return
    end = -1
    for entity in HTML_ENTITY_PATTERN.finditer(text):
        if entity.start() < end:
            continue  # already inside a run this loop captured
        start, end = entity.span()
        while start > 0 and text[start - 1] not in _ENTITY_RUN_DELIMITERS:
            start -= 1
        while end < len(text) and text[end] not in _ENTITY_RUN_DELIMITERS:
            end += 1
        yield start, before_an_escaped_quote(text, start, end)


# Indirect prompt injection override patterns in tool / retrieval contexts. The request walk
# applies it (engines/request_walk.py, INJECTION_FILTER_ROLES).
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
_AFTER_A_CARD = " -\u2010\u2011\u2012\u2013\u2014\u2212" + "".join(_DASHES_ADDED)  # _DASH, and a space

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
# escape (backslash + b, f, n, r or t, or backslash + u and four hex digits) is not a word character
# before a value, and a value does not start on it. After two backslashes and more it is no word
# character either: source code or JSON inside JSON text writes its line breaks so.
# Any other backslash is a boundary, as above: "C:\export\123-45-6789.pdf" still holds an SSN.
# These forms cost more per character, so they are used only on text that holds a backslash
# (_escape_aware).
#
# Decoded text can hold the same characters without being JSON: "C:\temp\nancy@example.com",
# "CORP\u1234@corp.example.com". So each pattern is also scanned in a form that matches only
# where the pattern as it was would start on such an escape letter, and the match includes the
# backslash (_on_an_escape). The value is then replaced whole, with the escape before it. In a
# request text, an escape that spells white space or a control character is not part of the value
# unless the text before it reads as a path, and keep_escapes leaves it in place. Any other goes into
# the placeholder, which holds no backslash, so JSON stays valid and restoring the value puts the
# escape back.
# What follows the backslash of an escape. _WORD_CHAR_NOT_ENDING_AN_ESCAPE spells it out again,
# one lookbehind per width (a lookbehind has a fixed width): change the two together.
_ESCAPE_BODY = r"(?:[bfnrt]|u[0-9A-Fa-f]{4})"
_WORD_CHAR_NOT_ENDING_AN_ESCAPE = r"(?<!\\[bfnrt])(?<!\\u[0-9A-Fa-f]{4})"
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
# The lengths each of these networks uses. A number inside a longer one, or a bare number in a
# header or a URL, counts as a card only at one of them.
_CARD_LENGTHS: Tuple[Tuple[Tuple[str, ...], frozenset[int]], ...] = (
    (("34", "37"), frozenset({15})),
    (("4",), frozenset({13, 16, 19})),
    (("51", "52", "53", "54", "55"), frozenset({16})),
    (("2",), frozenset({16})),  # Mastercard 2-series; _is_payment_iin checks the range
    (("6011", "64", "65", "62", "35"), frozenset({16, 17, 18, 19})),
    (("30", "36", "38", "39"), frozenset({14, 15, 16, 17, 18, 19})),
)
# Other networks. A number of theirs counts as a card only by its length and its Luhn digit.
_OTHER_CARD_LENGTHS: Tuple[Tuple[Tuple[str, ...], frozenset[int]], ...] = (
    (  # Maestro
        ("5018", "5020", "5038", "5893", "6304", "6759", "6761", "6762", "6763"),
        frozenset({13, 14, 15, 16, 17, 18, 19}),
    ),
    (("2200", "2201", "2202", "2203", "2204"), frozenset({16, 17, 18, 19})),  # Mir
    (("60", "81", "82", "508"), frozenset({16})),  # RuPay
    (("4903", "4905", "4911", "4936"), frozenset({18})),  # Switch
)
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
class _Linear:
    """A pattern that reads each part of the text once.

    `regex` also takes a part of the text in which no match can start. Such a match has no
    group 1 and is dropped.
    Acts as the compiled pattern for the calls the engine makes.
    """

    __slots__ = ("regex", "pattern", "flags")

    def __init__(self, regex: re.Pattern[str]) -> None:
        self.regex, self.pattern, self.flags = regex, regex.pattern, regex.flags

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        return (match for match in self.regex.finditer(text) if match.group(1) is not None)

    def search(self, text: str) -> Optional[re.Match[str]]:
        return next(self.finditer(text), None)

    def match(self, text: str, pos: int = 0) -> Optional[re.Match[str]]:
        match = self.regex.match(text, pos)
        return match if match is not None and match.group(1) is not None else None


class _Between:
    """The text from `first` up to the next `last`, both included, found with str.find.

    Acts as a compiled pattern for the calls the engine makes. `pattern` is only its name.
    """

    __slots__ = ("first", "last", "pattern")

    def __init__(self, first: str, last: str) -> None:
        self.first, self.last, self.pattern = first, last, f"{first} ... {last}"

    def match(self, text: str, pos: int = 0) -> Optional["_Found"]:
        end = text.find(self.last, pos + len(self.first)) if text.startswith(self.first, pos) else -1
        return _Found(text, pos, end + len(self.last)) if end >= 0 else None

    def finditer(self, text: str) -> Iterator["_Found"]:
        start = text.find(self.first)
        # Without a `last` after one `first` there is none after a later one.
        while start >= 0 and (found := self.match(text, start)) is not None:
            yield found
            start = text.find(self.first, found.end())

    def search(self, text: str) -> Optional["_Found"]:
        return next(self.finditer(text), None)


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
            # Two parts or more. Atomic groups of up to 500 parts, for the memory (see
            # SSH_PRIVATE_KEY below), so each part checks where it ends itself.
            + r"x(?:ox[baprse]|app)-[0-9a-zA-Z]++(?:(?>(?:-[0-9a-zA-Z]++"
            + _ASCII_RIGHT_BOUNDARY
            + r"){1,500}))+"
        ),
    ),
    (
        "SSH_PRIVATE_KEY",
        _Between("-----BEGIN", "PRIVATE KEY-----"),
    ),
    (
        "JWT_TOKEN",
        # The last part takes every character that the right boundary forbids.
        _Linear(
            re.compile(_ASCII_LEFT_BOUNDARY + r"ey[A-Za-z0-9-_=]++(?:\.[A-Za-z0-9-_=]++(\.)[A-Za-z0-9-_.+/=]*+)?")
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


class _WholeNumber(_Checked):
    """A _Checked pattern of a number whose length is fixed: a match is the whole number, so its span
    never grows over the digits after it ("DE111111125 500 EUR", see _resolve_overlaps). `stand_in` makes
    the synthetic stand-in of a value of its type from the value and a seed."""

    __slots__ = ("stand_in",)

    def __init__(
        self,
        regex: re.Pattern[str],
        needs: Tuple[str, ...],
        check: Callable[[str], Optional[Tuple[int, int]]],
        gate: re.Pattern[str],
        stand_in: Callable[[str, int], str],
    ) -> None:
        super().__init__(regex, needs, check, gate)
        self.stand_in = stand_in


class _LabeledNumber(_WholeNumber):
    """A _WholeNumber after its label, in any letter case, or named by the heading of its column, by the name
    of its JSON field or by the question it answers (_named_elsewhere).

    `parts`: what a label holds, in lower case, one of them at least. `label`: the start of a label, in lower
    case too: searching the text in lower case is some four times faster than ignoring the case. `name`: a
    whole label. `number`: the number in a cell, a field or an answer. `valid`: whether the check digit of
    such a number is right. `setting`: what turns the type off.
    """

    __slots__ = ("label", "name", "number", "valid", "setting")

    def __init__(
        self,
        regex: re.Pattern[str],
        check: Callable[[str], Optional[Tuple[int, int]]],
        stand_in: Callable[[str, int], str],
        *,
        parts: Tuple[str, ...],
        label: str,
        name: re.Pattern[str],
        number: re.Pattern[str],
        valid: Callable[[str], bool],
        setting: str,
    ) -> None:
        # A digit has to come soon after the label: prose that only names the tax is not scanned.
        super().__init__(regex, parts, check, re.compile(label + "[^0-9]{0,48}[0-9]"), stand_in)
        self.label, self.name, self.number = re.compile(label), name, number
        self.valid, self.setting = valid, setting

    def _possible(self, text: str) -> bool:
        lowered = text.lower()
        return any(part in lowered for part in self.needs) and self.gate.search(lowered) is not None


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
    if not isinstance(pattern, (re.Pattern, _Anchored, _Checked, _Linear)):
        return pattern
    twin = _ESCAPE_AWARE_TWINS.get(pattern)
    if twin is None:
        if isinstance(pattern, _Checked):
            full = _escape_aware(pattern.full)
            twin = pattern if full is pattern.full else _Checked(full, pattern.needs, pattern.check, pattern.gate)
        elif isinstance(pattern, _Anchored):
            full = _escape_aware(pattern.full)
            twin = pattern if full is pattern.full else _Anchored(full, pattern.needs, pattern.anchor, pattern.back)
        elif isinstance(pattern, _Linear):
            regex = _escape_aware(pattern.regex)
            twin = pattern if regex is pattern.regex else _Linear(regex)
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
    if isinstance(pattern, _Linear):
        form = _on_an_escape(pattern.regex)
        return None if form is None else _Linear(form)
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
    if isinstance(pattern, _Linear):
        form = _after_an_escape(pattern.regex)
        return None if form is None else _Linear(form)
    if not isinstance(pattern, re.Pattern):
        return None
    if pattern not in _AFTER_AN_ESCAPE_FORMS:
        twin = _escape_aware(pattern)
        _AFTER_AN_ESCAPE_FORMS[pattern] = (
            None if twin is pattern else re.compile(_AN_ESCAPE.pattern + "(?:" + twin.pattern + ")", twin.flags)
        )
    return _AFTER_AN_ESCAPE_FORMS[pattern]


def _found_in_decoded(decoded_text: str, patterns: List[Tuple[str, Any]], is_text: bool = True) -> bool:
    """Whether one of `patterns` matches the text a decoder produced (base64, percent, HTML entity).

    `is_text` is False where the decoded bytes are not valid UTF-8. A random id or a key is such
    noise, and now and then it holds an "@" with letters of any script around it. So an address
    outside ASCII (_EmailFinder) is looked for only in valid text without control characters.

    The patterns as written are searched first, as they always were, so nothing they find is
    lost. Text without a backslash stops there. In text with one, a value right after a JSON
    escape ("\\n123-45-6789") is then looked for with the escape-aware form that detect_spans
    uses on such text (_escape_aware). That form differs only in its left boundary, at the
    start of the pattern: where the patterns as written found nothing, it can match only
    right after an escape, so it is tried there alone (_after_an_escape) rather than over the
    whole text. The forms that match from the backslash (_on_an_escape) are not needed: they
    match only where a pattern as written does.
    """
    if not is_text or _NOT_IN_TEXT.search(decoded_text):
        patterns = [entry for entry in patterns if not isinstance(entry[1], _EmailFinder)]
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
# A template or placeholder, never a literal secret: "${PW}" or "{{ .Values.pw }}" anywhere in
# the value, or a value that is nothing but a printf or Python conversion ("%s", "%(password)s")
# or a Windows variable ("%DB_PASS%"). Any other "%" is a character of the password:
# "Velvet181%", "uIZJfO%V#lwY", "Tr0ubl3%41f" and "Tr0ubl3%s!" are literal. A conversion inside
# a longer value is not a template: reading one as a template sent such passwords as written.
# Before this, any "%" not starting a percent-escape made the value a template, so passwords
# that hold one were sent to the provider as written.
_TEMPLATE = re.compile(
    r"\$\{|\{\{|\}\}"
    r"|\A(?:%(?:\([^)\s]{1,64}\))?[sdifrxXoeEgGcvq]|%[A-Za-z_][A-Za-z0-9_]{0,63}%)\Z"
)
_MASKED = re.compile(r"[*xX\u2022#._-]+")
_PASSWORD_STAND_IN = re.compile(r"ref_[a-z2-9]{12}")  # the synthetic stand-in of this type


def _url_password_value(value: str) -> bool:
    """Whether `value`, the password part of a URL, is a literal password."""
    if not 1 <= len(value) <= _PASSWORD_MAX_CHARS or value.lower() in _PASSWORD_WORDS:
        return False
    if value[0] in "$[" or "]" in value or "{" in value or _TEMPLATE.search(value):
        return False  # "${DB_PASS}", "$PW", "%s", "{password}", a stand-in in tags or crypto mode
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


# An email address with a letter that ASCII does not have, in the name ("müller@example.com"), in the domain
# ("info@müller.de") or in both. The EMAIL pattern below reads ASCII only, and it stays as it is. Each "@" is
# read outwards, character by character, so a scan takes time that grows with the text.
_EMAIL_NAME_MAX_CHARS = 64  # as in the EMAIL pattern
_EMAIL_DOMAIN_MAX_CHARS = 255
_EMAIL_NAME_SIGNS = frozenset("._%+-")
# Scripts written without spaces between words. Such a letter next to an address is mostly the end or the
# start of the sentence around it ("请写信给nancy@example.com谢谢"), so it ends the address, except right before the
# "@", where only the name can stand. A domain in one of these scripts is not found.
_NO_SPACES = "no spaces"
_SCRIPTS_WITHOUT_SPACES = frozenset(
    {
        "CJK", "IDEOGRAPHIC", "HIRAGANA", "KATAKANA", "KATAKANA-HIRAGANA", "HANGUL", "BOPOMOFO", "YI", "THAI",
        "LAO", "KHMER", "MYANMAR", "TIBETAN",
    }
)
_ASCII_LETTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


@functools.lru_cache(maxsize=4096)
def _script(character: str) -> Optional[str]:
    """The script of a letter ("LATIN", "GREEK", "no spaces"), "" for a digit or an accent of its own, which
    go with any letter, and None for every other character."""
    if character in _ASCII_LETTERS:
        return "LATIN"
    mark = unicodedata.category(character).startswith("M")
    if not mark and not character.isalpha():
        return "" if character.isdigit() else None
    name = unicodedata.name(character, "").split(" ", 1)[0]
    if name in _SCRIPTS_WITHOUT_SPACES:
        return _NO_SPACES
    return "" if mark and name == "COMBINING" else name


def _email_name_start(text: str, at: int) -> int:
    """Where the name before the "@" at `at` starts. A letter of another script that stands against a name in
    ASCII is the word before ("לnancy@example.com"). After a dot or an underscore the script may change, but not
    to one without spaces between words. In a name with other letters it may change anywhere: a part of the name
    that is left out would be sent."""
    index = at
    script = ""
    while index > max(0, at - _EMAIL_NAME_MAX_CHARS):
        character = text[index - 1]
        if character not in _EMAIL_NAME_SIGNS:
            other = _script(character)
            if other is None:
                break
            if other and script and other != script and text[index:at].isascii():
                if text[index] not in "._" or other == _NO_SPACES:
                    break
            script = other or script
        index -= 1
    return index


def _label_goes_on(text: str, index: int, limit: int) -> bool:
    """Whether the letters and digits from `index` on lead to a dot and another letter or digit."""
    while index < limit and (text[index] == "-" or _script(text[index]) not in (None, _NO_SPACES)):
        index += 1
    return index < limit and text[index] == "." and _script(text[index + 1 : index + 2] or " ") not in (None, _NO_SPACES)


def _email_domain_end(text: str, start: int) -> int:
    """The end of the domain that starts at `start`, or -1: labels with a dot between them, the last one of
    two letters or more, or in its ASCII form ("xn--p1ai"). A letter of another script is the word after the
    domain ("nancy@example.comи"), unless its label goes on to another dot."""
    index = start
    script = ""
    limit = min(len(text), start + _EMAIL_DOMAIN_MAX_CHARS)
    while index < limit:
        character = text[index]
        if character in ".-":
            script = ""
        else:
            other = _script(character)
            if other is None or other == _NO_SPACES:
                break
            if other and script and other != script and not _label_goes_on(text, index, limit):
                break
            script = other or script
        index += 1
    while (dot := text.rfind(".", start + 1, index)) > 0:
        last = text[dot + 1 : index]
        if not last.startswith("xn--"):
            last = last.split("-", 1)[0]
        if len(last) > 1 and (last.startswith("xn--") or not any(character.isdigit() for character in last)):
            return dot + 1 + len(last.rstrip("-"))
        index = dot
    return -1


def _emails_with_other_letters(text: str) -> Iterator[Tuple[int, int]]:
    """Start and end of each email address of `text` that is not all ASCII, or that ends in "xn--..."."""
    at = text.find("@")
    past = 0
    while at >= 0:
        around = text[max(past, at - _EMAIL_NAME_MAX_CHARS) : at + 1 + _EMAIL_DOMAIN_MAX_CHARS]
        if not around.isascii() or ".xn--" in around:
            end = _email_domain_end(text, at + 1)
            start = _email_name_start(text, at) if end > 0 else at
            if start < at and (not text[start:end].isascii() or ".xn--" in text[at:end]):
                if start and _AN_ESCAPE.match(text, start - 1):
                    start -= 1  # the letter of an escape: from its backslash, as _on_an_escape has it
                yield start, end
                past = end
        at = text.find("@", max(at + 1, past))


_PATH_AND_USER = re.compile(r"([!-\[\]-~]*)(\\+)u([0-9A-Fa-f]{4})[!-\[\]-~]*")


def _without_users_after_a_path(text: str, spans: List[_Span], read: List[_Span]) -> List[_Span]:
    """`read`, the spans of the characters that `text` spells, without each user name after the backslash of a
    path or a domain ("CORP\\u1234@corp.example.com", with two backslashes in JSON). `spans` are those of the text
    as it is written. An address with a letter written as \\uXXXX stays: in JSON, in JSON inside JSON, and where
    the letter is Latin, as the others are. No span goes unless the address after the backslashes is in `spans`."""
    names = [_PATH_AND_USER.fullmatch(value) if kind == "EMAIL" else None for _, _, kind, value in read]
    if not any(names):
        return read
    as_written = {(start, end) for start, end, kind, _ in spans if kind == "EMAIL"}
    in_json, nested = is_json(text), '\\"' in text  # JSON inside JSON has escaped quotes
    kept = []
    for span, name in zip(read, names):
        after_a_path = False
        if name is not None:
            other = _script(chr(int(name[3], 16))) != "LATIN"
            if len(name[2]) % 2:  # its backslash is part of the span, as _on_an_escape has it
                after_a_path = bool(name[1]) and other and not in_json and (span[0] + name.end(1), span[1]) in as_written
            elif (span[0] + name.end(2), span[1]) in as_written:
                after_a_path = other and not nested if name[1] else other or not nested
        if not after_a_path:
            kept.append(span)
    return kept


class _EmailFinder:
    """The email addresses that the EMAIL pattern cannot read whole (_emails_with_other_letters).

    Not a _Gated format: an address in a JSON key, a header or encoded text is found there too, as an
    ASCII one is. Acts as the compiled pattern for the calls the engine makes.
    """

    __slots__ = ("pattern", "flags")

    def __init__(self) -> None:
        self.pattern, self.flags = "email address with letters outside ASCII", 0

    def finditer(self, text: str) -> Iterator[_Found]:
        if "@" in text and (not text.isascii() or ".xn--" in text):
            for start, end in _emails_with_other_letters(text):
                yield _Found(text, start, end)

    def search(self, text: str) -> Optional[_Found]:
        return next(self.finditer(text), None)

    def match(self, text: str, pos: int = 0) -> Optional[_Found]:
        return next((found for found in self.finditer(text) if found.start() == pos), None)

    def fullmatch(self, text: str) -> Optional[_Found]:
        return next((found for found in self.finditer(text) if found.span() == (0, len(text))), None)


# A password or a key after a label: "DB_PASS=...", "password: ...", "--token ...", a JSON
# field named "api_key", "Authorization: Bearer ...". The label is read from its words
# ("DB_PASS" is db + pass, "apiKey" is api + key): its last word says what the value is. Only
# the value is replaced; the label, the separator and the quotes stay, so a config file keeps
# its shape. A value that is no literal (a variable, a template, a reference to a secret store,
# a path, a type name, a placeholder) is left alone, as the URL rule above leaves it.
_LABEL_WORD = re.compile(r"(?i)pass|pw|secret|token|key|auth")
_LABEL_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_LABEL_MAX_CHARS = 64
_LABEL_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# The last word of a password's label; a word that ends in one of the long ones too ("PGPASSWORD").
_PASSWORD_LABEL_WORDS = frozenset({"password", "passwd", "passphrase", "pass", "pwd", "pw", "pword"})
_PASSWORD_LABEL_ENDINGS = ("password", "passwd", "passphrase")
# "token" and "secret" name a key, except after these words: pagination cursors and the
# special tokens of a tokenizer's config ("eos_token: </s>").
_NOT_SECRET_TOKENS = frozenset(
    {
        "page", "next", "prev", "previous", "continuation", "cursor", "sync", "resume", "start", "end",
        "max", "min", "stop", "eos", "bos", "pad", "unk", "sep", "cls", "mask", "special", "num",
    }
)
_SECRET_LABEL_ENDINGS = ("token", "secret", "apikey", "accesskey", "secretkey", "privatekey")
# "key" names a secret only after one of these words: "sort_key", "primary_key" and "public_key" do not.
_SECRET_KEY_QUALIFIERS = frozenset(
    {
        "api", "access", "secret", "private", "signing", "encryption", "master", "auth", "client", "app",
        "consumer", "subscription", "admin", "account", "storage", "shared", "hmac", "deploy", "service",
        "webhook", "license", "session",
    }
)
_AUTHORIZATION_SCHEMES = frozenset({"bearer", "basic", "token", "bot", "apikey"})
_LABELED_VALUE_MAX_CHARS = 256
# Whole values that are no secret: keywords, type names and placeholders.
_NOT_A_SECRET_VALUE = frozenset(
    {
        "null", "none", "nil", "true", "false", "undefined", "yes", "no", "on", "off", "empty", "blank",
        "required", "optional", "default", "string", "str", "bytes", "int", "integer", "number", "bool",
        "boolean", "any", "unknown", "object", "secret", "secretstr", "secretbytes", "token", "key",
        "apikey", "api_key", "changeme", "change_me", "changeit", "redacted", "hidden", "masked",
        "placeholder", "example", "sample", "dummy", "todo", "tbd", "n/a", "notset", "unset", "env",
        "auto", "generated", "random",
    }
) | _PASSWORD_WORDS
# The name of a secret, not the secret: GRANT = "refresh_token", auth_method = "client_secret_post",
# {"input_token": "nextToken"}, and the name of an environment variable: ENV_API_KEY = "ACME_API_KEY".
_NAME_OF_A_SECRET = re.compile(
    r"(?i:(?:(?:access|refresh|id|auth|client|api|csrf|xsrf|session|bearer|private|public|secret|user|db|database"
    r"|ssl|tls|app|service|webhook|device|key|new|old|current|next|page|input|output)[_-]?){1,4}"
    r"(?:token|key|secret|password|passphrase)(?:_(?:post|basic|jwt|hash))?)"
    r"|[A-Z][A-Z0-9]{0,30}(?:_[A-Z0-9]{1,30}){0,6}_(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD)"
)
# A reference to a secret held elsewhere, not the secret: a secret manager, a vault, SOPS.
_SECRET_REFERENCES = ("arn:", "vault:", "op://", "sm://", "ref+", "secret://", "enc[", "azurekeyvault")
# LiteLLM's reference to an environment variable, matched whole: "api_key: os.environ/OPENAI_API_KEY".
_ENVIRON_REFERENCE = re.compile(r"os\.environ/[A-Za-z_][A-Za-z0-9_]*")
# Read with string methods, not regular expressions, so no value can make them backtrack.
_PLACEHOLDER_WORDS = ("your", "my", "enter", "insert", "replace", "put")
_PLACEHOLDER_REST = frozenset("abcdefghijklmnopqrstuvwxyz_-")


def _is_placeholder(value: str) -> bool:
    """"your_password", "YOUR-API-KEY", "enter-token", "my own password": a word that asks for one."""
    lowered = value.lower()
    for word in _PLACEHOLDER_WORDS:
        if lowered.startswith(word):
            rest = lowered[len(word) :]
            rest = rest[1:] if rest[:1] in (" ", "_", "-") else rest
            if rest.startswith(("own ", "own_", "own-")):
                rest = rest[4:]
            return all(character in _PLACEHOLDER_REST for character in rest)
    return False


def _is_identifier(value: str) -> bool:
    return value.isascii() and value.isidentifier()


def _is_dotted_name(value: str) -> bool:
    """"settings.DB_PASSWORD", "process.env.TOKEN"."""
    parts = value.split(".")
    return len(parts) > 1 and all(_is_identifier(part) for part in parts)


# The first word of a dotted name that reads as code: an object that holds the secret.
_CODE_OBJECTS = frozenset(
    {
        "self", "this", "cls", "super", "process", "os", "sys", "env", "environ", "config", "conf", "cfg",
        "settings", "opts", "args", "kwargs", "params", "props", "req", "resp", "res", "ctx",
    }
)
# Such a word that people also use in a password ("account.summer"): code only before a field name.
_CODE_NOUNS = frozenset(
    {
        "account", "app", "client", "configuration", "context", "credentials", "creds", "data", "event", "form",
        "input", "local", "module", "options", "request", "response", "secrets", "session", "state", "user",
        "values", "var", "vault",
    }
)
# And its last word: what an object calls the value it holds.
_CODE_FIELDS = frozenset(
    {"value", "values", "text", "data", "content", "result", "name", "id", "env", "raw", "current", "field"}
)


def _is_code_reference(value: str, kind: str, code: bool) -> bool:
    """Whether a dotted name reads as code ("settings.DB_PASSWORD", "form.value", "Sequelize.STRING"),
    not as a password of words joined by a dot. With a digit in it ("Summer.Sun25") only a last word
    that names a password, a key or a type makes it code. With none, it is code where the label
    reads as code (`code`, see _labeled_value), after a key label, or when a word of it is code. An
    ordinary noun first ("user.password_hash") is code only when the last word is spelled as a name
    in code: with an underscore, or with a capital after its first letter."""
    first, last = value.split(".")[0].lower(), value.rsplit(".", 1)[1]
    if last.lower() in _NOT_A_SECRET_VALUE or _label_kind(last) is not None:
        return True
    if any(character.isdigit() for character in value):  # "this.password2", "connect(password=pw.password1)"
        known = code or first in _CODE_OBJECTS or first in _CODE_NOUNS
        return known and _label_kind(last.rstrip("0123456789")) is not None
    if code or kind != "PASSWORD" or len(first) == 1 or first in _CODE_OBJECTS or last.lower() in _CODE_FIELDS:
        return True
    return first in _CODE_NOUNS and ("_" in last or last[1:] != last[1:].lower())


def _is_code_call(value: str) -> bool:
    """"os.getenv(", "env[": a name, dots allowed, then "(" or "["."""
    for index, character in enumerate(value):
        if character in "([":
            return _is_identifier(value[:index]) or _is_dotted_name(value[:index])
        if not (character.isascii() and (character.isalnum() or character in "_.")):
            return False
    return False


def _authorization_scheme(text: str, start: int) -> Optional[Tuple[str, int]]:
    """The scheme word at `start` ("Bearer ") and where the credential after its spaces starts."""
    index = start
    limit = min(len(text), start + 16)
    while index < limit and text[index].isascii() and text[index].isalpha():
        index += 1
    after = index
    while after < len(text) and text[after] == " ":
        after += 1
    if index == start or after == index:
        return None
    return text[start:index].lower(), after
_WINDOWS_PATH = re.compile(r"[A-Za-z]:[\\/]")
_ESCAPE_LETTERS = "ntrbf"


@functools.lru_cache(maxsize=4096)
def _label_kind(label: str) -> Optional[str]:
    """PASSWORD or SECRET_KEY for a label that names one, "AUTHORIZATION" for an
    Authorization header, None for any other label."""
    if len(label) > _LABEL_MAX_CHARS:  # before the regex: a long label is never split into words
        return None
    words = [word.lower() for word in _LABEL_WORDS.findall(label)]
    if not words:
        return None
    last = words[-1]
    previous = words[-2] if len(words) > 1 else ""
    if last == "nopasswd":  # "ALL=(ALL) NOPASSWD:ALL" in a sudoers file
        return None
    if last in _PASSWORD_LABEL_WORDS or last.endswith(_PASSWORD_LABEL_ENDINGS):
        return "PASSWORD"
    if last == "authorization":
        return "AUTHORIZATION"
    if last == "key":
        return "SECRET_KEY" if previous in _SECRET_KEY_QUALIFIERS else None
    if last in ("token", "secret"):
        return None if previous in _NOT_SECRET_TOKENS else "SECRET_KEY"
    if last.endswith(_SECRET_LABEL_ENDINGS):
        return "SECRET_KEY"
    return None


_PACKAGE_VERSION = re.compile(r"[~^]?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")


def _labeled_value(value: str, kind: str, *, quoted: bool, code: bool, colon: bool, line_ends: bool) -> bool:
    """Whether `value`, written after a label of `kind`, is a literal secret.

    `quoted`: written in quotes, or a JSON field's whole string. `code`: the label reads as code
    (an assignment with spaces, a keyword argument, ":=" or "=>"), where a bare name is a
    variable. `colon`: the separator is ":", as in YAML and in a TypeScript type. `line_ends`:
    nothing but closing punctuation or a comment follows the value on its line.
    """
    if not (3 if kind == "PASSWORD" else 8) <= len(value) <= _LABELED_VALUE_MAX_CHARS:
        return False
    lowered = value.lower()
    if lowered in _NOT_A_SECRET_VALUE or lowered.startswith(_SECRET_REFERENCES) or "://" in value:
        return False
    if _ENVIRON_REFERENCE.fullmatch(value) or _NAME_OF_A_SECRET.fullmatch(value.rstrip(",;")):
        return False
    if value[0] in "$[{<" or _TEMPLATE.search(value) or _MASKED.fullmatch(value) or _PASSWORD_STAND_IN.fullmatch(value):
        return False  # "$DB_PASS", "${PW}", "{{ .Values.pw }}", "<your-token>", "%s", "****", a stand-in
    if _PACKAGE_VERSION.fullmatch(value):
        return False  # a package named so: "generate-password": "^1.7.1"
    if value[0] in "!*&" and value[1:].isalpha():
        return False  # a YAML tag, alias or anchor ("!Ref", "*default")
    if value[0] == "/" or value.startswith(("./", "../", "~/")) or _WINDOWS_PATH.match(value):
        return False  # a file that holds the secret
    if _is_placeholder(value):
        return False  # "your_password", "YOUR-API-KEY", "enter-token"
    if quoted:
        return settings.REDACT_LOOKALIKES or not _is_quoted_code(value)
    dotted = _is_dotted_name(value)
    if _is_code_call(value) or (dotted and _is_code_reference(value, kind, code)):
        return False  # "os.getenv(", "env[", "settings.DB_PASSWORD", "process.env.TOKEN"
    if dotted or _is_identifier(value):
        if code and not dotted:
            return False  # a variable: "password = user_password", "connect(password=pw)"
        if colon and (not line_ends or (value[0].isupper() and _LABEL_WORD.search(value))):
            return False  # a type or prose: "password: PasswordField", "Password: see below"
    return True


def _label_start(text: str, end: int) -> Optional[int]:
    """Where the label that ends at `end` starts: past label characters, and past a JSON
    escape before it ("\\nDB_PASS"). None when the label is longer than _LABEL_MAX_CHARS."""
    start = end
    floor = max(0, end - _LABEL_MAX_CHARS - 1)
    while start > floor and text[start - 1] in _LABEL_CHARACTERS:
        start -= 1
    if start == floor and start and text[start - 1] in _LABEL_CHARACTERS:
        return None
    if start and text[start - 1] == "\\" and start < end:
        if text[start] in _ESCAPE_LETTERS:
            start += 1
        elif text[start] == "u" and end - start > 5 and all(c in "0123456789abcdefABCDEF" for c in text[start + 1 : start + 5]):
            start += 5
    return start


# The body of a quoted value, up to its closing quote on the same line, with backslash escapes.
_QUOTED_BODIES = {
    quote: re.compile(r"(?:[^%s\\\r\n]|\\.){0,%d}(?=%s)" % (quote, _LABELED_VALUE_MAX_CHARS, quote))
    for quote in ("'", '"', "`")
}


# A quote escaped once or more inside JSON strings: \" in JSON text, \\\" in JSON text that a
# JSON string holds (a tool call's arguments that hold a file of JSON).
_ESCAPED_QUOTE = re.compile(r'(?:\\\\){0,3}\\"')


def _escaped_quote_end(text: str, start: int, escapes: int) -> int:
    """Where the quotation that opened with `escapes` backslashes and a quote ends, or -1. A quote inside the
    value has more backslashes ("x\\\\\\"y" in a value after \\"), and so has the closing one of a value that ends
    in a backslash. Where only such a quote comes, the value ends there."""
    limit = start + _LABELED_VALUE_MAX_CHARS + escapes + 1
    first = -1
    at = text.find('"', start, limit)
    while at >= 0:
        run = at
        while run > start and text[run - 1] == "\\":
            run -= 1
        if (at - run) % (2 * escapes + 2) == escapes:
            return at - escapes
        if first < 0 and at - run > escapes:
            first = at - escapes
        at = text.find('"', at + 1, limit)
    return first


def _quoted_value(text: str, start: int, quote: str) -> Optional[int]:
    """The end of a value that starts at `start`, after `quote`, before the closing quote."""
    if quote.startswith("\\"):
        end = _escaped_quote_end(text, start, len(quote) - 1)
        end = None if end < 0 or "\n" in text[start:end] else end
    else:
        body = _QUOTED_BODIES[quote].match(text, start)
        end = None if body is None else body.end()
    return None if end is None else _with_glued_text(text, start, end, quote)


def _with_glued_text(text: str, start: int, end: int, quote: str) -> int:
    """`end`, or the end of the text that stands against the closing quote with no space between. No JSON and
    no list has a letter or a digit there, so the quote stood inside the value ("ab"cd") or a shell joins the
    two ("ab"cd). Text that names the next field ("ab"token:"cd") is left to its own label."""
    limit = start + _LABELED_VALUE_MAX_CHARS
    while end < limit:
        after = end + len(quote)
        if not (text[after : after + 1].isalnum() or text[after : after + 1] == "_"):
            break
        glued = _unquoted_value(text, after)
        if glued is None or glued < 0 or glued > limit or text[glued - 1] in ":=":
            break
        end = glued
        if not text.startswith(quote, end):
            break
    return end


_VALUE_STOP = re.compile(r"[\s\"'`<>&;]")


def _unquoted_value(text: str, start: int) -> Optional[int]:
    """The end of a bare value: at a space, a quote, "&" or ";" (a query string, a connection
    string), ", " (a list), a JSON escape, or unbalanced closing brackets. A negative number
    for a run longer than any password: minus where the scan may go on, past that run."""
    index = start
    limit = min(len(text), start + _LABELED_VALUE_MAX_CHARS + 1)
    while index < limit:
        character = text[index]
        if character.isspace() or character in "\"'`<>&;":
            break
        if character == "\\" and text[index + 1 : index + 2] in tuple(_ESCAPE_LETTERS) + ('"', "'", "u", "\\"):
            break
        if character == "," and (index + 1 == len(text) or text[index + 1].isspace()):
            break
        index += 1
    else:
        if index < len(text):
            stop = _VALUE_STOP.search(text, index)
            return -(stop.start() if stop else len(text))
    end = index
    for opener, closer in (("(", ")"), ("[", "]"), ("{", "}")):
        while end > start and text[end - 1] == closer and text.count(opener, start, end) < text.count(closer, start, end):
            end -= 1
    return end if end > start else None


# What stands before the name in a line that holds one setting and nothing else: an indent, the line
# number and the sign of a listing or a patch, and "export", "set", "ENV" or the dash of a YAML list.
_BEFORE_A_SETTING = re.compile(
    r"(?:^|[\r\n]|\\n)[ \t]*(?:\d{1,6}[ \t]*[:|\u2192\t-][ \t]*)?[+-]?[ \t]*(?:(?:export|set|setx|ENV|ARG|-)[ \t]+)?[\"']?$"
)
_CAPITALS = re.compile(r"[A-Z][A-Z0-9_]{0,63}=")
_REST_OF_LINE = re.compile(r"(?:[^\s\\]|\\(?![bfnrtux/\\\"]))+")
_NEXT_SETTING = re.compile(r"[;&][ \t]*[\w.-]{1,64}=")
_SHELL_NAME = re.compile(r"\$(?:[A-Z_][A-Z0-9_]*|[a-z_]+)")
_AFTER_A_NAME = ("", "/", ".", ":", "-", "@", "[", "]", ")", "(", ",", ";")
_ENTITY = re.compile(r"&(?:#\d{1,6}|#x[0-9a-fA-F]{1,5}|amp|lt|gt|quot|apos|nbsp);")


def _end_of_setting(text: str, name_start: int, start: int, yaml: bool, flag: bool) -> Optional[int]:
    """The end of a value without quotes that is the rest of its line ("DB_PASSWORD=aB3&x;9<k"), where "&",
    ";", "<" and a quote are characters of the value, or None when the line holds anything else. Every
    reader of .env files and of YAML takes such a value to the end of the line. On a command line
    ("PGPASSWORD=aB3&x9 psql", `flag`: "--password aB3&x9") it goes to the next space."""
    if not flag:
        line = max(0, name_start - 64)
        if name_start and text[name_start - 1] not in "\n\r \t\"'+-:|\u2192n":
            return None
        if not _BEFORE_A_SETTING.search(text[line:name_start] if line else "\n" + text[:name_start]):
            return None
    rest = _REST_OF_LINE.match(text, start, start + _LABELED_VALUE_MAX_CHARS + 1)
    if rest is None or rest.end() - start > _LABELED_VALUE_MAX_CHARS:
        return None
    end = rest.end()
    after = end
    while after < len(text) and text[after] in " \t":
        after += 1
    if after < len(text) and text[after] not in "\r\n" and not text.startswith(("\\n", "\\r"), after):
        command = flag or (not yaml and _CAPITALS.match(text, name_start) and (text[after].isalnum() or text[after] in "./"))
        if not (after > end and (text[after] == "#" or command)):
            return None
    value = text[start:end]
    if _NEXT_SETTING.search(value) or "</" in value or "://" in value:
        return None  # a connection string, a query string, XML
    if _is_code_call(value) and value.rstrip(";,")[-1:] in (")", "]"):
        return None  # "password=getpass()"
    if yaml and value[0] in "[{&*!|>%@":
        return None
    return None if flag and not value[0].isalnum() else end


def _is_literal_setting(whole: str, kind: str, *, bare: str = "", code: bool = False) -> bool:
    """Whether `whole`, the rest of a line or a word of a command, is a literal. With `bare`, what the rule
    for a bare value reads of it, only when that rule would cut it ("aB3&x9", read as "aB3") or not see it
    ("$aB3x9!", "aB3(x9"). `code`: spaces stand around the "=", so a quote or a bracket is one of code."""
    if _ENTITY.search(whole):
        return False  # text of a web page: "&#34;"
    dollars = len(whole) - len(whole.lstrip("$"))
    if dollars:
        name = _SHELL_NAME.match(whole, dollars - 1)
        if whole[dollars : dollars + 1] in ("", "{", "(") or (name is not None and whole[name.end() : name.end() + 1] in _AFTER_A_NAME):
            return False  # "$DB_PASS", "$$DB_PASS", "${DB_PASS}", "$(cat secret)", "$tokens[0]"
    elif bare:
        if _is_code_call(whole):
            if code or whole[-1] in "([" or "'" in whole or '"' in whole or not any(one.isdigit() for one in whole):
                return False  # "token = attach(", "password: ENV["DB_PASSWORD"])}"
        elif (code and any(sign in whole for sign in "('\"")) or not any(character.isalnum() for character in whole[len(bare) :]):
            return False  # nothing is cut: the rule for a bare value decides
    judged = whole[dollars:]
    return judged[0] not in "<[{" and _labeled_value(judged, kind, quoted=True, code=False, colon=False, line_ends=True)


def _line_ends(text: str, index: int) -> bool:
    """Only closing punctuation, spaces or a comment follow `index` on its line."""
    while index < len(text) and text[index] in " \t,;)]}\"'":
        index += 1
    return index == len(text) or text[index] in "\r\n#" or text.startswith(("//", "\\n", "\\r"), index)


_CLOSERS = {")": "(", "]": "[", "}": "{"}
# The only words that make a value before a closing bracket no secret: the empty values and the truth
# values of code, and after ":" the plain types ("password=None):", "password: str):"). Matched
# whole, as written. Nothing else may be added by pattern: any other name can be a password.
_NO_VALUE_WORDS = frozenset({"None", "null", "nil", "undefined", "True", "False", "true", "false"})
_PLAIN_TYPES = frozenset(
    {"str", "string", "String", "int", "bool", "boolean", "bytes", "any", "Any", "object", "number", "SecretStr"}
)
_METHOD_CALL = re.compile(r"\.[A-Za-z_]\w*\(")
# The whole texts of a bare value that are syntax of code and no secret ("hashPassword = (password:
# string) =>"). Only the value is read, never the text around it, and each shape is matched whole. The
# names hold no digit and no other sign, so "(x9K:" and "(hunter2)" are replaced as before.
_CODE_SYNTAX = re.compile(
    r"\((?:\.\.\.)?[A-Za-z_$]+\??:"  # the first parameter, before its type: "(password:", "(...args:"
    r"|\([A-Za-z_$:,|?.\[\]{}]*\)=>"  # the parameters of an arrow function: "(token:string)=>"
    # A default or a type, and the ":" of a lambda or the type of the result: "None:", "string):void{".
    rf"|(?:{'|'.join(sorted(_NO_VALUE_WORDS))}):"
    rf"|(?:{'|'.join(sorted(_PLAIN_TYPES))})\):(?:{'|'.join(sorted(_PLAIN_TYPES | _NO_VALUE_WORDS))}|void|never|Promise)\{{?"
)


def _is_code_syntax(value: str, follows: str) -> bool:
    """Whether the whole text of a bare value is a shape of _CODE_SYNTAX, or "(" and one of the words
    that are no secret ("(password or default)"). `follows`: the character after the value; the ">"
    of "=>" ends a bare value."""
    if value[0] == "(" and value[1:].lower() in _NOT_A_SECRET_VALUE:
        return True
    return _CODE_SYNTAX.fullmatch(value + ">" if follows == ">" and value[-1] == "=" else value) is not None


def _own_end(value: str, follows: str) -> int:
    """Where a bare value ends: at a closing bracket that has no opener inside the value and has the
    end or the punctuation of code after it ("None):", "None)->", "key_name).chat("), else at its
    end. A closing bracket before any other character is one of the value ("ab)cd9"). `follows`: the
    character after the value."""
    for index, character in enumerate(value):
        opener = _CLOSERS.get(character)
        if opener and value.count(character, 0, index + 1) > value.count(opener, 0, index):
            rest = value[index:].lstrip(")]}")
            in_code = not rest or rest[0] in ":.,;{" or (rest in ("=", "-") and follows == ">")
            return index if index and in_code else len(value)
    return len(value)


# After a comma a bare name is a variable ("connect(user=u, password=pw)"), and so was every password of
# letters and digits in a settings list ("user=app, password=hunter2pass"). The rule that tells them apart:
# all that is found without it is found with it, at the same start and end; in addition a value after a
# label that follows a comma is found when its own text passes _is_word_with_digits. Nothing around the
# value is read, because "f(user=u, password=pw)" and "user=u, password=pw" look the same.
#
# Names in code that hold a number of their own ("passwordSha256", "http2client"): fixed, matched exactly.
_NUMBERED_NAMES = frozenset(
    {
        "sha1", "sha256", "sha384", "sha512", "md5", "aes128", "aes256", "rsa2048", "rsa4096", "base32", "base64",
        "utf8", "utf16", "int32", "int64", "uint32", "uint64", "ed25519", "x25519", "x509", "secp256", "pbkdf2",
        "argon2", "oauth2", "auth0", "hs256", "rs256", "es256", "pkcs8", "varchar255", "http2",
    }
)
_NUMBERED_STARTS = ("s3", "k8s", "e2e", "ec2", "b64")
_SECRET_WITH_A_3 = ("s3cr", "s3cur")  # "s3cretpass", "s3curepass99": a password, not the S3 of "s3bucket"
_STATUS_WORDS = frozenset({"expired", "expires", "rotated", "error", "attempt"})  # "expired30d", "error401"
_SECRET_NAME_WORDS = _PASSWORD_LABEL_WORDS | {"secret", "token", "key", "auth", "hash", "apikey"}


def _is_word_with_digits(value: str) -> bool:
    """"hunter2pass", "Summer2025": 8 or more letters and digits, with a digit right before a small
    letter or with two digits. "CancellationToken11", a name of a secret, needs three at its end."""
    digits = sum(character.isdigit() for character in value)
    if len(value) < 8 or not digits or not (value.isascii() and value.isalnum()):
        return False
    words = [word.lower() for word in _LABEL_WORDS.findall(value)]
    if words[0] in _STATUS_WORDS:
        return False
    if value.startswith(_NUMBERED_STARTS) and not value.startswith(_SECRET_WITH_A_3):
        return False
    if any(word + number in _NUMBERED_NAMES for word, number in zip(words, words[1:])):
        return False
    if any(one.isdigit() and "a" <= other <= "z" for one, other in zip(value, value[1:])):
        return True
    return value[-3:].isdigit() if _SECRET_NAME_WORDS.intersection(words) else digits > 1


_ENDS_A_CELL = frozenset(("", " ", "|", "\t", ",", ";", '"', "\r", "\n", "\\"))


def _is_tied_literal(kind: str, value: str) -> bool:
    return bool(value) and _is_literal_setting(value, kind)


def _labeled_secrets(text: str) -> List[Tuple[int, int, str]]:
    """(start, end, PASSWORD or SECRET_KEY) of each value after a label (see above)."""
    listing = Listing(text)
    found: List[Tuple[int, int, str]] = []
    size = len(text)
    position = 0
    while True:
        hit = _LABEL_WORD.search(text, position)
        if hit is None:
            return found
        end = hit.end()
        while end < size and text[end] in _LABEL_CHARACTERS:
            end += 1
        position = end
        if end - hit.start() > _LABEL_MAX_CHARS:
            continue
        start = _label_start(text, hit.start())
        if start is None:
            continue
        while start < hit.start() and text[start] in ".-":
            start += 1  # "--password", ".env"
        if text.endswith(("://", ":\\/\\/"), 0, start):
            continue  # the user of a URL ("https://x-access-token:PW@host"): the URL rule reads it
        label = text[start:end].rstrip(".-")
        kind = _label_kind(label) if label else None
        if kind is None and label.lower() == "key" and (words := KEY_IN_A_HEADING.search(text, max(0, start - 16), start)):
            heading = words.start("words")  # "| service | API key |"
            values, resume = in_a_column(listing.plain, heading, start + len(label), functools.partial(_is_tied_literal, "SECRET_KEY"))
            found += [(*value, "SECRET_KEY") for value in values]
        if kind is None:
            continue
        span, resume = _value_after_label(text, start, end, kind, listing)
        if span is not None:
            found.append(span)
        elif kind != "AUTHORIZATION" and text[end : end + 1] in _ENDS_A_CELL:
            values, after = in_a_column(listing.plain, start, start + len(label), functools.partial(_is_tied_literal, kind))
            found += [(*value, kind) for value in values]
            resume = max(resume, after)
        position = max(position, resume)


def _fills_its_quotes(text: str, start: int, value_end: int, value: str) -> bool:
    """Whether the label and its value are one quoted string, as a header of curl is: -H 'X-Api-Key: k9f3zz81'."""
    mark = text[start - 1 : start]
    return mark in ("'", '"') and text.startswith((mark, "\\" + mark), value_end) and any(map(str.isdigit, value))


def _value_after_label(text: str, start: int, end: int, kind: str, listing: Listing) -> Tuple[Optional[Tuple[int, int, str]], int]:
    """The value after the label text[start:end], or None when no literal value follows, and
    where the scan goes on."""
    size = len(text)
    flag = start >= 2 and text[start - 2 : start] == "--"
    before = start - (2 if flag else 0)
    while before and text[before - 1] in " \t":
        before -= 1
    keyword_argument = before > 0 and text[before - 1] in "(,"
    listed = before > 0 and text[before - 1] == ","
    index = end
    escaped = _ESCAPED_QUOTE.match(text, index)
    if escaped is not None:
        index = escaped.end()
    elif index < size and text[index] in "\"'":
        index += 1
    spaced = index < size and text[index] in " \t"
    while index < size and text[index] in " \t":
        index += 1
    colon = False
    if text.startswith((":=", "=>"), index):
        index += 2
        spaced = True
    elif index < size and text[index] == "=" and not text.startswith("==", index):
        index += 1
    elif index < size and text[index] == ":" and (
        text[index + 1 : index + 2] not in (":", "/", "\\") or _ESCAPED_QUOTE.match(text, index + 1) is not None
    ):
        index += 1  # also \"password\":\"...\", JSON in a JSON string with no space after the colon
        colon = True
    elif flag and spaced and index < size and text[index] != "-":
        spaced = False  # "--password VALUE"
    else:
        tied = None if kind == "AUTHORIZATION" else value_after(listing.plain, start, end, functools.partial(_is_tied_literal, kind))
        return (None, end) if tied is None else ((*tied, kind), tied[1])
    if index < size and text[index] in " \t":
        spaced = spaced or not colon
        while index < size and text[index] in " \t":
            index += 1
    code = spaced or keyword_argument
    if kind == "AUTHORIZATION":
        scheme = _authorization_scheme(text, index)
        if scheme is None or scheme[0] not in _AUTHORIZATION_SCHEMES:
            return None, end
        index = scheme[1]
        kind = "SECRET_KEY"
        code = colon = False
    quote = ""
    escaped = _ESCAPED_QUOTE.match(text, index)
    if escaped is not None:
        quote = escaped.group(0)
    elif index < size and text[index] in "\"'`":
        quote = text[index]
    if quote:
        value_start = index + len(quote)
        value_end = _quoted_value(text, value_start, quote)
    else:
        value_start = index
        value_end = _unquoted_value(text, value_start)
    if value_end is not None and value_end < 0:
        return None, -value_end
    if value_end is None or value_end <= value_start:
        return None, end
    setting = None if quote or listed else _end_of_setting(text, start, value_start, colon, flag)
    if setting is not None:
        whole = text[value_start:setting].rstrip(";,'\"`")
        if whole and _is_literal_setting(whole, kind, bare=text[value_start:value_end] or "-", code=code and not colon):
            return (value_start, value_start + len(whole), kind), value_start + len(whole)
    value = text[value_start:value_end]
    line_ends = bool(quote) or _line_ends(text, value_end) or _fills_its_quotes(text, start, value_end, value)
    listed = listed and code and not (spaced or quote or flag) and _is_word_with_digits(value)
    if listed:  # a password in a settings list, not a variable: judged as if it stood alone
        code, colon, line_ends = False, False, True
    # A command-line flag's value is a word of its own, never a name in code: "--token s.Ab12".
    if not _labeled_value(value, kind, quoted=bool(quote) or flag, code=code, colon=colon, line_ends=line_ends):
        if code and not (quote or colon or keyword_argument) and _is_literal_setting(value, kind):
            if is_a_spaced_setting(listing.plain, start, value_start, value_end):
                return (value_start, value_end, kind), value_end
        return None, value_end if _ENVIRON_REFERENCE.fullmatch(value) else end
    if not quote and not flag and _is_code_syntax(value, text[value_end : value_end + 1]):
        return None, value_end
    # Whether it is a secret is decided above on the whole value. Here the span only gets shorter, by
    # punctuation ("):") and one method name (").chat("), or what is left is one of the fixed words.
    # With more after the bracket the whole stays replaced: ").set(token=..." holds a second value.
    if not quote and any(closer in value for closer in _CLOSERS):
        cut = _own_end(value, text[value_end : value_end + 1])
        rest = value[cut:].lstrip(")]}")
        if cut < len(value) and (_METHOD_CALL.fullmatch(rest) or not any(character.isalnum() for character in rest)):
            if value[:cut] in _NO_VALUE_WORDS or (colon and value[:cut] in _PLAIN_TYPES):
                return None, end
            value_end = value_start + cut
    # After a listed value the scan goes on where it did before, so nothing behind it is lost.
    return (value_start, value_end, kind), end if listed else value_end


# The text _labeled_secrets read last and what it found: the PASSWORD and the SECRET_KEY finder
# read the same text one after the other. Held by reference, so `is` cannot match another text.
_LABELED_MEMO: contextvars.ContextVar[Optional[Tuple[str, List[Tuple[int, int, str]]]]] = contextvars.ContextVar(
    "labeled_secrets_memo", default=None
)


def _is_quoted_code(value: str) -> bool:
    from llm_shield_proxy.security.texts_and_code import is_quoted_code

    return is_quoted_code(value)


def _without_texts_and_code(text: str, found: List[Tuple[int, int, str]]) -> List[Tuple[int, int, str]]:
    """`found` without the texts for people and the code that stand after the name of a secret (texts_and_code.py)."""
    if not found or settings.REDACT_LOOKALIKES:
        return found
    from llm_shield_proxy.security.texts_and_code import Texts, what_is_secret

    texts = Texts(text)
    left = []
    for start, end, kind in found:
        span = what_is_secret(text, start, end, kind, texts)
        inside = span is not None and span != (start, end)  # Hash::make('Summer2024x')
        if span is None or (inside and not _labeled_value(text[slice(*span)], kind, quoted=True, code=False, colon=False, line_ends=True)):
            continue
        left.append((*span, kind))
    return left


def _labeled_secrets_of(text: str) -> List[Tuple[int, int, str]]:
    memo = _LABELED_MEMO.get()
    if memo is not None and memo[0] is text:
        return memo[1]
    found = _without_texts_and_code(text, _labeled_secrets(text))
    _LABELED_MEMO.set((text, found))
    return found


class _LabeledFinder(_Gated):
    """The values of one kind (PASSWORD or SECRET_KEY) after a label. Scanned only while
    DETECT_LABELED_SECRETS is on, and for PASSWORD while DETECT_PASSWORDS is on too. Its
    spans go after the spans of every other detector with the same bounds (detect_spans), so
    a value that is also a key, an address or a number keeps that type."""

    __slots__ = ("kind",)

    def __init__(self, kind: str) -> None:
        super().__init__(_LABEL_WORD, ("",))  # any text: the sign after a name can be a space
        self.kind = kind
        self.regex = self  # type: ignore[assignment]  # scanned through finditer below

    def _possible(self, text: str) -> bool:
        if not settings.DETECT_LABELED_SECRETS or (self.kind == "PASSWORD" and not settings.DETECT_PASSWORDS):
            return False
        return super()._possible(text) and _LABEL_WORD.search(text) is not None

    def finditer(self, text: str) -> Iterator[_Found]:  # type: ignore[override]
        for start, end, kind in _labeled_secrets_of(text):
            if kind == self.kind:
                yield _Found(text, start, end)

    def search(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        return next(self.finditer(text), None)

    def fullmatch(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        found = self.search(text)
        return found if found is not None and found.span() == (0, len(text)) else None


_LABELED_PASSWORDS = _LabeledFinder("PASSWORD")
_LABELED_KEYS = _LabeledFinder("SECRET_KEY")


def _is_written_password(value: str) -> bool:
    return _is_literal_setting(value, "PASSWORD")


class _WrittenFinder(_LabeledFinder):
    """The passwords of sentences and of command lines (written_passwords.py). Same settings and same
    place behind the other detectors as a value after a label."""

    __slots__ = ()

    def _possible(self, text: str) -> bool:
        if not settings.DETECT_LABELED_SECRETS or not settings.DETECT_PASSWORDS:
            return False
        return may_hold_a_written_password(text)

    def finditer(self, text: str) -> Iterator[_Found]:  # type: ignore[override]
        spans = sorted(find_written_passwords(text, _is_written_password))
        plain = Listing(text).plain
        if plain != text:  # "  12\trequirepass ...", "./redis.conf:requirepass ..."
            starts = [start for start, _ in spans]
            for start, end in find_written_passwords(plain, _is_written_password):
                at = bisect.bisect_left(starts, end)
                if not at or spans[at - 1][1] <= start:
                    yield _Found(text, start, end)
        for start, end in spans:
            yield _Found(text, start, end)


_WRITTEN_PASSWORDS = _WrittenFinder("PASSWORD")


def labeled_field_kind(label: Any) -> Optional[str]:
    """PASSWORD or SECRET_KEY when a JSON field named `label` holds one, else None."""
    if not isinstance(label, str) or not label or len(label) > _LABEL_MAX_CHARS:
        return None
    if not settings.DETECT_LABELED_SECRETS:
        return None
    kind = _label_kind(label.strip(".-_ "))
    if kind == "PASSWORD" and not settings.DETECT_PASSWORDS:
        return None
    return kind


# The label of the JSON field whose string value the engine is scanning (request_walk), or None.
_FIELD_LABEL: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("labeled_field", default=None)
# names_a_number of the JSON field whose string value the engine is scanning: whether its name says
# what a bare number is ("phone", "contactMobile", "national_id", "tax"; see _lookalike).
_FIELD_NAMES_A_NUMBER: contextvars.ContextVar[str] = contextvars.ContextVar("number_field", default="")
# The _LabeledNumber patterns that the name of that field names ("partita_iva").
_FIELD_NAMES_TYPES: contextvars.ContextVar[Tuple[Any, ...]] = contextvars.ContextVar("number_field_types", default=())
_CAMEL_CASE = re.compile("(?<=[a-z0-9])(?=[A-Z])")


def _numbers_named(words: str) -> Tuple["_LabeledNumber", ...]:
    """The _LabeledNumber patterns that `words` name, the name of a JSON field or a question."""
    lowered = _CAMEL_CASE.sub("_", words).lower()
    return tuple(
        number
        for number in _LABELED_NUMBERS
        if any(part in lowered for part in number.needs) and number.name.search(lowered) is not None
    )


@contextmanager
def field_label(label: Any) -> Iterator[None]:
    """Scan the string value of a JSON field named `label`: when the label names a password or
    a key, the whole value is replaced as one (see _field_label_span). A label that names a phone
    or an identity number is remembered for _lookalike."""
    if labeled_field_kind(label) is None:
        named = names_a_number(label)
        if named:
            number = _FIELD_NAMES_A_NUMBER.set(named)
            types = _FIELD_NAMES_TYPES.set(_numbers_named(label))
            try:
                yield
            finally:
                _FIELD_NAMES_TYPES.reset(types)
                _FIELD_NAMES_A_NUMBER.reset(number)
        else:
            yield
        return
    reset = _FIELD_LABEL.set(label)
    try:
        yield
    finally:
        _FIELD_LABEL.reset(reset)


_SECRET_IN_A_NAME = _PASSWORD_LABEL_WORDS | {"secret", "token", "key", "auth", "hash", "apikey", "credential", "credentials", "salt"}
# "distributionBase=GRADLE_USER_HOME", "-DCMAKE_BUILD_TYPE=RelWithDebInfo", "AWS_PROFILE=acme-gbl-admin".
_PIECE_OF_A_NAME = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_VOWEL = re.compile(r"[aeiouyAEIOUY]")


def _a_setting_of_words(token: str, threshold: float) -> bool:
    """Whether `token`, which looks random, is a setting whose value does not: the letters of its name made it so.
    A name that says password, token or key is a label, and what stands after it is judged as before."""
    name, _, value = token.partition("=")
    letters = (name + value).replace("-", "").replace("_", "")
    if not (name and value and letters.isascii() and letters.isalpha()) or settings.REDACT_LOOKALIKES:
        return False
    words = {word.lower() for word in _LABEL_WORDS.findall(name)}
    if _label_kind(name) or not words.isdisjoint(_SECRET_IN_A_NAME):
        return False
    # Words, and no letters at random: "RelWithDebInfo" has pieces of three letters and more, "KjHwQpLz" of two.
    for part in (name, value):
        pieces = _PIECE_OF_A_NAME.findall(part)
        if sum(map(len, pieces)) < 3 * len(pieces) or any(
            len(piece) > 14 or (len(piece) > 4 and 7 * len(_VOWEL.findall(piece)) < len(piece)) for piece in pieces
        ):
            return False
    return len(value) < settings.SHANNON_MIN_LENGTH or calculate_shannon_entropy(value) < threshold


def _without_labels_in_entropy_spans(text: str, raw_spans: List[_Span], labeled: List[_Span]) -> List[_Span]:
    """`raw_spans` without an entropy span that holds a label and its value ("API_KEY=<key>", as
    the entropy candidate takes "=" too) when the value is a labeled span: the label stays as
    written and the value is replaced as the labeled span."""
    ends = {span[0]: span[1] for span in labeled}
    kept: List[_Span] = []
    for span in raw_spans:
        start, end, entity_type, _matched = span
        if entity_type == "SECRET_KEY":
            equals = text.find("=", start, end)
            if 0 < equals - start <= _LABEL_MAX_CHARS and ends.get(equals + 1, -1) >= end:
                continue
        kept.append(span)
    return kept


def _field_label_span(text: str, patterns: List[Tuple[str, Any]]) -> Optional[_Span]:
    """The whole of `text` as one span, when it is the value of a JSON field whose label names
    a password or a key (field_label) and the active patterns hold that finder."""
    label = _FIELD_LABEL.get()
    kind = labeled_field_kind(label) if label is not None else None
    if kind is None:
        return None
    start = 0
    if kind == "AUTHORIZATION":
        scheme = _authorization_scheme(text, 0)
        if scheme is None or scheme[0] not in _AUTHORIZATION_SCHEMES:
            return None
        start, kind = scheme[1], "SECRET_KEY"
    finder = _LABELED_PASSWORDS if kind == "PASSWORD" else _LABELED_KEYS
    if not any(pattern is finder for _name, pattern in patterns):
        return None
    value = text[start:]
    if not _labeled_value(value, kind, quoted=True, code=False, colon=False, line_ends=True):
        return None
    if not settings.REDACT_LOOKALIKES:
        from llm_shield_proxy.security.texts_and_code import is_a_text

        if is_a_text(value, kind):
            return None
    return start, len(text), kind, value



# A date of birth: a date right after a label that says it is one ("DOB: 03/12/1980", "Date of
# birth: March 12, 1980", "born on 12 March 1980", {"dob": "1980-03-12"}). Only the date is
# replaced; the label stays. A date with no such label is an ordinary date (a deadline, a
# release, a log line) and is left alone: the label is what tells the two apart.
_MONTH_NAME = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?"
    r"|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?"
)
_DAY_ORDINAL = r"\d{1,2}(?:st|nd|rd|th)?"
# The months in German, French, Italian, Spanish, Dutch and Polish (the form after a day), and a day as it
# is written before them: "12. M\u00e4rz 1980", "1er mars 1980", "12 de marzo de 1980", "12 marca 1980".
_EU_MONTH_NAME = (
    r"(?:j\u00e4nner|januar[iy]?|janvier|gennaio|enero|stycznia|februar[iy]?|f[e\u00e9]vrier|febbraio|febrero|lutego|"
    r"m\u00e4rz|maerz|mars|marzo|maart|marca|april[e]?|avril|abril|kwietnia|mai|maggio|mayo|mei|maja|"
    r"juni|juin|giugno|junio|czerwca|juli|juillet|luglio|julio|lipca|august|ao[u\u00fb]t|agosto|augustus|sierpnia|"
    r"septemb(?:er|re)|settembre|sep?tiembre|wrze[s\u015b]nia|oktober|octobre|ottobre|octubre|pa[z\u017a]dziernika|"
    r"novemb(?:er|re)|noviembre|listopada|dezember|d[e\u00e9]cembre|dicembre|diciembre|december|grudnia|"
    r"(?:jan|janv|gen|ene|sty|feb|f[e\u00e9]vr?|lut|m\u00e4r|mrt|mar|apr|avr|abr|kwi|mag|cze|jun|giu|jul|juil|lug|lip|"
    r"aug|ago|sie|sept?|sett?|set|wrz|okt|oct|ott|pa[z\u017a]|nov|lis|dez|d[e\u00e9]c|dic|gru)\.?)"
)
_EU_DATE = r"\d{1,2}(?:\.|er|[\u00ba\u00b0])? (?:de |di )?" + _EU_MONTH_NAME + r",?(?: (?:del? )?\d{4})?"
_DOB_DATE = (
    r"(?P<date>"
    r"\d{1,2}(?P<s1>[/.-])\d{1,2}(?P=s1)(?:\d{4}|\d{2})"  # 03/12/1980, 12.03.80
    r"|\d{4}(?P<s2>[/.-])\d{1,2}(?P=s2)\d{1,2}"  # 1980-03-12
    r"|(?:19|20)\d{6}"  # 19800312
    r"|" + _MONTH_NAME + r" " + _DAY_ORDINAL + r"(?:,? \d{4})?"  # March 12, 1980; Mar 12
    r"|" + _DAY_ORDINAL + r"(?: of)? " + _MONTH_NAME + r",?(?: \d{4})?"  # 12 March 1980
    r"|\d{1,2}-" + _MONTH_NAME + r"-(?:\d{4}|\d{2})"  # 12-Mar-1980
    r"|" + _EU_DATE +
    r"|(?P<spaced>\d{1,2}\. \d{1,2}\. ?\d{4})"  # 12. 3. 1980
    r")"
)
# The labels in the same six languages. A person is also "born in" a place before the date: "nato a Reggio
# Emilia (RE) il 12/03/1980", "n\u00e9e \u00e0 Paris le 12 mars 1980", "geboren in Bad Tolz am 12.03.1980".
_PLACE_OF_BIRTH = (
    r"(?: (?:a|ad|\u00e0|au|in|en|te|w|we) [^\W\d_][^\W\d_'\u2019-]{1,24}(?:[ '\u2019-][^\W\d_][^\W\d_.]{0,24}){0,3}(?: \([a-z. -]{2,20}\))?,?)?"
)
_EU_DOB_LABEL = (
    r"(?:geburts[ _-]?(?:datum|tag)|geb(?:urts)?\.?[ _-]?dat(?:um|\.)?|geboorte[ _-]?dat(?:um|a)|"
    r"date[ _-]?(?:de[ _-]?)?naissance|data[ _-]?(?:di[ _-]?)?nascita|"
    r"f(?:echa|\.)?[ _-]?(?:de[ _-]?)?nac(?:imiento|\.)|data[ _-]?ur(?:odzenia|\.)|"
    r"(?:geboren|geb\.|ur\.)" + _PLACE_OF_BIRTH + r"(?: (?:am|op|den|dnia))?|"
    r"urodz(?:ony|ona)(?:/a)?(?: si[e\u0119])?" + _PLACE_OF_BIRTH + r"(?: (?:dnia|w dniu))?|"
    r"urodzi(?:\u0142|\u0142a|la) si[e\u0119]" + _PLACE_OF_BIRTH + r"(?: (?:dnia|w dniu))?|"
    r"(?<!(?<!\\)[^\W\d_])n(?:\u00e9|\u00e9e|\u00e9\(e\)|\u00e9\u00b7e|ee)" + _PLACE_OF_BIRTH + r" le|"
    # "la NATO il 12 marzo": in capitals only with the word after it in capitals.
    r"(?-i:[Nn]at[oa](?:/[oa]|\([oa]\))?(?= )|NAT[OA](?:/[OA])?(?= (?:A|AD|IN|IL) ))" + _PLACE_OF_BIRTH + r" il|"
    r"(?:nacid[oa](?:/a|\(a\))?|naci[o\u00f3])" + _PLACE_OF_BIRTH + r" el)"
)
# The label, then what may stand between it and the date: quotes (a JSON or YAML key), a
# format hint in brackets, ":", "=", "-", "|", "is" or "was". Every part is bounded.
_DOB_PATTERN = re.compile(
    _ASCII_LEFT_BOUNDARY
    + r"(?i:d\.?o\.?b\.?|date[ _-]?of[ _-]?birth|birth[ _-]?date|birthday|born(?: on)?|" + _EU_DOB_LABEL + r")"
    + r"(?:[ \t]{0,3}\((?i:[a-z/. -]){1,12}\))?"
    + r"(?:\\?[\"'])?[ \t]{0,3}(?:(?:[:=|-]|is|was|ist|war|lautet|est|\u00e8|es|jest)[ \t]{0,3})?(?:\\?[\"'])?[ \t]{0,3}"
    + r"(?i:" + _DOB_DATE + r")"
    + _ASCII_RIGHT_BOUNDARY
)
# In text in lower case, some ten times faster than with (?i:...).
_DOB_GATE = re.compile(
    r"d\.?o\.?b|b(?:irth|orn)|geb(?:ur|o|\.)|na(?:issance|scita|t[oa][ /(]|c(?:i|\.))|n(?:\u00e9|ee)(?![^\W\d_])|n\u00e9e|ur(?:odz|\. ?[0-9])"
)
# "am 12.03.1980 in Bonn geboren", "op 12 maart 1980 te Breda geboren": in German and Dutch the date comes first.
_DOB_BEFORE_LABEL = re.compile(
    _ASCII_LEFT_BOUNDARY + r"(?i:" + _DOB_DATE + _PLACE_OF_BIRTH + r" geboren)" + _ASCII_RIGHT_BOUNDARY
)
_DOB_BEFORE_GATE = re.compile(" geboren")


def _valid_day_month(day: int, month: int) -> bool:
    return 1 <= month <= 12 and 1 <= day <= 31


class _CheckedInLowerCase(_Checked):
    """A _Checked pattern whose gate is looked for in the text in lower case."""

    __slots__ = ()

    def _possible(self, text: str) -> bool:
        return any(need in text for need in self.needs) and self.gate.search(text.lower()) is not None


def _dob_value(value: str) -> Optional[Tuple[int, int]]:
    """The date in `value`, a label and a date, as (start, end), or None when it is no date."""
    if not settings.DETECT_DATES_OF_BIRTH:
        return None
    found = _DOB_PATTERN.fullmatch(value) or _DOB_BEFORE_LABEL.fullmatch(value)
    if found is None:
        return None
    date = found.group("date")
    numbers = [int(part) for part in re.findall(r"\d+", date)]
    year = 0
    if found.group("s1"):  # day and month, in either order, then the year
        first, second, year = numbers
        valid = _valid_day_month(first, second) or _valid_day_month(second, first)
    elif found.group("s2"):  # year, month, day
        year, month, day = numbers
        valid = _valid_day_month(day, month)
    elif date.isdigit():  # YYYYMMDD
        year = int(date[:4])
        valid = _valid_day_month(int(date[6:]), int(date[4:6]))
    elif found.group("spaced"):
        valid = _valid_day_month(*numbers[:2])
        year = numbers[2]
    else:  # a day and a month name, perhaps a year
        valid = 1 <= numbers[0] <= 31
        year = numbers[1] if len(numbers) > 1 else 0
    if not valid or (year >= 100 and not 1850 <= year <= 2100):
        return None
    return found.span("date")


# A postal address: a house number, a street name and a street type ("1600 Pennsylvania Avenue
# NW", "221B Baker Street"), with a unit ("Apt 4B", "Suite 200", "#12") and a city, US state and
# ZIP code after it when they are there ("Springfield, IL 62704"); and a post office box. The
# street name is one to four capitalised words, so lower-case prose never matches. A street type
# that is also an ordinary word in titles (Court, Place, Way, Square) counts only with a unit or
# a city and state after it ("9 Supreme Court" is not an address), and a street type followed by
# another capitalised word with no comma ("5 Ways Remote Teams Drive Growth") is a title, not an
# address.
_STREET_WORD = r"(?!(?:The|And|Of|To|For|In|On|At|With|Or|A|An|By|Is|My|Our|Your|From) )(?:[A-Z][A-Za-z'.-]{0,24}|\d{1,3}(?:st|nd|rd|th))"
_STREET_TYPES_ALONE = (
    "street", "st", "avenue", "ave", "road", "rd", "boulevard", "blvd", "lane", "ln", "drive", "dr",
    "parkway", "pkwy", "highway", "hwy", "terrace", "ter", "expressway", "expy", "turnpike", "tpke",
)
_STREET_TYPES_WITH_MORE = (
    "court", "ct", "place", "pl", "way", "circle", "cir", "square", "sq", "trail", "trl", "plaza",
    "close", "crescent", "loop", "row", "path",
)
# The street types that are whole words, after which a full stop ends a sentence.
_STREET_TYPE_WORDS = frozenset(name for name in _STREET_TYPES_ALONE + _STREET_TYPES_WITH_MORE if len(name) > 4) | {
    "road", "lane", "way", "loop", "row", "path",
}
_US_STATES = frozenset(
    "AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ "
    "NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY PR VI GU AS MP".split()
)
_ADDRESS_TAIL = (
    # A unit, then the city, the state and the ZIP code, each optional.
    r"(?P<unit>,?[ ](?:(?i:apt|apartment|suite|ste|unit|fl|floor|rm|room|bldg|building)\.?[ ]?#?"
    r"|\#[ ]?)[A-Za-z0-9-]{1,8}(?![A-Za-z0-9_]))?"
    r"(?P<city>(?:,[ ]?|[ ]|\r?\n|\\n)[A-Z][A-Za-z.'-]{1,24}(?:[ ][A-Z][A-Za-z.'-]{1,24}){0,3},?[ ]"
    r"(?P<state>[A-Z]{2})(?:[ ]{1,2}\d{5}(?:-\d{4})?)?(?![A-Za-z0-9_]))?"
    # A capitalised word right after, which _address_value reads and leaves out of the span.
    r"(?P<next>[ ]{1,3}[A-Z][a-z])?"
)
_ADDRESS_PATTERN = re.compile(
    _ASCII_LEFT_BOUNDARY
    + r"(?<![#./,-])\d{1,6}(?:[A-Za-z]|-\d{1,6}[A-Za-z]?)?[ ]"
    + _STREET_WORD + r"(?:[ ]" + _STREET_WORD + r"){0,3}[ ]"
    + r"(?P<type>(?i:" + "|".join(_STREET_TYPES_ALONE + _STREET_TYPES_WITH_MORE) + r"))\.?"
    + r"(?![A-Za-z0-9_])(?:[ ](?:[NS][EW]?|[EW])\.?(?![A-Za-z0-9_]))?(?P<street_end>)"
    + _ADDRESS_TAIL
)
_PO_BOX_PATTERN = re.compile(
    _ASCII_LEFT_BOUNDARY
    + r"(?i:p\.?[ ]?o\.?[ ]?box|post[ ]office[ ]box)[ ]{1,2}#?\d{1,8}(?![A-Za-z0-9_])"
    + _ADDRESS_TAIL
)
_ADDRESS_GATE = re.compile(r"\d[A-Za-z]?[ ][A-Z]")
_PO_BOX_GATE = re.compile(r"(?i:box)[ ]{1,2}#?\d")


class _LabeledNumberOfTwo(_LabeledNumber):
    """A _LabeledNumber that either of two settings turns off: its own (`setting`) and `needs_too`."""

    __slots__ = ("own", "needs_too")

    @property  # type: ignore[override]
    def setting(self) -> str:
        return self.own if getattr(settings, self.needs_too) else self.needs_too

    @setting.setter
    def setting(self, name: str) -> None:
        self.own, self.needs_too = name.split()


def _address_value(value: str, pattern: re.Pattern[str]) -> Optional[Tuple[int, int]]:
    """The address in `value` as (0, end), or None.

    A city whose state is no US state code is left out. A street type that is also an ordinary
    word in titles needs a unit or a city and state after it, and a street with neither that is
    followed by another capitalised word is read as a title.
    """
    if not settings.DETECT_POSTAL_ADDRESSES:
        return None
    found = pattern.fullmatch(value)
    if found is None:
        return None
    city = found.group("state") in _US_STATES
    unit = found.group("unit") is not None
    whole = found.start("next") if found.group("next") is not None else len(value)
    if city:
        return 0, whole
    end = found.end("unit") if unit else found.start("city") if found.group("city") else whole
    street_type = found.groupdict().get("type")
    if street_type is None:  # a post office box
        return 0, end
    if not (street_type.istitle() or street_type.isupper() or street_type.islower()):
        return None  # "12 Main street" is read; "12 Main sTREET" is not
    # A city and a region code after a comma or a line break, US or not ("9 Main Court,
    # Toronto, ON"): the street is an address, and only the city stays.
    placed = found.group("city") is not None and found.group("city")[0] != " "
    if not unit:
        if street_type.lower() not in _STREET_TYPES_ALONE and not placed:
            return None
        if found.group("city") is not None and found.group("city")[0] == " ":
            return None  # "5 Ways Teams Drive Growth In US": a title
        if found.group("next") is not None and value[found.end("type") : found.end("type") + 1] != ".":
            return None  # after "Rd." a capital starts the next sentence
    if end == found.end("type") + 1 and street_type.lower() in _STREET_TYPE_WORDS:
        end -= 1  # the full stop after "Street" ends the sentence
    return 0, end


class _EuropeanAddresses(_Gated):
    """The addresses that `european_addresses` reads, for the calls the engine makes of a pattern. It reads
    text with JSON escapes itself, so there is no form of it for them (_escape_aware)."""

    __slots__ = ()

    def __init__(self) -> None:
        super().__init__(re.compile(r"[1-9]"), ("",))
        self.regex = self  # type: ignore[assignment]  # scanned through finditer below

    def _possible(self, text: str) -> bool:
        return european_addresses.wanted(text)

    def finditer(self, text: str) -> Iterator[_Found]:  # type: ignore[override]
        for start, end in european_addresses.find(text):
            yield _Found(text, start, end)

    def search(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        return next(self.finditer(text), None)

    def fullmatch(self, text: str) -> Optional[_Found]:  # type: ignore[override]
        found = self.search(text)
        return found if found is not None and found.span() == (0, len(text)) else None


# Formats added since 1.8.0, each a pattern of its own next to the 1.8.0 pattern for its type.
_TIER1_ADDED_FORMATS: List[Tuple[str, Any]] = [
    # Before the 1.8.0 pattern, so it is the one that counts where both start at one place.
    ("EMAIL", _EmailFinder()),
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
        # A UK mobile number written the way people in the UK write it: "07700 900123", five
        # digits, a space, six digits. With "+44" it was already found; written this way it
        # matched no phone shape and reached the provider. Only mobiles (07 and a digit 1 to 9),
        # because other numbers grouped five and six are rarer and less often a phone.
        "PHONE",
        _Gated(
            re.compile(_ASCII_LEFT_BOUNDARY + r"07[1-9]\d{2} \d{6}" + _ASCII_RIGHT_BOUNDARY),
            ("07",),
        ),
    ),
    # The national forms of six European countries that their groups tell (DETECT_NATIONAL_PHONES).
    ("PHONE", _Checked(NATIONAL_PHONE, ("",), national_phone, NATIONAL_PHONE_GATE)),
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
    # The number of a passport or an identity card after its label (DETECT_ID_DOCUMENTS).
    ("PASSPORT_NUMBER", _LabeledNumber(
        id_documents.PASSPORT_AFTER_LABEL, id_documents.passport_after_label, id_documents.document_stand_in,
        parts=id_documents.PASSPORT_PARTS, label=id_documents.PASSPORT_LABEL, name=id_documents.PASSPORT_NAME,
        number=id_documents.DOCUMENT_NUMBER, valid=id_documents.looks_like_a_document, setting="DETECT_ID_DOCUMENTS",
    )),
    ("ID_CARD_NUMBER", _LabeledNumber(
        id_documents.CARD_AFTER_LABEL, id_documents.card_after_label, id_documents.document_stand_in,
        parts=id_documents.CARD_PARTS, label=id_documents.CARD_LABEL, name=id_documents.CARD_NAME,
        number=id_documents.DOCUMENT_NUMBER, valid=id_documents.looks_like_a_document, setting="DETECT_ID_DOCUMENTS",
    )),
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
        # pattern can match "-----", and a line can be read in one way only. The lines are
        # repeated in atomic groups of up to 500: a plain repeat of a group keeps memory
        # for each round until the match ends. The 1.8.0 pattern still runs, so whatever it
        # matched (the BEGIN line, or a block before the key) is still replaced.
        "SSH_PRIVATE_KEY",
        _Gated(
            re.compile(
                r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
                r"(?:"
                r"(?:[A-Za-z0-9+/=\s\\:,.]|-(?!----)){0,16384}"
                r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
                r"|(?:(?>(?:(?:\r?\n|\\r\\n|\\n)[ \t]*+"
                r"(?:[A-Za-z0-9+/=]++[ \t]*+(?=\r?\n|\\r\\n|\\n)|[A-Za-z0-9+/=]{1,255}+[ \t]*+$)){1,500}))*"
                r")"
            ),
            ("PRIVATE KEY",),
        ),
    ),
    # The codice fiscale of Italy and the DNI and NIE of Spain, anywhere and after a label (DETECT_EU_IDS).
    ("IT_CODICE_FISCALE", _WholeNumber(CODICE_FISCALE, ("",), codice_fiscale, CODICE_FISCALE_GATE, codice_fiscale_stand_in)),
    ("IT_CODICE_FISCALE", _LabeledNumber(
        CODICE_FISCALE_AFTER_LABEL, codice_fiscale_after_label, codice_fiscale_stand_in,
        parts=("fisc", "cf", "c.f"), label=CODICE_FISCALE_LABEL, name=CODICE_FISCALE_NAME,
        number=CODICE_FISCALE_ANY, valid=codice_fiscale_ok, setting="DETECT_EU_IDS",
    )),
    ("ES_DNI", _WholeNumber(DNI, ("",), dni, DNI_GATE, dni_stand_in)),
    ("ES_DNI", _LabeledNumber(
        DNI_AFTER_LABEL, dni_after_label, dni_stand_in,
        parts=DNI_LABEL_PARTS, label=DNI_LABEL, name=DNI_NAME, number=DNI_ANY, valid=dni_ok, setting="DETECT_EU_IDS",
    )),
    # IPv6, the same type as IPv4, so a setting or a policy that names IP_ADDRESS covers both.
    ("IP_ADDRESS", _Checked(_IPV6_CANDIDATE, (":",), _ipv6_address, _IPV6_GATE)),
    # The French social security number, anywhere and after a label (DETECT_EU_IDS).
    ("FR_NIR", _WholeNumber(NIR, ("",), nir, NIR_GATE, nir_stand_in)),
    ("FR_NIR", _LabeledNumber(
        NIR_AFTER_LABEL, nir_after_label, nir_stand_in,
        parts=NIR_LABEL_PARTS, label=NIR_LABEL, name=NIR_NAME, number=NIR_ANY, valid=nir_ok, setting="DETECT_EU_IDS",
    )),
    # The password of a URL. Its own type, not SECRET_KEY: REDACTION_ALLOW_VALUES may keep a
    # listed password, but never a key.
    ("PASSWORD", _PasswordFinder(_URL_WITH_USER, ("://", ":\\/\\/"), _url_passwords)),
    # VAT numbers of six countries, with the country code and after a label (DETECT_VAT_NUMBERS).
    ("VAT_NUMBER", _WholeNumber(VAT_WITH_COUNTRY_CODE, VAT_COUNTRIES, vat_with_country_code, VAT_GATE, vat_stand_in)),
    ("VAT_NUMBER", _LabeledNumber(
        VAT_AFTER_LABEL, vat_after_label, vat_stand_in,
        parts=VAT_LABEL_PARTS, label=VAT_LABEL, name=VAT_NAME, number=VAT_ANY, valid=vat_check_ok, setting="DETECT_VAT_NUMBERS",
    )),
    # Provider keys with a prefix of their own. The entropy check reads them only when their
    # characters are random enough, and never in a profile that turns the entropy tier off: a
    # GitLab token is 26 characters, a Hugging Face token holds letters only. A Stripe
    # publishable key (pk_) is public and is not one of them.
    (
        "AWS_API_KEY",
        _Gated(
            re.compile(
                _ASCII_LEFT_BOUNDARY
                + r"(?:AIza[0-9A-Za-z_-]{35}"  # Google API key
                + r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,247}|whsec_[0-9A-Za-z]{32,128}"  # Stripe
                + r"|hf_[A-Za-z0-9]{34}|api_org_[A-Za-z0-9]{34}"  # Hugging Face
                # GitLab: personal, deploy, runner, CI job, pipeline trigger, feed, incoming mail,
                # agent, OAuth application, service account and feature flag tokens.
                + r"|gl(?:pat|dt|rt|cbt|ptt|ft|imt|agent|oas|soat|ffct)-[0-9A-Za-z_-]{20,256}(?:\.[0-9A-Za-z_-]{1,64}){0,3})"
                + _ASCII_RIGHT_BOUNDARY
            ),
            ("AIza", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_", "hf_", "api_org_")
            + tuple(f"gl{kind}-" for kind in ("pat", "dt", "rt", "cbt", "ptt", "ft", "imt", "agent", "oas", "soat", "ffct")),
        ),
    ),
    # The numbers of a person in Germany, the Netherlands and Poland, and the Polish tax number (DETECT_EU_IDS).
    ("DE_TAX_ID", _LabeledNumber(
        DE_TAX_ID_AFTER_LABEL, de_tax_id_after_label, de_tax_id_stand_in,
        parts=DE_TAX_ID_PARTS, label=DE_TAX_ID_LABEL, name=DE_TAX_ID_NAME, number=DE_TAX_ID, valid=de_tax_id_ok, setting="DETECT_EU_IDS",
    )),
    ("NL_BSN", _LabeledNumber(
        BSN_AFTER_LABEL, bsn_after_label, bsn_stand_in,
        parts=BSN_PARTS, label=BSN_LABEL, name=BSN_NAME, number=BSN, valid=bsn_ok, setting="DETECT_EU_IDS",
    )),
    ("PL_PESEL", _LabeledNumber(
        PESEL_AFTER_LABEL, pesel_after_label, pesel_stand_in,
        parts=PESEL_PARTS, label=PESEL_LABEL, name=PESEL_NAME, number=PESEL, valid=pesel_ok, setting="DETECT_EU_IDS",
    )),
    ("VAT_NUMBER", _LabeledNumber(
        NIP_AFTER_LABEL, nip_after_label, vat_stand_in,
        parts=NIP_PARTS, label=NIP_LABEL, name=NIP_NAME, number=NIP, valid=vat_check_ok, setting="DETECT_EU_IDS",
    )),
    # A password or a key after a label (see _labeled_secrets).
    ("PASSWORD", _LABELED_PASSWORDS),
    ("PASSWORD", _WRITTEN_PASSWORDS),  # in a sentence or on a command line
    ("SECRET_KEY", _LABELED_KEYS),
    # A date of birth after its label, and a postal address (DETECT_DATES_OF_BIRTH,
    # DETECT_POSTAL_ADDRESSES). Two HIPAA Safe Harbor identifiers with no fixed digit shape.
    ("DATE_OF_BIRTH", _CheckedInLowerCase(_DOB_PATTERN, ("",), _dob_value, _DOB_GATE)),
    ("DATE_OF_BIRTH", _CheckedInLowerCase(_DOB_BEFORE_LABEL, (" geb", " GEB", " Geb"), _dob_value, _DOB_BEFORE_GATE)),
    ("POSTAL_ADDRESS", _Checked(_ADDRESS_PATTERN, ("",), lambda value: _address_value(value, _ADDRESS_PATTERN), _ADDRESS_GATE)),
    ("POSTAL_ADDRESS", _EuropeanAddresses()),
    ("POSTAL_ADDRESS", _Checked(_PO_BOX_PATTERN, ("",), lambda value: _address_value(value, _PO_BOX_PATTERN), _PO_BOX_GATE)),
    # VAT numbers of the other 21 member states (DETECT_OTHER_EU_VAT_NUMBERS). Last of the VAT_NUMBER patterns:
    # eu_vat_stand_in then makes the stand-ins of all of them (_MADE_UP_NUMBERS).
    ("VAT_NUMBER", _WholeNumber(
        OTHER_VAT_WITH_COUNTRY_CODE, OTHER_VAT_COUNTRIES, other_vat_with_country_code, OTHER_VAT_GATE, eu_vat_stand_in,
    )),
    ("VAT_NUMBER", _LabeledNumberOfTwo(
        OTHER_VAT_AFTER_LABEL, other_vat_after_label, eu_vat_stand_in, parts=OTHER_VAT_LABEL_PARTS, label=OTHER_VAT_LABEL,
        name=OTHER_VAT_NAME, number=OTHER_VAT_ANY, valid=other_vat_check_ok,
        setting="DETECT_OTHER_EU_VAT_NUMBERS DETECT_VAT_NUMBERS",
    )),
]

# The types of the _WholeNumber patterns, each with the maker of its stand-ins. A label can give one away, so
# a value of theirs is also replaced where it stands without the label: in the same text (_REPEATED_TYPES)
# and in others (known_values).
_MADE_UP_NUMBERS = {name: pattern.stand_in for name, pattern in _TIER1_ADDED_FORMATS if isinstance(pattern, _WholeNumber)}
_WHOLE_NUMBER_TYPES = frozenset(_MADE_UP_NUMBERS)
_LABELED_NUMBERS = tuple(pattern for _name, pattern in _TIER1_ADDED_FORMATS if isinstance(pattern, _LabeledNumber))
made_up_by(_MADE_UP_NUMBERS)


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
    "ENABLE_TIER3_ONNX_NER=true and point ONNX_MODEL_PATH at the model file, or set "
    "NER_PLUGIN_URL to a name-detection service you run inside your network."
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
    text: str, end: int, limit: int, *, spaces: bool = True, whole_words: Optional[bool] = False
) -> int:
    """Grow a span rightwards while the digit run it ended in continues.

    ``limit`` is the start of the next accepted span (or the end of the text), so growth
    can never create an overlap or steal a neighbouring identifier. With ``whole_words``,
    a group after a separator is taken only when no letter or digit follows it ("_" does
    not count): a span that ends inside a word ("4bae2c7d83") leaves a stand-in glued to
    the rest of the word, which the reply cannot restore. Else the span takes the whole word:
    in "v0.0.0-20240606120523-5a60cdf6a761" it ended after the last 5, and the version never came back.
    """
    grown_from = end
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
    if end > grown_from and whole_words is False:
        while end < limit and _NOT_IN_A_WORD.match(text, end) is None:
            end += 1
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


def _is_utf8(decoded: bytes) -> bool:
    """Whether the bytes are UTF-8 text. Up to three at each end may belong to a letter that the edge of
    a window cut in two (BASE64_BOUNDARY_SCAN_CHARS, PERCENT_BOUNDARY_SCAN_CHARS)."""
    start = 0
    while start < min(3, len(decoded)) and decoded[start] & 0xC0 == 0x80:
        start += 1
    try:
        decoded[start:].decode("utf-8")
    except UnicodeDecodeError as error:
        return error.reason == "unexpected end of data"
    return True


def normalize_and_desmuggle(text: str) -> str:
    """Normalizes Unicode NFKC and strips zero-width/invisible characters used for smuggling."""
    if not text:
        return text
    normalized = unicodedata.normalize("NFKC", text)
    return INVISIBLE_CHARS_PATTERN.sub("", normalized)


def _as_written(text: str, normalized: str) -> str:
    """The text less its invisible characters: what is forwarded, but for the values that are replaced.

    NFKC is for the detectors only: a full-width comma, a circled digit or a ligature is kept. The invisible characters are still removed (INVISIBLE_CHARS_PATTERN): they
    can carry a value no detector reads, such as ASCII written in tag characters.
    `normalized` is normalize_and_desmuggle(text); when it equals `text`, so does the result.
    """
    if normalized == text:
        return text
    joiners = {match.start() for match in _WRITTEN_JOINER.finditer(text)}
    if not joiners:
        return INVISIBLE_CHARS_PATTERN.sub("", text)
    return INVISIBLE_CHARS_PATTERN.sub(lambda match: match[0] if match.start() in joiners else "", text)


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
SCHEMA_CONTAINER_KEYS: frozenset[str] = frozenset(
    {
        "parameters", "input_schema", "inputSchema", "parametersJsonSchema", "output_schema",
        "outputSchema", "response_schema", "responseSchema", "responseJsonSchema", "json_schema",
        "schema", "requestedSchema",
    }
)
NO_NUMBER_SCAN_KEYS: frozenset[str] = _SCHEMA_NUMBER_KEYWORDS | SCHEMA_CONTAINER_KEYS


# Detectors trusted on an object key. A key is not prose: a numeric-string map key, a date
# or a content hash matches PHONE, LONG_DIGIT_RUN or the entropy tier, and renaming it
# changes the application's data. Card numbers in keys must also pass IIN and Luhn. A URL
# password in an id or a media URL is sent as written: a provider fetching the URL needs it.
_LOW_CONFIDENCE_KEY_ENTITIES: frozenset[str] = frozenset(
    {
        "PHONE", "LONG_DIGIT_RUN", "IP_ADDRESS", "MRN", "SECRET_KEY", "PERSON", "PASSWORD",
        "DATE_OF_BIRTH", "POSTAL_ADDRESS",
        "BASE64_OBFUSCATED_PII", "PERCENT_OBFUSCATED_PII", "ENTITY_OBFUSCATED_PII",
    }
) | _WHOLE_NUMBER_TYPES


def _high_confidence(spans: List[Tuple[int, int, str, str]]) -> List[Tuple[int, int, str, str]]:
    """The spans trusted in an identifier: see _LOW_CONFIDENCE_KEY_ENTITIES."""
    return [
        span
        for span in spans
        if span[2] not in _LOW_CONFIDENCE_KEY_ENTITIES
        and (span[2] != "CREDIT_CARD" or classify_tier1_match("CREDIT_CARD", span[3])[1] == "high")
    ]


# Object keys that are plainly field names (no '@', spaces, digit runs or non-ASCII) are
# not scanned; anything else is, because a key is forwarded just like a value.
_STRUCTURAL_KEY_PATTERN = re.compile(r"[A-Za-z_$][A-Za-z0-9_\-.$]{0,63}")
_KEY_DIGIT_RUN = re.compile(r"\d{4}")


def _is_structural_key(key: Any) -> bool:
    return (
        not isinstance(key, str)
        or (_STRUCTURAL_KEY_PATTERN.fullmatch(key) is not None and _KEY_DIGIT_RUN.search(key) is None)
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

# Anthropic source types that hold media or a reference, and the field each must carry. A
# `text` or `content` source is a document's text (engines/request_walk.py, DOCUMENT_SOURCE).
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

# A Gemini part's signature in `contents`, which the deep walk reads: the reference scan,
# not a scan as text, where the entropy tier changed real signatures.
_THOUGHT_SIGNATURE_KEYS: frozenset[str] = frozenset({"thoughtSignature", "thought_signature"})

# Fields that hold bytes. What is_binary() proves to be encoded binary goes out unchanged.
# Anything else in `data` or `file_data` is text and is scanned in full; anything else in a
# signature is read by the structured detectors only.
_BYTES_KEYS: frozenset[str] = frozenset(
    {"data", "file_data", "signature", "thought_signature", "thoughtSignature", "encrypted_content"}
)

# A query pair of a URL, for the signed parameters a reference scan leaves alone.
# A name with no "=" is taken too, without a value, so that it is read once.
_URL_QUERY_PAIR = re.compile(r"[?&]([^=&#]*+)(?:=([^&#]*+))?")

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
        return True  # scanned separately by _redact_media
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


def _token_minter(vault: Any, restorable: bool) -> Callable[[str, str], str]:
    """The vault method that mints a token, restorable or one-way.

    A vault that cannot mint one-way tokens gets a fixed marker rather than a
    restorable token.
    """
    if restorable:
        return vault.get_or_create_token
    return getattr(vault, "get_or_create_one_way_token", None) or (lambda _value, _type: "[REDACTED]")


_Span = Tuple[int, int, str, str]


def _known_values(vault: Any) -> KnownValues:
    """The values found by context: the session vault's, or this request's when the vault keeps none.
    A change of a detector setting starts an empty set: a value is known only as it is found now."""
    known = getattr(vault, "known_values", None)
    if not isinstance(known, KnownValues):
        return (_scan_budget.get() or _ScanBudget()).known
    state = scan_cache._detector_state()
    if known.state is not None and known.state != state:
        known = vault.known_values = KnownValues()
    known.limit = vault.max_entries
    if known.state is None and vault.stored_known:
        found_with = scan_cache.state_digest(state)
        for value, record in list(vault.stored_known.items()):
            digest, _, entity_type = record.partition(":")
            if digest == found_with:
                known.add(value, entity_type)
    known.state = state
    return known


def _note_own_spans(text: str, spans: List[_Span]) -> None:
    """Keeps a text as the client wrote it and its own spans, for the text that is next on budget.texts."""
    if (budget := _scan_budget.get()) is not None:
        budget.own_spans[len(budget.texts)] = (text, spans)


def _find_known(known: KnownValues, text: str, decoded: Optional[DecodedCopy]) -> List[_Span]:
    """Where the known values stand in `text`, spelled as they are or with escapes."""
    spans = known.find(text)
    return spans if decoded is None else joined(text, spans, decoded.spans(known.find(decoded.text)))


def _without_sent_hashes(text: str, spans: List[_Span], known: KnownValues, left: Optional[List[_Span]]) -> List[_Span]:
    """`spans` of `text` without a bare hash that this request has as "commit <hash>" here or in a text
    before it, and sends there as written: the provider has it, and a stand-in would be another hash to
    the model. One beside a key-like word, and one that was replaced before, is replaced.

    Only texts before this one count, so a turn reads the same in every later request."""
    if settings.SYNTAX_HASHES != "keep":
        return spans
    bare = [span for span in spans if span[2] in syntax_hashes.HASH_EXEMPT_TYPES and is_hash(span[3])]
    if not bare:
        return spans
    sent: Set[str] = set()
    if (budget := _scan_budget.get()) is not None:
        sent = budget.sent_hashes
        for read in budget.texts[budget.read_for_hashes :]:
            replaced = {span[3] for span in read.spans}
            sent.update(digest for digest in syntax_hashes.hashes_in(read.working) if digest not in replaced)
        budget.read_for_hashes = len(budget.texts)
    sent = sent.union(syntax_hashes.hashes_in(text))
    as_written = [
        span for span in bare
        if span[3] in sent and span[3] not in known.values and not syntax_hashes.beside_key_word(text, span[0], span[1])
    ]
    replaced_beside_a_label = {span[3] for span in bare} - {span[3] for span in as_written}
    as_written = [span for span in as_written if span[3] not in replaced_beside_a_label]
    if left is not None:
        left.extend(as_written)
    places = {span[:2] for span in as_written}
    return [span for span in spans if span[:2] not in places]


def _short_hashes(text: str, spans: List[_Span], vault: Any, mint: Callable[[str, str], str]) -> List[_Span]:
    """The first characters of a hash that is replaced in `text` or in a text before it, as spans.

    The reply gives the caller "4b2945b" for the "e0ee886" of the model, and the next request sends the
    model's own word back. Only texts before this one count, as above."""
    if getattr(vault, "synthetic", False) is not True:
        return []
    budget = _scan_budget.get()
    hashes = budget.replaced_hashes if budget is not None else ShortHashes(json_escape_ends_at)
    for _start, _end, entity_type, value in spans:
        # The whole one first: the short one takes the start of its stand-in.
        if entity_type == "SECRET_KEY" and is_hash(value) and is_hash(mint(value, entity_type)):
            hashes.add(value)
    return [(start, end, "SECRET_KEY", text[start:end]) for start, end, _whole in hashes.find(text)]


def _with_tokens(text: str, spans: List[_Span], tokens: List[str], written: str) -> str:
    """`text`, which the detectors read, with `tokens` for `spans`, and the rest as it stands in `written`."""
    starts = [0, *(span[1] for span in spans)]
    ends = [*(span[0] for span in spans), len(text)]
    changed = changes(written, text, normalize_and_desmuggle) if written != text else []
    if changed:
        rest = between(text, zip(starts, ends), changed)
    else:
        rest = [text[start:end] for start, end in zip(starts, ends)]
    pieces = [piece for pair in zip(rest, tokens) for piece in pair]
    return "".join([*pieces, rest[-1]])


def _note_json_written(text: str, spans: List[_Span], vault: Any, restorable: bool) -> None:
    """Tells `vault` which values of `spans` it holds as JSON text writes them, escapes included."""
    if restorable and "\\" in text and isinstance(vault, Vault):
        if values := written_in_json(text, [span[3] for span in spans]):
            vault.note_json_written(values)


def _request_text(text: str, spans: List[_Span], tokens: List[str], written: str, vault: Any, restorable: bool) -> str:
    """What the provider gets for `written`, read as `text`. `tokens` as the vault gave them: keep_json
    quotes here only."""
    sent = _with_tokens(text, *keep_json(text, spans, tokens), written)
    if restorable:
        note_own_urls(vault, written, sent)
    return sent


def _each_line_of_an_address(spans: List[_Span], text: str) -> List[_Span]:
    """`spans`, with a postal address over two lines or more as a span for each line (`european_addresses.lines`)."""
    if not any(entity_type == "POSTAL_ADDRESS" for _start, _end, entity_type, _value in spans):
        return spans
    result: List[_Span] = []
    for start, end, entity_type, value in spans:
        lines = [(start, end)]
        if entity_type == "POSTAL_ADDRESS" and end - start == len(value):
            lines = list(european_addresses.lines(text, start, end)) or lines
        result += [(start, end, entity_type, value)] if len(lines) == 1 else [(a, b, entity_type, text[a:b]) for a, b in lines]
    return result


def _spans_for_vault(spans: List[Tuple[int, int, str, str]], text: str, vault: Any) -> List[Tuple[int, int, str, str]]:
    """`spans`, with spans that touch joined into one when `vault` mints bare stand-ins.

    A synthetic stand-in has no brackets ("Maya", "AKIA..."), and a reply is restored only
    where a stand-in is not part of a longer word. Two stand-ins with nothing between them
    read as one word, so neither came back. One stand-in for both restores the text whole.
    A touching pair is common: the part of an overlapping span that no kept span covers
    starts where the kept span ends (see _resolve_overlaps). The joined span keeps the
    earlier span's type.
    """
    if getattr(vault, "synthetic", False) is not True:
        return spans
    joined: List[Tuple[int, int, str, str]] = []
    for span in spans:
        if joined and span[0] == joined[-1][1]:
            joined[-1] = (joined[-1][0], span[1], joined[-1][2], "")  # its text is read once, below
        else:
            joined.append(span)
    return [span if span[3] else (*span[:3], text[span[0] : span[1]]) for span in joined]


_ZEROS_AND_ONES_TYPES = syntax_hashes.ID_EXEMPT_TYPES | {"BASE64_OBFUSCATED_PII"}
_ISBN_BEFORE = re.compile(r"(?i:\bISBN(?:-?1[03])?)[ :#=\"']{0,4}\Z")
_ISBN = re.compile(r"97[89][- ]?[0-9](?:[- ]?[0-9]){8}[- ]?[0-9]|[0-9](?:[- ]?[0-9]){8}[- ]?[0-9xX]?")


def _isbn_ok(written: str) -> bool:
    """Whether a number after "ISBN" has the 978 or 979 of a book, or the right check digit of an older, ten-digit
    one: "ISBN: 4155550123" can be a phone number."""
    digits = [10 if one in "xX" else int(one) for one in written if one in "0123456789xX"]
    if digits[:2] == [9, 7] and len(digits) >= 13:
        return True
    return len(digits) >= 10 and sum(digit * (10 - place) for place, digit in enumerate(digits[:10])) % 11 == 0


def _no_ones_number(text: str, span: _Span) -> bool:
    """Whether the number `span` is of zeros and ones only, or the number of a book after "ISBN"."""
    start, _end, entity_type, matched = span
    if set(filter(str.isalnum, matched)) <= {"0", "1"}:
        return True
    return (
        entity_type != "BASE64_OBFUSCATED_PII"
        and _ISBN.fullmatch(matched.strip()) is not None
        and _ISBN_BEFORE.search(text, max(0, start - 16), start) is not None
        and _isbn_ok(matched + text[start + len(matched) : start + len(matched) + 2])
    )


def _is_card(digits: str) -> bool:
    return _is_payment_iin(digits) and _luhn_ok(digits)


def _without_hashes_and_ids(text: str, raw_spans: List[_Span]) -> List[_Span]:
    """`raw_spans` without what the entropy and digit-run detectors found inside a hash whose
    syntax says it is one ("sha256:<hex>", "commit <hex>", see syntax_hashes) or inside a
    UUID. Only a span wholly inside one is left out. SYNTAX_HASHES=redact keeps the hashes
    as before. A number of zeros and ones ("00000000", "10110010 01100111") is no one's, and a number
    after "ISBN" is a book's."""
    found = {span[2] for span in raw_spans}
    if found & syntax_hashes.ID_EXEMPT_TYPES:
        as_written = None if settings.REDACT_LOOKALIKES else _is_card
        if as_written:
            raw_spans = [span for span in raw_spans if span[2] not in _ZEROS_AND_ONES_TYPES or not _no_ones_number(text, span)]
        raw_spans = syntax_hashes.without_regions(
            raw_spans, syntax_hashes.uuid_regions(text, as_written), syntax_hashes.ID_EXEMPT_TYPES
        )
    if found & syntax_hashes.HASH_EXEMPT_TYPES and settings.SYNTAX_HASHES == "keep":
        raw_spans = syntax_hashes.without_regions(
            raw_spans, syntax_hashes.syntax_hash_regions(text), syntax_hashes.HASH_EXEMPT_TYPES
        )
    return raw_spans


# Numbers and addresses that only look like a detected type, recognised by the shape or the
# text right next to them. Each rule is narrow on purpose: a value it leaves alone has to be
# one that cannot be the type it looks like, or one the text itself says is something else.
_PORT_AFTER = re.compile(r":\d{1,5}(?![0-9])")
# Last labels of host names that are not on the public internet (RFC 6762, RFC 8375, and
# common internal ones), so an address on them cannot be anyone's mailbox.
_PRIVATE_HOST_SUFFIXES = frozenset({"internal", "local", "localhost", "localdomain", "lan", "home", "corp", "intranet", "svc"})


# Words that say a nearby bare number is a phone, or a US, Canadian or tax identity number.
# A number with one of these near it is replaced whatever its shape.
# Latin letters, for the end of a word: "tel" is no part of "h\u00f4tel".
_LATIN = r"a-z\u00e0-\u00f6\u00f8-\u024f"
_ANY_PHONE_WORDS = re.compile(
    r"(?i)(?<![" + _LATIN + r"])(?:"
    r"(?:tele|cell|mobile|work|home|hand|office)?phones?(?:no|nr|num|number)?|"
    r"(?:tel|mob|mobile|cell|fax|contact)(?:no|nr|num|number)|"
    r"tel|t\u00e9l|mobile|mob|mbl|cel|celular|cellulare|mobiel|m[o\u00f3]vil|landline|msisdn|gsm|whatsapp|viber|imessage|"
    r"wa\.me|fax|sms|dial|ring|call ?back number|(?:we|i) (?:can |should )?text|caller|calling|reach me|text me|my (?:number|\#)|ph(?!\.?d)|puhelin|portable(?= ?:)|fon|handys?|"
    r"(?:handy|mobil|mobilfunk|telefon|telefoon|fax|ruf)(?:nr|nummer)|mobil|"
    r"t[e\u00e9]l[e\u00e9](?:f|ph)[o\u00f3]+n[a-z]{0,9}|"
    # Not "rpc call took 1204500 us", "call_id", "cell_count" or "contact center", but "contact center: ".
    r"(?<!rpc )(?<!api )(?<!tool )(?<!http )(?<!system )(?<!function )call(?![ _-]?(?:took|ids?|counts?|duration|time|volume|"
    r"stack|returned|completed|failed|finished|(?:log|cent(?:er|re))(?!\"? ?:)))|"
    r"cell(?![ _-]?(?:has|ids?|counts?|lines?|types?|size))|contact(?![ _-]?(?:ids?|counts?|cent(?:er|re)(?!\"? ?:)))"
    r")(?![" + _LATIN + r"])"
    r"|(?<![\u0400-\u04ff])(?:\u0442\u0435\u043b|\u043c\u043e\u0431|\u0442\u0435\u043b\u0435\u0444\u043e\u043d|"
    r"\u043c\u043e\u0431\u0438\u043b\u044c\u043d\u044b\u0439)(?![\u0400-\u04ff])"
    r"|\u96fb\u8a71|\u7535\u8bdd|\u624b\u673a|\u624b\u6a5f|\u643a\u5e2f|\uc804\ud654|\ud734\ub300\ud3f0|\u0647\u0627\u062a\u0641|"
    r"\u05d8\u05dc\u05e4\u05d5\u05df|\u092b\u094b\u0928|\u03c4\u03b7\u03bb(?:\u03ad\u03c6\u03c9\u03bd\u03bf)?|[\u260e\u260f\u2706\U0001f4de\U0001f4f1\U0001f4f2]"
    # One capital letter with its colon, right before the number, as in the signature of a mail.
    r"|(?-i:(?:\A|[^\w.-])[MTPF]\.?: ?\Z)"
    # Part of a name in camel case: "homePhone", "phoneNumber". An iPhone is none.
    r"|(?-i:(?<=[a-z][a-z])(?:Phone|Mobile|Fax|Tel)(?![a-z])|(?<![A-Za-z])(?:[pP]hone|[mM]obile|[fF]ax|[tT]el)(?=[A-Z][a-z]))"
)


class _PhoneWords:
    """_ANY_PHONE_WORDS, and with DETECT_NATIONAL_PHONES on the further ones of known_phone_forms."""

    def search(self, text: str) -> Optional[re.Match[str]]:
        found = _ANY_PHONE_WORDS.search(text)
        if found is not None or not settings.DETECT_NATIONAL_PHONES:
            return found
        if "\\" in text:  # "\\nTel." in JSON text: the n is no letter of the word
            text = ESCAPED_SPACE.sub("  ", text)
            found = _ANY_PHONE_WORDS.search(text)
        return found or MORE_PHONE_WORDS.search(text)


_PHONE_WORDS: Any = _PhoneWords()
_IDENTITY_WORDS = re.compile(
    r"(?i)(?<![a-z])(?:ssn|ssns|social|security|sin|tin|itin|ein|taxpayer|tax id|tax number|"
    r"national id|id number|identity|tax|taxes|irs|w-2|w2|(?<![0-9.,])1099(?![0-9]))(?![a-z])"
)
_CARD_WORDS = re.compile(
    r"(?i)(?<![a-z])(?:card|cards|visa|mastercard|amex|discover|(?<![0-9])cc(?![0-9])|ccn|pan|credit|debit|payment|"
    r"billing|charge)(?![a-z])"
)
# The words that say a bare number is an identity, account or card number whatever its length. Tax
# and payment words are not among them: "Tax 1204500" is an amount.
_NUMBER_WORDS = re.compile(
    r"(?i)(?<![" + _LATIN + r"])(?:"
    r"ssns?|ss ?\#|ss[ _]?(?:no|num|number)|s\.s\.n|soc(?:ial)?[ ._]{0,2}sec(?:urity)?(?:[ ._]{0,2}(?:no|num|number))?|"
    r"sin(?!\()|tin|itin|f?ein|w-?9|taxpayer|tax[ _-]?(?:payer[ _-]?)?(?:id|no|number)|steuer[ _-]?(?:id|nr|nummer)|"
    r"steueridentifikationsnummer|idnr|"
    r"national[ _-]?(?:id|identity|insurance)|id[ _-]?(?:no|num|number|card)|identification[ _]?number|identity|"
    r"nhs[ _](?:no|number)|aadhaar|aadhar|cpf|cnpj|pesel|dni|nif|bsn|burgerservicenummer|curp|c[e\u00e9]dula|cuit|kimlik|"
    r"personn(?:umme)?r|f[\u00f8o]dselsnummer|s[e\u00e9]curit[e\u00e9] sociale|personal[ _]?number|"
    r"passport|passeport|pasaporte|reisepass|licen[cs]e[ _]?(?:no|number)|driv(?:er'?s?|ing)[ _]?licen[cs]e|"
    r"medicare|medicaid|mrn|(?:customer|client|patient|member|employee|emp|student|citizen)[ _-]?(?:id|no|num|number)|"
    r"(?:policy|insurance|routing)[ _-]?(?:no|num|number)|acct|bank account|account[ _]?(?:no|num|number|id)|iban|"
    r"konto(?:nr|nummer)?|a/c|cuenta|num[e\u00e9]ro de compte|"
    # The words before a number only, or alone in a heading: "an account of 1204500 rows" is none.
    r"(?:account(?: is)?|nhs|nir|rut|cpr)(?=[ \"':\#=]{0,5}(?:[,;|?\t\r\n]|\Z))|"
    # In JSON, over a list, one level down, or with a name before the number in the string.
    r"(?:account|nhs|nir|rut|cpr)\\?\" ?: ?(?:\{ ?\\?\"(?:value|number|raw|formatted|digits)\\?\" ?: ?)?[^:\n]{0,32}\Z|"
    r"card|cards|visa|mastercard|amex|cc|ccn|pan)(?![" + _LATIN + r"])"
    r"|(?-i:(?<=[a-z])SSN(?![a-z]))"  # "employeeSSN"
)
# In lower case, a part of every word of the four sets: finds in a long table, much faster than the
# words themselves, where one of them can be. Short parts end a word, for speed.
_WORD_PART = re.compile(
    MORE_PHONE_WORD_PARTS + "|"
    r"phon|fon|foon|f\u00f3n|tel|t\u00e9l|mob|mbl|cel(?![a-z])|cell|celular|call|contact|vil|landline|msisdn|gsm|whatsapp|viber|imessage|wa\.me|"
    r"fax|sms|dial|ring(?![a-z])|we text|i text|we can text|i can text|reach me|text me|my number|my \#|ph(?![a-z])|puhelin|portable|handy|rufn|[mtpf](?<![\w.-][mtpf])\.?:|"
    r"\u0442\u0435\u043b|\u043c\u043e\u0431|\u96fb\u8a71|\u7535\u8bdd|\u624b\u673a|\u624b\u6a5f|\u643a\u5e2f|\uc804\ud654|\ud734\ub300\ud3f0|"
    r"\u0647\u0627\u062a\u0641|\u05d8\u05dc\u05e4\u05d5\u05df|\u092b\u094b\u0928|\u03c4\u03b7\u03bb|\u260e|\u260f|\u2706|\U0001f4de|\U0001f4f1|\U0001f4f2|"
    r"ssn|ss ?\#|ss[ _]?n|soc|s\.s\.|security|sin(?![a-z])|tin(?![a-z])|ein(?![a-z])|w-?9|w-?2|1099|tax|irs|steuer|national|nummer|personnr|"
    r"id[ _-]?n|id[ _-]?card|identi|nhs|customer|client|patient|member|employee|emp(?![a-z])|emp[ _-]?[in]|student|citizen|policy|"
    r"insurance|routing|personal|"
    r"aadha|cpf|cnpj|pesel|dni|nif|bsn|curp|dula|cuit|kimlik|passe?port|reisepass|pasaporte|licen|medic|mrn|acct|account|compte|"
    r"iban|konto|a/c|cuenta|nir(?![a-z])|rut(?![a-z])|cpr|card|visa|amex|discover|cc(?![a-z])|ccn|pan(?![a-z])|credit|debit|payment|billing|charge"
)
_CONTEXT_BEFORE = 48
_CONTEXT_AFTER = 24
_FOUR_FOUR = re.compile(r"[0-9]{4}(?:[ .]|" + _DASH + r")[0-9]{4}")
# "2019\u20132023: Senior Engineer": the years of a job, a licence or a war.
_YEARS = re.compile(r"((?:1[5-9]|20)[0-9]{2})" + _DASH + r"((?:1[5-9]|20)[0-9]{2})")
_DIGIT_NEXT_BEFORE = re.compile(r"[0-9][ .\-_/]?\Z")
_DIGIT_NEXT_AFTER = re.compile(r"[ .\-_/]?[0-9]")


def _near(text: str, start: int, end: int, words: "re.Pattern[str]") -> bool:
    """Whether one of `words` is within a few words of text[start:end], on the same line."""
    before = text[max(0, start - _CONTEXT_BEFORE) : start].rpartition("\n")[2]
    after = text[end : end + _CONTEXT_AFTER].partition("\n")[0]
    return words.search(before) is not None or words.search(after) is not None


def names_a_number(label: Any) -> str:
    """"any" when `label`, the name of a JSON field, names a phone, identity or card number, "nine"
    when it names one only for nine digits ("tax"), "own" when it names only a number that has a type
    of its own ("partita_iva", see _numbers_named), else ""."""
    if not isinstance(label, str) or len(label) > _LABEL_MAX_CHARS:
        return ""
    if _WORD_PART.search(label.lower()) is not None:
        if _says_a_number(label, False):
            return "any"
        if _says_a_number(label, True):
            return "nine"
    return "own" if _numbers_named(label) else ""


def _says_a_number(words: str, nine: bool) -> bool:
    """Whether `words` name a phone, identity, account or card number. Nine digits may be an SSN or a
    tax id, so for them more words count ("Tax", "Payment"), as they do on the same line."""
    sets = (_PHONE_WORDS, _NUMBER_WORDS, _IDENTITY_WORDS, _CARD_WORDS) if nine else (_PHONE_WORDS, _NUMBER_WORDS)
    return any(one.search(words) is not None for one in sets)


# A line longer than this is no heading and no row of a table.
_MAX_ROW_CHARS = 2_000
_MAX_HEADING_CHARS = 60
_QUOTED_CELL = r'[ ]*"(?:[^"]|"")*"[ ]*(?=%s|\Z)|[^%s]*'
_CELLS = {joint: re.compile(_QUOTED_CELL % (re.escape(joint), re.escape(joint))) for joint in "\t|,;"}
# "Fax 555 0132" is no heading: the word is about the number next to it.
_HOLDS_A_VALUE = re.compile(r"(?i)(?<![0-9])(?<!form )[0-9]{3}")  # not "Form 1099"
# A line that starts with a number, after a list mark or a quote.
_NUMBER_LINE = re.compile(r"[^A-Za-z0-9\n]{0,8}[0-9]")
# The same under a label that ends with a colon, where a name may come first: "Ana Lopez 5550132".
_NAMED_NUMBER_LINE = re.compile(r"[^0-9\n]{0,48}[0-9]")


def _cells(line: str, joint: str) -> List[Tuple[int, int]]:
    """Where the cells of a table row are in `line`. A joint inside double quotes joins nothing."""
    if '"' in line:
        found = [match.span() for match in _CELLS[joint].finditer(line)]
        # An empty match right after a cell is the end of that cell, not a cell of its own.
        return [cell for at, cell in enumerate(found) if not at or cell[0] > found[at - 1][1]]
    cells, start = [], 0
    for cell in line.split(joint):
        cells.append((start, start + len(cell)))
        start += len(cell) + 1
    return cells


def _number_columns(line: str, cells: List[Tuple[int, int]], named: Callable[[str], bool]) -> Set[int]:
    """Which `cells` of `line` are the heading of a column of the numbers that `named` tells by their words."""
    return {
        at
        for at, (first, last) in enumerate(cells)
        if last - first <= _MAX_HEADING_CHARS
        and named(line[first:last])
        and _HOLDS_A_VALUE.search(line[first:last]) is None
    }


def _is_labels(line: str, cells: List[Tuple[int, int]]) -> bool:
    """Whether a row inside a table can be the headings of the next one: no cell is a number, and
    none is empty but the first and the last (a column of row numbers, the edges of a Markdown row)."""
    names = [line[first:last].strip(' "\r') for first, last in cells]
    return all(names[1:-1]) and all(any(map(str.isalpha, name)) or not any(map(str.isdigit, name)) for name in names)


def _labeled_columns(text: str, places: List[int], named: Callable[[str], bool]) -> List[Tuple[int, int]]:
    """The parts of `text` under a heading that names a number (a phone, identity, account or card number,
    a VAT number), in text order. `places`: where a word of one can be. `named`: whether some words name one.

    A heading is a cell of a CSV, tab-separated or Markdown row, over the same cell of the rows
    after it, or a short line of its own over the number that starts the next line (with a colon at its
    end: over the first number of the next line). A table ends where the number of cells changes. A row
    of labels before that is read as the heading of the next table. It may also be a row of the same
    table ("Cy,none,call back"), so it adds its columns and takes none away. Each line is read once.
    """
    found: List[Tuple[int, int]] = []
    done = 0  # the text before this is read
    for place in places:
        if place < done:
            continue
        line_start = text.rfind("\n", done, place) + 1 or done
        line_end = text.find("\n", place)
        if line_end < 0:
            break
        done = line_end + 1
        if line_end - line_start > _MAX_ROW_CHARS:
            continue
        line = text[line_start:line_end]
        joint = next((mark for mark in "\t|" if mark in line), "") or max(",;", key=line.count)
        heading = _cells(line, joint)
        columns = _number_columns(line, heading, named)
        blank_line = False
        number_line = _NAMED_NUMBER_LINE if line.rstrip().endswith(":") else _NUMBER_LINE
        while columns and done < len(text):
            row_end = text.find("\n", done, done + _MAX_ROW_CHARS)
            if row_end < 0:
                if len(text) - done > _MAX_ROW_CHARS:
                    break
                row_end = len(text)
            row = text[done:row_end]
            if len(heading) == 1:
                number = number_line.match(row)
                if number is not None:
                    found.append((done, done + number.end()))  # the first number of the line only
                elif row.strip() or blank_line:
                    break
                blank_line = True  # one between the label and the first number
            elif row.strip(" -+:=|\r"):  # not the line under a heading
                cells = _cells(row, joint)
                if len(cells) != len(heading):
                    break
                at_place = bisect.bisect_left(places, done)
                if at_place < len(places) and places[at_place] < row_end and _is_labels(row, cells):
                    columns |= _number_columns(row, cells, named)
                found += [(done + cells[at][0], done + cells[at][1]) for at in sorted(columns)]
            done = row_end + 1
    return found


# A short message that answers a question ("What is your SSN?" - "536228147"), as the detectors read
# it -> the word sets of which the question holds a word (_asking). Set for a request (answers_in).
_ANSWERS: contextvars.ContextVar[Dict[str, frozenset[Any]]] = contextvars.ContextVar("answers", default={})
# Longer than this, a message says itself what its numbers are.
_MAX_ANSWER_CHARS = 60
_SEVEN_DIGITS = re.compile(r"(?:\d\D*){7}")
# The end of a question that is read. The question of a long message stands near its end.
_MAX_QUESTION_CHARS = 2_000


# A list number at the start of a line ("2. SSN") ends no sentence.
_SENTENCE = re.compile(r"(?m:^[ \t]*[0-9]{1,2}\.[ \t]+)?.+?(?:[.!?\uff1f](?=\s|\Z)|\n|\Z)")
_REQUEST = re.compile(
    r"(?i)\b(?:(?<!not )(?<!n't )need(?:ed)?|please|provide|enter|confirm|share|(?:send|give|tell) (?:me|us)|missing|required|"
    r"(?:do not|don't) have)\b"
)
# A question that points at the sentence before it: "I need your SSN. Can you share it?"
_POINTS_BACK = re.compile(
    r"(?i)\b(?:it|that|this|them|one|those|these|again|the (?:number|digits)|ready)\b|"
    r"^(?:can|could|would|will) you (?:please )?(?:share|send|provide|enter|tell)\b"
)
_LIST_ITEM = re.compile(r"[-*\u2022]|[0-9]{1,2}[.)] ")


def _asking(text: str) -> str:
    """The sentences of `text` that ask for something ("Your phone plan is active. How many minutes
    did you use?" asks for no phone number). When none does, those that hold no value of their own:
    "Member ID:", but not "Tax 1204500"."""
    sentences = [sentence.strip() for sentence in _SENTENCE.findall(text) if sentence.strip()]
    asking: Set[int] = set()
    in_list = False  # of the items after "Please provide:"
    for at, sentence in enumerate(sentences):
        question = sentence.endswith(("?", "\uff1f"))
        asks = question or _REQUEST.search(sentence) is not None
        in_list = in_list and _LIST_ITEM.match(sentence) is not None
        if asks or in_list:
            asking.add(at)
        if question and at and _POINTS_BACK.search(sentence) is not None:
            asking.add(at - 1)
        in_list = in_list or (asks and sentence.endswith(":"))
    if not asking:
        return "\n".join(sentence for sentence in sentences if _HOLDS_A_VALUE.search(sentence) is None)
    return "\n".join(sentences[at] for at in sorted(asking))


@contextmanager
def answers_in(turns: List[Tuple[str, List[str]]]) -> Iterator[None]:
    """Read the (question, answer) `turns` of a request together: a number that is most of a short
    answer is judged by the words of the question too."""
    found: Dict[str, frozenset[Any]] = {}
    sets: Set[Any]
    for question, answer in turns:
        if sum(len(text.strip()) for text in answer) > _MAX_ANSWER_CHARS or not any(map(_SEVEN_DIGITS.search, answer)):
            continue
        question = normalize_and_desmuggle(question[-_MAX_QUESTION_CHARS:])
        if _WORD_PART.search(question.lower()) is None and not _numbers_named(question):
            continue
        question = _asking(question)
        sets = {words for words in (_PHONE_WORDS, _NUMBER_WORDS, _IDENTITY_WORDS, _CARD_WORDS) if words.search(question)}
        sets.update(_numbers_named(question))
        for text in map(normalize_and_desmuggle, answer if sets else ()):
            found[text] = found.get(text, frozenset()) | sets
    if not found:
        yield
        return
    reset = _ANSWERS.set({**_ANSWERS.get(), **found})
    try:
        yield
    finally:
        _ANSWERS.reset(reset)


# What stands before the digits after the point of a number: "0.30000000000000004", "-73.98565412345678", "red,0.6281",
# ".05". The comma in front may end a cell or be part of "1,234.56".
_BEFORE_A_FRACTION = re.compile(r"(?:(?<![0-9A-Za-z._])([0-9]{1,15})|(?<![^ \t\r\n,;=(\[-]))\.\Z")
# The same with a decimal comma, in a table with a semicolon or a tab between its cells: "0,6281;0,1494". Next to a
# comma in any other place stands another value ("1,4111111111111111").
_BEFORE_A_COMMA_FRACTION = re.compile(r"(^|[;\t])\"?(-?[0-9]{1,15}),\Z", re.MULTILINE)
_LINE_NUMBER_BEFORE = re.compile(r"(?:^|[\r\n])[ ]{0,8}[0-9]{1,6}\Z")
_AFTER_A_COMMA_FRACTION = re.compile(r"(?:[eE][+-]?[0-9]{1,3})?\"?([;\t]|\r?$)", re.MULTILINE)
# A number of a path as SVG writes it: "M1340.44 358.756".
_BEFORE_A_FRACTION_IN_A_PATH = re.compile(r"(?<![0-9A-Za-z._])[A-Za-z][0-9]{1,15}\.\Z")
_DIGITS_IN_A_ROW = re.compile(r"[0-9]+")
_ON_TO_THE_NEXT_NUMBER = re.compile(r"[0-9]{1,32}[ \t]")
_POINT_AND_DIGIT = re.compile(r"\.[0-9]")
# "0.20024558E-03", as Fortran writes it. The digits and the E are the shape of a Spanish DNI.
_EXPONENT_AFTER = re.compile(r"[+-][0-9]{1,3}(?![0-9A-Za-z])")


# The types that a run of digits alone can have, but for a card. National numbers too: 1 in 97 has their check digits.
_NUMBERS_OF_DIGITS = frozenset({"PHONE", "LONG_DIGIT_RUN", "FR_NIR", "DE_TAX_ID", "NL_BSN", "PL_PESEL"})


def _a_fraction(text: str, start: int, digits: str) -> bool:
    """Whether `digits`, at `start`, are what follows the point of a decimal number. A phone after its country
    code ("1.4155550132") and a card with a card word near it are not."""
    if not digits.isdigit():
        return False
    before = _BEFORE_A_FRACTION.search(text, max(0, start - 20), start)
    if before is None:
        comma = text[start - 1 : start] == "," and _BEFORE_A_COMMA_FRACTION.search(text, max(0, start - 20), start)
        after = comma and _AFTER_A_COMMA_FRACTION.match(text, start + len(digits))
        if not (comma and after and (comma[1] or after[1].strip("\r"))):
            return False
        # "12\t1,4155550123": line 12 of a file with commas, as an agent reads it. No row number is "0" or below.
        if comma[1] == "\t" and after[1] in ("", "\r") and comma[2].strip("0-") and comma[2][0] != "-":
            if _LINE_NUMBER_BEFORE.search(text, max(0, comma.start(1) - 20), comma.start(1)):
                return False
    elif before[1] == "1" and _US_PHONE_DIGITS.fullmatch(digits):
        return False
    return not (_is_payment_iin(digits) and _luhn_ok(digits) and _near(text, start, start + len(digits), _CARD_WORDS))


def _two_fractions(text: str, start: int, matched: str) -> bool:
    """Whether a phone shape goes from one decimal number into the next ones: "0.0158 110.5501" in a colour,
    "M1340.44 358.756 1341.53" in a path. What follows the first has too few digits for a phone with its area code."""
    groups = _DIGITS_IN_A_ROW.findall(matched)
    end = start + len(matched)
    goes_on = _POINT_AND_DIGIT.match(text, end) is not None
    if not groups or _ON_TO_THE_NEXT_NUMBER.match(matched) is None or not (goes_on or "." in matched):
        return False
    if len(groups) > 2 and goes_on:
        groups.pop()  # the whole part of the next number
    return bool(
        sum(map(len, groups[1:])) < 10
        and (_a_fraction(text, start, groups[0]) or _BEFORE_A_FRACTION_IN_A_PATH.search(text, max(0, start - 20), start))
        and not _near(text, start, end, _PHONE_WORDS)
    )


class _WordsAbout:
    """The words of one text that say what its numbers are. What is asked of the whole text (where
    such a word can be, and what is under a heading) is asked once, by the first number."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.asked = _ANSWERS.get().get(text, frozenset())
        # Where a word can be (_WORD_PART), in text order.
        self.places: Optional[List[int]] = None
        # _labeled_columns, for a number of nine digits and for any other.
        self.columns: Dict[bool, List[Tuple[int, int]]] = {}

    def _places(self) -> List[int]:
        if self.places is None:
            lowered = self.text.lower()
            if len(lowered) != len(self.text):  # a letter that is two in lower case
                lowered = "".join(one if len(one := letter.lower()) == 1 else letter for letter in self.text)
            self.places = [part.start() for part in _WORD_PART.finditer(lowered)]
        return self.places

    def near(self, start: int, end: int, *word_sets: "re.Pattern[str]") -> bool:
        """Whether a word of one of the sets is near text[start:end] (_near), or in the question
        that the text answers."""
        if not self.asked.isdisjoint(word_sets):
            return True
        places = self._places()
        at = bisect.bisect_left(places, start - _CONTEXT_BEFORE)
        if at == len(places) or places[at] >= end + _CONTEXT_AFTER:
            return False
        return any(_near(self.text, start, end, words) for words in word_sets)

    def says_a_phone(self, start: int, end: int) -> bool:
        """As `say`, where the word near text[start:end] names a phone. Another word near it says no."""
        if self.near(start, end, _PHONE_WORDS):
            return True
        return not self.near(start, end, _NUMBER_WORDS) and self.say(start, end, False)

    def say(self, start: int, end: int, nine: bool) -> bool:
        """Whether a word near text[start:end] or the heading over it says it is a phone, identity,
        account or card number (_says_a_number)."""
        if self.near(start, end, _PHONE_WORDS, _NUMBER_WORDS, *((_IDENTITY_WORDS, _CARD_WORDS) if nine else ())):
            return True
        columns = self.columns.get(nine)
        if columns is None:
            columns = self.columns[nine] = _labeled_columns(
                self.text, self._places(), lambda words: _says_a_number(words, nine)
            )
        if not columns:
            return False
        at = bisect.bisect_right(columns, (start, len(self.text))) - 1
        return at >= 0 and start < columns[at][1]


# A phone shape that may hold a number of any kind: digits, in groups joined by a space or a dot.
# With " x 12" after it, it is a factor.
_PLAIN_NUMBER = re.compile(r"\(?([0-9]+(?:[ .][0-9]+)*)(?: ?[xX] ?[0-9]+)?")
_US_PHONE_DIGITS = re.compile(r"1?[2-9][0-9]{2}[2-9][0-9]{6}")
_TRUNK_PHONE_DIGITS = re.compile(r"0[1-9][0-9]{8,10}")
# The bounds of 32-bit integers.
_INTEGER_LIMITS = frozenset({"2147483647", "2147483648", "4294967295", "4294967296"})
# A time in milliseconds since 1970, from 2017 to 2033.
_MILLISECONDS = re.compile(r"1[5-9][0-9]{11}")
_DECIMALS_AFTER = re.compile(r"\.[0-9]")
_AMOUNT_BEFORE = re.compile(r"[$\u20ac\u00a3\u00a5] ?\Z")
# The status in an access log, before the size and the time ('" 404 3993815').
_HTTP_STATUS = re.compile(r"20[0-6]|4(?:0[0-9]|1[0-8]|2[2-9])|50[0-5]")
# A mobile number with its country code in one run, no "+": India, the United Kingdom, Germany,
# France, Spain, Italy and China. Few other numbers of 11 to 13 digits start like one.
_MOBILE_WITH_COUNTRY_CODE = re.compile(
    r"91[6-9][0-9]{9}|447[0-9]{9}|491[5-7][0-9]{8}|3(?:3[67]|4[67])[0-9]{8}|393[0-9]{9}|861[3-9][0-9]{9}"
)
# A phone in groups that is long enough for the card shape: "0049 151 12345678", "86 138 1234 5678".
_LONG_PHONE_IN_GROUPS = re.compile(
    r"00(?:" + COUNTRY_CODE.pattern + r")(?:[ -][0-9]{1,9}){1,5}|86 1[3-9][0-9] [0-9]{4} [0-9]{4}|49 1[5-7][0-9] [0-9]{8}"
)
# Groups a phone is written in where the digits alone do not tell: "210 123 4567", "333 1234567",
# and the start of "138 1234 5678" and "852 9123 4567", of which the pattern takes two groups.
_PHONE_GROUPS = re.compile(r"[2-9][0-9]{2}([ .])[0-9]{3}\1[0-9]{4}|(?:3[0-9]{2}|210) [0-9]{7}")
_THIRD_GROUP = re.compile(r" [0-9]{4}(?![0-9])")
# The digits before belong to another number: a time, a version, an amount.
_NUMBER_BEFORE = re.compile(r"[0-9][.:,]\Z")
# The first part of a phone, which its pattern did not take: "+49 (0) ", "(09) ", "020 ".
_PHONE_BEFORE = re.compile(
    r"(?:(?<![0-9)] )(?<![0-9)])\+[1-9][0-9]{0,3}[ ().\-/]{1,3}(?:0\)[ ]?)?(?:[0-9]{1,5}[ .\-/])?"
    r"|\([0-9]{2,5}\)[ ]?|(?<![0-9:.,/\-])0[0-9]{1,4}[ /\-])\Z"
)


# The day, and mostly the time, in the name of a build or a file: "v0.0.0-20240606120523-5a60cdf6a761" (Go),
# "app:20240205-244401-001909f", "backup-20260101-084410.tar.gz". No card starts with 19 or 20.
_DAY = r"(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])"
_DAY_AND_TIME = re.compile(r"(?:[0-9]{1,3}[-.])?" + _DAY + r"(?:-?[0-9]{6,9})(?![0-9])")
_BUILD_DAY = re.compile(_DAY + r"(?![0-9])")
_BUILD_BEFORE = re.compile(r"[A-Za-z0-9]")


def _a_build_date(text: str, span: _Span, about: "_WordsAbout") -> bool:
    """Whether a card shape starts with a day and a time, or a phone is a day, also in "1.2.3+20260101"."""
    start, end, entity_type, matched = span
    if entity_type == "CREDIT_CARD":
        if _DAY_AND_TIME.match(matched) is None:
            return False
    elif entity_type != "PHONE":
        return False
    elif matched[0] == "+" or text[max(0, start - 1) : start] == "+":
        plus = text.index("+", max(0, start - 1))
        if not plus or _BUILD_BEFORE.match(text, plus - 1, plus) is None or _BUILD_DAY.match(text, plus + 1) is None:
            return False
    elif _BUILD_DAY.fullmatch(matched) is None:
        return False
    return not about.near(start, end, _PHONE_WORDS, _CARD_WORDS)


def _ordinary_number(text: str, start: int, end: int, matched: str) -> bool:
    """Whether a phone shape of digits, spaces and dots only has no more of a phone than its length.

    A phone number is told by its digits (a US or Canadian number, a trunk 0 or, in groups, a
    country code before ten digits) or by what is written right before it ("+", "(09) ").
    """
    if matched.isascii() and matched.isdigit():
        number = matched
        groups = [matched]
    else:
        shape = _PLAIN_NUMBER.fullmatch(matched)
        if shape is None:
            return False
        number = shape.group(1)
        groups = re.split("[ .]", number)
    if "x" in matched.lower() and " x " not in matched.lower():
        return False  # "5550132x204" is a phone with its extension, "1500000 x 12" a product
    before = text[max(0, start - 24) : start]
    if before.endswith((" ", ")", "-", "/", ".")) and _PHONE_BEFORE.search(before) is not None:
        return False
    digits = "".join(groups)
    if before.endswith(("+", "+(")) and len(digits) > 7:
        return False
    if len(groups) == 2 and "." in number and len(groups[0]) != 6 and groups[0][0] + groups[0][1:2] != "00":
        # "37.7749295", "1204500.5001"; "0161.4960000" starts with a trunk 0.
        return groups[0][0] != "0" or len(groups[0]) == 1
    if len(groups) > 1 and "." not in number and _NUMBER_BEFORE.search(before) is not None:
        # "HTTP/1.1 200 1534", "10:11:05 200 1534": the first group is the end of another number.
        groups = groups[1:]
        digits = "".join(groups)
    if len(groups) == 1:
        if digits in _INTEGER_LIMITS or _DECIMALS_AFTER.match(text, end) or _AMOUNT_BEFORE.search(before):
            return True
        phones = (_US_PHONE_DIGITS, _TRUNK_PHONE_DIGITS, _MOBILE_WITH_COUNTRY_CODE)
        return all(phone.fullmatch(digits) is None for phone in phones)
    status = _HTTP_STATUS.fullmatch(groups[0]) is not None or before.endswith('" ')
    if _US_PHONE_DIGITS.fullmatch(digits) is not None:
        return len(groups[1]) == 7 and status
    if _PHONE_GROUPS.fullmatch(number) is not None:
        return status
    if digits[0] != "0" and len(digits) == 7 and _THIRD_GROUP.match(text, end) is not None:
        return COUNTRY_CODE.fullmatch(groups[0]) is None and not "130" <= groups[0] <= "199"
    if digits[0] == "0":
        return len(groups[0]) == 1 and _TRUNK_PHONE_DIGITS.fullmatch(digits) is None
    return len(digits) != len(groups[0]) + 10 or COUNTRY_CODE.fullmatch(groups[0]) is None


# A number in four parts where the syntax says it is a version: the value of a field or an attribute
# named version (`AssemblyVersion("1.0.0.0")`, `Version=13.0.0.0`, `<Version>1.2.3.4<`, `"version": "1.2.3.4"`),
# a package pinned to it (`opencv-python==4.9.0.80`), the name of a wheel or a NuGet package, a browser in a
# user agent (`Chrome/131.0.0.0`). Not the word "version" in a sentence: a real address can follow it.
_FOUR_PARTS = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
# In JSON text a quote has a backslash before it.
_A_VERSION_FIELD = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z_]{0,40}version_{0,2}"
    r"(?:\((?:\\{0,3}[\"'])|>|=|(?:\\{0,3}[\"'])? ?[:=] ?(?:\[?\\{0,3}[\"'][\[(]?|[\[(])"
    r"|(?:\\{0,3}[\"'])? ?[:=] ?(?:\\{0,3}[\"'])?[0-9]+(?:\.[0-9]+){3}-)\Z",
    re.I,
)
_A_YAML_VERSION = re.compile(r"(?:\A|\n|\\n)[ \t]*(?:- )?[A-Za-z_]{0,40}version: \Z", re.I)
_A_PINNED_PACKAGE = re.compile(
    r"(?:\A|[\n\"']|\\n)[ \t]*([A-Za-z][A-Za-z0-9._-]{0,60})(?:\[[A-Za-z0-9,_-]{0,40}\])? ?(?:[=~<>]=|===) ?\Z"
)
_NAMES_OF_A_HOST = re.compile(
    r"(?:\A|[._-])(?:ip|ipv4|addr|address|host|hostname|src|dst|source|destination|server|client)(?:\Z|[._-])", re.I
)
_A_BROWSER = re.compile(
    r"(?:Chrome|Chromium|HeadlessChrome|CriOS|Edge?|EdgA|EdgiOS|OPR|Electron|Vivaldi|YaBrowser|SamsungBrowser)/\Z"
)
_A_PACKAGE_FILE = re.compile(r"-(?:py[23]|cp3|pp3)|\.nupkg(?![A-Za-z0-9])")
# An address goes on with a port, a mask or a path, and a version in these places does not.
_GOES_ON = re.compile(r"[:/]?[0-9]|/|\.[0-9]")


def _a_version(text: str, start: int, end: int, matched: str) -> bool:
    """Whether text[start:end], found as an IP address, is a version number by the syntax around it."""
    if _FOUR_PARTS.fullmatch(matched) is None or _GOES_ON.match(text, end) is not None:
        return False
    before = text[max(0, start - 120) : start]
    if _A_BROWSER.search(before) is not None or _A_VERSION_FIELD.search(before) is not None:
        return True
    if before[-1:] in ("-", ".", "_") and _A_PACKAGE_FILE.match(text, end) is not None:
        return True
    if _A_YAML_VERSION.search(before) is not None:
        return True
    package = _A_PINNED_PACKAGE.search(before)
    return package is not None and _NAMES_OF_A_HOST.search(package.group(1)) is None


# The phone shape within one line and one cell: the pattern also takes a tab or a line break
# between groups, and joins the numbers of two cells or two lines.
_PHONE_IN_A_CELL = re.compile(
    _ASCII_LEFT_BOUNDARY
    + _PHONE_1_8.replace(r"\s", " ")
    + r"(?:" + _PHONE_EXTENSION + r")?"
    + _ASCII_RIGHT_BOUNDARY
)
_CELL_BREAK = re.compile(r"[^\S ]")
_FOUR_FOUR_ACROSS = re.compile(r"[0-9]{4}\s[0-9]{4}")
# The most characters a phone shape has.
_PHONE_MAX_CHARS = 48


_FOURS = re.compile(r"[0-9]{4}(?: [0-9]{4})+")
_FOUR_BEFORE = re.compile(r"(?<![0-9])[0-9]{4} \Z")
_FOUR_AFTER = re.compile(r" [0-9]{4}(?![0-9])")
_YEARS_IN_A_ROW = re.compile(r"(?:19|20)[0-9]{2}(?: (?:19|20)[0-9]{2})+")


def _numbers_of_four_digits(text: str, start: int, end: int, matched: str) -> int:
    """How many groups of four digits stand in a row, one space between them, when `matched` is some of
    them, and else 0. In "1204 3391 4120 1350 2210", a row of a table, no two are a phone, and a card has four."""
    if _FOURS.fullmatch(matched) is None:
        return 0
    first, last = start, end
    while start - first < 40 and _FOUR_BEFORE.search(text, max(0, first - 6), first):
        first -= 5
    while last - end < 40 and _FOUR_AFTER.match(text, last):
        last += 5
    return (last - first + 1) // 5


def _phones_in_a_cell(text: str, raw_spans: List[_Span]) -> List[_Span]:
    """`raw_spans`, where a phone shape that takes in a tab or a line break gives way to the phone
    shapes inside its parts. One that is a phone or a card wrapped at the end of a line stays."""
    kept: List[_Span] = []
    pattern = _escape_aware(_PHONE_IN_A_CELL) if "\\" in text else _PHONE_IN_A_CELL
    for span in raw_spans:
        start, end, entity_type, matched = span
        if (
            entity_type in ("PHONE", "CREDIT_CARD")
            and _YEARS_IN_A_ROW.fullmatch(matched)
            and _numbers_of_four_digits(text, start, end, matched) > 2
        ):
            continue  # "2021 2022 2023 2024", the heads of a table: no card starts with 19 or 20
        gap = _CELL_BREAK.search(matched) if entity_type == "PHONE" else None
        if gap is None or _wrapped(text, span, gap.group()):
            kept.append(span)
            continue
        for match in pattern.finditer(text, start, min(len(text), end + _PHONE_MAX_CHARS)):
            if match.start() >= end:
                break
            kept.append((match.start(), match.end(), entity_type, match.group()))
    return kept


def _a_range_of_years(text: str, start: int, matched: str) -> bool:
    """Whether a phone shape is two years. "2019-2023, mobile apps" is one, and "Tel: 2019-2023" is not."""
    years = _YEARS.fullmatch(matched)
    if years is None or years[1] > years[2]:
        return False
    words = text[max(0, start - 20) : start].rstrip(" .:#(").split()
    return not words or _PHONE_WORDS.search(words[-1]) is None


# "500-1000 words", "pages 800\u20131200", "$100-1500", "(7030-9000)": a phone shape over a range of numbers.
_RANGE = re.compile(r"(?:[0-9]{1,3} )?\(?([0-9]{1,6})" + _DASH + r"([0-9]{4}|[0-9]{7})")
_UNIT_AFTER = re.compile(
    r"[ ]?(?:[%\u2030\u20ac$\u00a3\u00a5\u00b0]|[kKMGT]i?[Bb]?\b|[kcm\u00b5]?[mg]\b|[mk]?[lW]\b|[kMG]?Hz\b|m[s\u00b2\u00b3]\b|px\b)"
    r"|[ -](?i:(?:more |extra |new |active |daily |square |cubic |light )?(?:words?|char(?:acter)?s?|tokens?|pages?|lines?|bytes?|bits|people|persons?|users?"
    r"|customers?|students?|employees|participants|guests|members|visitors|items?|rows?|records?|requests?|hits|views|visits|steps?|k?cal(?:orie)?s?"
    r"|grams?|miles?|feet|ft|met(?:er|re)s?|watts?|rpm|ppm|pixels?|dpi|secs?|seconds?|mins?|minutes?|hours|hrs|days?|weeks|years?|bce?|ad|ce|usd|eur|gbp"
    r"|chf|dollars?|euros?|pounds?|bucks|points?|times|percent|units?|pieces?|copies|species|per"
    r"|w\u00f6rtern?|zeichen|seiten|personen|mots|caract\u00e8res|personnes|palabras|caracteres|personas|parole|caratteri|persone|woorden|tekens"
    r"|s\u0142\u00f3w|znak\u00f3w))(?![\w\u00c0-\u024f])"
)
_RANGE_BEFORE = re.compile(r"(?i:\b(?:ranges?|pages?|pp?|pgs?|lines?|rows?|col(?:umn)?s?|verses?|vols?|ports?)\b)[ .:#(]{0,3}\Z|[$\u20ac\u00a3\u00a5~\u2248<>][ ]?\Z")


def _a_range(text: str, start: int, end: int, matched: str, about: "_WordsAbout") -> bool:
    """Whether a phone shape is a range of numbers. Each has its own sign: what it counts ("500-1000 words"), a word or a
    currency before it ("pages 245-1310", "$800-1200"), round numbers, or a first number that no US phone number starts
    with ("100-1500"). "555-0132" has none, and next to a phone word only the first one counts."""
    numbers = _RANGE.fullmatch(matched)
    if numbers is None or numbers[1][0] == "0" or numbers[2][0] == "0" or int(numbers[1]) >= int(numbers[2]):
        return False
    first, last = int(numbers[1]), int(numbers[2])
    before = text[max(0, start - 24) : start + numbers.start(1)]
    if before.endswith("+") or _DIGIT_NEXT_BEFORE.search(before) or _DIGIT_NEXT_AFTER.match(text, end):
        return False
    if before[-1:] == "(" and text[end : end + 1] not in (")", " "):
        return False
    many = last >= 1_000_000
    rounded = last % 1000 == 0 if many else first % 10 == 0 and last % 10 == 0
    if not many or rounded:
        if _UNIT_AFTER.match(text, end):
            words = before.rstrip(" .:#(").split()
            if rounded or not words or _PHONE_WORDS.search(words[-1]) is None:
                return True
    if about.near(start, end, _PHONE_WORDS) or _FIELD_NAMES_A_NUMBER.get():
        return False
    if not about.near(start, end, _NUMBER_WORDS) and about.say(start, end, False):  # under the heading "phone"
        return False
    if many or len(numbers[1]) < 3:
        return rounded
    return rounded or first < 200 or _RANGE_BEFORE.search(before) is not None


# After a phone number these words say when or how to call: "4155550123 days or evenings", "4155550123 per WhatsApp".
_WHEN_OR_HOW_AFTER = re.compile(r"[ -](?i:per|days?|weeks|hours|hrs|mins?|minutes?|secs?|seconds?|years?|times|ad|ce|bce?)\b")


def _a_count(text: str, start: int, end: int, matched: str) -> bool:
    """Whether a phone shape is one number that says what it counts: "5263041597 bytes", "4238404229 light years"."""
    if not matched.isdigit() or _UNIT_AFTER.match(text, end) is None or _WHEN_OR_HOW_AFTER.match(text, end):
        return False
    before = text[max(0, start - 20) : start]
    words = before.rstrip(" .:#(").split()
    return not before.endswith("+") and (not words or _PHONE_WORDS.search(words[-1]) is None)


def _wrapped(text: str, span: _Span, gap: str) -> bool:
    start, end, _entity_type, matched = span
    if ")" in matched:
        # "(415)", and the rest on the next line. But "10", a tab and "(415) 680-7863" are two cells, and the ")" of
        # "http://localhost:3000)" before a line with a date belongs to a link.
        opens = text.find("(", max(0, start - 1), end)
        return -1 < opens < start + matched.index(gap)
    if _FOUR_FOUR_ACROSS.fullmatch(matched) is not None:
        return _near(text, start, end, _CARD_WORDS)
    if gap == "\t" or sum(character.isdigit() for character in matched) < 10:
        return False
    if re.match("[-/:.,]?[0-9]", text[end : end + 2]) is not None:
        return False  # the next line starts with a date or a longer number
    return matched[0] == "+" or text[max(0, start - 1) : start] == "+" or _near(text, start, end, _PHONE_WORDS)


# "Wed Dec 30 01:47:30 2026 -0600" (git log), "01:47:30.123456789 -0600" (diff -u, and Python with no space), "<ana@example.com> 1798616850 -0600"
# (a git commit object): what stands before the number, and the number with the offset from UTC after it.
_OFFSET = r" ?-(?:0[0-9]|1[0-2])(?:00|15|30|45)"
_TIMES_WITH_AN_OFFSET = (
    (re.compile(r"(?<![0-9:])[0-2]?[0-9]:[0-5][0-9](?::[0-6][0-9])? \Z"), re.compile(r"(?:19|20)[0-9]{2}" + _OFFSET)),
    (re.compile(r":[0-6][0-9][.,]\Z"), re.compile(r"[0-9]{6,9}" + _OFFSET)),
    (re.compile(r":[0-5][0-9]:\Z"), re.compile(r"[0-6][0-9][.,][0-9]{3,9}" + _OFFSET)),
    (re.compile(r"> \Z"), re.compile(r"1[0-9]{9}" + _OFFSET)),
)


def _time_with_an_offset(text: str, start: int, matched: str) -> bool:
    return any(
        number.fullmatch(matched) is not None and before.search(text, max(0, start - 10), start) is not None
        for before, number in _TIMES_WITH_AN_OFFSET
    )


def _lookalike(text: str, span: _Span, about: Optional[_WordsAbout] = None) -> bool:
    """Whether `span` is a lookalike of its type, not the type (see `_without_lookalikes`)."""
    start, end, entity_type, matched = span
    if entity_type in _NUMBERS_OF_DIGITS and _a_fraction(text, start, matched):
        return True
    if entity_type == "PHONE" and _two_fractions(text, start, matched):
        return True
    if entity_type == "ES_DNI" and matched[-1:] == "E" and _EXPONENT_AFTER.match(text, end):
        return _a_fraction(text, start, matched[:-1])
    if entity_type == "CREDIT_CARD" and _a_fraction(text, start, matched.split(" ")[0]):
        return True  # a card in the groups after it is still found (_card_inside)
    if about is None:
        about = _WordsAbout(text)
    if entity_type in ("PHONE", "CREDIT_CARD") and "-" in matched and _time_with_an_offset(text, start, matched):
        return True
    if entity_type == "PHONE":
        if NATIONAL_PHONE.fullmatch(matched) is not None and national_phone(matched) is not None:
            return says_another_kind(text, start) and not about.near(start, end, _PHONE_WORDS)
        if _FOUR_FOUR.fullmatch(matched) is None and _ordinary_number(text, start, end, matched):
            # "1204500", "HTTP 200 1534 ms", "What is 1500000 / 12?", "Order 857436502"
            number = matched.strip("(")
            nine = len(number) == 9 and number.isdigit()
            return _FIELD_NAMES_A_NUMBER.get() not in (("any", "nine") if nine else ("any",)) and not about.say(start, end, nine)
        if _a_range_of_years(text, start, matched) or _a_range(text, start, end, matched, about) or _a_count(text, start, end, matched):
            return True
        if about.near(start, end, _PHONE_WORDS, _IDENTITY_WORDS, _CARD_WORDS):
            return False
        before = text[max(0, start - 2) : start]
        if "+" in before or "(" in before or "+" in matched or "(" in matched:
            return False
        if _two_cells(text, start, end, matched):
            return True
        # Part of a longer run of digit groups ("4111 1111 1111 1111"): the run may be a card
        # or a phone the patterns split, so it is not judged by this piece alone.
        if _DIGIT_NEXT_BEFORE.search(text, max(0, start - 2), start) or _DIGIT_NEXT_AFTER.match(text, end):
            return _numbers_of_four_digits(text, start, end, matched) > 4
        # "Order 857436502": nine digits with nothing around them that says phone or SSN. A
        # nine-digit SSN or a phone written without separators next to such a word is still
        # replaced.
        if len(matched) == 9 and matched.isdigit():
            return True
        # "Lot 2023-0441", "... 01 2345 6784": two groups of four. Hong Kong and Singapore
        # write local numbers this way; next to a phone word they are still replaced.
        return _FOUR_FOUR.fullmatch(matched) is not None
    if entity_type == "IP_ADDRESS":
        return _a_version(text, start, end, matched)
    if entity_type == "CREDIT_CARD":
        if _numbers_of_four_digits(text, start, end, matched) > 4 and not about.near(start, end, _CARD_WORDS):
            return True  # a card among them is still found (_card_inside)
        # "Batch code 2325411616183968": card-shaped, but no card issuer starts with these
        # digits and the Luhn check digit is wrong, so it cannot be charged. A number with a
        # known issuer prefix, or one that passes Luhn, is still replaced.
        # Next to a card word it is still replaced, typo or not.
        # A time in milliseconds passes Luhn one time in ten, and no card of 13 digits starts with 1.
        digits = "".join(character for character in matched if character.isdigit())
        # The cells of a table: numbers with one space between them, in no groups of a card.
        cells = matched.split()
        if "-" not in matched and all(map(str.isdigit, cells)) and not _groups_of_a_card(list(map(len, cells))):
            return (
                _LONG_PHONE_IN_GROUPS.fullmatch(matched.rstrip()) is None
                and _MOBILE_WITH_COUNTRY_CODE.fullmatch(matched) is None
                and len(digits) >= _CARD_MIN_DIGITS
                and not about.near(start, end, _CARD_WORDS)
            )
        return (
            _LONG_PHONE_IN_GROUPS.fullmatch(matched.rstrip(" -")) is None
            and _MOBILE_WITH_COUNTRY_CODE.fullmatch(matched) is None
            and not about.near(start, end, _CARD_WORDS)
            and _CARD_MIN_DIGITS <= len(digits) <= _CARD_MAX_DIGITS
            and not _is_payment_iin(digits)
            and (not _luhn_ok(digits) or _MILLISECONDS.fullmatch(matched) is not None)
        )
    if entity_type == "EMAIL":
        # "postgres://app@db.internal:5432/orders": the user and host of a URL, with its port,
        # on a private host name, so no mailbox. "smtp://alice@gmail.com:587" names a public
        # domain and may be a real address, so it is still replaced.
        host = matched.rpartition("@")[2].lower()
        return (
            text[max(0, start - 3) : start] == "://"
            and _PORT_AFTER.match(text, end) is not None
            and ("." not in host or host.rpartition(".")[2] in _PRIVATE_HOST_SUFFIXES)
        )
    return False


_DIGIT_GROUP = re.compile(r"[0-9]+")
# Most stray digits read as glued to a card. More would read a card into more timestamps and codes.
_MAX_STRAY_DIGITS = 4


def _issued_lengths(digits: str) -> Set[int]:
    """The lengths used by the card networks whose numbers start like `digits`.

    Asked of a card inside a longer number. That number holds several shorter ones, and one of
    them starts like a card and passes the Luhn check by chance in one batch code or timestamp
    of fourteen.
    """
    networks = _OTHER_CARD_LENGTHS + (_CARD_LENGTHS if _is_payment_iin(digits) else ())
    return {length for prefixes, lengths in networks if digits.startswith(prefixes) for length in lengths}


# The digits that go on after a card shape, as the shape writes them. A card that starts in the
# shape ends at most 18 digits after it, and has at most four stray digits after that.
_DIGITS_AFTER = re.compile(r"(?:[ ]?" + _DASH + r"?[0-9]){1,23}")
_NOT_IN_A_WORD = re.compile(_ASCII_RIGHT_BOUNDARY)


_TWO_NUMBERS = re.compile(r"[1-9][0-9]{0,18} [1-9][0-9]{0,18}")


def _whole_numbers(words: List[str]) -> List[str]:
    """The first of `words` up to one that is no whole number, as a table writes one."""
    numbers = []
    for word in words:
        if not (word.isascii() and word.isdigit()) or (word[0] == "0" and word != "0"):
            break
        numbers.append(word)
    return numbers


def _two_cells(text: str, start: int, end: int, matched: str) -> bool:
    """Whether a phone shape is two cells in a row of at least four whole numbers: "5357 570 8742833 15567"."""
    if _TWO_NUMBERS.fullmatch(matched) is None:
        return False
    before, after = text[max(0, start - 80) : start].rpartition("\n")[2], text[end : end + 80].partition("\n")[0]
    row = [
        *(_whole_numbers(before.split()[::-1])[::-1] if before.endswith(" ") else []),
        *matched.split(),
        *(_whole_numbers(after.split()) if after.startswith(" ") else []),
    ]
    return len(row) > 3 and not _groups_of_a_card(list(map(len, row)))


def _groups_of_a_card(lengths: List[int]) -> bool:
    """Whether somebody writes a card in groups of so many digits: in one run, 4-4-4-4, 4-6-5 or 8-8.
    The columns of `df` and `ps aux` ("264212084 11912392", "5 1865252 744920") are no such groups."""
    if len(lengths) < 2 or lengths in ([8, 8], [4, 6, 4], [4, 6, 5]):
        return True
    return len(lengths) > 3 and set(lengths[:-1]) == {4} and lengths[-1] <= 7


def _card_inside(text: str, span: _Span) -> Optional[_Span]:
    """The card number inside a card-shaped `span` that is no card as a whole, or None.

    "qty 1 4111111111111111" is card-shaped from the "1" on and fails the checks as a whole. A
    card with stray digits glued to its first or its last group ("14111111111111111",
    "13782 822463 10005") is returned with them: a stand-in right after a digit could not be told
    from a longer number. The shape takes at most 19 digits, so digits before a card can make it
    end inside the card ("2026-12-21 3782 822463 10005"): the digits after it are read too.

    Where the digits can be read as more than one card, all of them are returned as one, since
    one of the readings may be there by chance. A card has 13 to 19 digits, so only a few pieces
    are read, however many groups there are.
    """
    start, end, entity_type, _matched = span
    if entity_type != "CREDIT_CARD":
        return None
    after = _DIGITS_AFTER.match(text, end)
    stop = after.end() if after is not None else end
    groups = [group.span() for group in _DIGIT_GROUP.finditer(text, start, stop)]
    if groups and _a_fraction(text, groups[0][0], text[slice(*groups[0])]):
        del groups[0]
    # For each digit: its group, its position, and how many digits of the group come after it.
    places = [(group, at, last - at - 1) for group, (first, last) in enumerate(groups) for at in range(first, last)]
    digits = "".join(text[first:last] for first, last in groups)
    whole = _NOT_IN_A_WORD.match(text, stop) is not None
    found: List[int] = []
    for card_start in range(len(digits) - _CARD_MIN_DIGITS + 1):
        first, at, _after = places[card_start]
        if at >= end:
            break
        stray_before = at - groups[first][0]
        if stray_before > _MAX_STRAY_DIGITS:
            continue
        lengths = _issued_lengths(digits[card_start:])
        if not lengths:
            continue
        known_issuer = _is_payment_iin(digits[card_start:])
        for card_end in range(card_start + _CARD_MIN_DIGITS, min(card_start + _CARD_MAX_DIGITS, len(digits)) + 1):
            last, _at, stray_after = places[card_end - 1]
            if stray_after > _MAX_STRAY_DIGITS or (stray_before and stray_after):
                continue
            if last == len(groups) - 1 and not whole:
                continue
            if last > first and not _groups_of_a_card(
                [groups[first][1] - at, *(right - left for left, right in groups[first + 1 : last]), _at + 1 - groups[last][0]]
            ):
                continue
            # A card with nothing glued to it counts at any length, as one that stands alone does.
            alone = known_issuer and not stray_before and not stray_after
            if (alone or card_end - card_start in lengths) and _luhn_ok(digits[card_start:card_end]):
                found += (groups[first][0], groups[last][1])
    if not found:
        return None
    return min(found), max(found), entity_type, text[min(found) : max(found)]


# A national number in the groups of other countries: "01 42 68 53 07", "030 901820", "0412 345 678".
_NATIONAL_PHONE = re.compile(
    _ASCII_LEFT_BOUNDARY
    + r"0[1-9][0-9]{0,4}[ ./-][0-9]{2,8}(?:([ .-])[0-9]{2,4}(?:\1[0-9]{2,4}){0,3})?"
    + _ASCII_RIGHT_BOUNDARY
)


def _labeled_national_phones(text: str) -> List[_Span]:
    """National phone numbers in groups with a word that says so (_WordsAbout.say). Rows of ordinary
    numbers have the shape too, so it needs both the trunk 0 and the word."""
    about = _WordsAbout(text)
    return [*phones_near_a_word(text, about.says_a_phone)] + [
        (*match.span(), "PHONE", match.group())
        for match in _NATIONAL_PHONE.finditer(text)
        if 9 <= len(_digits(match.group())) <= 12
        and about.say(*match.span(), False)
        and not _two_fractions(text, match.start(), match.group())
    ]


def _named_elsewhere(text: str, patterns: List[Tuple[str, Any]]) -> List[_Span]:
    """The numbers of a _LabeledNumber pattern that a label names from a distance: the heading of their
    column, the name of their JSON field or the question they answer. What names them is enough, as a label
    right before them is, so their check digit is not asked for. A label a few words away on the same line
    names a number only when the check digit is right: other numbers stand there too."""
    found: List[_Span] = []
    beside = _FIELD_NAMES_TYPES.get() if len(text) <= _MAX_ANSWER_CHARS else ()
    asked = _ANSWERS.get().get(text, frozenset())
    lowered = text.lower()
    for entity_type, pattern in patterns:
        if not isinstance(pattern, _LabeledNumber) or not getattr(settings, pattern.setting):
            continue
        if pattern in beside or pattern in asked:
            found += [(*match.span(), entity_type, match.group()) for match in pattern.number.finditer(text)]
            continue
        if len(lowered) != len(text) or not any(part in lowered for part in pattern.needs):
            continue  # a letter that is two in lower case: only a label right before a number is read
        places = [match.start() for match in pattern.label.finditer(lowered)]
        if not places:
            continue
        name = pattern.name
        columns = _labeled_columns(text, places, lambda words, name=name: name.search(words.lower()) is not None)
        for match in pattern.number.finditer(text):
            start, end = match.span()
            at = bisect.bisect_right(columns, (start, len(text))) - 1
            named = at >= 0 and start < columns[at][1]
            if not named and pattern.valid(match.group()):
                at = bisect.bisect_left(places, start - _CONTEXT_BEFORE)
                named = at < len(places) and places[at] < end + _CONTEXT_AFTER and _near(lowered, start, end, name)
            if named:
                found.append((start, end, entity_type, match.group()))
    return found


# In the scan cache: a number or a hash that is sent as written.
_LEFT = "LEFT_AS_WRITTEN"
_NUMBER_TYPES = frozenset({"PHONE", "SSN", "CREDIT_CARD"})
_DIGIT_TYPES = _NUMBER_TYPES | {"LONG_DIGIT_RUN"}


def _digits(value: str) -> str:
    return "".join(character for character in value if character.isdigit())


# "5835 2026-01-01 08:44" (tar -tv, ls with an ISO date), "08:44:10 +0100 1228)" (git blame): a number and a
# date, or an offset from UTC and a line number. Together they have the digits of a card or a phone.
_ISO_DATE = re.compile(r"(?<![0-9-])(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?![0-9-])")
_ISO_DATE_CHARS = 10
_DATE_BEFORE = re.compile(_ISO_DATE.pattern + r"(?:[ T][0-2][0-9]:[0-5][0-9](?::[0-6][0-9])?)? \Z")
_OFFSET_AND_A_NUMBER = re.compile(r"[+-]?(?:0[0-9]|1[0-4])(?:00|15|30|45) [0-9]{1,6}")
_A_TIME_BEFORE = re.compile(r"(?<![0-9:])[0-2][0-9]:[0-5][0-9](?::[0-6][0-9])? [+-]?\Z")


def _beside_a_date(text: str, raw_spans: List[_Span]) -> List[_Span]:
    """`raw_spans`, where a phone or card shape that takes in a date, or a part of it, gives way to what
    stands beside the date."""
    kept: List[_Span] = []
    for span in raw_spans:
        start, end, entity_type, matched = span
        if entity_type not in ("PHONE", "CREDIT_CARD") or " " not in matched:
            kept.append(span)
            continue
        if _OFFSET_AND_A_NUMBER.fullmatch(matched) and _A_TIME_BEFORE.search(text, max(0, start - 12), start):
            continue
        if (
            _FOUR_FOUR.fullmatch(matched)
            and _DATE_BEFORE.search(text, max(0, start - 21), start)
            and not _near(text, start, end, _PHONE_WORDS)
        ):
            continue  # "2026-01-01 3150 9305": a row of a table
        window = (max(0, start - _ISO_DATE_CHARS), min(len(text), end + _ISO_DATE_CHARS))
        dates = [date.span() for date in _ISO_DATE.finditer(text, *window) if date.start() < end and date.end() > start]
        if not dates:
            kept.append(span)
            continue
        for first, last in zip([start, *(last for _, last in dates)], [*(first for first, _ in dates), end]):
            part = text[first:last].strip(" ")
            if len(_digits(part)) >= (_CARD_MIN_DIGITS if entity_type == "CREDIT_CARD" else 7):
                first = text.index(part, first)
                kept.append((first, first + len(part), entity_type, part))
            elif part and last == end:
                card = _card_inside(text, (text.index(part, first), end, entity_type, part))
                kept += [card] if card is not None else []
    return kept


def _without_lookalikes(text: str, raw_spans: List[_Span]) -> List[_Span]:
    """`raw_spans` without lookalikes: ordinary numbers and the user and private host of a URL with
    a port. Version and build numbers that look like an IP address or a phone are not covered, since
    text that looks like one ("version 10.20.30.40", "2024.212555.1234") may hold a real one.
    REDACT_LOOKALIKES=true keeps them, as earlier versions did."""
    if settings.REDACT_LOOKALIKES:
        return raw_spans

    raw_spans = _beside_a_date(text, _phones_in_a_cell(text, raw_spans))
    about = _WordsAbout(text)
    lookalikes = [_a_build_date(text, span, about) or _lookalike(text, span, about) for span in raw_spans]
    if not any(lookalikes):
        return raw_spans
    # A number that a word gave away is replaced in every place of the text.
    said = {_digits(span[3]) for span, lookalike in zip(raw_spans, lookalikes) if not lookalike and span[2] in _NUMBER_TYPES}
    if said:
        lookalikes = [
            lookalike and not (span[2] in _NUMBER_TYPES and _digits(span[3]) in said)
            for span, lookalike in zip(raw_spans, lookalikes)
        ]
    # For the spans that start before a position: the largest end, with its type, and the
    # largest end among the other types. So each span is checked without reading all the others.
    # Two lookalikes over each other ("1204500 1350750", two numbers and a card shape over both)
    # say nothing for each other.
    by_start = sorted(span for span, lookalike in zip(raw_spans, lookalikes) if not lookalike)
    starts = [span[0] for span in by_start]
    reach = [("", -1, -1)]
    for _start, end, entity_type, _matched in by_start:
        top_type, top, other = reach[-1]
        if entity_type == top_type:
            top = max(top, end)
        elif end > top:
            top_type, top, other = entity_type, end, top
        else:
            other = max(other, end)
        reach.append((top_type, top, other))

    def overlapped(span: _Span) -> bool:
        # A shape that another detection also touches ("219-09-1000-219-09-1001", two SSNs
        # and the card shape over both) is judged with that detection, so it stays.
        top_type, top, other = reach[bisect.bisect_left(starts, span[1])]
        return (other if top_type == span[2] else top) > span[0]

    kept = []
    for span, lookalike in zip(raw_spans, lookalikes):
        found = _card_inside(text, span) if lookalike and not overlapped(span) else span
        if found is not None:
            kept.append(found)
    return kept


def _left_as_written(text: str, found: List[_Span], kept: List[_Span]) -> List[_Span]:
    """The spans of `found` that are not `kept`, as the reply scan can find them again: a phone shape
    over two cells also as its parts, and shapes that overlap also as one."""
    left = set(found).union(_phones_in_a_cell(text, found)).difference(kept)
    types = {span[2] for span in left}
    return [*left, *(span for span in _resolve_overlaps(text, found, False) if span[2] in types and span not in left)]


# Types found by what stands next to the value (a label, "born on", a street word) rather
# than by the value's own shape. The same value written again without that context is not
# found by the rule, so it is found as a repeat of the value (_repeats).
_REPEATED_TYPES = frozenset({"PASSWORD", "SECRET_KEY", "DATE_OF_BIRTH", "POSTAL_ADDRESS"}) | _WHOLE_NUMBER_TYPES
# Shorter values are left to their context: replacing every "abc12" in a text would change
# words that only look like the value.
_REPEAT_MIN_CHARS = 8


def _stands_alone(text: str, start: int, end: int) -> bool:
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    return not (before.isalnum() or before == "_" or after.isalnum() or after == "_")


# With more values than this, or more places, one pass over the text looks for all values of a type.
_FEW_VALUES = 64
_FEW_PLACES = 1000
_AFTER_NO_WORD = re.compile(r"(?<!\w)")


def _few_places(text: str, values: Dict[str, str]) -> Optional[List[Tuple[int, str]]]:
    """Every place where one of the values stands in the text (start, value), or None when they are many."""
    if len(values) > _FEW_VALUES:
        return None
    places: List[Tuple[int, str]] = []
    for value in values:
        start = text.find(value)
        while start != -1:
            places.append((start, value))
            if len(places) > _FEW_PLACES:
                return None
            start = text.find(value, start + 1)
    return places


# A field that names a thing, with the word in it: `image: postgres:16`, `POSTGRES_USER=postgres`.
_NAMES_A_THING = (
    r"(?i:image|user|username|user_name|name|db|database|repository|service|host|hostname|driver|engine|provider)"
    r"\\{0,3}[\"']? ?[:=] ?\\{0,3}[\"']?(?:[a-z0-9._-]{1,40}/){0,3}"
)
_A_WORD = re.compile(r"[a-z]{8,16}")


def _names_a_thing(text: str, value: str) -> bool:
    """Whether a password is also the name of a thing in `text`, as "postgres" and "wordpress" are in most
    compose files. Replaced everywhere, it leaves no word that says which database that is."""
    return _A_WORD.fullmatch(value) is not None and re.search(_NAMES_A_THING + value + r"(?![A-Za-z0-9_])", text) is not None


def _repeats(text: str, raw_spans: List[_Span], without: Collection[str] = ()) -> Callable[[], Iterator[_Span]]:
    """Finds each other place a context-found value is written again, in the order of _resolve_overlaps.

    "password: Tr0ub4dor&3 ... I typed Tr0ub4dor&3" found the first one only, and the second
    reached the provider. A repeat counts only where it stands alone (not inside a longer
    word), and gets the type of the value it repeats; a type in `without` has none. Of several values
    of one type at one place the longest is enough: _resolve_overlaps never uses a shorter one. A value
    such as "!!!!!!!!" can stand at every place of a long text, so the places are given one by one and
    not kept.
    """
    values: Dict[str, str] = {}
    for start, end, entity_type, _matched in raw_spans:
        if entity_type in _REPEATED_TYPES and end - start >= _REPEAT_MIN_CHARS:
            values.setdefault(text[start:end], entity_type)
    values = {
        value: entity_type
        for value, entity_type in values.items()
        if entity_type not in without and not (entity_type == "PASSWORD" and _names_a_thing(text, value))
    }
    if not values:
        return lambda: iter(())
    taken = {(span[0], span[1]) for span in raw_spans}

    def repeats(start: int, value: str) -> bool:
        return (start, start + len(value)) not in taken and _stands_alone(text, start, start + len(value))

    def order(span: _Span) -> Tuple[int, int, bool]:
        return span[0], -span[1], span[2] == "PASSWORD"

    few = _few_places(text, values)
    if few is not None:
        found = [(start, start + len(value), values[value], value) for start, value in few if repeats(start, value)]
        found.sort(key=order)
        return lambda: iter(found)
    types = sorted(set(values.values()))
    indexes = [(kind, ValueIndex(value for value in values if values[value] == kind)) for kind in types]

    def one_by_one() -> Iterator[_Span]:
        for place in _AFTER_NO_WORD.finditer(text):
            start = place.start()
            here: List[_Span] = []
            for entity_type, index in indexes:
                value = index.longest(text, start)
                while value and not repeats(start, value):
                    value = index.shorter[value]
                if value:
                    here.append((start, start + len(value), entity_type, value))
            yield from sorted(here, key=order) if len(here) > 1 else here

    return one_by_one


def _named_by_a_label(raw_spans: List[_Span], disabled: Collection[str]) -> List[_Span]:
    """`raw_spans`, where a number that a label names ("P. IVA 01234567897") has that type in every place of
    the text, also where its digits alone read as a phone or a card."""
    types = _WHOLE_NUMBER_TYPES.difference(disabled)
    named = {span[3]: span[2] for span in raw_spans if span[2] in types and span[3].isdigit()}
    if not named:
        return raw_spans
    return [
        (*span[:2], named[span[3]], span[3]) if span[2] in _DIGIT_TYPES and span[3] in named else span for span in raw_spans
    ]


# Loopback (127.0.0.0/8), "any address" and broadcast name no machine or person. The form with
# "::ffff:" is how Node.js logs a local client.
_LOCAL_ADDRESS = re.compile(r"(?i)(?:::ffff:)?(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|255\.255\.255\.255)")
# Nor do a subnet mask, its reverse ("0.0.0.255"), an OSPF area ("0.0.0.1"; 0.0.0.0/8 is no one's), and the address at
# which every cloud machine asks about itself.
_NO_MACHINE = re.compile(
    r"0(?:\.(?:0|[1-9]\d{0,2})){3}|169\.254\.169\.254"
    r"|255\.(?:0\.0|(?:128|192|224|240|248|252|254|255)\.0|255\.(?:128|192|224|240|248|252|254|255))\.0"
    r"|255\.255\.255\.(?:128|192|224|240|248|252|254)"
)
# The ranges anyone may use inside a network of their own (RFC 1918, RFC 6598, RFC 3927, RFC 4193, RFC 4291).
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")
)
# The size of a network, as it stands after its address: "/16", "\/24" in JSON, " netmask 255.255.0.0", " 0.0.0.255".
_NETWORK_SIZE = re.compile(
    r"\\?/(\d{1,3})(?![\d.])|[ \t]{1,8}(?:(?:net)?mask[ \t]{1,8})?((?:255|0)(?:\.\d{1,3}){3})(?![\d.])", re.IGNORECASE
)


def _a_private_network(text: str, end: int, matched: str) -> bool:
    """Whether the address `matched`, which ends at `end`, is a private network written with its size: "10.0.0.0/16",
    "fd00:10:1::/48", "192.168.4.0 255.255.255.0". It has no host part, so it names no machine, and it holds at least
    four addresses. "10.0.0.5/16" is a machine with the size of its network."""
    size = _NETWORK_SIZE.match(text, end)
    if size is None:
        return False
    try:
        network = ipaddress.ip_network(f"{matched}/{size[1] or size[2]}")
    except ValueError:
        return False
    return network.max_prefixlen - network.prefixlen >= 2 and any(
        network.version == private.version and network.subnet_of(private)  # type: ignore[arg-type]
        for private in _PRIVATE_NETWORKS
    )


def _without_local_addresses(text: str, spans: List[_Span], networks: bool) -> List[_Span]:
    """`spans` without those that are exactly a local address or, with `networks`, a private network with its size.

    Last, after overlaps are resolved, so what stands next to such an address is found as it is
    next to any other. What touched it is then replaced from its first digit or letter on: the
    space between them stays.
    """
    kept: List[_Span] = []
    dropped_end = -1
    for start, end, entity_type, matched in spans:
        touches = bool(kept) and kept[-1][1] == start
        if entity_type == "IP_ADDRESS" and not touches and (
            _LOCAL_ADDRESS.fullmatch(matched) or _NO_MACHINE.fullmatch(matched) or (networks and _a_private_network(text, end, matched))
        ):
            dropped_end = end
            continue
        if start == dropped_end:
            matched = matched.lstrip(_DIGIT_RUN_SEPARATORS)
            start = end - len(matched)
        kept.append((start, end, entity_type, matched))
    return kept


def _ending_on_a_digit(span: _Span) -> _Span:
    """A card finding in text without the space or the dash the card pattern takes after the last
    digit: they are no part of the card, and a stand-in for them would touch the next word.

    Not done in the pattern, and not for a header, a URL, an identifier or an object key: the
    rules there, and the search for a card that digits follow, depend on where the pattern ends.
    """
    start, _end, entity_type, matched = span
    if entity_type != "CREDIT_CARD" or matched[-1:].isdigit():
        return span
    card = matched.rstrip(_AFTER_A_CARD) or matched
    return start, start + len(card), entity_type, card


def _without_a_lone_bracket(span: _Span) -> _Span:
    """A phone finding in text without a bracket at its edge whose pair is outside the finding: in
    "(+49 30 445137)" the brackets are around the number. "(415) 555-0132" keeps its own.

    Not done in the pattern, and not outside text, for the reasons in _ending_on_a_digit.
    """
    start, end, entity_type, matched = span
    if entity_type != "PHONE":
        return span
    opened, closed = matched.count("("), matched.count(")")
    if opened > closed and matched[0] == "(":
        start += 1
    elif closed > opened and matched[-1] == ")":
        end -= 1
    else:
        return span
    # The part of a phone past another finding can be the bracket alone.
    phone = matched[start - span[0] : len(matched) - (span[1] - end)]
    return (start, end, entity_type, phone) if phone else span


def _at_its_edges(span: _Span) -> _Span:
    return _without_a_lone_bracket(_ending_on_a_digit(span))


def _merged(spans: List[_Span], repeats: Iterable[_Span], order: Callable[[_Span], Any]) -> Iterator[_Span]:
    """Both in one order, each being in it; one of `spans` goes first where two are equal."""
    at = 0
    for repeat in repeats:
        while at < len(spans) and (
            spans[at][0] < repeat[0] or (spans[at][0] == repeat[0] and order(spans[at]) <= order(repeat))
        ):
            yield spans[at]
            at += 1
        yield repeat
    yield from itertools.islice(spans, at, None)


def _resolve_overlaps(
    text: str, raw_spans: List[_Span], formats_of_1_8: bool, repeats: Iterable[_Span] = ()
) -> List[_Span]:
    """The spans to replace, in text order, from every detection (see below) and the `repeats`."""
    # Resolve overlapping spans: the earliest start wins, then the longest span. A span
    # that overlaps a kept one used to be dropped whole, and the part of it past the
    # kept span reached the provider: an entropy token ending inside an email
    # ("<token>-alice.smith@example.com") hid the email. That part is now kept too: what
    # is between a kept span and the next one goes to the first span that reaches
    # furthest there, with that span's type. A part with no letter or digit (the dash
    # between two SSNs that a card match also covered) is left out: it carries no value.
    # Only the spans that can still give such a part are remembered (`past`).
    #
    # One exception to "the longest first": where an SSN and a card start at the same
    # character, the SSN goes first. The card pattern allows a dash or a space between
    # any two digits, so SSNs joined that way ("219-09-1000-219-09-1001", 18 digits)
    # were taken in pairs as one CREDIT_CARD. The card's digits past the SSN stay
    # covered: they are the part past a kept span. A number of a fixed length goes before a phone or
    # card shape that starts with it in the same way.
    #
    # A PASSWORD span goes after a span of another type with the same start and end, so a
    # URL password that is also an address, a number or a key keeps the type it had before.
    ssn_starts = set() if formats_of_1_8 else {span[0] for span in raw_spans if span[2] == "SSN"}
    whole_starts = set() if formats_of_1_8 else {span[0] for span in raw_spans if span[2] in _WHOLE_NUMBER_TYPES}

    def order(s: _Span) -> Tuple[int, bool, int, bool]:
        later = (s[2] == "CREDIT_CARD" and s[0] in ssn_starts) or (s[2] in _DIGIT_TYPES and s[0] in whole_starts)
        return s[0], later, -(s[1] - s[0]), s[2] == "PASSWORD"

    raw_spans.sort(key=order)
    non_overlapping: List[Tuple[int, int, str, str]] = []
    # The spans that reach past the last kept one, each further than the one before it.
    past: List[_Span] = []
    last_end = -1

    def keep_what_is_past(next_start: int) -> None:
        furthest = past[min(bisect.bisect_left(past, next_start, key=lambda one: one[1]), len(past) - 1)]
        end = min(furthest[1], next_start)
        piece = text[last_end:end]
        if (
            furthest[2] in _DIGIT_TYPES
            and non_overlapping[-1][2] in _WHOLE_NUMBER_TYPES
            and len(_digits(piece)) < 7
            and _DIGIT_NEXT_AFTER.match(text, end) is None
        ):
            return  # "PL 526-000-12-46 500 EUR": a card shape over both, and 500 alone is no phone or card
        if any(character.isalnum() for character in piece):
            non_overlapping.append((last_end, end, furthest[2], piece))

    for span in _merged(raw_spans, repeats, order):
        start, end, _type, _matched = span
        if start >= last_end:
            if past:
                keep_what_is_past(start)
                past = [one for one in past if one[1] > end]
            non_overlapping.append(span)
            last_end = end
        elif end > last_end and not formats_of_1_8 and (not past or end > past[-1][1]):
            past.append(span)
    if past:
        keep_what_is_past(len(text))

    # A span that ends on a digit while the run continues is a partial match. An IPv6
    # address before a dot is whole: the digits after the dot are a port (_ipv6_address). A
    # custom IP_ADDRESS pattern that ends there still grows, as it did before.
    completed: List[Tuple[int, int, str, str]] = []
    for index, (start, end, entity_type, matched_text) in enumerate(non_overlapping):
        if end > start and text[end - 1].isdigit() and entity_type not in _WHOLE_NUMBER_TYPES and not (
            entity_type == "IP_ADDRESS"
            and ":" in matched_text
            and text[end : end + 1] == "."
            and _is_ipv6_address(_without_the_escape(matched_text))
        ):
            limit = non_overlapping[index + 1][0] if index + 1 < len(non_overlapping) else len(text)
            if formats_of_1_8:
                grown = _extend_span_over_digit_run(text, end, limit, whole_words=None)
            else:
                key = entity_type in _NO_SPACE_TYPES
                grown = _extend_span_over_digit_run(text, end, limit, spaces=not key, whole_words=key)
            if grown != end:
                end, matched_text = grown, text[start:grown]
        completed.append((start, end, entity_type, matched_text))

    spans = _without_local_addresses(text, completed, not formats_of_1_8 and not settings.REDACT_LOOKALIKES)
    return spans if formats_of_1_8 else [_at_its_edges(span) for span in spans]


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


def _repeats_over(spans: List[_Span], repeats: Iterable[_Span]) -> List[_Span]:
    """Of the repeats, one for each of the `spans` that keeps it from being allowed: it reaches out of
    the span, or has a type that is never allowed (see _without_allowed_values)."""
    found: List[_Span] = []
    decided = set()
    at = 0
    for repeat in repeats:
        while at < len(spans) and spans[at][1] <= repeat[0]:
            at += 1
        if at == len(spans):
            break
        start, end, entity_type, _value = one = _at_its_edges(repeat)
        for number in range(at, len(spans)):
            first, last = spans[number][:2]
            if first >= end:
                break
            if number not in decided and start < last and (start < first or end > last or entity_type in NEVER_ALLOWED_TYPES):
                decided.add(number)
                found.append(one)
    return found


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


# C0 control characters a text file does not hold: all but tab, line feed, form feed, carriage return.
_NOT_IN_TEXT = re.compile(r"[\x00-\x08\x0b\x0e-\x1f]")
_UTF16_MARKS = (b"\xff\xfe", b"\xfe\xff")


def _is_encoded_text(compact: str, urlsafe: bool) -> bool:
    """True for base64 of text in any script: strict UTF-8, or UTF-16 with its byte order mark,
    with none of the control characters text does not hold.

    The share of ASCII says nothing here: Russian or Japanese text has almost none. A value up to
    PAYLOAD_MAX_REDACT_STRING_LENGTH, the length up to which every string is scanned in full, is
    decoded whole. A longer one is judged by its first bytes and the windows of _sample_windows
    alone, at most _FILE_HEAD_CHARS + 3 * _BLOB_SAMPLE_CHARS characters however long it is, and
    is text only if each of them is.
    """
    head = _decode_base64(compact[:_FILE_HEAD_CHARS], urlsafe)
    if head is None:
        return False
    codec = "utf-8"
    if head[:2] in _UTF16_MARKS:
        codec = "utf-16-le" if head[:2] == _UTF16_MARKS[0] else "utf-16-be"
    if not _is_text_window(head, 0, codec):
        return False
    if len(compact) > settings.PAYLOAD_MAX_REDACT_STRING_LENGTH:
        windows = _sample_windows(compact, urlsafe)
        return windows is not None and all(_is_text_window(window, offset, codec) for offset, window in windows)
    try:
        text = (_decode_base64(compact, urlsafe) or b"\xff").decode(codec)
    except UnicodeDecodeError:
        return False
    return _NOT_IN_TEXT.search(text) is None


def _is_text_window(window: bytes, offset: int, codec: str) -> bool:
    """True when `window`, cut from byte `offset` of a file, is text in `codec`. A character cut
    in two at either end of the window does not count against it."""
    if offset and codec == "utf-8":
        start = next((index for index in range(min(3, len(window))) if window[index] & 0xC0 != 0x80), 3)
        window = window[start:]
    elif offset:
        window = window[offset % 2 :]
        high = window[1:2] if codec == "utf-16-le" else window[:1]
        if high and 0xDC <= high[0] <= 0xDF:  # the second half of a surrogate pair
            window = window[2:]
    try:
        text = codecs.getincrementaldecoder(codec)().decode(window)
    except UnicodeDecodeError:
        return False
    return _NOT_IN_TEXT.search(text) is None


# What a part says its bytes are, when that is text: a media type, a Converse document's
# `format`, or the extension of a file name.
_TEXT_MEDIA_TYPES: frozenset[str] = frozenset({"application/json", "application/xml", "application/csv"})
_TEXT_FORMATS: frozenset[str] = frozenset(
    {"txt", "text", "csv", "tsv", "md", "markdown", "html", "htm", "json", "jsonl", "xml", "yaml", "yml", "log"}
)


def is_text_media_type(media_type: Any) -> bool:
    if not isinstance(media_type, str):
        return False
    name = media_type.split(";", 1)[0].strip().lower()
    return name.startswith("text/") or name in _TEXT_MEDIA_TYPES or name.endswith(("+json", "+xml"))


def is_text_format(extension: Any) -> bool:
    return isinstance(extension, str) and extension.strip().lower() in _TEXT_FORMATS


def _declares_text(prefix: str) -> bool:
    """A data: URI prefix naming a text media type, or none (RFC 2397 then means text/plain)."""
    media_type = prefix[5:].split(";", 1)[0].split(",", 1)[0].strip()
    return not media_type or is_text_media_type(media_type)


def _classify_data_uri(prefix: str, payload: str) -> Tuple[str, Optional[str], str]:
    """What a base64 data: URI holds: (kind, decoded text, codec).

    - "plain": the payload is not valid base64. The string is the only content; it is text.
    - "file": the payload starts with a known file signature. Never scanned as text; a blob.
    - "text": a text type (or none) whose bytes are UTF-8, UTF-16 with a byte order mark,
      or else Latin-1, which decodes any bytes; or any other type whose bytes are text in any
      script (_is_encoded_text), or mostly printable and valid UTF-8.
    - "binary": anything else. Not proven to be text.
    """
    urlsafe = _base64_alphabet(payload)
    if urlsafe is None:
        return "plain", None, ""
    head = _decode_base64(payload[:_FILE_HEAD_CHARS], urlsafe)
    if head is not None and _starts_with_file_signature(head):
        return "file", None, ""
    is_text = _declares_text(prefix)
    if not is_text and _encodes_binary(payload, urlsafe):
        if not _is_encoded_text(payload, urlsafe):
            return "binary", None, ""
        is_text = True
    raw = _decode_base64(payload, urlsafe)
    if raw is None:
        return "plain", None, ""
    try:
        return "text", raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    if raw[:2] in _UTF16_MARKS:
        try:
            decoded = raw.decode("utf-16")
        except UnicodeDecodeError:
            decoded = None
        if decoded is not None and (is_text or _NOT_IN_TEXT.search(decoded) is None):
            return "text", decoded, "utf-16"
    if not is_text:
        return "binary", None, ""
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


def _sample_windows(compact: str, urlsafe: bool) -> Optional[List[Tuple[int, bytes]]]:
    """(byte offset, bytes) of up to _BLOB_SAMPLE_CHARS characters at the start, the middle and
    the end of a base64 string; None when one does not decode."""
    body = compact.rstrip("=")
    starts = {0, (len(body) // 2) // 4 * 4, max(0, (len(body) - _BLOB_SAMPLE_CHARS) // 4 * 4)}
    windows: List[Tuple[int, bytes]] = []
    for start in sorted(starts):
        window = body[start : start + _BLOB_SAMPLE_CHARS]
        window = window[: len(window) // 4 * 4]
        if not window:
            continue
        try:
            decoded = base64.b64decode(window, altchars=b"-_" if urlsafe else None, validate=True)
        except ValueError:
            return None
        windows.append((start // 4 * 3, decoded))
    return windows


def _encodes_binary(compact: str, urlsafe: bool) -> bool:
    """Sample windows decode, and the bytes are not mostly printable text."""
    if len(compact) % 4 == 1:
        return False  # no base64 string has this length
    windows = _sample_windows(compact, urlsafe)
    if not windows:
        return False
    decoded = b"".join(window for _offset, window in windows)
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
    behaves like encoded binary (_encodes_binary_run) and is not text in some script
    (_is_encoded_text). Anything else is text.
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
    return (
        len(compact) >= _MIN_BINARY_CHARS and _encodes_binary_run(value) and not _is_encoded_text(compact, urlsafe)
    )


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


class _NameWindows(int):
    """A limit that is ONNX_MAX_WINDOWS_PER_TEXT, for the refusals that name the setting."""

    setting = "ONNX_MAX_WINDOWS_PER_TEXT"


class NameScanLimitExceeded(ScanBudgetExceeded):
    """A request text is longer than the name model reads in ONNX_MAX_WINDOWS_PER_TEXT windows.

    Raised under FAIL_CLOSED only: the request is refused on every route the way
    ScanBudgetExceeded refuses it, and the refusal names this setting.
    """

    def __init__(self, limit: int) -> None:
        super().__init__(_NameWindows(limit))
        self.args = (scan_budget_error_message(self.limit),)


class NameModelFailed(RuntimeError):
    """The local name model failed on a request text under FAIL_CLOSED. Never holds the text.

    The routes answer it as any engine failure, and as a name service that fails
    (ner_plugin.NamePluginFailed): 503, type dlp_failure, nothing forwarded.
    """


@dataclass
class _ReadText:
    """A text as redact_text_counted read and sent it."""

    sent: str
    working: str
    written: str
    spans: List[_Span]
    tokens: List[str]
    restorable: bool
    decoded: Optional[DecodedCopy] = None


class _ScanBudget:
    """Characters one request may still pass through the detectors.

    The limit is read at the first charge, not when the budget is opened: a budget is
    opened where the request enters, before its virtual key is known, and a per-key
    PAYLOAD_MAX_SCAN_CHARS only applies once the key's policy is in context.
    """

    __slots__ = ("_limit", "spent", "allowed", "known", "known_before", "texts", "own_spans", "only",
                 "sent_hashes", "read_for_hashes", "replaced_hashes")

    def __init__(self) -> None:
        self._limit: Optional[int] = None
        self.spent = 0
        self.allowed: Counter[str] = Counter()  # REDACTION_ALLOW_VALUES detections kept, per type
        self.known = KnownValues()  # for a vault that keeps no values
        self.texts: List[_ReadText] = []  # the request's texts, for replace_values_found_later
        self.known_before = 0  # how many values were known when the first of them had been read
        # By the number of a text: as the client wrote it, and what the detectors found in it, before the
        # values known from others. And the values to look for in place of those found later.
        self.own_spans: Dict[int, Tuple[str, List[_Span]]] = {}
        self.only: Optional[KnownValues] = None
        # The hashes sent as written in the first `read_for_hashes` texts, and the hashes replaced so far.
        self.sent_hashes: Set[str] = set()
        self.read_for_hashes = 0
        self.replaced_hashes = ShortHashes(json_escape_ends_at)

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


def scan_limit_setting(limit: int) -> str:
    """The setting behind the `limit` of a ScanBudgetExceeded."""
    return getattr(limit, "setting", "PAYLOAD_MAX_SCAN_CHARS")


def scan_budget_error_message(limit: int) -> str:
    """The client-facing text of a scan_budget_exceeded refusal, the same on every path."""
    if scan_limit_setting(limit) == _NameWindows.setting:
        tokens = onnx_names.tokens_in(limit)
        return (
            f"One text in the request is longer than the name model reads (ONNX_MAX_WINDOWS_PER_TEXT={limit}: "
            f"{limit} windows of 512 tokens, {tokens:,} tokens in all; about {round(tokens * 9 // 2, -2):,} characters of "
            f"English, {round(tokens, -2):,} of Chinese). Send it in shorter messages, or raise "
            "ONNX_MAX_WINDOWS_PER_TEXT for this key."
        )
    return (
        f"The request carries more text than the proxy scans for one request "
        f"(PAYLOAD_MAX_SCAN_CHARS={limit}). Send less text per request, or "
        "raise PAYLOAD_MAX_SCAN_CHARS for this key."
    )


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
    - Tier 3: Contextual Named Entity Recognition via a loaded ONNX model and/or a
      name-detection service the operator runs (NER_PLUGIN_URL).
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
        self._name_window: int = onnx_names.MODEL_TOKENS
        # Why the model at ONNX_MODEL_PATH could not be used, for the start-up check; "" when it could.
        self.name_model_problem = ""
        self._compiled_profiles: Dict[str, CompiledProfile] = {}
        self._tenant_mappings: Dict[str, str] = {}
        self._global_strict_profile: CompiledProfile = CompiledProfile(name="global_strict")

        self._ner_plugin: Optional[ner_plugin.NamePlugin] = None
        # Why NER_PLUGIN_URL could not be used, for the start-up check; "" when it could.
        self.ner_plugin_problem = ""

        self._init_onnx_model()
        self._init_ner_plugin()
        self._init_custom_regex()

    def _init_onnx_model(self) -> None:
        """Lazy-loads ONNX runtime session and Tokenizer if configured and available."""
        if not (self.enable_tier3 and settings.ENABLE_TIER3_ONNX_NER and settings.ONNX_MODEL_PATH):
            return

        path = settings.ONNX_MODEL_PATH
        try:
            from tokenizers import Tokenizer  # type: ignore

            ort = onnx_names.import_runtime()

            session = onnx_names.open_session(ort, path, settings.ONNX_ALLOW_SPINNING)
            tokenizer = Tokenizer.from_file(os.path.join(os.path.dirname(path), "tokenizer.json"))
            self._name_window = onnx_names.window_size(session, tokenizer)
            # One run on a fixed word, so a model that does not take what the proxy gives it
            # (input_ids and attention_mask), or a missing numpy, shows here.
            onnx_names.find_names(session, tokenizer, "test", 1, self._name_window)
            self._onnx_session, self._tokenizer = session, tokenizer
        except Exception as exc:
            why = "the `ner` extra is not installed" if isinstance(exc, ImportError) else type(exc).__name__
            self.name_model_problem = (
                f"The local name model at {path} (ONNX_MODEL_PATH) cannot be used ({why}), so names would not "
                "be replaced. Fix: check that the model file is there with its tokenizer.json beside it and takes "
                'input_ids and attention_mask, and that llm-shield-proxy is installed as "llm-shield-proxy[ner]". '
                "Or set ENABLE_TIER3_ONNX_NER=false to start without name detection by this model."
            )
            from llm_shield_proxy.core.startup_checks import load_problem_found

            load_problem_found(self.name_model_problem)  # logged only by commands that serve no traffic

    def _init_ner_plugin(self) -> None:
        """The name-detection service NER_PLUGIN_URL names, when Tier 3 is on. No call is made here."""
        if not self.enable_tier3:
            return
        self._ner_plugin, self.ner_plugin_problem = ner_plugin.from_settings(settings)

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
        # "entry N (NAME)" of each loaded pattern whose name has a ":", which a session vault
        # in Redis cannot hold (see custom_pattern_name_check in core/startup_checks.py).
        self.custom_patterns_with_colon: List[str] = []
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
                        if ":" in custom_pattern.name:
                            self.custom_patterns_with_colon.append(f"entry {index} ({custom_pattern.name})")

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
        """True only when a Tier 3 NER model is loaded or a name-detection service is configured."""
        return bool(self.enable_tier3 and ((self._onnx_session and self._tokenizer) or self._ner_plugin))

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
        plugin = self._ner_plugin if self.enable_tier3 else None
        if plugin is not None:
            from llm_shield_proxy.core.startup_checks import url_for_log

            plugin_report: Optional[Dict[str, Any]] = {
                "url": url_for_log(plugin.url),
                "on_error": "refuse" if plugin.refuse_on_error else "warn",
                "failing": plugin.failing,
                "last_failure_reason": plugin.last_failure_reason,
            }
        else:
            plugin_report = None
        return {
            "name_redaction_active": active,
            "model_loaded": bool(self._onnx_session and self._tokenizer),
            "tier3_enabled": bool(self.enable_tier3),
            "model_path": settings.ONNX_MODEL_PATH or None,
            "plugin": plugin_report,
            "declared_entities": sorted(TIER3_NER_ENTITIES),
            "profiles_expecting_ner": expecting,
            "unbacked_profiles": [] if active else expecting,
            "reason": None
            if active
            else (
                "no ONNX NER model is loaded and no name-detection service (NER_PLUGIN_URL) is "
                "set; there is no heuristic fallback, so no PERSON spans are produced for any profile"
            ),
        }

    def _warn_if_ner_is_declared_but_unbacked(self) -> None:
        """Log once per (re)compile if a profile expects PERSON and no model can supply it."""
        if self.name_model_problem:
            return  # that line says why, and start-up refuses with it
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
        left: Optional[List[_Span]] = None,
        entropy_tier: bool = True,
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
            left: gets the numbers and hashes of request text that are sent as written on purpose.
            entropy_tier: False leaves out the entropy tier only. For a value of a reply at a place where
                the provider puts an id: to that tier an id is a key (streaming/provider_values.py).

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
        # A value after a label is added after every other detection (below), so a detection of
        # another type with the same bounds goes first and keeps its type.
        labeled: List[Tuple[int, int, str, str]] = []
        with tracer.start_as_current_span("regex_tier"):
            for entity_type, pattern in _patterns_that_can_match(tier1_patterns, text):
                found_in = labeled if isinstance(pattern, _LabeledFinder) else raw_spans
                for match in pattern.finditer(text):
                    matched_text = match.group(0)
                    # classify_tier1_match is deliberately NOT called here.
                    found_in.append((match.start(), match.end(), entity_type, matched_text))
            if not (tier1_only or formats_of_1_8):
                whole_field = _field_label_span(text, tier1_patterns)
                if whole_field is not None:
                    labeled.append(whole_field)

        # Tier 1b: the same patterns over a confusables-folded copy.
        if not text.isascii():
            folded = text.translate(_CONFUSABLE_TRANSLATION)
            if len(folded) == len(text) and folded != text:
                for entity_type, pattern in _patterns_that_can_match(tier1_patterns, folded):
                    found_in = labeled if isinstance(pattern, _LabeledFinder) else raw_spans
                    for match in pattern.finditer(folded):
                        found_in.append((match.start(), match.end(), entity_type, text[match.start():match.end()]))

        # Tier 2: Shannon Entropy Analysis (Detects unformatted API keys, hashes, secret tokens)
        if self.enable_tier2 and settings.ENABLE_TIER2_ENTROPY and entropy_tier and not tier1_only:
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
                        if (
                            entropy >= self.entropy_threshold
                            and (formats_of_1_8 or not _a_setting_of_words(token, self.entropy_threshold))
                        ) or (is_hex and len(token) >= 24 and entropy >= 3.4):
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

                if _found_in_decoded(decoded_text, patterns_of_1_8, _is_utf8(decoded_bytes)):
                    # The span stays the whole source run, as it was.
                    raw_spans.append((start, end, "BASE64_OBFUSCATED_PII", token))
                    break

                # Nothing found.
                nested = decoded_text.strip()
                if not BASE64_CANDIDATE_PATTERN.fullmatch(nested):
                    break
                probe = nested

        # Obfuscated Percent-Encoded Candidate Inspection.
        for start, end in _percent_runs(text):
            token = text[start:end]
            # Two C-level rejections before any Python work.
            if "%" not in token or not PERCENT_ESCAPE_PATTERN.search(token):
                continue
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
                if _found_in_decoded(decoded_text, patterns_of_1_8, _is_utf8(unquote_to_bytes(probe.encode("utf-8", "replace")))):
                    raw_spans.append((start, end, "PERCENT_OBFUSCATED_PII", token))
                    break

        # Obfuscated HTML-Entity Candidate Inspection.
        for start, end in _entity_runs(text):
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
        # A text longer than the model's input is read in overlapping windows (onnx_names.py).
        names_wanted = (
            self.enable_tier3
            and self._onnx_session
            and self._tokenizer
            and not tier1_only
            and "PERSON" in active_profile.tier3_ner_entities
        )
        choices = None
        if operator_choices and not (tier1_only or formats_of_1_8):
            choices = redaction_choices.current(
                settings.REDACTION_ALLOW_VALUES, settings.REDACTION_DISABLED_TYPES, self.entity_types
            )
        if names_wanted and not (choices is not None and "PERSON" in choices.disabled):
            # A reply scanned on the event loop gets one window: more would hold up every other
            # request. Identifiers and encoded data are read only when they fit one window.
            on_loop = not metered and ner_plugin.on_event_loop()
            max_windows = int(settings.ONNX_MAX_WINDOWS_PER_TEXT)
            if on_loop or formats_of_1_8:
                max_windows = 0 if formats_of_1_8 else 1
            refuse = metered and not formats_of_1_8 and settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED"
            read_to_the_end = True
            with tracer.start_as_current_span("onnx_tier"):
                try:
                    names, read_to_the_end = onnx_names.find_names(
                        self._onnx_session,
                        self._tokenizer,
                        text,
                        max_windows,
                        self._name_window,
                        skip=excluded_interiors,
                        whole=refuse,
                    )
                    names = onnx_names.whole_words(text, names)
                    raw_spans.extend((start, end, "PERSON", text[start:end]) for start, end in names)
                except Exception as exc:
                    # There is nothing to fall back to, and that is the point: no heuristic
                    # stands in for the model. A request is refused under FAIL_CLOSED; other
                    # text goes on without name redaction, and the log says so.
                    if metered and settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
                        logger.error(
                            "The local name model (ONNX_MODEL_PATH) failed (%s); the request is refused "
                            "(FAIL_CLOSED). Fix the model, or set ENABLE_TIER3_ONNX_NER=false to turn it off",
                            type(exc).__name__,
                        )
                        raise NameModelFailed(type(exc).__name__) from None
                    logger.warning(
                        "Tier 3 ONNX inference failed; NO name (PERSON) spans were produced "
                        "for this request and none were approximated (%s)",
                        type(exc).__name__,
                    )
                    scan_cache.scan_incomplete()  # never repeat this result from the cache
            if not read_to_the_end and not formats_of_1_8:
                if refuse:
                    raise NameScanLimitExceeded(max_windows)
                logger.warning(
                    "Names were looked for only in the first %d windows of a text of %d characters%s; "
                    "names past them are not replaced",
                    max_windows,
                    len(text),
                    " (a reply scanned on the event loop)" if on_loop else " (ONNX_MAX_WINDOWS_PER_TEXT)",
                )
                scan_cache.scan_incomplete()  # never repeat this result from the cache

        # Tier 3 through the operator's own name-detection service (NER_PLUGIN_URL). It runs
        # alongside the ONNX model when both are set; the overlap rule below merges them.
        plugin = self._ner_plugin
        if not self.enable_tier3 or tier1_only or "PERSON" not in active_profile.tier3_ner_entities:
            plugin = None  # names not wanted here: the text is not sent
        if plugin is not None and not metered and ner_plugin.on_event_loop():
            # A streamed reply is scanned on the event loop: a network call here would hold up
            # every other request. Its names are not checked; never cache this result.
            ner_plugin.skipped_on_event_loop()
            scan_cache.scan_incomplete()
            plugin = None
        if plugin is not None:
            with tracer.start_as_current_span("ner_plugin_tier"):
                try:
                    for start_char, end_char, entity in plugin.find_names(text):
                        raw_spans.append((start_char, end_char, entity, text[start_char:end_char]))
                except ner_plugin.NamePluginFailed as exc:
                    # Request text under NER_PLUGIN_ON_ERROR=refuse: the request is answered
                    # 503 and not forwarded (the request paths' handling of an engine error).
                    # Other text is forwarded unscanned on any error by its callers, so a
                    # failure there drops the names only, never the other detectors' spans.
                    if metered and plugin.refuse_on_error:
                        logger.error(
                            "Name-detection service failed (%s: %s); the request is refused "
                            "(NER_PLUGIN_ON_ERROR=refuse)",
                            exc.reason,
                            exc,
                        )
                        raise
                    logger.warning(
                        "Name-detection service failed (%s: %s); NO name (PERSON) spans were "
                        "produced for this text",
                        exc.reason,
                        exc,
                    )
                    scan_cache.scan_incomplete()  # never repeat this result from the cache

        if labeled:
            raw_spans = _without_labels_in_entropy_spans(text, raw_spans, labeled) + labeled

        # Request text only: a reply scan reads a held window of a stream, too short for the
        # key-word check, so replies are read as in 1.8.0, streamed or not.
        if metered and not formats_of_1_8:
            found = raw_spans
            raw_spans = _without_hashes_and_ids(text, raw_spans)
            if choices is not None and choices.disabled:
                # Turned off, "CVR 12345678" is an ordinary number: nothing else there makes it a phone.
                off = _WHOLE_NUMBER_TYPES.intersection(choices.disabled)
                raw_spans = [span for span in raw_spans if span[2] not in off]
            raw_spans = _without_lookalikes(text, raw_spans)
            if left is not None and raw_spans is not found:
                left += _left_as_written(text, found, raw_spans)
            if any(name == "PHONE" for name, _pattern in tier1_patterns):
                raw_spans += _labeled_national_phones(text)
            raw_spans += _named_elsewhere(text, tier1_patterns)
        disabled = choices.disabled if choices is not None else ()
        if not formats_of_1_8:
            raw_spans = _named_by_a_label(raw_spans, disabled)
        repeats = (lambda: iter(())) if formats_of_1_8 else _repeats(text, raw_spans, disabled)
        if choices is None:
            return _resolve_overlaps(text, raw_spans, formats_of_1_8, repeats())
        # The operator's choices, in this one place. A type turned off leaves before the overlap
        # rule, so a detection of another type that overlaps it is kept whole.
        if choices.disabled:
            raw_spans = [span for span in raw_spans if span[2] not in choices.disabled]
        spans = _resolve_overlaps(text, raw_spans, formats_of_1_8, repeats())
        if choices.allow:
            maybe = [span for span in spans if span[2] not in NEVER_ALLOWED_TYPES and _allows(choices.allow, span[3])]
            if maybe:
                raw_spans += _repeats_over(maybe, repeats())
            # Compared as they now are: the space cut from a card is not something it grew past.
            raw_spans = sorted((_at_its_edges(span) for span in raw_spans), key=lambda span: span[0])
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

        The detectors read the text normalised (normalize_and_desmuggle), so a value in
        full-width digits or with a zero-width space inside is found. What is no such value goes
        out as written, less the invisible characters (_as_written).
        """
        if not text:
            return text, 0

        working_text = normalize_and_desmuggle(text)

        sent_as_written = sent_values.current() if metered and settings.ENABLE_RESPONSE_PII_REDACTION else None
        left: Optional[List[_Span]] = None if sent_as_written is None else []
        decoded = decoded_copy(working_text, normalize_and_desmuggle) if metered else None
        if metered:
            spans = self._request_text_spans(working_text, active_profile, left, decoded)
        else:
            spans = self.detect_spans(working_text, active_profile, metered=metered)
        spans = _each_line_of_an_address(keep_escapes(working_text, spans), working_text)
        known = _known_values(vault) if metered else None
        mint = _token_minter(vault, restorable)
        if known is not None:
            spans = own_spans = _without_sent_hashes(working_text, spans, known, left)
            for _start, _end, entity_type, matched_text in spans:
                if entity_type == "POSTAL_ADDRESS" and european_addresses.is_a_flat(matched_text):
                    continue  # "Apt 4B" on a line of its own says nothing elsewhere
                spelled = decoded_copy(matched_text, normalize_and_desmuggle) if decoded is not None else None
                known.add(matched_text if spelled is None else spelled.text, entity_type)
            spans = keep_escapes(working_text, with_known(working_text, spans, _find_known(known, working_text, decoded)))
            if restorable and (short := _short_hashes(working_text, spans, vault, mint)):
                spans, own_spans = (with_known(working_text, each, short) for each in (spans, own_spans))
            _note_own_spans(text, own_spans)
        if sent_as_written is not None and left:
            sent_as_written.add(left, spans)
        spans = _spans_for_vault(spans, working_text, vault)

        # Tokens are minted right to left, as they always were, so numbering is unchanged.
        # The text is then built from pieces in one pass: splicing each token into a list
        # of characters was quadratic in the number of matches, and 1 MB of dense matches
        # took tens of seconds.
        tokens = [mint(matched_text, entity_type) for _start, _end, entity_type, matched_text in reversed(spans)]
        tokens.reverse()
        _note_json_written(working_text, spans, vault, restorable)
        written = _as_written(text, working_text)
        if not spans:
            sent = written
        elif metered:
            sent = _request_text(working_text, spans, tokens, written, vault, restorable)
        else:
            sent = _with_tokens(working_text, *keep_json(working_text, spans, tokens), written)
        budget = _scan_budget.get()
        if known is not None and budget is not None:
            if not budget.texts:
                budget.known_before = known.added
            budget.texts.append(_ReadText(sent, working_text, written, spans, tokens, restorable, decoded))
        return sent, len(spans)

    def replace_values_found_later(self, body: Any, vault: Any) -> Any:
        """`body`, a request as the walk returned it, with each value also replaced in the texts
        read before the text that gave it away. Nothing is scanned again: those texts are searched
        for the later values, and one that holds none stays as it is. Changes `body` in place."""
        budget = _scan_budget.get()
        if budget is None or not budget.texts:
            return body
        texts, budget.texts = budget.texts, []
        known = _known_values(vault)
        if isinstance(vault, Vault) and known.state is not None:
            vault.save_known(known.values, known.state)
        later = budget.only or known.since(budget.known_before)
        if (sent_as_written := sent_values.current()) is not None:
            sent_as_written.discard(later.values)
        rebuilt: Dict[int, str] = {}
        for text in texts if later.values or budget.only else ():
            spans = keep_escapes(text.working, with_known(text.working, text.spans, _find_known(later, text.working, text.decoded)))
            if spans == text.spans and len(spans) == len(text.tokens):
                continue
            minted = {span[:2]: token for span, token in zip(text.spans, text.tokens)}
            mint = _token_minter(vault, text.restorable)
            tokens = [minted.get(span[:2]) or mint(span[3], span[2]) for span in spans]
            _note_json_written(text.working, spans, vault, text.restorable)
            rebuilt[id(text.sent)] = _request_text(text.working, spans, tokens, text.written, vault, text.restorable)
        # Found by the string object itself, so an equal string at a place no text is read from stays.
        holder = [body]
        nodes: List[Any] = [holder] if rebuilt else []
        while nodes:
            node = nodes.pop()
            for key, value in node.items() if isinstance(node, dict) else enumerate(node):
                if isinstance(value, str):
                    if id(value) in rebuilt:
                        node[key] = rebuilt[id(value)]
                elif isinstance(value, (dict, list)):
                    nodes.append(value)
        from llm_shield_proxy.engines import sent_turns

        if known.values and budget.only is None and (turns := sent_turns.current.get()) is not None:
            self._send_as_before(holder[0], turns, known, texts, rebuilt, vault)
        return holder[0]

    def _send_as_before(
        self,
        body: Any,
        turns: Any,  # sent_turns.SentTurns
        known: KnownValues,
        texts: List[_ReadText],
        rebuilt: Dict[int, str],
        vault: Any,
    ) -> None:
        """Gives each part of `body` that went out before, and reads otherwise now, the text it had
        then: without the values that a later message gave away. Only when that is the text that was
        sent, by its hash (sent_turns)."""
        from llm_shield_proxy.engines.sent_turns import with_strings

        budget = _scan_budget.get()
        changed = turns.changed(body)
        if budget is None or not changed:
            return
        turn_of: Dict[int, int] = {}
        for string, turn in turns.strings(body):
            turn_of[id(string)] = max(turn, turn_of.get(id(string), 0))
        # The number of a text, by the string object that stands for it in `body`; and the first turn
        # in which the detectors found a value.
        number_of: Dict[int, int] = {}
        found_in: Dict[str, int] = {}
        for number, text in enumerate(texts):
            string_id = id(rebuilt.get(id(text.sent), text.sent))
            number_of[string_id] = number
            if string_id not in turn_of or number not in budget.own_spans:
                continue
            for _start, _end, _type, value in budget.own_spans[number][1]:
                spelled = decoded_copy(value, normalize_and_desmuggle) if text.decoded is not None else None
                value = value if spelled is None else spelled.text
                found_in[value] = min(turn_of[string_id], found_in.get(value, turn_of[string_id]))
        known_in: Dict[int, KnownValues] = {}
        for part in changed:
            if part.turn not in known_in:
                known_in[part.turn] = KnownValues()
                for value, entity_type in list(known.values.items()):
                    if found_in.get(value, 0) <= part.turn:
                        known_in[part.turn].add(value, entity_type)
            again: Dict[int, str] = {}
            for string, _turn in turns.strings({"part": part.holder[part.key]}):
                number = number_of.get(id(string), -1)
                if number in budget.own_spans and id(string) not in again:
                    text, (written, own) = texts[number], budget.own_spans[number]
                    again[id(string)] = sent = _as_written(written, text.working)
                    own = _spans_for_vault(own, text.working, vault)
                    budget.texts.append(dataclasses.replace(text, sent=sent, spans=own, tokens=[]))
            as_sent = with_strings(part.holder[part.key], again)
            budget.only = known_in[part.turn]
            try:
                as_sent = self.replace_values_found_later(as_sent, vault)
            finally:
                budget.only, budget.texts = None, []
            if turns.digest(as_sent) == part.digest:
                part.holder[part.key] = as_sent

    def _request_text_spans(
        self,
        text: str,
        active_profile: Optional[CompiledProfile],
        left: Optional[List[_Span]] = None,
        decoded: Optional[DecodedCopy] = None,
    ) -> List[Tuple[int, int, str, str]]:
        """The spans of request text. A text that writes characters as escapes ("\\u00fc") is read twice, as
        it is written and with the characters read (`decoded`, made here when not given), so a value is
        found whatever its spelling. The scan budget and the allowed values count it once."""
        decoded = decoded or decoded_copy(text, normalize_and_desmuggle)
        if decoded is None:
            return self._scanned_spans(text, active_profile, left)
        budget = _scan_budget.get() or _ScanBudget()
        before = budget.allowed.copy()
        spans = self._scanned_spans(text, active_profile, left)
        once = budget.allowed.copy()
        budget.spent -= len(decoded.text)  # the second scan charges it again
        found = self._scanned_spans(decoded.text, active_profile, None if left is None else [])
        budget.allowed = before + ((once - before) | (budget.allowed - once))
        return joined(text, spans, _without_users_after_a_path(text, spans, decoded.spans(found)))

    def _scanned_spans(
        self, text: str, active_profile: Optional[CompiledProfile], left: Optional[List[_Span]] = None
    ) -> List[Tuple[int, int, str, str]]:
        """`detect_spans` of request text, through the session's scan cache when one is open.

        The cache is used only while the detector state is the one the key was made from:
        after a settings reload during the walk, nothing is read or stored for the rest of
        the request. A hit charges the scan budget and replays the REDACTION_ALLOW_VALUES
        counts as the scan would, so a request refused without the cache is refused with it.
        The matched text is read from `text`, which the key covers. A scan is stored only
        when it ran in full and every span's text is `text[start:end]`. What `left` gets is
        stored with it, under the type _LEFT.
        """
        scope = scan_cache.current()
        # The value of a field named like a password or a phone is read with its label, and an answer
        # with its question, which the key of a cached scan does not hold.
        named = _FIELD_LABEL.get() is not None or _FIELD_NAMES_A_NUMBER.get() or european_addresses.in_an_address_field()
        if named or text in _ANSWERS.get():
            return self.detect_spans(text, active_profile, left=left)
        if scope is None or active_profile is not scope.profile or len(text) < scan_cache.MIN_CHARS:
            return self.detect_spans(text, active_profile, left=left)
        if not scope.unchanged():
            scan_cache.skipped("reload")
            return self.detect_spans(text, active_profile, left=left)
        key = scope.key(text)
        budget = _scan_budget.get() or _ScanBudget()
        hit = scope.cache.get(key)
        if hit is not None:
            budget.charge(len(text))
            offsets, allowed = hit
            budget.allowed.update(dict(allowed))
            spans = [(start, end, entity_type, text[start:end]) for start, end, entity_type in offsets]
            if left is not None:
                left += [span for span in spans if span[2] == _LEFT]
            return [span for span in spans if span[2] != _LEFT]
        before = budget.allowed.copy()
        scope.incomplete = False
        spans = self.detect_spans(text, active_profile, left=left)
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
        kept = [span[:3] for span in spans] + [(start, end, _LEFT) for start, end, _type, _matched in left or ()]
        scope.cache.put(key, tuple(kept), tuple(sorted(allowed.items())))
        return spans

    def redact_payload(
        self,
        payload: Dict[str, Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        depth: int = 0,
        max_depth: int = 20,
        request_format: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Recursively traverses LLM payload dictionary and redacts string content.

        Args:
            payload: Request JSON dictionary.
            vault: Session-scoped Vault.
            active_profile: The compiled policy profile for the current tenant.
            depth: Current traversal recursion depth.
            max_depth: Maximum permitted JSON nesting depth before raising ValueError.
            request_format: The format of the route the payload came on (request_walk.request_format). It
                says at which places a number is a setting. None: every number is checked.

        Returns:
            A deep-redacted copy of the request payload.

        Raises:
            ScanBudgetExceeded: the request carries more text than PAYLOAD_MAX_SCAN_CHARS.

        The walk and the table of request shapes it follows are in engines/request_walk.py.
        """
        from llm_shield_proxy.engines.request_walk import BODIES

        place = BODIES.get(request_format) if request_format is not None else None
        with request_scan_budget():
            walked = self._request_walk.redact_payload(payload, vault, active_profile, depth, max_depth, place=place)
            return self.replace_values_found_later(walked, vault)

    def redact_json_value(
        self, value: Any, vault: Vault, active_profile: Optional[CompiledProfile] = None
    ) -> Any:
        """A redacted copy of a request body that is a JSON value other than an object.

        Strings are scanned as text, numbers are checked, and list items and object fields
        are walked by the request walk's rules for a value of unknown type.
        """
        with request_scan_budget():
            walked = self._request_walk.redact_value(value, vault, active_profile, 0, 20, "$")
            return self.replace_values_found_later(walked, vault)

    @property
    def _request_walk(self) -> Any:
        """The request walk on this engine's detectors (engines/request_walk.py)."""
        walk = self.__dict__.get("_request_walk_instance")
        if walk is None:
            from llm_shield_proxy.engines.request_walk import RequestWalk

            walk = self.__dict__["_request_walk_instance"] = RequestWalk(self)
        return walk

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
                if pair.group(2) is not None and unquote(pair.group(1)).lower() in SIGNED_URL_PARAMETERS
            ]
            # The values are in order and apart: only the last that starts before the span ends can meet it.
            starts = [start for start, _end in signed]
            spans = [
                span
                for span in spans
                if span[2] not in URL_CREDENTIAL_ENTITIES
                and not ((before := bisect.bisect_left(starts, span[1])) and signed[before - 1][1] > span[0])
            ]
        result = value
        if spans:
            mint = _token_minter(vault, restorable)
            pieces, rest = [], len(working)
            for start, end, entity_type, matched_text in reversed(spans):
                pieces += [working[end:rest], mint(matched_text, entity_type)]
                rest = start
            result = working[:rest] + "".join(reversed(pieces))
            if restorable:
                note_own_urls(vault, working, result)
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
        if key in _MEDIA_BYTES_KEYS or data_url:
            return self._redact_bytes(value, vault, active_profile, restorable, key)
        if key in _BYTES_KEYS and is_binary(value):
            return value
        return self._redact_reference(value, vault, active_profile, restorable, url=key == "url")

    def _redact_bytes(
        self,
        value: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool,
        json_path: str,
        declared_text: bool = False,
    ) -> str:
        """The bytes of a media payload: a file or other binary goes out as sent, text is
        decoded and scanned. Bytes the part calls text (`declared_text`) are binary only when
        they start with a known file signature."""
        if _is_base64_data_uri(value):
            if is_binary(value):
                return value
            return self._redact_data_uri(value, vault, active_profile, restorable, json_path, unclaimed=False)
        if declared_text:
            compact = value.replace("\r", "").replace("\n", "")
            urlsafe = _base64_alphabet(compact)
            head = None if urlsafe is None else _decode_base64(compact[:_FILE_HEAD_CHARS], urlsafe)
            declared_text = head is not None and not _starts_with_file_signature(head)
        if not declared_text and is_binary(value):
            return value
        return self._redact_bytes_text(value, vault, active_profile, restorable, declared_text)

    def _redact_bytes_text(
        self,
        value: str,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        restorable: bool,
        declared_text: bool = False,
    ) -> str:
        """`data` or `file_data` that is not encoded binary: text, as it stands or in base64.

        Base64 of text (a text/plain inline file) is decoded and scanned in full; what is
        found is replaced and the text encoded again in the same alphabet and character set, so
        the field stays valid base64. With `declared_text` (the part says it is text) bytes in
        no known character set are read as Latin-1, as in a text/* data: URI. A value written as
        it stands (a card number, a key) is found first by the structured detectors. Anything else is scanned in full as it stands.
        """
        compact = value.replace("\r", "").replace("\n", "")
        urlsafe = _base64_alphabet(compact)
        if urlsafe is not None:
            prefix = "data:text/plain;base64," if declared_text else "data:application/octet-stream;base64,"
            kind, decoded, codec = _classify_data_uri(prefix, compact)
            if kind == "text" and decoded:
                as_written = self._redact_reference(value, vault, active_profile, restorable)
                if as_written != value:
                    return as_written
                redacted, found = self.redact_text_counted(decoded, vault, active_profile, restorable)
                if not found:
                    return value
                return base64.b64encode(
                    redacted.encode(codec, errors="replace"), altchars=b"-_" if urlsafe else None
                ).decode("ascii")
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
        filename = value.get("filename")
        declared_text = any(is_text_media_type(value.get(name)) for name in ("media_type", "mimeType", "mime_type")) or (
            isinstance(filename, str) and "." in filename and is_text_format(filename.rsplit(".", 1)[1])
        )
        redacted: Dict[str, Any] = {}
        for field_name, item in value.items():
            if key == "file" and field_name == "filename" and isinstance(item, str):
                item = self.redact_text(item, vault, active_profile, restorable=restorable)
            elif off:
                pass
            elif declared_text and field_name in _MEDIA_BYTES_KEYS and isinstance(item, str):
                item = self._redact_bytes(item, vault, active_profile, restorable, field_name, declared_text=True)
            elif field_name in shape and isinstance(item, str):
                item = self._redact_reference_field(field_name, item, vault, active_profile, restorable)
            else:
                item = self._request_walk.redact_value(
                    item, vault, active_profile, 0, 20, f"{key}.{field_name}", restorable
                )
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
        redacted_prefix, prefix_found = self.redact_text_counted(prefix, vault, active_profile, restorable)
        redacted_text, found = self.redact_text_counted(decoded or "", vault, active_profile, restorable)
        if not found:
            return redacted_prefix + payload if prefix_found else value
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

pii_engine = PIIEngine()
