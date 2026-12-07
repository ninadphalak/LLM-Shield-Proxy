"""Hashes whose own syntax says they are hashes, and long hex ids that hold digit runs.

Coding agents send git output, lock files and image digests as tool results. The entropy
check reads a hex or base64 digest as a secret, and the digit-run checks read a run of
digits in an id as a phone or card number. This module finds the spans where the text
itself says what the value is, and pii_engine leaves the characters inside them alone for
those detectors only.

A bare digest (32, 40 or 64 hex characters with nothing around it) is not here: many keys
and tokens are bare hex. A shape next to a key-like word ("api_key", "token=", "Bearer",
"?secret=") is not left alone either, even when it carries a hash prefix.
"""

from __future__ import annotations

import bisect
import re
from typing import Iterable, List, Tuple

_Span = Tuple[int, int, str, str]

# Each shape: (name, cheap substring every match holds, pattern, whole line). The pattern
# matches the prefix that says "hash" and a digest of the exact length its algorithm gives.
SYNTAX_HASH_SHAPES: Tuple[Tuple[str, str, "re.Pattern[str]", bool], ...] = (
    (
        # "sha256:<64 hex>", "sha1:<40 hex>", "sha512:<128 hex>", "md5:<32 hex>"; an OCI or
        # Docker image digest ("python@sha256:<64 hex>") and uv.lock, poetry.lock and
        # pip --hash values are this shape.
        "digest with its algorithm prefix",
        ":",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:sha256:[0-9a-f]{64}|sha1:[0-9a-f]{40}|sha512:[0-9a-f]{128}|md5:[0-9a-f]{32})"
            r"(?![A-Za-z0-9_+/=-])"
        ),
        False,
    ),
    (
        # Subresource and lock-file integrity: "sha512-" and the base64 of 64 bytes.
        "integrity string",
        "sha",
        re.compile(
            r"(?<![A-Za-z0-9_+/=-])sha(?:256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)"
            r"(?![A-Za-z0-9_+/=-])"
        ),
        False,
    ),
    ("git log commit line", "commit ", re.compile(r"(?m)^commit [0-9a-f]{40}(?![A-Za-z0-9_])"), True),
    (
        "git diff index line",
        "index ",
        re.compile(r"(?m)^index [0-9a-f]{7,40}\.\.[0-9a-f]{7,40}(?: [0-7]{6})?(?=\r?$)"),
        True,
    ),
    ("git log Merge line", "Merge: ", re.compile(r"(?m)^Merge: [0-9a-f]{7,40}(?: [0-9a-f]{7,40})+(?=\r?$)"), True),
)

# A shape next to one of these words is a credential, whatever its syntax says.
_KEY_WORDS: Tuple[str, ...] = (
    "key", "token", "secret", "password", "passwd", "pwd", "auth", "bearer", "credential", "api", "private"
)
_BEFORE = 64
_AFTER = 32

# Detectors that read a digest as something it is not. Named formats (keys with a known
# prefix, emails, private keys, custom patterns) are still found inside these spans.
HASH_EXEMPT_TYPES: frozenset[str] = frozenset({"SECRET_KEY", "PHONE", "CREDIT_CARD", "LONG_DIGIT_RUN"})
# Digit-run detectors, which read the digits of a hex id as a number.
ID_EXEMPT_TYPES: frozenset[str] = frozenset({"PHONE", "CREDIT_CARD", "LONG_DIGIT_RUN"})

# Hex groups joined by dashes: a UUID, a trace id. A run with at least 32 hex digits and a
# letter is an id; a list of numbers joined by dashes has no letter.
_HEX_ID_RUN = re.compile(r"(?<![A-Za-z0-9_-])[0-9a-fA-F]++(?:-[0-9a-fA-F]++)++(?![A-Za-z0-9_-])")
_MIN_ID_HEX_DIGITS = 32


def _next_to_key_word(text: str, start: int, end: int, whole_line: bool) -> bool:
    """A key-like word in the _BEFORE characters before the match on its line, or in the
    _AFTER characters after it. Reads no further, so a long line costs no more."""
    window_start = max(0, start - _BEFORE)
    before = text[max(text.rfind("\n", window_start, start) + 1, window_start) : start]
    if not whole_line and not before.strip(" \t\"'-[,"):
        # The value starts its line, or a list item: its key may end the line above
        # ("api_key:\n  sha256:...").
        before = text[window_start:start]
    line_end = text.find("\n", end, end + _AFTER)
    after = text[end : line_end if line_end >= 0 else end + _AFTER]
    near = f"{before}\n{after}".lower()
    return any(word in near for word in _KEY_WORDS)


def syntax_hash_regions(text: str) -> List[Tuple[int, int]]:
    """The spans of `text` that SYNTAX_HASH_SHAPES match with no key-like word next to them."""
    regions: List[Tuple[int, int]] = []
    for _name, needs, pattern, whole_line in SYNTAX_HASH_SHAPES:
        if needs not in text:
            continue
        for match in pattern.finditer(text):
            if not _next_to_key_word(text, match.start(), match.end(), whole_line):
                regions.append(match.span())
    merged: List[Tuple[int, int]] = []
    for start, end in sorted(regions):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def hex_id_regions(text: str) -> List[Tuple[int, int]]:
    """Dash-joined hex runs with at least 32 hex digits and a letter: UUIDs and trace ids.

    A run next to a key-like word is not one: some services issue UUIDs as API keys."""
    regions: List[Tuple[int, int]] = []
    if "-" not in text:
        return regions
    for match in _HEX_ID_RUN.finditer(text):
        run = match.group(0)
        if (
            len(run) - run.count("-") >= _MIN_ID_HEX_DIGITS
            and not run.replace("-", "").isdigit()
            and not _next_to_key_word(text, match.start(), match.end(), False)
        ):
            regions.append(match.span())
    return regions


def without_regions(text: str, spans: Iterable[_Span], regions: List[Tuple[int, int]], types: frozenset[str]) -> List[_Span]:
    """`spans` with the characters inside `regions` taken out of the spans of `types`.

    Decided per character: the part of a span outside every region stays, with its type,
    when it holds a letter or digit. `regions` are sorted and do not overlap.
    """
    if not regions:
        return list(spans)
    starts = [region[0] for region in regions]
    kept: List[_Span] = []
    for span in spans:
        start, end, entity_type, _matched = span
        if entity_type not in types:
            kept.append(span)
            continue
        pieces: List[Tuple[int, int]] = []
        cursor = start
        index = max(0, bisect.bisect_right(starts, start) - 1)
        while index < len(regions) and regions[index][0] < end:
            region_start, region_end = regions[index]
            if region_end > cursor:
                if region_start > cursor:
                    pieces.append((cursor, region_start))
                cursor = region_end
            index += 1
        if cursor < end:
            pieces.append((cursor, end))
        if pieces == [(start, end)]:
            kept.append(span)
            continue
        for piece_start, piece_end in pieces:
            piece = text[piece_start:piece_end]
            if any(character.isalnum() for character in piece):
                kept.append((piece_start, piece_end, entity_type, piece))
    return kept
