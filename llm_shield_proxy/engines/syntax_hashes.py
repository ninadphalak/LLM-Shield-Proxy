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

# Digit-run detectors, which read the digits of a hex id as a number.
ID_EXEMPT_TYPES: frozenset[str] = frozenset({"PHONE", "CREDIT_CARD", "LONG_DIGIT_RUN"})

# Hex groups joined by dashes: a UUID, a trace id. A run with at least 32 hex digits and a
# letter is an id; a list of numbers joined by dashes has no letter.
_HEX_ID_RUN = re.compile(r"(?<![A-Za-z0-9_-])[0-9a-fA-F]++(?:-[0-9a-fA-F]++)++(?![A-Za-z0-9_-])")
_MIN_ID_HEX_DIGITS = 32


def hex_id_regions(text: str) -> List[Tuple[int, int]]:
    """Dash-joined hex runs with at least 32 hex digits and a letter: UUIDs and trace ids."""
    regions: List[Tuple[int, int]] = []
    if "-" not in text:
        return regions
    for match in _HEX_ID_RUN.finditer(text):
        run = match.group(0)
        if len(run) - run.count("-") >= _MIN_ID_HEX_DIGITS and not run.replace("-", "").isdigit():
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
