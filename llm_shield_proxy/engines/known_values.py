"""Values found by what stands beside them, so that they are found where nothing stands beside them.

"password: hunter2" is found by its label, "I typed hunter2" is not. A value found once is kept
here for as long as its session vault (without one, for its request), and every text of a
request is searched for it (PIIEngine.redact_text_counted). It gets the stand-in it already has.

A value that reads as ordinary words, a day or a year is not kept: "password: summer" must not
rewrite "this summer". It is replaced beside its label only.
"""

from __future__ import annotations

import re
import threading
from itertools import islice
from typing import Dict, List, Tuple

Span = Tuple[int, int, str, str]

# The types a label, a heading, a field name or a word nearby can give. The others are found
# by their own shape wherever they stand. A person's name is not here: "Will" is also a word.
_CONTEXT_TYPES = frozenset(
    {"PASSWORD", "SECRET_KEY", "DATE_OF_BIRTH", "POSTAL_ADDRESS", "PHONE", "SSN", "CREDIT_CARD"}
)
_MIN_CHARS = 4
# "summer", "my-app-secret", "March 12", "12 March", "2026".
_ORDINARY = re.compile(
    r"[^\W\d]+(?:[ .,'/\-][^\W\d]+)*|[^\W\d]+\.? \d{1,2}(?:st|nd|rd|th)?|\d{1,2}(?:st|nd|rd|th)?(?: of)? [^\W\d]+|(?:19|20)\d\d"
)
# Where a value can start, with its first characters: not inside a word, or after a JSON escape.
_START = re.compile(r"(?s)(?:(?<!\w)|(?<=\\[bfnrt]))(?=(.{%d}))" % _MIN_CHARS)
# Up to this many values are looked for one by one, which is faster.
_FEW = 16


def _stands_alone(text: str, start: int, end: int) -> bool:
    """Not inside a longer word or number: "1234" is not in "912345", "1234.50" or "a_1234"."""
    before, after = text[max(0, start - 2) : start], text[end : end + 2]
    if after and (after[0].isalnum() or after[0] == "_"):
        return False
    if after[:1] == "." and after[1:].isdigit() and text[end - 1].isdigit():
        return False
    if before[-1:] == "." and before[:-1].isdigit() and text[start].isdigit():
        return False
    return not (before[-1:].isalnum() or before[-1:] == "_") or (before[0] == "\\" and before[1:] in tuple("bfnrt"))


class KnownValues:
    """The kept values with their types, oldest first."""

    __slots__ = ("values", "_lengths", "_lock")

    def __init__(self) -> None:
        self.values: Dict[str, str] = {}
        # The first characters of the values, with the lengths of those that start so, longest first.
        self._lengths: Dict[str, Tuple[int, ...]] = {}
        self._lock = threading.Lock()

    def add(self, value: str, entity_type: str) -> None:
        if entity_type not in _CONTEXT_TYPES or value in self.values:
            return
        if len(value) < _MIN_CHARS or _ORDINARY.fullmatch(value):
            return
        with self._lock:
            # The tuple is replaced, not changed: another request may be reading it.
            lengths = {*self._lengths.get(value[:_MIN_CHARS], ()), len(value)}
            self._lengths[value[:_MIN_CHARS]] = tuple(sorted(lengths, reverse=True))
            self.values[value] = entity_type

    def since(self, count: int) -> "KnownValues":
        """The values kept after the first `count`."""
        newer = KnownValues()
        with self._lock:
            added = list(islice(self.values.items(), count, None))
        for value, entity_type in added:
            newer.add(value, entity_type)
        return newer

    def find(self, text: str) -> List[Span]:
        """Where the values stand in `text`, in order, none over another. The cost depends on the
        length of the text, not on how many values are kept."""
        if not self.values:
            return []
        found: List[Span] = []
        done = 0
        for start, lengths in self._starts(text):
            if start < done:
                continue
            for length in lengths:
                value = text[start : start + length]
                entity_type = self.values.get(value)
                if entity_type is not None and _stands_alone(text, start, start + length):
                    found.append((start, start + length, entity_type, value))
                    done = start + length
                    break
        return found

    def _starts(self, text: str) -> List[Tuple[int, Tuple[int, ...]]]:
        if len(self.values) > _FEW:
            lengths = self._lengths
            return [(at.start(), lengths[at[1]]) for at in _START.finditer(text) if at[1] in lengths]
        starts: List[Tuple[int, Tuple[int, ...]]] = []
        for first, lengths_of_first in list(self._lengths.items()):
            at = text.find(first)
            while at >= 0:
                starts.append((at, lengths_of_first))
                at = text.find(first, at + 1)
        return sorted(starts)


def with_known(spans: List[Span], known: List[Span]) -> List[Span]:
    """`spans` (in order, none over another) and the `known` ones that touch none of them. A known
    value that holds a shorter detection whole takes its place."""
    if not known:
        return spans
    merged: List[Span] = []
    at = 0
    for one in known:
        while at < len(spans) and spans[at][1] <= one[0]:
            merged.append(spans[at])
            at += 1
        over = at
        while over < len(spans) and spans[over][0] < one[1]:
            over += 1
        held = spans[at:over]
        if not held or (one[0] <= held[0][0] and held[-1][1] <= one[1] and held[0][:2] != one[:2]):
            merged.append(one)
            at = over
    return merged + spans[at:]
