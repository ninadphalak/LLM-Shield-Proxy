"""Values found by what stands beside them, so that they are found where nothing stands beside them.

"password: hunter2" is found by its label, "I typed hunter2" is not. A value found once is kept
here for as long as its session vault (without one, for its request), and every text of a
request is searched for it (PIIEngine.redact_text_counted). It gets the stand-in it already has.

A value that reads as ordinary words, a day or a short number is not kept: "password: summer" must not
rewrite "this summer". It is replaced beside its label only.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, List, Optional, Set, Tuple

Span = Tuple[int, int, str, str]

# The types a label, a heading, a field name or a word nearby can give. The others are found
# by their own shape wherever they stand. A person's name is not here: "Will" is also a word.
_CONTEXT_TYPES = frozenset(
    {"PASSWORD", "SECRET_KEY", "DATE_OF_BIRTH", "POSTAL_ADDRESS", "PHONE", "SSN", "CREDIT_CARD"}
)
_MIN_CHARS = 4
_LONG_CHARS = 64
# "summer", "my-app-secret", "March 12", "12 March", "2026", "12345": a short number is also a count.
_ORDINARY = re.compile(
    r"[^\W\d]+(?:[ .,'/\-]+[^\W\d]+)*[ .,]*|[^\W\d]+\.? \d{1,2}(?:st|nd|rd|th)?|\d{1,2}(?:st|nd|rd|th)?(?: of)? [^\W\d]+|\d{1,5}"
)
# After the first character of a value: it is not inside a longer word or number ("5550132" in "915550132",
# "a_5550132" or "0.5550132"), or it comes after a JSON escape.
_AT_A_START = r"(?s:(?<!\w.)(?<![0-9]\.[0-9])|(?<=\\[bfnrt].))"
# The same after its last character.
_AT_AN_END = re.compile(r"(?!\w)(?!(?<=[0-9])\.[0-9])")

# A start pattern lists the characters a value can start with. Past this many in a place, any will do.
_MAX_LISTED = 128


class ValueIndex:
    """Which lengths a value that starts at a place of a text can have. A value is kept under its first
    4 characters, a long one under its first 64, 256, 1,024 ... So a place is compared with long values
    only where the text goes on like one of them: the work grows with the text, not with the values."""

    __slots__ = ("_lengths", "_sizes")

    def __init__(self) -> None:
        self._lengths: Dict[str, Tuple[int, ...]] = {}
        self._sizes: Tuple[int, ...] = ()

    def add(self, value: str) -> None:
        size = _MIN_CHARS if len(value) < _LONG_CHARS else _LONG_CHARS
        while size >= _LONG_CHARS and 4 * size <= len(value):
            size *= 4
        lengths = self._lengths.get(value[:size], ())
        self._lengths.setdefault(value[:_MIN_CHARS], ())
        # The tuples are replaced, not changed: another request may be reading them.
        if len(value) not in lengths:
            self._lengths[value[:size]] = tuple(sorted((*lengths, len(value)), reverse=True))
        if size not in self._sizes:
            self._sizes = tuple(sorted((*self._sizes, size), reverse=True))

    def at(self, text: str, start: int) -> List[int]:
        """The lengths that fit in the rest of the text, longest first."""
        if text[start : start + _MIN_CHARS] not in self._lengths:
            return []
        rest = len(text) - start
        found = (self._lengths.get(text[start : start + size], ()) for size in self._sizes)
        return [length for lengths in found for length in lengths if length <= rest]


class KnownValues:
    """The kept values with their types, oldest first."""

    __slots__ = ("state", "limit", "added", "values", "_index", "_columns", "_starts", "_lock")

    def __init__(self) -> None:
        # The detector settings the values were found with (scan_cache._detector_state).
        self.state: Optional[Tuple[Any, ...]] = None
        # Most values kept (None: no limit); past it the oldest go. And how many were ever added.
        self.limit: Optional[int] = None
        self.added = 0
        self.values: Dict[str, str] = {}
        self._index = ValueIndex()
        # The characters the values have in their first four places, and the pattern that finds the
        # places where a value can start, built by the first search after one of them is new.
        self._columns: Tuple[Set[str], ...] = tuple(set() for _ in range(_MIN_CHARS))
        self._starts: Optional[re.Pattern[str]] = None
        self._lock = threading.Lock()

    def add(self, value: str, entity_type: str) -> None:
        if entity_type not in _CONTEXT_TYPES or value in self.values:
            return
        if len(value) < _MIN_CHARS or _ORDINARY.fullmatch(value):
            return
        with self._lock:
            self.values[value] = entity_type
            self.added += 1
            new = [value]
            if self.limit is not None and len(self.values) > self.limit:
                # A tenth at a time, so that the index is not built again for every value.
                new = list(self.values)[1 + self.limit // 10 :]
                self.values = {kept: self.values[kept] for kept in new}
                self._index = ValueIndex()
            for one in new:
                self._index.add(one)
                for column, character in zip(self._columns, one):
                    if character not in column and len(column) <= _MAX_LISTED:
                        column.add(character)
                        self._starts = None

    def since(self, added: int) -> "KnownValues":
        """The values added after the first `added`."""
        newer = KnownValues()
        with self._lock:
            kept = list(self.values.items())[max(0, len(self.values) - max(0, self.added - added)) :]
        for value, entity_type in kept:
            newer.add(value, entity_type)
        return newer

    def _start_pattern(self) -> "re.Pattern[str]":
        with self._lock:
            columns = [
                "".join(sorted(map(re.escape, column))) if len(column) <= _MAX_LISTED else r"\s\S"
                for column in self._columns
            ]
            self._starts = re.compile(f"[{columns[0]}]{_AT_A_START}(?=[{']['.join(columns[1:])}])")
            return self._starts

    def find(self, text: str) -> List[Span]:
        """Where the values stand in `text`, in order, none over another. The cost depends on the
        length of the text, not on how many values are kept."""
        if not self.values:
            return []
        found: List[Span] = []
        done = 0
        for at in (self._starts or self._start_pattern()).finditer(text):
            start = at.start()
            for length in self._index.at(text, start) if start >= done else ():
                value = text[start : start + length]
                entity_type = self.values.get(value)
                if entity_type is not None and _AT_AN_END.match(text, start + length):
                    found.append((start, start + length, entity_type, value))
                    done = start + length
                    break
        return found


def with_known(text: str, spans: List[Span], known: List[Span]) -> List[Span]:
    """`spans` of `text` (in order, none over another) and the `known` ones. A known value inside one
    of the spans adds nothing; one that reaches past the spans it touches is replaced with them."""
    if not known:
        return spans
    merged: List[Span] = []
    rest = spans[::-1]  # the next one last
    for start, end, entity_type, value in known:
        while rest and rest[-1][1] <= start:
            merged.append(rest.pop())
        touched: List[Span] = []
        while rest and rest[-1][0] < end:
            touched.append(rest.pop())
        if touched:
            first, last = min(start, touched[0][0]), max(end, touched[-1][1])
            if (first, last) == touched[0][:2]:
                rest.extend(reversed(touched))
                continue
            start, end, value = first, last, text[first:last]
        rest.append((start, end, entity_type, value))
    return merged + rest[::-1]
