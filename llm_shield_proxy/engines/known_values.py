"""Values found by what stands beside them, so that they are found where nothing stands beside them.

"password: hunter2" is found by its label, "I typed hunter2" is not. A value found once is kept
here for as long as its session vault (without one, for its request), and every text of a
request is searched for it (PIIEngine.redact_text_counted). It gets the stand-in it already has.

A value that reads as ordinary words, a day or a short number is not kept: "password: summer" must not
rewrite "this summer". It is replaced beside its label only.
"""

from __future__ import annotations

import bisect
import re
import threading
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

Span = Tuple[int, int, str, str]

# The types a label, a heading, a field name or a word nearby can give. The others are found
# by their own shape wherever they stand. A person's name is not here: "Will" is also a word.
_CONTEXT_TYPES = {"PASSWORD", "SECRET_KEY", "DATE_OF_BIRTH", "POSTAL_ADDRESS", "PHONE", "SSN", "CREDIT_CARD"}


def add_context_types(types: Iterable[str]) -> None:
    """More of them: the numbers of a fixed length (see vault.made_up_by)."""
    _CONTEXT_TYPES.update(types)


_MIN_CHARS = 4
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
    """Finds the longest of its values that stands at a place of a text. The values are kept in sorted
    order, each with the longest other value it starts with (`shorter`, "" for none). The last value
    that sorts before the text at a place, or one of its shorter ones, is the one that stands there: so
    the work at a place does not depend on how many values there are, or how alike they are."""

    __slots__ = ("shorter", "_sorted", "_longest", "_lock")

    def __init__(self, values: Iterable[str] = ()) -> None:
        self.shorter: Dict[str, str] = {}
        self._sorted = sorted(values)
        # The first four characters of the values, with the length of the longest that starts so.
        self._longest: Dict[str, int] = {}
        # Another request may read the sorted values while one is added.
        self._lock = threading.Lock()
        open_values: List[str] = []
        for value in self._sorted:
            while open_values and not value.startswith(open_values[-1]):
                open_values.pop()
            self._keep(value, open_values[-1] if open_values else "")
            open_values.append(value)

    def _keep(self, value: str, shorter: str) -> None:
        self.shorter[value] = shorter
        first = value[:_MIN_CHARS]
        self._longest[first] = max(len(value), self._longest.get(first, 0))

    def add(self, value: str) -> None:
        self._keep(value, self.longest(value, 0))
        with self._lock:
            at = bisect.bisect_left(self._sorted, value)
            self._sorted.insert(at, value)
            at += 1
            while at < len(self._sorted) and self._sorted[at].startswith(value):
                longer = self._sorted[at]
                if len(self.shorter[longer]) < len(value):
                    self.shorter[longer] = value
                at += 1

    def longest(self, text: str, start: int) -> str:
        """The longest value that the text goes on with at `start`, or ""."""
        length = self._longest.get(text[start : start + _MIN_CHARS])
        if length is None:
            return ""
        rest = text[start : start + length]
        with self._lock:
            at = bisect.bisect_right(self._sorted, rest)
            value = self._sorted[at - 1] if at else ""
        while value and not rest.startswith(value):
            value = self.shorter[value]
        return value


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
                self._index = ValueIndex(new)
            else:
                self._index.add(value)
            for one in new:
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
        index = self._index  # one for the whole search: another request may put a new one in its place
        for at in (self._starts or self._start_pattern()).finditer(text):
            start = at.start()
            value = index.longest(text, start) if start >= done else ""
            while value:
                entity_type = self.values.get(value)
                if entity_type is not None and _AT_AN_END.match(text, start + len(value)):
                    done = start + len(value)
                    found.append((start, done, entity_type, value))
                    break
                value = index.shorter[value]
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
