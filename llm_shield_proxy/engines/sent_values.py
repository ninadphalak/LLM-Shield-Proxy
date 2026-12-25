"""The numbers and hashes that one request sent to the provider as written.

The request leaves an ordinary number or a hash as it is (REDACT_LOOKALIKES, SYNTAX_HASHES). The
reply is read with wider rules, which find the same value. What the caller sent as written and the
model repeats is no news to the caller, so the reply scan leaves it (reply_scan._is_own_token).
Only what the request scan found and left on purpose is kept here, for this one request, and it is
emptied when the request and its reply are over.
"""

from __future__ import annotations

import contextvars
from contextlib import contextmanager
from typing import Iterable, Iterator, Optional, Set, Tuple

Span = Tuple[int, int, str, str]

# Past these limits nothing is added, so the reply scan replaces the value.
MAX_VALUES = 2_000
MAX_CHARS = 64 * 1024
# A phone shape starts at the bracket before it, and a card shape ends in the space or dash after it.
_AFTER = " -˗‐‑‒–—―⁃−ー"


def _as_compared(value: str) -> str:
    return value.removeprefix("(").rstrip(_AFTER)


class SentValues:
    """The values, never written to a log. They are compared as text: "1204500" is not "1.204.500"."""

    __slots__ = ("_values", "_chars", "_closed")

    def __init__(self) -> None:
        self._values: Set[str] = set()
        self._chars = 0
        self._closed = False

    def __contains__(self, value: str) -> bool:
        return bool(self._values) and _as_compared(value) in self._values

    def add(self, left: Iterable[Span], replaced: Iterable[Span]) -> None:
        """Adds the spans of a text that were `left` as written, but for one that a `replaced`
        span touches: a part of it did not go out. `replaced` is in order."""
        values = self._values  # a thread that is still here after `close` adds to the set that is gone
        if self._closed:
            return
        spans = list(replaced)
        at = 0
        for start, end, _entity_type, value in sorted(left):
            while at < len(spans) and spans[at][1] <= start:
                at += 1
            value = _as_compared(value)
            if (at < len(spans) and spans[at][0] < end) or value in values:
                continue
            if len(values) < MAX_VALUES and self._chars + len(value) <= MAX_CHARS:
                values.add(value)
                self._chars += len(value)

    def discard(self, values: Iterable[str]) -> None:
        """Takes out what the request replaced after all, because a later text said what it is."""
        self._values.difference_update(map(_as_compared, values))

    def close(self) -> None:
        """The request and its reply are over: nothing is kept any more, and nothing is added."""
        self._closed = True
        self._values = set()


_sent: contextvars.ContextVar[Optional[SentValues]] = contextvars.ContextVar("sent_values", default=None)


def current() -> Optional[SentValues]:
    return _sent.get()


@contextmanager
def request_values() -> Iterator[None]:
    """Opened where a request enters, around its reply too. Work in a thread needs the context."""
    values = SentValues()
    token = _sent.set(values)
    try:
        yield
    finally:
        _sent.reset(token)
        # A connection to the provider that this request opened keeps a copy of the context, with this
        # object in it, for as long as it is open. So the object itself is emptied.
        values.close()
