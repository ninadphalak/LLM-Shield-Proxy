"""A stand-in for a number in a text that is JSON: {"customer_id": 5550132} must stay JSON."""

from __future__ import annotations

import bisect
import json
import re
from typing import List, Tuple

Span = Tuple[int, int, str, str]

_JSON_START = re.compile(r"\s*[{\[]")
_JSON_STRING = re.compile(r'(?s)"[^"\\]*(?:\\.[^"\\]*)*"')
_JSON_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_DIGITS = re.compile(r"[0-9.]+")
_IN_A_NUMBER = frozenset("0123456789+-.eE")


def keep_json(text: str, spans: List[Span], tokens: List[str]) -> Tuple[List[Span], List[str]]:
    """The spans and stand-ins to write, for `spans` of `text` in order. Where `text` is a JSON
    object or array and a span is in one of its numbers, the number with the stand-in in it becomes
    a JSON string ("[PHONE_1]"), unless it still is a JSON number."""
    numbers: List[Tuple[int, int, int]] = []
    for index, (start, end, _entity_type, value) in enumerate(spans):
        if _DIGITS.fullmatch(value):
            while start and text[start - 1] in _IN_A_NUMBER:
                start -= 1
            while end < len(text) and text[end] in _IN_A_NUMBER:
                end += 1
            alone = (not index or spans[index - 1][1] <= start) and (index + 1 == len(spans) or end <= spans[index + 1][0])
            if alone and text[max(0, start - 40) : start].rstrip()[-1:] in (":", ",", "["):
                numbers.append((index, start, end))
    if not numbers or _JSON_START.match(text) is None:
        return spans, tokens
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return spans, tokens
    strings = [string.span() for string in _JSON_STRING.finditer(text)]
    spans, tokens = list(spans), list(tokens)
    for index, start, end in numbers:
        before = bisect.bisect_left(strings, (start, end)) - 1
        if before >= 0 and start < strings[before][1]:
            continue  # inside a string
        first, last, entity_type, _value = spans[index]
        written = text[start:first] + tokens[index] + text[last:end]
        if _JSON_NUMBER.fullmatch(written) is None:
            spans[index], tokens[index] = (start, end, entity_type, text[start:end]), json.dumps(written)
    return spans, tokens
