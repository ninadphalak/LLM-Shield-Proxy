"""The canary tripwire's one rule: look for the canary in the text the client will read.

A reply carries text in JSON. JSON may write any character as a backslash-u escape, and a
field can hold JSON text of its own (tool-call arguments, Anthropic `input_json_delta`), which
the client parses once more. A canary written that way is not in the raw bytes, but it is in
what the client reads. So every check here looks at a string as it is and with its JSON string
escapes decoded once. All work is linear in the text it is given.
"""

from __future__ import annotations

import json
import re
from typing import Any, List

# One JSON string escape: \uXXXX or one of the short forms. Matched left to right, so an
# escaped backslash followed by "u0041" stays a backslash and the letters, as JSON reads it.
_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))')
_SHORT = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def decode_json_escapes(text: str) -> str:
    """`text` with its JSON string escapes decoded once; anything else is left as it is."""
    out = _ESCAPE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else _SHORT[m.group(2)], text)
    try:
        # A character outside the basic plane is written as two escapes (a surrogate pair).
        return out.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeDecodeError:
        return out


def text_holds_canary(text: str, canary: str) -> bool:
    """True when `text`, as it is or with its JSON escapes decoded, contains `canary`."""
    if canary in text:
        return True
    return "\\" in text and canary in decode_json_escapes(text)


def json_holds_canary(node: Any, canary: str) -> bool:
    """True when any string of a decoded JSON value, a key or a value, holds the canary.

    Iterative, so no nesting depth can exhaust the stack.
    """
    pending: List[Any] = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if text_holds_canary(item, canary):
                return True
        elif isinstance(item, dict):
            for key, value in item.items():
                if isinstance(key, str) and text_holds_canary(key, canary):
                    return True
                pending.append(value)
        elif isinstance(item, list):
            pending.extend(item)
    return False


def body_holds_canary(text: str, canary: str) -> bool:
    """For a reply body of any kind: one JSON document, JSON lines (NDJSON), or plain text.

    A JSON document is walked as decoded JSON. Otherwise each line is walked as JSON when it
    parses, and checked as text when it does not.
    """
    if text_holds_canary(text, canary):
        return True
    try:
        return json_holds_canary(json.loads(text), canary)
    except ValueError:
        pass
    for line in text.splitlines():
        try:
            if json_holds_canary(json.loads(line), canary):
                return True
        except ValueError:
            continue  # a plain-text line was checked with the whole text above
    return False


def _could_start(text: str, start: int, canary: str) -> bool:
    """True when text[start:], read through JSON escapes, could be the start of the canary.

    An escape cut off at the end of the text counts as a possible next character.
    """
    i, j, end = 0, start, len(text)
    while j < end:
        if i >= len(canary):
            return True
        ch = text[j]
        if ch == "\\":
            if j + 1 >= end:
                return True
            kind = text[j + 1]
            if kind == "u":
                digits = text[j + 2 : j + 6]
                if len(digits) < 4:
                    return all(d in "0123456789abcdefABCDEF" for d in digits) and f"{ord(canary[i]):04x}".startswith(
                        digits.lower()
                    )
                try:
                    ch = chr(int(digits, 16))
                except ValueError:
                    return False
                j += 6
            elif kind in _SHORT:
                ch = _SHORT[kind]
                j += 2
            else:
                return False
        else:
            j += 1
        if ch != canary[i]:
            return False
        i += 1
    return True


def canary_hold_length(text: str, canary: str) -> int:
    """Characters at the end of `text` to hold back because they could begin the canary.

    Covers the canary written plainly, with JSON escapes, or a mix, and an escape cut off at
    the end. At most six characters per canary character are examined.
    """
    end = len(text)
    for start in range(max(0, end - 6 * len(canary)), end):
        if text[start] in (canary[0], "\\") and _could_start(text, start, canary):
            return end - start
    return 0
