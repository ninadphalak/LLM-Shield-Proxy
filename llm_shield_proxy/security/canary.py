"""The canary tripwire's one rule: look for the canary in the text the client will read.

A reply carries text in JSON. JSON may write any character as a backslash-u escape, and a
field can hold JSON text of its own (tool-call arguments, Anthropic `input_json_delta`), which
the client parses once more. A canary written that way is not in the raw bytes, but it is in
what the client reads. So every check here looks at a string as it is and with its JSON string
escapes decoded once. All work is linear in the text it is given.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional

from llm_shield_proxy.core import jsonio

# One JSON string escape: \uXXXX or one of the short forms. Matched left to right, so an
# escaped backslash followed by "u0041" stays a backslash and the letters, as JSON reads it.
_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))')
_SURROGATE = re.compile(r"\\u[dD][89abAB]")
_SHORT = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def decode_json_escapes(text: str) -> str:
    """`text` with its JSON string escapes decoded once; anything else is left as it is."""
    out = _ESCAPE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else _SHORT[m.group(2)], text)
    if not _SURROGATE.search(text):
        return out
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


# A reply body is read line by line as JSON (for JSON text inside JSON, such as tool-call
# arguments in a JSON-lines reply) for at most this many candidate lines and this many
# characters of them. A model's JSON-lines reply is a few hundred lines; past either bound
# only the whole-text check applies, so the work a large download can cause stays bounded.
MAX_LINES_PARSED = 4096
MAX_LINE_CHARS_PARSED = 16 * 1024 * 1024

# Content types whose body can be text a model wrote. Any other type (a file download: octet
# streams, audio, images, PDF, archives) is not read, as before.
_TEXT_TYPES = ("application/json", "application/x-ndjson", "application/jsonl", "application/x-jsonlines",
               "application/json-seq", "text/")

# A line worth parsing as JSON: it opens a JSON value after leading spaces.
_JSON_LINE_START = re.compile(r'[ \t]*[\[{"]')


def reply_may_be_text(content_type: Optional[str]) -> bool:
    """True when a reply with this content type (or none) can carry text a model wrote."""
    if not content_type:
        return True
    kind = content_type.split(";", 1)[0].strip().lower()
    return kind.startswith(_TEXT_TYPES) or kind.endswith("+json")


def _line_json(text: str, start: int, end: int) -> Any:
    """One line of `text`, parsed as JSON. Raises ValueError when it is not JSON."""
    return jsonio.loads(text[start:end])


def body_holds_canary(text: str, canary: str) -> bool:
    """For a reply body that may be text: one JSON document, JSON lines, or plain text.

    The whole text is checked as it is and decoded once (one pass each). A body that is one
    JSON document is walked as decoded JSON. Otherwise a line is parsed as JSON only when it
    holds a backslash and opens a JSON value: a line without a backslash decodes to itself,
    which the whole-text check has already seen. At most MAX_LINES_PARSED lines and
    MAX_LINE_CHARS_PARSED characters are parsed.
    """
    if text_holds_canary(text, canary):
        return True
    if '\\' not in text:
        return False  # nothing is escaped: the text the client reads is the text checked above
    if _JSON_LINE_START.match(text):
        try:
            return json_holds_canary(jsonio.loads(text), canary)
        except ValueError:
            pass
    lines = chars = 0
    start, size = 0, len(text)
    while start < size and lines < MAX_LINES_PARSED and chars < MAX_LINE_CHARS_PARSED:
        end = text.find('\n', start)
        end = size if end == -1 else end
        if text.find('\\', start, end) != -1 and _JSON_LINE_START.match(text, start, end):
            lines += 1
            chars += end - start
            try:
                if json_holds_canary(_line_json(text, start, end), canary):
                    return True
            except ValueError:
                pass  # not a JSON line: checked as text above
        start = end + 1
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
