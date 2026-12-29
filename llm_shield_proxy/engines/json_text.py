"""Stand-ins in a text that is JSON: {"customer_id": 5550132} must stay JSON, and keep its escapes."""

from __future__ import annotations

import bisect
import copy
import json
import re
import unicodedata
from typing import List, Optional, Tuple

Span = Tuple[int, int, str, str]

_JSON_START = re.compile(r"\s*[{\[]")
_JSON_STRING = re.compile(r'(?s)"[^"\\]*(?:\\.[^"\\]*)*"')
_JSON_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_DIGITS = re.compile(r"[0-9.]+")
_IN_A_NUMBER = frozenset("0123456789+-.eE")
# One place is read on from by JsonReader: the rest of a string, a word, a number as far as it goes.
_REST_OF_STRING = re.compile(r'(?s)[^"\\]*(?:\\.[^"\\]*)*')
_WORD = re.compile(r'[^\s{}\[\],:"]*')
_NUMBER_SO_FAR = re.compile(r"-?(?:(?:0|[1-9][0-9]*)(?:\.[0-9]*)?(?:[eE][+-]?[0-9]*)?)?")
_MAX_DEPTH = 1000
# An edit tool looks for these arguments in a file, or writes them there: they are text of the file, escapes included.
FILE_TEXT_KEYS = tuple(f'"{side}{name}"' for side in ("old", "new") for name in ("_string", "_str", "_text", "Text"))
_PLACE_END = 40  # characters that JsonPlace keeps: such a key, its colon and the quote after it
# An escape that the detector can take into the start of a value (pii_engine._ESCAPE_BODY).
_ESCAPE = re.compile(r"\\(?:[bfnrt]|u([0-9A-Fa-f]{4}))")
# What comes after a number in JSON, or the end of what is known. "[4155550132](tel:" is a link.
_AFTER_NUMBER = re.compile(r"\s*(?:[,}]|\]\s*(?:[,\]}]|\Z)|\Z)")
_BACKSLASHES_OR_QUOTE = re.compile(r'\\+|"')


def _is_json(text: str) -> bool:
    """Whether `text` is a JSON object or array. A lone JSON string does not count: "C:\\temp\\nancy"
    in quotes is also how plain text writes a path."""
    if _JSON_START.match(text) is None:
        return False
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


def written_in_json(text: str, values: List[str]) -> List[str]:
    """Those of `values`, taken from `text` as it is written, that hold a JSON escape: `text` is a
    JSON object or array, and the value reads as (part of) a JSON string."""
    values = [value for value in values if "\\" in value]
    return [value for value in values if _is_json(f'["{value}"]')] if values and _is_json(text) else []


class JsonPlace:
    """Where in JSON text a reader stands, read piece by piece: whether a value that goes there is
    inside a quotation of its own, as in the text of a JSON file that a tool call writes:
    {"content": "{\\"password\\": \\"<here>\\"}"}."""

    __slots__ = ("_quoted", "_run", "_end", "_file_text")

    def __init__(self) -> None:
        self._quoted: Optional[bool] = False  # None: not known until the next string starts or ends
        self._run = 0  # the backslashes at the end of what was read
        self._end = ""
        self._file_text = False  # in a string under one of FILE_TEXT_KEYS

    def forget(self) -> None:
        """Text that was not read here came in between."""
        self._quoted, self._run, self._end = None, 0, ""

    def read(self, text: str) -> None:
        end = 0
        for found in _BACKSLASHES_OR_QUOTE.finditer(text):
            if found.start() > end:
                self._run = 0
            end = found.end()
            if found[0] != '"':
                self._run += end - found.start()
                continue
            if self._run % 2 == 0:
                self._quoted = False  # the quote of a JSON string itself
                at = found.start()
                before = ((self._end if at < _PLACE_END else "") + text[max(0, at - _PLACE_END) : at]).rstrip()
                self._file_text = before.endswith(":") and before[:-1].rstrip().endswith(FILE_TEXT_KEYS)
            elif self._run % 4 == 1 and self._quoted is not None:
                self._quoted = not self._quoted
            self._run = 0
        if end < len(text):
            self._run = 0
        self._end = (self._end + text[-_PLACE_END:])[-_PLACE_END:]

    @property
    def is_quoted(self) -> bool:
        """Also after a sign that files of other kinds put before a value: KEY='<here>', KEY=<here>.
        And in a string that is the text of a file (FILE_TEXT_KEYS)."""
        return self._quoted is not False or self._file_text or self._end.endswith(("'", "`", "="))


def _past_escapes(text: str, start: int, end: int) -> int:
    """Where the value of the span `start` to `end` starts, past the white space and control
    characters written as JSON escapes in front of it. Any other character written as an escape stays
    in the span: json.dumps writes every letter of a Cyrillic password that way."""
    run = start
    while run and text[run - 1] == "\\":
        run -= 1
    at = start - (start - run) % 2  # an odd run: the span starts on the letter of an escape
    while (escape := _ESCAPE.match(text, at, end)) is not None and escape.end() < end:
        if escape[1] and not ((character := chr(int(escape[1], 16))).isspace() or unicodedata.category(character) == "Cc"):
            break
        at = escape.end()
    return max(start, at)


def keep_escapes(text: str, spans: List[Span]) -> List[Span]:
    """`spans` of `text`, where a span that takes in the line break or tab before its value starts after it.

    In plain text "\\nancy@example.com" can be the end of a path, so the detector takes the backslash
    and the "n" too. In a JSON object or array they are a line break, which is no part of the value."""
    if "\\" not in text:
        return spans
    starts = [_past_escapes(text, start, end) for start, end, _entity_type, _value in spans]
    if all(start == span[0] for start, span in zip(starts, spans)) or not _is_json(text):
        return spans
    return [
        span if start == span[0] else (start, span[1], span[2], text[start : span[1]])
        for start, span in zip(starts, spans)
    ]


def keep_json(text: str, spans: List[Span], tokens: List[str]) -> Tuple[List[Span], List[str]]:
    """The spans and stand-ins to write, for `spans` of `text` in order. Where `text` is a JSON
    object or array and a span is in one of its numbers, the number with the stand-in in it becomes
    a JSON string ("[PHONE_1]"), unless it still is a JSON number."""
    numbers: List[Tuple[int, int]] = []
    for index, (start, _end, _entity_type, value) in enumerate(spans):
        if _DIGITS.fullmatch(value):
            while start and text[start - 1] in _IN_A_NUMBER:
                start -= 1
            alone = not index or spans[index - 1][1] <= start
            if alone and text[max(0, start - 40) : start].rstrip()[-1:] in (":", ",", "["):
                numbers.append((index, start))
    if not numbers or not _is_json(text):
        return spans, tokens
    strings = [string.span() for string in _JSON_STRING.finditer(text)]
    spans, tokens = list(spans), list(tokens)
    for index, start in numbers:
        before = bisect.bisect_left(strings, (start, 0)) - 1
        if before >= 0 and start < strings[before][1]:
            continue  # inside a string
        first, end, entity_type, _value = spans[index]
        written = text[start:first] + tokens[index]
        if _JSON_NUMBER.fullmatch(written) is None:
            spans[index], tokens[index] = (start, end, entity_type, text[start:end]), json.dumps(written)
    return spans, tokens


class JsonReader:
    """Finds the numbers of a JSON object or array that is read piece by piece, as a stream sends it.

    What comes later is not known, so a text counts as JSON as far as it has been read. Text that
    is no JSON object or array, and what follows one, has no numbers."""

    __slots__ = ("_open", "_next", "_part")

    def __init__(self) -> None:
        self._open = ""  # the brackets that are not closed
        self._next = "start"  # what may come next; "" when the text is no JSON, or has ended
        self._part = ""  # a string or a word that is not finished: '"', '"\\' or the word

    def goes_on_as_json(self, text: str) -> bool:
        """Whether what was read, with `text` after it, starts like a JSON object or array."""
        return bool(self._next) and (self._next != "start" or _JSON_START.match(text) is not None)

    def read(self, text: str) -> List[Tuple[int, int]]:
        """Reads the next piece. Returns where its numbers are; one that began in an earlier piece
        starts before 0."""
        numbers: List[Tuple[int, int]] = []
        at, size = 0, len(text)
        while at < size and self._next:
            character = text[at]
            if self._part[:1] == '"':
                rest = _REST_OF_STRING.match(text, at + (self._part == '"\\'))
                at = rest.end() if rest is not None else size
                self._part = '"' if at >= size else '"\\' if text[at] == "\\" else ""
                at += 1
            elif self._part or character not in ' \t\r\n{}[],:"':
                word = _WORD.match(text, at)
                end = word.end() if word is not None else size
                start, whole = at - len(self._part), self._part + text[at:end]
                number = _NUMBER_SO_FAR.fullmatch(whole) is not None
                if not (self._part or self._next in ("value", "value]")) or len(whole) > 400:
                    self._next = ""
                elif number and (end == size or _JSON_NUMBER.fullmatch(whole)):
                    if _AFTER_NUMBER.match(text, end) is not None:
                        numbers.append((start, end))
                elif not any(name.startswith(whole) if end == size else name == whole for name in ("true", "false", "null")):
                    self._next = ""
                if self._next:
                    self._next = ",]}"
                self._part, at = whole if end == size else "", end
            else:
                self._step(character)
                at += 1
        return numbers

    def _step(self, character: str) -> None:
        """One bracket, comma, colon, space or opening quote."""
        wanted = self._next
        if character in " \t\r\n":
            return
        self._next = ""
        if character == '"':
            if wanted in ("key", "key}"):
                self._next, self._part = ":", '"'
            elif wanted in ("value", "value]"):
                self._next, self._part = ",]}", '"'
        elif character in "{[":
            if wanted in ("start", "value", "value]") and len(self._open) < _MAX_DEPTH:
                self._open += character
                self._next = "key}" if character == "{" else "value]"
        elif character in "}]":
            if wanted in (",]}", "key}" if character == "}" else "value]") and self._open[-1:] == ("{" if character == "}" else "["):
                self._open = self._open[:-1]
                self._next = ",]}" if self._open else ""
        elif character == wanted:  # the colon after a key
            self._next = "value"
        elif character == "," and wanted == ",]}":
            self._next = "key" if self._open[-1] == "{" else "value"


def number_start(text: str, cut: int, floor: int) -> int:
    """`cut`, or the start of the number of `text` that it would cut in two, not before `floor`."""
    if cut < len(text) and text[cut] in _IN_A_NUMBER:
        while cut > floor and text[cut - 1] in _IN_A_NUMBER:
            cut -= 1
    return cut


def keep_reply_json(
    text: str, found: List[Tuple[int, int, str]], before: JsonReader, after: str
) -> List[Tuple[int, int, str]]:
    """`found`, the places of `text` to write a marker at, in order. A JSON number that holds one
    becomes a JSON string with the marker in it, as `keep_json` does for a request. `before` has
    read what came before `text`, and is not changed. `after` is what is known to follow."""
    numbers = copy.copy(before).read(text + after)
    written: List[Tuple[int, int, str]] = []
    at = 0
    for start, end in numbers:
        inside: List[Tuple[int, int, str]] = []
        while at < len(found) and found[at][0] < end:
            (inside if found[at][1] > start else written).append(found[at])
            at += 1
        if not inside:
            continue
        pieces, cursor = [], max(start, 0)
        for first, last, marker in inside:
            pieces += [text[cursor:first], marker]
            cursor = last
        pieces.append(text[cursor:end])
        # A number whose first digits were sent already can only go on as a number.
        value = json.dumps("".join(pieces)) if start >= 0 else "0"
        written.append((min(max(start, 0), inside[0][0]), max(end, inside[-1][1]), value))
    return written + found[at:]
