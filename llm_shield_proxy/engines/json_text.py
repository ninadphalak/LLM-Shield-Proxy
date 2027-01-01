"""Stand-ins in a text that is JSON: {"customer_id": 5550132} must stay JSON, and keep its escapes."""

from __future__ import annotations

import bisect
import copy
import json
import re
import unicodedata
from typing import Callable, Dict, Iterator, List, Optional, Tuple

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
# The start of a JSON object or array inside a text: '{"', '[{'.
_JSON_INSIDE = re.compile(r'[{\[]\s*["{\[]')
# A run of backslashes and the \uXXXX or "/" it writes, if any. Each level of JSON inside JSON escapes the
# backslashes again, so "\\u00fc" is a character too. The run is read whole, which keeps the scan linear.
_ANY_ESCAPE = re.compile(
    r"\\++(?:u([dD][89abAB][0-9A-Fa-f]{2})\\++u([dD][c-fC-F][0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|(/)|)"
)


def is_json(text: str) -> bool:
    """Whether `text` is a JSON object or array. A lone JSON string does not count: "C:\\temp\\nancy"
    in quotes is also how plain text writes a path."""
    if _JSON_START.match(text) is None:
        return False
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


def run_in_json(delimiters: str) -> "re.Pattern[str]":
    """A run without `delimiters` (as a character class writes them) in JSON text, as group 1. It also
    ends before an escape: "\\n" is a line break. "\\/" and a character written as \\uXXXX are part of it."""
    inside = rf"((?:[^{delimiters}\\]|\\(?:/|u(?!00[01]|002[02])[0-9A-Fa-f]{{4}}))+)"
    return re.compile(inside + r"|\\(?:u[0-9A-Fa-f]{4}|.)")


def runs_in_json(text: str, runs: "re.Pattern[str]") -> Optional[Iterator[Tuple[int, int]]]:
    """Start and end of the `runs` (run_in_json) of `text`, or None when it is no JSON object or array."""
    if "\\" not in text or not is_json(text):
        return None
    return (run.span(1) for run in runs.finditer(text) if run[1])


def before_an_escaped_quote(text: str, start: int, end: int) -> int:
    """`end` of the run that starts at `start`, or the backslash before it when that escapes a quote."""
    escaping = end - start - len(text[start:end].rstrip("\\"))
    return end - 1 if escaping % 2 and text[end : end + 1] == '"' else end


def written_in_json(text: str, values: List[str]) -> List[str]:
    """Those of `values`, taken from `text` as it is written, that hold a JSON escape: `text` is a
    JSON object or array, and the value reads as (part of) a JSON string. In a text that only holds
    JSON (lines of it, a part of it, JSON after a sentence) those with a character written as \\uXXXX."""
    values = [value for value in values if "\\" in value]
    if values and not is_json(text):
        inside = _JSON_INSIDE.search(text) is not None
        values = [value for value in values if inside and any(map(_spelled, _ANY_ESCAPE.finditer(value)))]
    return [value for value in values if is_json(f'["{value}"]')]


def only_spells_characters(value: str) -> bool:
    """Whether every escape in `value` is a printable character written as \\uXXXX. No file but JSON and
    source code reads those, so elsewhere the value is written with the characters."""
    return all(map(_spelled, _ANY_ESCAPE.finditer(value)))


def _spelled(escape: "re.Match[str]") -> str:
    """The character that `escape`, a match of _ANY_ESCAPE, writes as \\uXXXX, when it is one that can be
    in a value: printable, a space of any width, or a sign without width (U+200B). Else ""."""
    if escape[1]:
        character = chr(0x10000 + ((int(escape[1], 16) - 0xD800) << 10) + int(escape[2], 16) - 0xDC00)
    elif escape[3]:
        character = chr(int(escape[3], 16))
    else:
        return ""
    return character if character.isprintable() or unicodedata.category(character) in ("Zs", "Cf") else ""


def spelled_for(value: str, inside: bool) -> str:
    """`value`, whose escapes only spell characters, as a JSON string has it, or with `inside` JSON text in
    such a string: there with as many backslashes as it was sent with, and two at least."""
    levels = max(len(escape[0]) - len(escape[0].lstrip("\\")) for escape in _ANY_ESCAPE.finditer(value))
    return re.sub(r"\\+", lambda _: "\\" * (max(2, levels) if inside else 1), value)


class DecodedCopy:
    """A text with the characters read that it writes as escapes, and where each stands in it."""

    __slots__ = ("text", "_written", "_places", "_starts")

    def __init__(self, text: str, written: str, places: List[Tuple[int, int, int, int]]) -> None:
        self.text = text
        self._written = written
        self._places = places  # of each escape: start and end in `text`, start and end as written
        self._starts = [place[0] for place in places]

    def _as_written(self, position: int) -> Tuple[int, int]:
        """Start and end, in the text as written, of the character at `position`: a whole escape."""
        index = bisect.bisect_right(self._starts, position) - 1
        if index < 0:
            return position, position + 1
        _start, end, first, last = self._places[index]
        return (first, last) if position < end else (last + position - end, last + position - end + 1)

    def spans(self, found: List[Span]) -> List[Span]:
        """`found`, spans of `text`, as spans of the text as written."""
        places = [(self._as_written(start)[0], self._as_written(end - 1)[1], kind) for start, end, kind, _ in found]
        return [(start, end, kind, self._written[start:end]) for start, end, kind in places]


def decoded_copy(written: str, normalized: Callable[[str], str]) -> Optional[DecodedCopy]:
    """`written`, a JSON text or any other, with each \\uXXXX of _spelled as its character, `normalized` as
    the detectors read it, and in a JSON object or array each \\/ as "/". None when it holds none."""
    slashes = "\\/" in written and is_json(written)
    if not slashes and "\\u" not in written:
        return None
    read: Dict[str, str] = {}
    pieces: List[str] = []
    places: List[Tuple[int, int, int, int]] = []
    cursor = size = 0
    for escape in _ANY_ESCAPE.finditer(written):
        character = "/" if slashes and escape[4] else _spelled(escape)
        if not character:
            continue
        if character not in read:
            read[character] = normalized(character)
        start, end = escape.span()
        size += start - cursor
        pieces += (written[cursor:start], read[character])
        places.append((size, size + len(read[character]), start, end))
        size, cursor = places[-1][1], end
    return DecodedCopy("".join(pieces) + written[cursor:], written, places) if places else None


def joined(text: str, spans: List[Span], decoded: List[Span]) -> List[Span]:
    """The spans of `text` as written and those of its decoded copy, in order, none over another. Two that
    overlap become one over both, so that no part of a value is left out; its type is that of the
    longer one, and on a tie that of the span found in the text as written."""
    merged: List[Tuple[int, int, str, int]] = []
    for start, end, kind, _value in sorted([*spans, *decoded], key=lambda span: span[0]):
        size = end - start
        if merged and start < merged[-1][1]:
            first, last, other, longest = merged[-1]
            merged[-1] = (first, max(last, end), kind if size > longest else other, max(size, longest))
        else:
            merged.append((start, end, kind, size))
    return [(start, end, kind, text[start:end]) for start, end, kind, _size in merged]


class JsonPlace:
    """Where in JSON text a reader stands, read piece by piece: whether a value that goes there is
    inside a quotation of its own, as in the text of a JSON file that a tool call writes:
    {"content": "{\\"password\\": \\"<here>\\"}"}."""

    __slots__ = ("_quoted", "_run", "_end", "_file_text", "_json_quote")

    def __init__(self) -> None:
        self._quoted: Optional[bool] = False  # None: not known until the next string starts or ends
        self._run = 0  # the backslashes at the end of what was read
        self._end = ""
        self._file_text = False  # in a string under one of FILE_TEXT_KEYS
        self._json_quote = True  # the quotation opened where JSON puts a string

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
                before = self._before(text, at).rstrip()
                self._file_text = before.endswith(":") and before[:-1].rstrip().endswith(FILE_TEXT_KEYS)
            elif self._run % 4 == 1 and self._quoted is not None:
                self._quoted = not self._quoted
                before = self._before(text, found.start()).rstrip("\\").rstrip()
                while before.endswith(("\\n", "\\r", "\\t")):  # JSON written over several lines
                    before = before[:-1].rstrip("\\").rstrip()
                self._json_quote = before.endswith((":", ",", "[", "{", '"'))
            self._run = 0
        if end < len(text):
            self._run = 0
        self._end = (self._end + text[-_PLACE_END:])[-_PLACE_END:]

    def _before(self, text: str, at: int) -> str:
        """The characters before `at` in the piece `text`, and those before the piece where it is short."""
        return (self._end if at < _PLACE_END else "") + text[max(0, at - _PLACE_END) : at]

    @property
    def is_quoted(self) -> bool:
        """Also after a sign that files of other kinds put before a value: KEY='<here>', KEY=<here>.
        And in a string that is the text of a file (FILE_TEXT_KEYS)."""
        return self._quoted is not False or self._file_text or self._end.endswith(("'", "`", "="))

    @property
    def is_in_a_quotation(self) -> bool:
        """Whether that quotation is JSON inside the string, or not known: KEY="<here>" is not."""
        return self._quoted is None or (self._quoted and self._json_quote) or self._file_text

    @property
    def is_file_text(self) -> bool:
        return self._file_text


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


# The last word before a line break written as an escape. It is short: the scan stays linear.
_WORD_BEFORE = re.compile(r"[^\s\"'`,;(<=]{0,200}\Z")
_LINE_BREAKS = re.compile(r"\\+[nrt](?:\\+[nrt])*(?=[^\s@])")
_A_DOMAIN = re.compile(r"[A-Z][A-Z0-9-]{1,14}")


def _in_a_path(text: str, slash: int, count: int) -> bool:
    """Whether the `count` backslashes at `slash` go on a path or a login: "C:\\temp", "\\\\server\\share", "CORP"."""
    found = _WORD_BEFORE.search(text, max(0, slash - 200), slash)
    word = found[0] if found is not None else ""
    if word[1:2] == ":" and word[0].isalpha() and word[0].isascii():
        return True
    slashes = len(word) - len(word.lstrip("\\"))
    return slashes == 2 * count or _A_DOMAIN.fullmatch(word) is not None


def _past_line_breaks(text: str, start: int, end: int, entity_type: str) -> int:
    """Where the value of the span `start` to `end` starts in text that is not JSON as a whole, or after an
    escaped backslash in any text: "\\nana@example.com" is a line break in source code, a log or a part of a
    JSON file, unless a path stands before it."""
    slash = start
    while slash and text[slash - 1] == "\\":
        slash -= 1
    if slash < start and entity_type != "EMAIL":
        return start  # "\\\\n" before a key that starts with "n", such as npm_
    breaks = _LINE_BREAKS.match(text, slash, end)
    if breaks is None or breaks.end() <= start:
        return start
    count = len(breaks[0]) - len(breaks[0].lstrip("\\"))
    return start if _in_a_path(text, slash, count) else breaks.end()


def keep_escapes(text: str, spans: List[Span]) -> List[Span]:
    """`spans` of `text`, where a span that takes in the line break or tab before its value starts after it.

    "\\nancy@example.com" can be the end of a path, so the detector takes the backslash and the "n" too.
    In a JSON object or array they are a line break, and elsewhere unless they stand in a path. A line
    break is no part of the value: taken for one, it is missing in what the model reads."""
    if "\\" not in text:
        return spans
    starts = [_past_escapes(text, start, end) for start, end, _entity_type, _value in spans]
    if any(start != span[0] for start, span in zip(starts, spans)) and not is_json(text):
        starts = [span[0] for span in spans]
    starts = [
        start if start != span[0] else _past_line_breaks(text, start, span[1], span[2]) for start, span in zip(starts, spans)
    ]
    if all(start == span[0] for start, span in zip(starts, spans)):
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
    if not numbers or not is_json(text):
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
