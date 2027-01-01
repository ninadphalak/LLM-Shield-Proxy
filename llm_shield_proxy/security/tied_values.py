"""The value of a secret in a settings file where neither "=" nor ":" stands between its name and it.

Every format writes the same three things: the name of a secret ("DB_PASSWORD"), a sign that ties a
value to it, and the value. The rule for labels (pii_engine) reads the name, and "=" and ":". This one
reads the other signs, whatever file they are in:

- a second field that is called the value: `name: DB_PASSWORD` and `value: "..."`, in YAML, JSON,
  Terraform and the attributes of XML;
- the end of an XML tag: `<password>...</password>`, `<string name="db_password">...</string>`;
- the next argument of a call: `define('DB_PASSWORD', '...')`, `getenv("DB_PASSWORD", "...")`;
- a fallback: `process.env.DB_PASSWORD || '...'`, `ENV.fetch('DB_PASSWORD') { '...' }`;
- the bracket of a setter: `setPassword("...")`;
- a space, in a line of its own: `ENV DB_PASSWORD ...`;
- the same column of a table with a heading: CSV, tabs, Markdown.

Code names passwords all the time, and a form or a page has a label for them. So where the sign alone
does not say that a literal follows, the value must look like a password (written_passwords).

Each pattern is matched at one place and reads a bounded number of characters.
"""

from __future__ import annotations

import re
from typing import Callable, List, NamedTuple, Optional, Tuple

from llm_shield_proxy.security.written_passwords import looks_like_a_password

Span = Tuple[int, int]
# Says whether a value is a literal: no variable, template, placeholder, mask or stand-in.
Literal = Callable[[str], bool]

# A quote, also one that JSON or a string of code writes with backslashes.
_Q = r"\\{0,3}[\"']"
_S = r"[ \t\r\n]{0,200}"
_QUOTED = r"(?P<quote>\\{0,3}[\"'`])(?P<value>(?:(?!(?P=quote))[^\s\x00-\x1f]){1,256})(?P=quote)"
_BARE = r"(?P<bare>[^\s\"'`,;<>(){}\[\]\\]{1,256})(?=\s|,|\\|\}|$)"

# name: X, value: Y. Up to two other short fields may stand between them.
_FIELD_BETWEEN = rf"(?:(?:{_Q})?\w{{1,24}}(?:{_Q})?[ \t]{{0,8}}[:=][ \t]{{0,8}}(?:{_Q}[^\"'\\\r\n]{{0,60}}{_Q}|\w{{1,24}}){_S}(?:,{_S})?)"
_VALUE_FIELD = re.compile(
    rf"(?i)(?:{_Q})?{_S}(?:,{_S})?{_FIELD_BETWEEN}{{0,2}}?(?:{_Q})?(?:(?:default|string|plain|secret)?[-_]?value|default|val)(?:{_Q})?[ \t]{{0,8}}[:=][ \t]{{0,8}}(?:{_QUOTED}|{_BARE})"
)
_NAME_FIELD = re.compile(rf"(?i)(?:^|[^\w])(?:name|key|id|variable|var|env|parameter\w{{0,8}}|property|field|type)(?:{_Q})?[ \t]{{0,8}}[:=][ \t]{{0,8}}(?:{_Q})?[\w.:/-]{{0,64}}$")

_TAG_END = re.compile(rf"(?:{_Q}(?:[ \t][^<>\r\n]{{0,120}})?|[ \t][^<>\r\n]{{1,120}}|)>[ \t]{{0,8}}(?P<value>[^<>\s]{{1,256}})[ \t]{{0,8}}</")
_ELEMENT = re.compile(r"<(?:[\w-]{1,32}:)?[\w.-]{0,64}$")

_NEXT_ARGUMENT = re.compile(rf"{_Q}[ \t]{{0,8}},{_S}(?:[a-z_]{{1,16}}[ \t]?[:=][ \t]?)?{_QUOTED}[ \t]{{0,8}}[,)]")
_CALL = re.compile(rf"(?P<function>\w{{1,64}})[!?]?[ \t]{{0,2}}\({_S}{_Q}[\w./-]{{0,64}}$")
# Functions whose next argument is the value of the setting or what it is without one.
_READS_OR_SETS = re.compile(r"(?i)(?:get|set|put|read|fetch|load|define|env|config|lookup)")

_FALLBACK = re.compile(
    rf"(?:{_Q})?[\])}}]{{0,3}}{_S}(?:\|\||\?\?|\?:|//|or\b|\{{|do\b|\.(?:unwrap_or|unwrap_or_else|get_or_insert|getOrElse|orElse|or|default|withDefault)\((?:\|\w?\|)?){_S}{_QUOTED}"
)

_ARGUMENT = re.compile(rf"\([ \t]{{0,4}}{_QUOTED}[ \t]{{0,4}}(?:\)|\.)")
_SETTER = re.compile(r"(?:set|with|put|add|using)", re.IGNORECASE)
_NO_SETTER = re.compile(
    r"(?i:get|fetch|read|load|find|is|has|use|check|validate|verify|compare|hash|encrypt|decrypt|generate|create|make|reset|change|forgot|forget|show|test|parse|to|from|by|on|delete|remove|revoke|list|require|need|assert|expect|resolve|lookup|new)(?![a-z])"
)

_IN_A_LINE = re.compile(r"[ \t]{1,16}(?:\"(?P<value>[^\"\s\\]{1,256})\"|(?P<bare>[^\s\"'`\\]{1,256}))[ \t]{0,8}(?=\r?\n|\"|$)")
_DIRECTIVE = re.compile(r"(?i)(?:^|[\r\n\"])[ \t]{0,200}(?:env|arg|setenv|passenv|env_var|set)[ \t]{1,8}$")
_CAPITALS = re.compile(r"[A-Z][A-Z0-9]{0,40}(?:_[A-Z0-9]{1,40}){1,8}")


_ESCAPED_BLANK = re.compile(r"(\\{1,7})([nrt])")
# What a listing writes before a line: the name of a file, then the number of the line.
_FILE = re.compile(r"(?P<file>[\w.@+/-]{0,160}?\.\w{1,10}|[\w.@+/-]{1,160}?(?=[:-]\d{1,6}[:-]))[:-]")
_NUMBER = re.compile(r"[ ]{0,8}(?P<number>\d{1,6})(?P<sign>[ ]{0,7}\t|\u2192|[ ]{0,3}[|\u2502]|[:-]|[ ]{2})")
_A_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*(?P<end>"|\\?\Z)', re.DOTALL)
_A_PATCH = re.compile(r"(?m)^(?:@@ |\+\+\+ |diff --git |\*\*\* (?:Begin|Update|Add) )")
_QUOTED_LINE = re.compile(r"(?:>[ ]?){1,4}")


class Listing:
    """A text without what cat -n, grep, a patch, a reply by mail or JSON writes between its lines. Each sign of that
    is a blank, so a place is the same place in both."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._plain: Optional[str] = None

    @property
    def plain(self) -> str:
        if self._plain is None:
            self._plain = _without_signs_of_a_listing(self._text)
        return self._plain


class _Signs(NamedTuple):
    """Of one line: the name of a file, where it ends, the number of the line, whether its sign is one of a listing
    only, and where that ends."""

    file: str
    file_end: int
    number: int
    sure: bool
    end: int


def _signs_of(line: str) -> _Signs:
    file = _FILE.match(line)
    at = file.end() if file else 0
    number = _NUMBER.match(line, at)
    if number is None:
        return _Signs(file["file"] if file else "", at, -1, False, at)
    sure = number["sign"].strip(" ") in ("\t", "\u2192") or (file is not None and number["sign"] in ":-")
    return _Signs(file["file"] if file else "", at, int(number["number"]), sure, number.end())


def _width(signs: List[_Signs], at: int) -> int:
    """How many characters of line `at` a listing wrote before it. A name or a number alone can be the line's own, so
    the line before or after has to have one too."""
    here = signs[at]
    near = [signs[other] for other in (at - 1, at + 1) if 0 <= other < len(signs)]
    if here.number >= 0 and (here.sure or not near or any(0 <= other.number != here.number for other in near)):
        return here.end
    return here.file_end if "/" in here.file or any(other.file == here.file for other in near) else 0


def _lines_of_a_json_string(string: "re.Match[str]") -> str:
    """The string with a line end for each of its quotes, when it holds lines or columns."""
    written = string[0]
    if string["end"] != '"' or ("\\n" not in written and "\\t" not in written):
        return written
    return f"\n{written[1:-1]}\n"


def _without_signs_of_a_listing(text: str) -> str:
    if "\\" in text:
        if text[:1] in ("{", "["):  # a string of JSON that holds lines
            text = _A_JSON_STRING.sub(_lines_of_a_json_string, text)
        text = _ESCAPED_BLANK.sub(lambda sign: " " * len(sign[1]) + {"n": "\n", "r": " ", "t": "\t"}[sign[2]], text)
    lines = text.split("\n")
    patch = _A_PATCH.search(text) is not None
    signs = [_signs_of(line) for line in lines]
    for at, line in enumerate(lines):
        width = _width(signs, at)
        if patch and line.startswith("@@ "):
            width = len(line)
        elif patch and line[width : width + 1] in ("+", "-"):
            width += 1
        elif quoted := _QUOTED_LINE.match(line, width):
            width = quoted.end()
        if width:
            lines[at] = " " * width + line[width:]
    return "\n".join(lines)


def value_after(text: str, start: int, end: int, literal: Literal) -> Optional[Span]:
    """The value that a sign other than "=" and ":" ties to the name text[start:end]."""
    for reader in _READERS.get(text[end : end + 1], ()):
        found = reader(text, start, end)
        if found is None:
            continue
        match, certain = found
        group = "value" if match["value"] is not None else "bare"
        value = match[group]
        span = match.span(group)
        if _A_PATTERN.match(value):
            return None
        if literal(value) and (looks_like_a_password(value, sure=True) or (certain and not _reads_as_text(value))):
            return span
        return None
    return None


# A regular expression or the start of a tuple: "^[a-z0-9]{16,32}$", "(unclosed".
_A_PATTERN = re.compile(r"\^|\(|[^\[]{0,40}\[[^\]]{1,40}\][+*{]")
_Found = Optional[Tuple["re.Match[str]", bool]]
_WORDS = re.compile(r"(?i)(?:[a-z]{1,40}[._-]?){1,8}[.:!?*\u2026]*")
# What stands in the place of a password in code, a form or a page, besides the words the rule for labels knows.
_TEXT = re.compile(
    r"(?i)(?:text|type|field|label|input|value|name|user\w{0,30}|hash(?:ed)?|plain\w{0,30}|encrypted|invalid|incorrect|missing|description"
    r"|varchar|char|longtext|\w{1,40}_id|hidden|show|submit|reset|login|email|test|disabled|enabled|basic|bearer|oauth2?|none|n\.?a\.?|root|admin|guest|postgres|[A-Z]{1,40}(?:\|[A-Z]{1,40}){1,20}|\W+)"
)


_A_WORD_FOR_IT = re.compile(r"(?i)pass|pwd|secret|token|credential|key")


def _reads_as_text(value: str) -> bool:
    if _A_WORD_FOR_IT.search(value) or _TEXT.fullmatch(value):
        return True
    return value[-1:] in ".:!?" and _WORDS.fullmatch(value) is not None


def _last_part(text: str, start: int, end: int) -> int:
    """Where "DB_PASSWORD" starts in "process.env.DB_PASSWORD"."""
    return text.rfind(".", start, end) + 1 or start


# {key: "password", value: function: where the name has quotes and a comma after it, a value without quotes is code.
_IN_CODE = re.compile(rf"{_Q}[ \t]{{0,8}},")
_A_NAME_IN_CODE = re.compile(r"[A-Za-z_$]{1,256}(?:\??\.[\w$]{1,256}){0,16}")


def _named_value(text: str, start: int, end: int) -> _Found:
    match = _VALUE_FIELD.match(text, end)
    if match is None or _NAME_FIELD.search(text, max(0, start - 100), start) is None:
        return None
    if match["value"] is None and _IN_CODE.match(text, end):
        return None if _A_NAME_IN_CODE.fullmatch(match["bare"]) else (match, False)
    if match["value"] is None and text[match.end() : match.end() + 1] == "}":
        return match, False  # {name: DB_PASSWORD, value: hunter2X9}, but not {name: password, value: field}
    return match, True


def _in_a_tag(text: str, start: int, end: int) -> _Found:
    match = _TAG_END.match(text, end)
    if match is None:
        return None
    if _ELEMENT.search(text, max(0, start - 100), start) is not None:
        return match, True
    return None if _NAME_FIELD.search(text, max(0, start - 100), start) is None else (match, False)


def _next_argument(text: str, start: int, end: int) -> _Found:
    match = _NEXT_ARGUMENT.match(text, end)
    call = None if match is None else _CALL.search(text, max(0, start - 140), start)
    return None if match is None or call is None else (match, _READS_OR_SETS.match(call["function"]) is not None)


def _fallback(text: str, start: int, end: int) -> _Found:
    match = _FALLBACK.match(text, end)
    return None if match is None else (match, _CAPITALS.fullmatch(text, _last_part(text, start, end), end) is not None)


def _setter(text: str, start: int, end: int) -> _Found:
    match = _ARGUMENT.match(text, end)
    name = _last_part(text, start, end)
    if match is None or _NO_SETTER.match(text, name):
        return None
    return match, _SETTER.match(text, name) is not None


def _in_a_line(text: str, start: int, end: int) -> _Found:
    match = _IN_A_LINE.match(text, end)
    if match is None:
        return None
    if _DIRECTIVE.search(text, max(0, start - 260), start) is None:
        return None
    return match, True


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


class _Table(NamedTuple):
    delimiter: str
    column: int
    columns: int
    logins: bool  # comma-separated or with tabs, and with a column of user names


KEY_IN_A_HEADING = re.compile(r"(?i)(?:^|[|,;\t\"\n])[ ]{0,3}(?P<words>(?:api|secret|access|private)[ ])$")
_A_LOGIN = re.compile(r"(?i)(?:user|login|e-?mail|account|benutzer|utilisateur|usuario)[\w -]{0,16}")
_A_SECRET = re.compile(r"(?i)pass|pw|secret|token|key")
# The columns of one table that are read, so that the work does not grow with rows times columns.
_MAX_COLUMNS = 4
_MAX_ROWS = 20_000
_MAX_LINE = 4_000


def _cells(line: str, delimiter: str) -> List[Span]:
    """Where the cells of a line stand, without spaces and quotes. A quoted cell can hold the delimiter."""
    spans: List[Span] = []
    at = 0
    while True:
        begin = at
        while begin < len(line) and line[begin] == " ":
            begin += 1
        if line.startswith('\\"', begin):
            close = line.find('\\"', begin + 2)
            stop = line.find(delimiter, close) if close >= 0 else -1
            if close >= 0:
                spans.append((begin + 2, close))
                if stop < 0:
                    return spans
                at = stop + 1
                continue
        if line.startswith('"', begin):
            close = line.find('"', begin + 1)
            while close >= 0 and line.startswith('"', close + 1):
                close = line.find('"', close + 2)
            if close >= 0:
                stop = line.find(delimiter, close)
                stop = len(line) if stop < 0 else stop
                spans.append((begin + 1, close))
                if stop == len(line):
                    return spans
                at = stop + 1
                continue
        stop = line.find(delimiter, begin)
        stop = len(line) if stop < 0 else stop
        end = stop
        while end > begin and line[end - 1] in " \t\r":
            end -= 1
        spans.append((begin, end))
        if stop == len(line):
            return spans
        at = stop + 1


def _heading(line: str, start: int, end: int) -> Optional[_Table]:
    """The table whose heading `line` is, when line[start:end] is a whole cell of it."""
    for delimiter in "|\t,;":
        if delimiter not in line:
            continue
        cells = _cells(line, delimiter)
        if (start, end) in cells and len(cells) > 1:
            words = [line[a:b] for a, b in cells if b > a]
            secrets = sum(_A_SECRET.search(line, a, b) is not None for a, b in cells[: cells.index((start, end))])
            if secrets < _MAX_COLUMNS and len(words) > 1 and all(len(word) < 64 and not word[:1].isdigit() for word in words):
                logins = delimiter != "|" and any(map(_A_LOGIN.fullmatch, words))
                return _Table(delimiter, cells.index((start, end)), len(cells), logins)
        return None
    return None


def _is_a_word(cell: str) -> bool:
    return len(cell) >= 6 and cell.isalnum() and not _reads_as_text(cell)


_RULE = re.compile(r"[\s|:+=-]+")


def in_a_column(text: str, start: int, end: int, literal: Literal) -> Tuple[List[Span], int]:
    """The values under the heading text[start:end] of a table, and where the table ends. No spans and
    `end` when the name is no heading."""
    line_start = text.rfind("\n", max(0, start - _MAX_LINE), start) + 1
    line_end = text.find("\n", end, end + _MAX_LINE)
    if line_end < 0 or (line_start == 0 and start > _MAX_LINE):
        return [], end
    table = _heading(text[line_start:line_end], start - line_start, end - line_start)
    if table is None:
        return [], end
    above = text[max(0, text.rfind("\n", max(0, line_start - 1 - _MAX_LINE), max(0, line_start - 1)) + 1) : max(0, line_start - 1)]
    if above and not above.rstrip().endswith(":") and len(_cells(above, table.delimiter)) == table.columns:
        return [], end  # a row of a table, not its heading
    spans: List[Span] = []
    at = line_end + 1
    for _ in range(_MAX_ROWS):
        stop = text.find("\n", at, at + _MAX_LINE)
        if stop < 0:
            if len(text) - at > _MAX_LINE:
                break
            stop = len(text)
        line = text[at:stop]
        if _RULE.fullmatch(line) is None:
            cells = _cells(line, table.delimiter)
            if len(cells) != table.columns:
                break
            a, b = cells[table.column]
            cell = line[a:b]
            if literal(cell) and (looks_like_a_password(cell, sure=True) or (table.logins and _is_a_word(cell))):
                spans.append((at + a, at + b))
        elif not line.strip() and table.delimiter != "|":
            break
        if stop == len(text):
            break
        at = stop + 1
    return spans, end


# By the sign right after the name: what can tie a value to it.
_READERS = {
    "(": (_setter,),
    ">": (_in_a_tag,),
    " ": (_named_value, _in_a_tag, _fallback, _in_a_line),
    "\t": (_named_value, _in_a_tag, _fallback, _in_a_line),
    **dict.fromkeys("\"'\\", (_named_value, _in_a_tag, _next_argument, _fallback)),
    **dict.fromkeys("])}", (_fallback,)),
    **dict.fromkeys(",\r\n", (_named_value, _fallback)),
    **dict.fromkeys("|?/", (_fallback,)),
}


# An ini file: "password = Summer2024x" alone in its line. In code the same line can name a variable.
_BEFORE_A_NAME = re.compile(r"(?:^|[\r\n\"])[+-]?[ \t]{0,200}$")
_AFTER_A_VALUE = re.compile(r"[ \t]{0,64}(?:[\r\n\"]|$|[#;])")
_SECTION = re.compile(r"(?:^|[\r\n\"])[ \t]{0,200}\[[\w .:@/-]{1,64}\][ \t]{0,8}(?=[\r\n])")


def is_a_spaced_setting(text: str, start: int, value_start: int, value_end: int) -> bool:
    """Whether the name at `start` and the value are a line of an ini file and no assignment of code."""
    if _BEFORE_A_NAME.search(text, max(0, start - 260), start) is None or _AFTER_A_VALUE.match(text, value_end) is None:
        return False
    value = text[value_start:value_end]
    if looks_like_a_password(value, sure=False):
        return True
    return _SECTION.search(text, max(0, start - 2_000), start) is not None and not _reads_as_text(value)
