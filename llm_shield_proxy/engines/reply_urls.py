"""Where a reply's text is a URL, and which URLs the caller sent.

A value restored inside a URL reaches the server of that URL when a client loads or opens it,
and the provider chose the server. So a stand-in inside a URL is kept, unless the caller sent
that same URL. `Vault.restore_prefix` asks here, for whole replies and for streams.

A URL starts at `scheme://`, at `http:` or `https:` right before a host, and at `//host`. It ends
at the next white space or control character of ASCII. A URL that opens right after a quote or
`<`, or after a quote and blanks in an HTML attribute, ends at the matching quote or `>` instead.
A link that starts inside a URL has an end of its own, and what is before the last end is in the URL.

A host that is wholly the stand-in of an IP address is restored too: the client then connects to
that address, so no other server gets it.

In an HTML tag, the whole value of an attribute that a browser loads or opens is read as one URL,
whatever is written in it: the name of the attribute decides. The same goes for the address of a
Markdown link or image, `[text](address "title")`, of a definition, `[text]: address "title"`, and
of a link in angle brackets, `<address>`.

In the text of a `<style>` element CSS decides: only what stands in `url(` or a like function, or in a
string when the text has one of them or `@import`, is loaded. So an answer that names the tag in a
sentence ("put it in the `<style>` block") gets the values after it.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from hashlib import blake2b
from itertools import islice
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Tuple

# The longest URL of a request that is remembered, and how much of them one session keeps.
MAX_OWN_URL = 2048
_MAX_OWN_URLS = 256
_MAX_OWN_CHARACTERS = 64 * 1024

# Every match starts with one of three signs, so text without them is passed over fast.
_SIGN = re.compile(r"[:/\\]")
_OPENS = re.compile(r"[=<\[\]]")
_START = re.compile(
    r"""[:/\\](?:
    (?<=:)(?:(?:\\?/){2} | (?:(?<=http:)|(?<=https:))[\\/]*(?=[^\W_]|[\[%@:]))
    |(?:(?<=\\[nrt][/\\])|(?<![\w:/\\)\]][/\\]))(?:(?<=/)[/\\]+|(?<=\\)\\*/[/\\]*)(?=[\w\[%@])
    )""",
    re.IGNORECASE | re.VERBOSE,
)
# The end of a text that can be the start of an http(s) URL.
URL_MAY_START = re.compile(r"(?:/|(?<![a-z])h(?:t(?:t(?:ps?:?)?)?)?)\Z", re.IGNORECASE)
_SCHEME = re.compile(r"[A-Za-z0-9+.\-]")
_LONGEST_SCHEME = 32
_CLOSING = {'"': '"', "'": "'", "<": ">"}
# An HTML attribute whose value has not started: "=", a quote, and blanks, which a client drops.
_ATTRIBUTE = r"""=\s*(\\?["'])(?:\s|\\[nrt]|&(?:\#(?:0*(?:9|10|13|32)|x0*(?:9|a|d|20))|tab|newline);)*"""
_ATTRIBUTE_OPEN = re.compile(_ATTRIBUTE + r"\Z", re.IGNORECASE)
# The same, with the start of a URL that is not recognised yet, or without its quote.
_ATTRIBUTE_STARTS = re.compile(rf"(?:{_ATTRIBUTE}|=\s*)([a-z0-9+.\-]{{0,32}}[:/\\]{{0,5}})\Z", re.IGNORECASE)
_BLANK = re.compile(r"[\x00-\x20]")
_END_OF_ANGLE = re.compile(r"(?<!\\)>")
# In JSON text: an escape, or a character that can end a URL.
_JSON_STEP = re.compile(r"""\\(?:u[0-9a-fA-F]{4}|.)|["'>\x00-\x20]""", re.DOTALL)
_JSON_BLANK = re.compile(r"\\(?:[bfnrt]|u00(?:[01][0-9a-fA-F]|20))|[\x00-\x20]")
# The start of a JSON escape whose end has not arrived.
_OPEN_ESCAPE = re.compile(r"\\u[0-9a-fA-F]{0,3}\Z")
# Up to the host of a URL, and what can follow a host. A user name may stand before the host, with
# no "&" in it: HTML and Markdown read `&sol;` as a slash.
_BEFORE_HOST = re.compile(r"(?:[a-z0-9+.\-]*:)?(?:\\?/){2}(?:(?:[\w.~%!$*+,;=:\-]|\[[A-Z_]{1,64}_REDACTED\])*@)?(\[?)\Z", re.IGNORECASE | re.ASCII)
# What prose, Markdown and JSON write right after a URL.
_AFTER_URL = ".,;:!?)]}*_~`'\"|<>\\"
_AFTER_HOST = re.compile(rf"(?::[0-9]{{0,5}})?(?:(\\?/|[?#])|[{re.escape(_AFTER_URL)}]*\Z)")
_MAX_AFTER_HOST = 64  # enough for a port and closing punctuation
# More than the start of any URL that is not recognised yet: a quote, a scheme and "://".
_CONTEXT = 48
# Stands for the middle of a long URL. It is in no URL that is remembered.
_CUT = "\uffff"

# The attributes that a browser loads or opens: on any tag, and on some tags only.
_LOADED = frozenset("href src srcset imagesrcset srcdoc style xlink:href attributionsrc".split())
_LOADED_ON = {
    tag: _LOADED.union(names.split())
    for tags, names in (
        ("object", "data codebase archive code"), ("applet", "codebase archive code"), ("form", "action"),
        ("button input", "formaction"), ("video", "poster"), ("blockquote q del ins", "cite"), ("html", "manifest"),
        ("body table thead tbody tfoot tr td th", "background"), ("a area", "ping"), ("img iframe frame", "longdesc"),
        ("meta", "content"), ("param", "value"), ("style", ""), ("set animate", "to from by values"),
    )
    for tag in tags.split()
}
_END_OF_STYLE = re.compile(r"</style", re.IGNORECASE)
_END_OF_STYLE_IN_JSON = re.compile(r"""<\\?/style|(?<!\\)\"""", re.IGNORECASE)
# What CSS loads, up to a value: a function that takes an address, with the blanks after it, or a string beside one
# of them or "@import". Neither a string nor an address goes on in the next line. "unsure": an escape, a character
# reference (read in an SVG), or text that is not seen here.
_CSS = r"(?P<call>(?:url|src|image(?:-set)?)\((?:{blank})*)|(?P<load>@import|progid)|(?P<line>{line})|(?P<string>{quote})|(?P<unsure>{escape}|&(?:\#|[a-z0-9]+;)|\uffff)"
_CSS_IN_TEXT = re.compile(_CSS.format(blank=r"[ \t\r\n\f]", line=r"[\r\n\f]", quote=r"""["']""", escape=r"\\"), re.IGNORECASE)
_CSS_IN_JSON = re.compile(_CSS.format(blank=r"[ \t]|\\[trnf]", line=r"\\[rnf]", quote=r"""\\"|'""", escape=r"\\[\\u]") + r"|\\.", re.IGNORECASE)
_MAIL_OR_PHONE = re.compile(r"(?:mailto|tel):", re.IGNORECASE)
_MAIL_OR_PHONE_LINK = re.compile(r"""(?<![a-z0-9+.\-])(?:mailto|tel):[^\s"'<>()\\]{1,600}""", re.IGNORECASE)


# In Markdown: what can stand before a definition on its line, the definition, one that is not
# finished, the signs that open and close an address, and the blanks before it. The next line is no
# address when a "[" starts it that is not the start of a tag or token: it is relative then, and can
# be a definition of its own.
_LINE_START = " \t>*+-.0123456789)"
_DEFINITION = (
    r"(?:{start})[ \t>*+\-0-9.)]*\[(?:{label}|\\.){{1,999}}\]:"
    r"{space}*(?:{line}[ \t>]*)?(?![ \t>*+\-0-9.)]*\[(?!(?:[A-Z][A-Z_]*|ENC_v2)_[\w=\-]+\](?!:)))(?P<address><{inner}*|{word}*)(?:[ \t]+(?:\\?[\"'(]{rest}*)?)?"
)
_LINK_IN_TEXT = (
    re.compile(_DEFINITION.format(start=r"^|[\r\n]", label=r"[^\[\]\\]", space=r"[ \t\r]", line=r"[\r\n]", inner=r"[^>\n]", word=r"\S", rest=r"[^\r\n]")),
    re.compile(r"(?:^|[\r\n])[ \t>*+\-0-9.)]*(?:\[(?:[^\[\]\\]|\\.){0,999}\\?(?:\]:?[ \t\r]*(?:(?<=[: \t\r])[\r\n][ \t>]*)?)?)?\Z"),
    re.compile(r"\\[^\n]|\]\(|[()]|\n[ \t]*\r?(?=\n)"),
    re.compile(r"[ \t\r\n]*"),
)
_LINK_IN_JSON = (
    re.compile(
        _DEFINITION.format(
            start=r"^|(?<!\\)\"|\\[nr]", label=r"""[^\[\]\\"]""", space=r"(?:[ \t]|\\[tr])", line=r"\\[nr]", inner=r"""(?:[^>"\\]|\\[^n]|\\\Z)""",
            word=r"""(?:[^\s"\\]|\\[^nrt]|\\\Z)""", rest=r"""(?:[^"\\]|\\[^nr])""",
        )
    ),
    re.compile(
        r"""(?:^|(?<!\\)"|\\[nr])[ \t>*+\-0-9.)]*(?:\[(?:[^\[\]\\"]|\\.){0,999}(?:\]:?(?:[ \t]|\\[tr])*(?:(?<=[: \ttr])\\[nr][ \t>]*)?)?)?\\?\Z"""
    ),
    re.compile(r"""\\\\(?:\\[^n]|[^\\"])|\]\(|[()]|\\n(?:[ \t]|\\[tr])*(?=\\n)|\\.|\""""),
    re.compile(r"(?:[ \t]|\\[nrt])*"),
)
# A link that is written as "<" and an address with any scheme.
_ANGLE_LINK = re.compile(r"<[a-z][a-z0-9+.\-]{1,31}:[^\s<>]*", re.IGNORECASE)
_ANGLE_LINK_IN_JSON = re.compile(r"""<[a-z][a-z0-9+.\-]{1,31}:(?:[^\s<>"\\]|\\[^nrt"])*(?:\\\Z)?""", re.IGNORECASE)
_END_OF_ADDRESS = re.compile(r"(?<!\\)>|\n")
_END_OF_ADDRESS_IN_JSON = re.compile(r"""(?<!\\)[>"]|\\n""")


_AT_LINE_IN_JSON = re.compile(r"""(?:\\[nr]|(?<!\\)")\Z""")


def _tag_patterns(blank: str, slash: str, other: str, ends: str, double: str, single: str, bare: str) -> Tuple["re.Pattern[str]", ...]:
    """A tag up to its first attribute, one attribute, and blanks, as HTML reads them. `other` is any
    character but a blank, a slash, ">" and "=", and `ends` what follows a value in double quotes."""
    value = rf"""(?P<open>{ends})(?P<double>{double}*)(?P<close>(?:{ends})?)|(?P<open1>')(?P<single>{single}*)(?P<close1>'?)"""
    return (
        re.compile(rf"<(?=[a-zA-Z])(?:{other}|=)+"),
        re.compile(
            rf"(?:{blank}|{slash})*(?P<name>=?{other}*)"
            rf"(?:{blank}*={blank}*(?:{value}|(?P<bare>(?!{ends}|'){bare}+))?)?"
        ),
        re.compile(rf"{blank}*"),
    )


_TAG_IN_TEXT = _tag_patterns(r"[ \t\n\r\f]", "/", r"[^ \t\n\r\f/>=]", '"', r"""[^"]""", "[^']", r"[^ \t\n\r\f>]")
_TAG_IN_JSON = _tag_patterns(
    r"(?:[ \t\n\r\f]|\\[nrtf])", r"\\?/", r"""(?:[^ \t\n\r\f/>="\\]|\\[^nrtf/])""", r'\\"', r"""(?:[^"\\]|\\[^"])""", r"""(?:[^'"\\]|\\.)""",
    r"""(?:[^ \t\n\r\f>"\\]|\\[^nrtf])""",
)


class _Place(NamedTuple):
    """An attribute of a tag, or the address and title of a Markdown link."""

    start: int  # of its name; for the name of a tag, of its "<"
    end: int
    tag: int  # where its tag starts
    on: str  # the name of the tag, when that decides anything; "b" for others
    name: str  # "src" for one that is loaded, "x" for another one
    quote: str
    opens: int  # after the quote or the first character of the value
    value: Optional[Tuple[int, int, int]]  # of a loaded one: where its address starts and ends, and its end


def _links(text: str, json_text: bool, enough: Optional[int] = None) -> Tuple[List[_Place], List[_Place], str]:
    """The addresses of Markdown links in `text` with their titles, those that are not finished at
    its end, and the signs that are still open there. No text before "](" is read: which "[" it
    belongs to does not matter for the address. With `enough`, no more than so many of the ones that
    end together are returned, the first ones."""
    definition, unfinished_definition, signs, blanks = _LINK_IN_JSON if json_text else _LINK_IN_TEXT
    found: List[_Place] = []
    unfinished: List[_Place] = []
    opened: List[Optional[Tuple[int, int, int]]] = []  # each "](", where its address starts and ends; None for "("
    ends = {">": -1, " ": -1}  # the next end of an address of each kind

    def close(start: int, address: int, end_of_address: int, end: int, quote: str) -> None:
        if text[address : address + 1] == "<":
            address, end = address + 1, max(end, end_of_address)
        value = None
        if not _MAIL_OR_PHONE.match(text, address, end):
            value = address, min(end_of_address, end), end
        found.append(_Place(start, end, start, "", "", quote, address, value))
        if end == len(text):
            unfinished.append(found[-1])

    def close_all(end: int) -> None:
        last = None if enough is None else len(found) + enough
        for link in filter(None, opened):
            # One in "<" and ">" can end later, and a mailto: link does not count.
            if last is None or len(found) < last or text[link[1] : link[1] + 1] == "<":
                close(*link, end, "](")
                last = last + 1 if last is not None and not found[-1].value else last

    for sign in signs.finditer(text) if "](" in text else ():
        if sign[0] == "](":
            address = blanks.match(text, sign.end()).end()  # type: ignore[union-attr]
            kind = ">" if text[address : address + 1] == "<" else " "
            if ends[kind] < address:
                angle, blank = (_END_OF_ADDRESS_IN_JSON, _JSON_BLANK) if json_text else (_END_OF_ADDRESS, _BLANK)
                last = (angle if kind == ">" else blank).search(text, address)
                ends[kind] = last.start() if last else len(text)
            opened.append((sign.start(), address, ends[kind]))
        elif sign[0] == "(":
            opened += [None] if opened else []
        elif sign[0] == ")":
            if opened and (link := opened.pop()):
                close(*link, sign.start(), "](")
        elif sign[0] == '"' or sign[0].startswith("\\n" if json_text else "\n"):  # the end of the string or the paragraph
            close_all(sign.start())
            opened.clear()
    close_all(len(text))
    if "]:" in text:
        for part in definition.finditer(text):
            close(part.start(), part.start("address"), part.end("address"), part.end(), "]:")
    for part in (_ANGLE_LINK_IN_JSON if json_text else _ANGLE_LINK).finditer(text):
        close(part.start(), part.start() + 1, part.end(), part.end(), "<")
    if rest := unfinished_definition.search(text):
        unfinished.append(_Place(rest.start(), len(text), rest.start(), "", "", "", len(text) + 1, None))
        found.append(unfinished[-1])
    return found, unfinished, "".join("](" if link else "(" for link in opened)


def _attributes(text: str, json_text: bool) -> Tuple[List[_Place], List[_Place]]:
    """The attributes of the tags of `text`, and those that are not finished at its end.

    Which "<" is a tag is not known without a parser (it can stand in a comment or in another
    value), so each one is read. Two readings that meet in the same kind of tag go on as one."""
    tags, attribute, blanks = _TAG_IN_JSON if json_text else _TAG_IN_TEXT
    found: List[_Place] = []
    unfinished: List[_Place] = []
    seen = set()
    at_most = len(text) + 1
    # An escape whose end has not arrived is part of what stands before it.
    length = len(text) - (json_text and (len(text) - len(text.rstrip("\\"))) % 2)
    for tag in tags.finditer(text):
        on = tag[0][1:].lower()
        on = on if on in _LOADED_ON else "b"
        found.append(_Place(tag.start(), tag.end(), tag.start(), on, "", "", at_most, None))
        at = tag.end()
        if at >= length:
            unfinished.append(found[-1])
            continue
        while (on, at) not in seen:
            seen.add((on, at))
            part = attribute.match(text, at)
            assert part is not None  # nosec B101  # it matches the empty text
            at = part.end()
            name = part["name"].lower()
            kind = next((kind for kind in ("double", "single", "bare") if part[kind] is not None), "")
            if not kind and (rest := blanks.match(text, at)) and rest.end() >= length:
                at = rest.end()  # "=" and a value can follow
            closed = bool(part["close"] or part["close1"])
            value = None
            if kind and name in _LOADED_ON.get(on, _LOADED):
                first = blanks.match(text, *part.span(kind))
                end = len(text) if at >= length and not closed else part.end(kind)
                value = first.end() if first else at, end, end
                if name.endswith("href") and _MAIL_OR_PHONE.match(text, value[0], end):
                    value = None
            short = "src" if value or (name in _LOADED_ON.get(on, _LOADED) and not kind) else "x"
            quote = part["open"] or part["open1"] or ""
            here = _Place(part.start("name"), at, tag.start(), on, short, quote, part.start(kind) if kind else at_most, value)
            if at >= length:
                unfinished.append(here)
            if name:
                found.append(here)
            if on == "style" and not name and text[at : at + 1] == ">":  # the text of the element is one value
                end = (_END_OF_STYLE_IN_JSON if json_text else _END_OF_STYLE).search(text, at)
                here = _Place(tag.start(), end.start() if end else len(text), tag.start(), on, "", ">", at + 1, None)
                found.append(here._replace(value=(at + 1, here.end, here.end)))
                if not end:
                    unfinished.append(found[-1])
            if not name or at >= length:
                break
    return found, unfinished


class _Css:
    """The text of a style element from `start` on, read from left to right: whether CSS can load what comes next."""

    def __init__(self, text: str, start: int, end: int, json_text: bool) -> None:
        self.value = (start, end, end)
        self._text = text
        self._signs = _CSS_IN_JSON if json_text else _CSS_IN_TEXT
        self._at = start
        self._loads = self._open = self._unsure = self._waits = False

    def _read(self, place: int) -> None:
        for sign in self._signs.finditer(self._text, self._at, place):
            kind = sign.lastgroup
            self._waits = kind == "call" and sign.end() == place
            self._loads = self._loads or kind in ("call", "load")
            self._open = kind in ("call", "string") or (self._open and kind != "line")
            self._unsure = self._unsure or kind == "unsure"
        self._at = max(self._at, place)

    def loads(self, place: int) -> bool:
        self._read(place)
        return self._unsure or (self._loads and self._open) or self._text[place : place + 1] == _CUT

    def short(self, place: int) -> str:
        """A short text after which `loads` answers as after the text up to `place`."""
        self._read(place)
        if self._unsure or self._waits:
            return _CUT
        return ("url(" if self._open else "@import") if self._loads else "'" * self._open


def _style_texts(text: str, places: List[_Place], json_text: bool) -> List[_Css]:
    """The text of each style element, the last one first. Two that end together are one, from the first start on."""
    first = {place.value[1]: place.value[0] for place in sorted(places, reverse=True) if place.value}
    return [_Css(text, first[end], end, json_text) for end in sorted(first, reverse=True)]


class _Url(NamedTuple):
    opening: str  # the quote it opens with
    start: int
    end: int
    still: Tuple[str, ...] = ()  # what still has to end at the end of the text: "", a quote or "<"


def _end_of(text: str, at: int, opening: str, json_text: bool) -> int:
    """Where a URL with this opening ends: the matching sign, or white space for no opening."""
    if json_text:
        for step in _JSON_STEP.finditer(text, at):
            sign = step[0]
            if sign == '"' or (sign == ">" and opening == "<" and text[step.start() - 1] != "\\"):
                return step.start()
            if (sign == opening and opening) or (not opening and _JSON_BLANK.fullmatch(sign)):
                return step.start()
        return len(text)
    end = (_BLANK if not opening else _END_OF_ANGLE if opening == "<" else re.compile(opening)).search(text, at)
    return end.start() if end else len(text)


def _url_at(text: str, at: int, json_text: bool) -> Optional[_Url]:
    """The first URL of `text` from `at` on: what it opens with (a quote), where it starts and ends.
    It ends at the length of `text` when nothing there ends it."""
    found = _START.search(text, at)
    if found is None:
        return None
    start = found.start()
    if found[0][0] == ":":
        while start > at and found.start() - start < _LONGEST_SCHEME and _SCHEME.match(text, start - 1):
            start -= 1
    if start > at and text[start - 1] == "\\" and (escape := (_JSON_BLANK if json_text else _WRITTEN_BREAK).match(text, start - 1)):
        start = min(escape.end(), found.start())  # "\nhttps://": the "n" is no part of the scheme
    while found[0][0] == ":" and start < found.start() and not text[start].isalpha():
        start += 1  # "+https://" in a patch: a scheme starts with a letter
    before = text[max(start - 2, at) : start]
    closing = _CLOSING.get(before[-1:])
    if closing is None and (attribute := _ATTRIBUTE_OPEN.search(text, at, start)):
        before = attribute[1]
        closing = before[-1]
    opening = before[-1:] if closing else ""
    if json_text and opening == '"':
        # An escaped quote opens inside a JSON string; a plain one is the start of the string.
        opening = '\\"' if before[:1] == "\\" else ""
    ends = {opening: _end_of(text, found.start() if json_text else found.end(), opening, json_text)}
    for link in _START.finditer(text, found.end()):
        if link.start() >= max(ends.values()):
            break
        first = link.start()
        while link[0][0] == ":" and first > found.end() and _SCHEME.match(text, first - 1):
            first -= 1
        kind = "<" if text[first - 1] == "<" else ""
        # After "/" or "=" it is a part of the path or the query.
        if text[first - 1] not in "/=" and ends.get(kind, 0) <= link.start():
            ends[kind] = _end_of(text, link.end(), kind, json_text)
    end = max(ends.values())
    return _Url(opening, start, end, tuple(kind for kind in ends if ends[kind] == len(text)))


def address_is_host(text: str, url: Tuple[int, int], place: Tuple[int, int], value: str) -> Optional[bool]:
    """`_is_host` for the stand-in of `value` at `place` in the URL at `url`. The cost is bounded."""
    if place[0] - url[0] > MAX_OWN_URL:
        return False
    after = text[place[1] : min(url[1], place[1] + _MAX_AFTER_HOST)]
    return _is_host(text[url[0] : place[0]], text[slice(*place)], after, value)


def _is_host(before: str, token: str, after: str, value: str) -> Optional[bool]:
    """Whether `token`, the stand-in of `value`, is an IP address and the whole host of the URL
    `before + token + after`. None when that is so if the URL ends here."""
    try:
        bracket = ipaddress.ip_address(value).version == 6
    except ValueError:
        return False
    link_text, _, target = before.rpartition("](")
    answer = _host_ends(target, after, bracket)
    # "[http://10.0.0.5/](http://10.0.0.5/)": the text is read by the same rule. A loop: a reply can
    # hold any number of "](".
    while link_text and answer is not False:
        first, _, rest = link_text.partition(token)
        link_text, _, target = first.rpartition("](")
        if _host_ends(target, rest[:_MAX_AFTER_HOST], bracket) is False:
            return False
    return answer


def _host_ends(before: str, after: str, bracket: bool) -> Optional[bool]:
    """`_is_host` for one URL, where `bracket` says whether its host stands in "[" and "]"."""
    host = _BEFORE_HOST.fullmatch(before)
    if not host or bracket != bool(host[1]):
        return False
    full = len(after) == _MAX_AFTER_HOST  # more can follow than was read
    after = _OPEN_ESCAPE.sub("", after)
    if bracket:
        if after[:1] != "]":
            return False if after.strip("\\") else None
        after = after[1:]
    end = _AFTER_HOST.match(after)
    if not end or (not end[1] and full):
        return False
    return True if end[1] else None


_NO_OWN_URL = (-1, 0)  # an empty text


class ReplyUrls:
    """Answers, for places of `text` from left to right, whether they are inside a URL."""

    def __init__(self, text: str, json_text: bool) -> None:
        self._text = text
        self._json_text = json_text
        self._url: Optional[_Url] = _Url("", 0, 0)
        places = _attributes(text, json_text)[0] if "<" in text else []
        self._styles = _style_texts(text, [place for place in places if place.quote == ">"], json_text)
        self._css: Optional[Tuple[int, int, int]] = None  # the text of the style element that the last place of `around` is in
        places = [place for place in places if place.quote != ">"]
        # Three that end together are enough: `around` asks whether a place is in more than one.
        links = _links(text, json_text, 3)[0] if "<" in text or "](" in text or "]:" in text else []
        # A value that comes first in the address of a Markdown link names no server the provider
        # chose: the value is the caller's, and what follows it is a part of a relative address.
        self._first = {link.value[0] for link in links if link.value and link.quote != "<"}
        places += links
        self._values = sorted({place.value for place in places if place.value}, reverse=True)  # the first one last
        self._open_values: List[Tuple[int, int, int]] = []
        # The address of a link or a tag that the last place of `around` is in, which a reader can open.
        self.link: Optional[Tuple[int, int]] = None

    def around(self, place: int) -> Optional[Tuple[int, int]]:
        """The start and end of the URL that `place` is in, after its first character. A tag after
        `place` ends it. An attribute that is loaded, or the address of a Markdown link, is one URL,
        and its first character counts, except in the address of a Markdown link."""
        while self._values and self._values[-1][0] <= place:
            self._open_values.append(self._values.pop())
        # By the start of the address, the one that ends last. Three are enough: one can start at `place`, and two are
        # more than one.
        while self._styles and self._styles[-1].value[2] <= place:
            self._styles.pop()
        open_values = {v[0]: v for v in sorted(self._open_values, key=lambda v: (v[2], v[1])) if v[2] > place and v is not self._css}
        style = self._styles[-1] if self._styles and self._styles[-1].value[0] <= place else None
        self._css = style.value if style and style.loads(place) else None
        self._open_values = [*open_values.values()][-3:] + ([self._css] if self._css else [])
        start = end = 0
        inside = [value for value in self._open_values if value[0] < place or place not in self._first]
        self.link = inside[-1][:2] if inside else None
        if inside:
            # In a title, or with two readings of the text, it is not a URL the caller sent.
            start, end, _ = inside[-1]
            if len(inside) > 1 or place >= end:
                return _NO_OWN_URL
        while self._url and self._url[2] <= place:
            self._url = _url_at(self._text, self._url[2], self._json_text)
        if inside and (not self._url or self._url[1] >= start):
            return start, end  # else a URL in the text of the link, which goes on into the address
        if not self._url or self._url[1] >= place:
            return None
        end = self._url[2]
        for sign in "<>":
            tag = self._text.find(sign, place, min(end, place + MAX_OWN_URL))
            end = end if tag < 0 else tag
        return self._url[1], end


def text_to_keep(text: str, json_text: bool) -> str:
    """What is left of sent `text` that says whether the next character is in a URL."""
    if not _SIGN.search(text) and not _OPENS.search(text):
        return _from(text, max(0, len(text) - _CONTEXT), json_text)
    url = _url_at(text, 0, json_text)
    urls = []
    while url and url[2] < len(text):
        urls.append(url)
        url = _url_at(text, url[2], json_text)
    ended = urls[-1][2] if urls else 0
    attribute = None if url else _ATTRIBUTE_STARTS.search(text, ended)
    keep = run = max(len(text) - _CONTEXT, ended)
    while run > ended and text[run - 1] in "/\\":
        run -= 1
    # A run of backslashes stays odd or even when its start is left out.
    keep = max(run - 1, ended) if keep - run <= _CONTEXT else keep - _CONTEXT + (keep - run) % 2
    escaping = keep - ended - len(text[ended:keep].rstrip("\\"))
    # Not in the middle of an escape, nor of one of Markdown's in JSON text.
    keep -= escaping % (4 if json_text else 2)
    found, unfinished = _attributes(text, json_text) if "<" in text else ([], [])
    links, open_links, _ = _links(text, json_text)
    if unfinished or open_links:
        start = url.start + 1 if url else attribute.start() if attribute else keep  # "+ 1": see its opening
        return _text_of_open(text, found + links, unfinished + open_links, [*urls, url] if url else urls, start, keep, json_text)
    if url:
        return _from(text, url[1], json_text, url[0])
    if attribute:
        # The blanks after the quote are not counted: there can be any number of them.
        line = re.search(r"\\[nr]" if json_text else r"[\r\n]", attribute[0])
        blank = line[0] if line else " "
        return f"={attribute[1] or ''}{blank}{attribute[2]}"
    return _from(text, keep, json_text)


def _from(text: str, start: int, json_text: bool, kept: str = "") -> str:
    """`kept` and `text[start:]`, with a sign before it that says whether it can be the start of a line."""
    before = text[:start].rstrip(_LINE_START)
    at_line = _AT_LINE_IN_JSON.search(before) if json_text else before[-1:] in ("\n", "\r")
    if start and (not before or at_line):
        return kept + ("\\n" if json_text else "\n") + text[start:]
    return kept + ("," if start and not kept and text[start : start + 1] in f"{_LINE_START}[" else "") + text[start:]



def _text_of_open(
    text: str, found: List[_Place], unfinished: List[_Place], urls: List[_Url], start: int, keep: int, json_text: bool
) -> str:
    """`text_to_keep` in a tag or link that is not finished: from the start of its last part on."""
    opening = ""
    parts = [(part.start, part.end, "") for part in found] + [(url[1], url[2], url[0]) for url in urls]
    for first, end, before in sorted(parts, reverse=True):
        if first < start and (start < end or end == len(text)):
            start, opening = first, before
        elif first == start:
            opening = opening or before
    if len(text) - start <= 2 * MAX_OWN_URL - _CONTEXT and sum(part.start >= start for part in found) <= _CONTEXT:
        tags = "".join(sorted({f"<{part.on} " for part in unfinished if part.tag < start}))
        return _from(text, start, json_text, tags + opening)
    # Too long to be one of the caller's, or no text that anyone writes: what is open at `keep`.
    for part in sorted(found, reverse=True):
        if part.start < keep < min(part.end, part.opens) and keep - part.start <= _CONTEXT:
            keep = part.start
    around = [part for part in found if part.start < keep and (keep < part.end or part.end == len(text))]
    around = [part for part in around if part.quote != ">" or part.opens <= keep]
    kept = ("\\n" if json_text else "\n") + "[a]:x" if any(part.quote == "]:" and part.opens <= keep for part in around) else ""
    angle = any(part.quote == "<" and part.opens <= keep for part in around)
    # Parentheses in an address are not nested deeper than 32.
    kept += _links(text[:keep], json_text)[2][-2 * _CONTEXT :]
    kept += "," if kept else ""
    around = [part for part in around if part.on]
    for kind in (">", '\\"', '"', "'", "", None):  # None: its value has not started
        open_here = [part for part in around if kind == (part.quote if part.opens <= keep else None)]
        kept += "".join(sorted({f"<{part.on}" + "/" * (kind != ">") for part in open_here}))
        if open_here and kind != ">":
            kept += "src" if any(part.name == "src" for part in open_here) else "x"
            kept += "=" if any("=" in text[part.start : min(keep, part.opens)] for part in open_here) else ""
        kept += kind or "" if open_here else ""
        if kind == ">" and open_here:
            kept += _Css(text, min(part.opens for part in open_here), len(text), json_text).short(keep)
    apart = {part.tag for part in around}
    kept += "".join(sorted({f"<{part.on}/" for part in unfinished if part.on and part.tag < keep and part.tag not in apart}))
    kept += "<xx:x" if angle else ""
    url = urls[-1] if urls and urls[-1][2] == len(text) and urls[-1][1] < keep else None
    if url:
        short, quote = _short(url), url.still[0].strip("<")
        return kept + (short[len(quote) :] if quote and kept.endswith(quote) else "," + short) + text[keep:]
    return _from(text, keep, json_text, kept + ("" if text[keep - 1 : keep].isspace() else ","))


def _short(url: _Url) -> str:
    """A short text that stands for an open URL that is too long to be one of the caller's."""
    return "".join(f",{kind}x://x{_CUT}" if kind in ("", "<") else f"{kind}x://x{_CUT}" for kind in url.still)


def without_middle(text: str, tail: str, json_text: bool) -> str:
    """The sent start of an open URL that is too long to be one of the caller's."""
    url = _url_at(text, 0, json_text)
    return (_short(url) if url and url.end == len(text) else text[:_CONTEXT] + _CUT) + tail


def after_a_gap(text: str, json_text: bool) -> str:
    """What is left of sent `text` when text not seen here follows it: a URL that is still open,
    which is no longer one of the caller's."""
    text = (text if len(text) <= 2 * MAX_OWN_URL else text[:_CONTEXT]) + _CUT
    return text if ReplyUrls(text, json_text).around(len(text) - 1) else ""


def _parts(url: str) -> Iterator[str]:
    # "[https://a.example/x](https://a.example/x)": a link whose text is a URL.
    return (part.rstrip(_AFTER_URL).replace("\\/", "/") for part in url.split("]("))


_HOST = re.compile(r"(?:[a-z0-9+.\-]{1,32}:)?(?:\\?/){2}([^\s/\\?#\]()<>\"'`]{1,255})", re.IGNORECASE)


def _text_of_the_link(url: str, value_end: int) -> int:
    """Where the address starts in "https://a.example/x](https://a.example/y?id=<value>", when the value that ends at
    `value_end` is in the address and the text of the link names the same host, or none that a browser opens. 0 when not."""
    at = url.rfind("](", 0, value_end)
    if at < 0 or "](" in url[:at]:
        return 0
    text, address = _HOST.match(url), _HOST.match(url, at + 2)
    if text is None or address is None:
        return 0
    opens = url[: text.start(1)].lower().rstrip("/\\") in ("http:", "https:", "ws:", "wss:", "ftp:", "")
    return at + 2 if not opens or text[1].lower() == address[1].lower() else 0


_ESCAPED_QUOTE = re.compile(r"\\{1,8}[\"']")


def _in_a_string(url: str, value_end: int) -> Tuple[str, bool]:
    """`url` without what the source code around it adds, and whether it ends there. In `"url: https://a.example\\n"`
    an escape stands right after a URL, and in `"<a href=\\"/a\\">"` an escaped quote before it too. Only an
    escape after the value that ends at `value_end` counts: what follows it can be a URL of its own."""
    quote = _ESCAPED_QUOTE.match(url)
    start = quote.end() if quote and quote.end() < value_end else 0
    end = url.find("\\", value_end)
    return url[start : end if end >= 0 else len(url)], end >= 0


_MAX_ESCAPES = 4
# A line break or a tab as source code writes it, also inside JSON text.
_WRITTEN_BREAK = re.compile(r"\\+[nrt]")
_LINE_BREAK = re.compile(r"[\r\n\t]|\\+[nrt]")
_WEB_ADDRESS = re.compile(r"https?://")
_BLANKS = re.compile(r"[\s\\]+")
_MAX_LINE = 96  # characters of a line before a value
_MAX_LINES = 4096
_LINE = "\n"  # starts an entry of `OwnUrls` that is the start of a line


def _entry(line: str) -> str:
    """`line` as `OwnUrls` keeps it: short, since a file can have thousands of lines with a value."""
    return _LINE + blake2b(line.encode("utf-8", "surrogatepass"), digest_size=12).hexdigest()


def _line_up_to(text: str, value: int, end: int) -> str:
    """The start of the line of `text` up to the value at `value` to `end`, as an entry of `OwnUrls`. No blank is in it and no
    backslash, since each string around the code adds some, nor the "+" or "-" that a patch adds."""
    line = _LINE_BREAK.split(text[max(0, value - 4 * _MAX_LINE) : value])[-1]
    return _entry(_BLANKS.sub("", line).lstrip("+-")[-_MAX_LINE:] + text[value:end])


def _after_a_url(text: str, url: int, value: int, end: int) -> str:
    """As `_line_up_to`, for a line from the URL in it that starts at `url`. What is a blank stays one."""
    return _entry(_BLANKS.sub(" ", text[url:value]) + text[value:end])


def _up_to_escapes(url: str) -> Iterator[str]:
    """`url` up to each of its first backslashes. In `"mysql://root:<value>@db/shop\n"` of a source file the
    escape is no part of the URL. In a tool call, which is JSON text, it stands there with two backslashes."""
    end = -1
    for _ in range(_MAX_ESCAPES):
        end = url.find("\\", end + 1, MAX_OWN_URL)
        if end < 0:
            return
        yield url[:end].rstrip(_AFTER_URL)


class OwnUrls:
    """The URLs a caller sent in which a value was replaced, as the provider received them.

    The oldest go first when there are too many. A URL in which nothing was replaced has no value
    to restore. That matters for a resent answer: the client holds the stand-in there, not the
    value, so the URL is not one of the caller's.
    """

    def __init__(self) -> None:
        self._urls: Dict[str, None] = {}
        self._lines: Dict[str, None] = {}  # see `note_lines`
        self._characters = 0  # of the URLs
        self._line_characters = 0
        self._lock = threading.Lock()

    def note(self, before: str, after: str) -> Tuple[List[str], List[str]]:
        """Remembers the URLs of `after`, a text of the request, that `before` does not hold.
        Returns those not remembered before, and those dropped for them."""
        sent = dict.fromkeys(url for url in _urls_of(after) if url and _CUT not in url)
        known = {part for url in _urls_of(before) for part in (url, *_up_to_escapes(url))} if sent else set()
        changed: Dict[str, None] = {}
        for url in sent:
            if url in known:
                continue
            if cut := next((part for part in _up_to_escapes(url) if part not in known), ""):
                changed[cut] = None
            if len(url) <= MAX_OWN_URL:
                changed[url] = None
        return self.add(changed)

    def add(self, urls: Iterable[str]) -> Tuple[List[str], List[str]]:
        """Remembers `urls`, the newest last. An entry that starts with `_LINE` is the start of a line."""
        new: List[str] = []
        dropped: List[str] = []
        with self._lock:
            for url in urls:
                kept = self._lines if url.startswith(_LINE) else self._urls
                if url in kept:
                    del kept[url]  # added again as the newest
                else:
                    new.append(url)
                    if kept is self._urls:
                        self._characters += len(url)
                    else:
                        self._line_characters += len(url)
                kept[url] = None
            while len(self._urls) > _MAX_OWN_URLS or self._characters > _MAX_OWN_CHARACTERS:
                dropped.append(next(iter(self._urls)))
                del self._urls[dropped[-1]]
                self._characters -= len(dropped[-1])
            while len(self._lines) > _MAX_LINES or self._line_characters > _MAX_OWN_CHARACTERS:
                dropped.append(next(iter(self._lines)))
                del self._lines[dropped[-1]]
                self._line_characters -= len(dropped[-1])
        return new, dropped

    def listed(self) -> List[str]:
        """The URLs, the newest last."""
        with self._lock:
            return list(self._urls)

    def entries(self) -> List[str]:
        """All that `add` needs to remember the same."""
        with self._lock:
            return [*self._urls, *self._lines]

    def note_lines(self, text: str, stand_ins: Iterable[Tuple[int, int]]) -> Tuple[List[str], List[str]]:
        """Remembers how the lines of `text`, as the provider received it, start up to their `stand_ins`.

        In a string of source code a whole file is one run of text, so a URL in it reads on through `\\n` into the next
        lines: `"APP_URL=https://a.example\\nADMIN_EMAIL=<value>"`."""
        lines: Dict[str, None] = {}
        for start, end in islice(stand_ins, _MAX_LINES):
            lines[_line_up_to(text, start, end)] = None
            line = max(text.rfind(one, 0, start) for one in "\r\n") + 1
            if start - line <= MAX_OWN_URL and (url := _WEB_ADDRESS.search(text, line, start)):
                lines[_after_a_url(text, url.start(), start, end)] = None
        return self.add(lines)

    def in_source_code(self, text: str, urls: "ReplyUrls", url: int, value: int, end: int) -> Optional[bool]:
        """Whether the value at `value` to `end`, in the URL that starts at `url`, is in a string of source code and no
        part of the URL: the caller sent its line so, or the address of the link it is in, in a line after the URL. None: the end of the link says it, and is to come."""
        if urls.link is None:
            return self.holds_line(text, url, value, end)
        start, stop = urls.link
        if start <= url or _WRITTEN_BREAK.search(text, max(url, start - 4 * _MAX_LINE), start) is None:
            return False
        address = text[start : min(stop, start + MAX_OWN_URL + 1)]
        if stop == len(text):
            return None if self.may_hold(address, end - start) else False
        return self.holds(address, end - start)

    def holds_line(self, text: str, url: int, value: int, end: int) -> bool:
        """Whether the value at `value` to `end` is in a line after the URL that starts at `url`, and the caller sent a line
        that starts so. Or it is in the line of the URL, which a quote goes on to, and the caller sent just that URL and
        what stands between: `write("https://a.example <value>")`."""
        if _WRITTEN_BREAK.search(text, max(url, value - 4 * _MAX_LINE), value) is not None:
            return _line_up_to(text, value, end) in self._lines
        return value - url <= MAX_OWN_URL and _after_a_url(text, url, value, end) in self._lines

    def holds(self, url: str, value_end: Optional[int] = None) -> bool:
        """Whether `url`, with a value that ends at `value_end`, is one of these."""
        if value_end is None:
            return self._holds(url)
        text = _text_of_the_link(url, value_end)
        return self._holds(url[text:]) or self._holds(_in_a_string(url[text:], value_end - text)[0])

    def _holds(self, url: str) -> bool:
        return len(url) <= MAX_OWN_URL and all(part in self._urls for part in _parts(url))

    def may_hold(self, start: str, value_end: int) -> bool:
        """Whether a URL that starts with `start`, with a value that ends at `value_end`, can still be one of these."""
        text = _text_of_the_link(start, value_end)
        start, value_end = start[text:], value_end - text
        written, ended = _in_a_string(start, value_end)
        return self._may_hold(start) or (not ended and written != start and self._may_hold(written))

    def _may_hold(self, start: str) -> bool:
        if not self._urls or len(start) > MAX_OWN_URL:
            return False
        *whole, last = _parts(_OPEN_ESCAPE.sub("", start))
        with self._lock:
            return all(part in self._urls for part in whole) and any(url.startswith(last) for url in self._urls)


def _urls_of(text: str) -> Iterator[str]:
    """The URLs of `text`, and the addresses of its links, images and tags, a relative one included. A mail or phone
    link is one too: in a string of source code, `href=\\"mailto:<value>\\"`, it reads as a relative address."""
    for link in _MAIL_OR_PHONE_LINK.finditer(text):
        yield from _parts(link[0])
    yield from _urls_read(text, False)
    if text.lstrip()[:1] in ("{", "["):  # JSON text, or a README that starts with a badge
        yield from _urls_read(text, True)


def _urls_read(text: str, json_text: bool) -> Iterator[str]:
    places = _attributes(text, json_text)[0] if "<" in text else []
    places += _links(text, json_text, 3)[0] if "](" in text or "]:" in text else []
    for start, end, _ in filter(None, (place.value for place in places)):
        if end - start <= MAX_OWN_URL:
            yield from _parts(text[start:end])
    url = _url_at(text, 0, json_text)
    while url:
        yield from _parts(re.split("[<>]", text[url[1] : url[2]], maxsplit=1)[0])
        url = _url_at(text, url[2], json_text)


def note_own_urls(vault: object, before: str, after: str) -> None:
    """For the request scan: `after` is what the provider gets for `before`."""
    urls = getattr(vault, "own_urls", None)
    if urls is not None:
        changes = [urls.note(before, after)]
        if ("/" in after or "\\" in after) and ("\n" in after or "\\n" in after):  # "/* Main */" reads as a relative address
            changes.append(urls.note_lines(after, vault.stand_ins_in(after)))  # type: ignore[attr-defined]
        for new, dropped in changes:
            if new:
                vault.own_urls_changed(new, dropped)  # type: ignore[attr-defined]
