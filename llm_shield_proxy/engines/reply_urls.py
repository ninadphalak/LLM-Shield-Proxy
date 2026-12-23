"""Where a reply's text is a URL, and which URLs the caller sent.

A value restored inside a URL reaches the server of that URL when a client loads or opens it,
and the provider chose the server. So a stand-in inside a URL is kept, unless the caller sent
that same URL. `Vault.restore_prefix` asks here, for whole replies and for streams.

A URL starts at `scheme://`, at `http:` or `https:` right before a host, and at `//host`. It ends
at the next white space or control character of ASCII. A URL that opens right after a quote or
`<` ends at the matching quote or `>` instead.
"""

from __future__ import annotations

import re
import threading
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

# The longest URL of a request that is remembered, and how much of them one session keeps.
MAX_OWN_URL = 2048
_MAX_OWN_URLS = 256
_MAX_OWN_CHARACTERS = 64 * 1024

# Every match starts with one of three signs, so text without them is passed over fast.
_SIGN = re.compile(r"[:/\\]")
_START = re.compile(
    r"""[:/\\](?:
    (?<=:)(?:(?:\\?/){2} | (?:(?<=http:)|(?<=https:))[\\/]*(?=[^\W_]|[\[%@:]))
    |(?<![\w:/\\)\]][/\\])(?:(?<=/)|(?<=\\)/)\\?/(?=[\w\[%@])
    )""",
    re.IGNORECASE | re.VERBOSE,
)
# The end of a text that can be the start of an http(s) URL.
URL_MAY_START = re.compile(r"(?:/|(?<![a-z])h(?:t(?:t(?:ps?:?)?)?)?)\Z", re.IGNORECASE)
_SCHEME = re.compile(r"[A-Za-z0-9+.\-]")
_LONGEST_SCHEME = 32
_CLOSING = {'"': '"', "'": "'", "<": ">"}
_BLANK = re.compile(r"[\x00-\x20]")
# In JSON text: an escape, or a character that can end a URL.
_JSON_STEP = re.compile(r"""\\(?:u[0-9a-fA-F]{4}|.)|["'>\x00-\x20]""", re.DOTALL)
_JSON_BLANK = re.compile(r"\\(?:[bfnrt]|u00(?:[01][0-9a-fA-F]|20))|[\x00-\x20]")
# The start of a JSON escape whose end has not arrived.
_OPEN_ESCAPE = re.compile(r"\\u[0-9a-fA-F]{0,3}\Z")
# What prose, Markdown and JSON write right after a URL.
_AFTER_URL = ".,;:!?)]}*_~`'\"|<>\\"
# More than the start of any URL that is not recognised yet: a quote, a scheme and "://".
_CONTEXT = 48
# Stands for the middle of a long URL. It is in no URL that is remembered.
_CUT = "\uffff"


def _url_at(text: str, at: int, json_text: bool) -> Optional[Tuple[int, int, int]]:
    """The first URL of `text` from `at` on: where it opens (its quote included), starts and ends.
    It ends at the length of `text` when nothing there ends it."""
    found = _START.search(text, at)
    if found is None:
        return None
    start = found.start()
    if found[0][0] == ":":
        while start > at and found.start() - start < _LONGEST_SCHEME and _SCHEME.match(text, start - 1):
            start -= 1
    opened = start - 1 if start > at else start
    closing = _CLOSING.get(text[opened]) if opened < start else None
    if not json_text:
        end = text.find(closing, found.end()) if closing else -1
        if not closing:
            blank = _BLANK.search(text, found.end())
            end = blank.start() if blank else -1
        return opened, start, len(text) if end < 0 else end
    if closing == '"':
        # An escaped quote opens inside a JSON string; a plain one is the start of the string.
        escaped = opened > at and text[opened - 1] == "\\"
        opened, closing = (opened - 1, '\\"') if escaped else (opened, None)
    for step in _JSON_STEP.finditer(text, found.start()):
        if step[0] == '"' or step[0] == closing or (closing is None and _JSON_BLANK.fullmatch(step[0])):
            return opened, start, step.start()
    return opened, start, len(text)


class ReplyUrls:
    """Answers, for places of `text` from left to right, whether they are inside a URL."""

    def __init__(self, text: str, json_text: bool) -> None:
        self._text = text
        self._json_text = json_text
        self._url: Optional[Tuple[int, int, int]] = (0, 0, 0)

    def around(self, place: int) -> Optional[Tuple[int, int]]:
        """The start and end of the URL that `place` is in, after its first character."""
        while self._url and self._url[2] <= place:
            self._url = _url_at(self._text, self._url[2], self._json_text)
        return self._url[1:] if self._url and self._url[1] < place else None


def text_to_keep(text: str, json_text: bool) -> int:
    """Where the end of sent `text` starts that says whether the next character is in a URL."""
    if not _SIGN.search(text):
        return max(len(text) - _CONTEXT, 0)
    url = _url_at(text, 0, json_text)
    ended = 0
    while url and url[2] < len(text):
        ended = url[2]
        url = _url_at(text, ended, json_text)
    if url:
        return url[0]
    keep = run = max(len(text) - _CONTEXT, ended)
    while run > ended and text[run - 1] in "/\\":
        run -= 1
    # A run of backslashes stays odd or even when its start is left out.
    return max(run - 1, ended) if keep - run <= _CONTEXT else keep - _CONTEXT + (keep - run) % 2


def without_middle(text: str, tail: str) -> str:
    """The sent start of an open URL that is too long to be one of the caller's."""
    return text[:_CONTEXT] + _CUT + tail


def after_a_gap(text: str, json_text: bool) -> str:
    """What is left of sent `text` when text not seen here follows it: a URL that is still open,
    which is no longer one of the caller's."""
    text += _CUT
    return text if ReplyUrls(text, json_text).around(len(text) - 1) else ""


def _parts(url: str) -> Iterator[str]:
    # "[https://a.example/x](https://a.example/x)": a link whose text is a URL.
    return (part.rstrip(_AFTER_URL).replace("\\/", "/") for part in url.split("]("))


class OwnUrls:
    """The URLs a caller sent in which a value was replaced, as the provider received them.

    The oldest go first when there are too many. A URL in which nothing was replaced has no value
    to restore. That matters for a resent answer: the client holds the stand-in there, not the
    value, so the URL is not one of the caller's.
    """

    def __init__(self) -> None:
        self._urls: Dict[str, None] = {}
        self._characters = 0
        self._lock = threading.Lock()

    def note(self, before: str, after: str) -> Tuple[List[str], List[str]]:
        """Remembers the URLs of `after`, a text of the request, that `before` does not hold.
        Returns those not remembered before, and those dropped for them."""
        changed = dict.fromkeys(url for url in _urls_of(after) if url and len(url) <= MAX_OWN_URL and _CUT not in url)
        for url in _urls_of(before) if changed else ():
            changed.pop(url, None)
        return self.add(changed)

    def add(self, urls: Iterable[str]) -> Tuple[List[str], List[str]]:
        """Remembers `urls`, the newest last."""
        new: List[str] = []
        dropped: List[str] = []
        with self._lock:
            for url in urls:
                if url in self._urls:
                    del self._urls[url]  # added again as the newest
                else:
                    self._characters += len(url)
                    new.append(url)
                self._urls[url] = None
            while len(self._urls) > _MAX_OWN_URLS or self._characters > _MAX_OWN_CHARACTERS:
                oldest = next(iter(self._urls))
                del self._urls[oldest]
                self._characters -= len(oldest)
                dropped.append(oldest)
        return new, dropped

    def holds(self, url: str) -> bool:
        return len(url) <= MAX_OWN_URL and all(part in self._urls for part in _parts(url))

    def may_hold(self, start: str) -> bool:
        """Whether a URL that starts with `start` can still be one of these."""
        if not self._urls or len(start) > MAX_OWN_URL:
            return False
        *whole, last = _parts(_OPEN_ESCAPE.sub("", start))
        with self._lock:
            return all(part in self._urls for part in whole) and any(url.startswith(last) for url in self._urls)


def _urls_of(text: str) -> Iterator[str]:
    json_text = text.lstrip()[:1] in ("{", "[")
    url = _url_at(text, 0, json_text)
    while url:
        yield from _parts(text[url[1] : url[2]])
        url = _url_at(text, url[2], json_text)


def note_own_urls(vault: object, before: str, after: str) -> None:
    """For the request scan: `after` is what the provider gets for `before`."""
    urls = getattr(vault, "own_urls", None)
    if urls is not None:
        new, dropped = urls.note(before, after)
        if new:
            vault.own_urls_changed(new, dropped)  # type: ignore[attr-defined]
