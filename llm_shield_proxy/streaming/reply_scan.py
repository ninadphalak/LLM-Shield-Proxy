"""The reply scan (ENABLE_RESPONSE_PII_REDACTION): which parts of a reply the model wrote itself,
and which of them are personal data or secrets.

`ReplyScan.feed` decides for a whole reply and for each piece of a streamed one. Every finding is a
place in the text as the model wrote it, so only the value is replaced and the rest stays as it is.
A stream is read with the text before and after each piece, so it gets the markers of the whole reply.
"""

from __future__ import annotations

import copy
import logging
import re
import unicodedata
from bisect import bisect_left, bisect_right
from typing import Any, Callable, Dict, Iterator, List, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import sent_values
from llm_shield_proxy.engines.json_text import JsonReader, keep_reply_json, number_start

logger = logging.getLogger(__name__)

# (start, end, type, the text the detectors matched)
Finding = Tuple[int, int, str, str]

# The kinds whose stand-in is read as a word, compared whole. PERSON is the only one the engine gives
# to a name: the local model (pii_engine.TIER3_NER_ENTITIES), and the name service, whose labels PER,
# PERSNAME and so on become PERSON (ner_plugin._person_spans). It has no kind for a place. A custom
# rule's own kind, such as USERNAME, is none of these.
_WORD_KINDS = frozenset({"PERSON"})
_LETTER_OR_DIGIT = re.compile(r"[^\W_]")

# The characters sent last that a stream reads again, for a label such as "password: ".
_CONTEXT = 128
# A stream is scanned again once this many characters can leave: one scan for several small events.
_STEP = 16
# How far before a value its label can start: the longest label the detectors read, and what separates them.
_LABEL = 72

# What is not ASCII, with the character before it: a combining mark joins that one.
_NOT_ASCII = re.compile(r"[\x00-\x7f]?[^\x00-\x7f]+")


def _is_own_token(matched_text: str, known: Any) -> bool:
    """Whether the reply scan leaves this text: a number or hash that this request sent as written,
    or exactly a stand-in the detectors were shown, such as a name (see `_of_the_model`)."""
    sent = sent_values.current()
    return (sent is not None and matched_text in sent) or matched_text in known


def _is_a_word(stand_in: str, kinds: Dict[str, str]) -> bool:
    """Whether a stand-in is a word: a made-up name. The kind that the vault recorded says
    so, never the look. Without one (a session that 1.7.3 stored in Redis) it is none. Nor is a tag,
    "[PERSON_1]", which the vault also gives when it finds no free name."""
    kind = kinds.get(stand_in)
    return kind in _WORD_KINDS and not stand_in.startswith(f"[{kind}_")


def _as_shown(stand_in: str) -> str:
    """The filler the detectors read in place of a stand-in, of the same length.

    Two characters at each end stay what they are for the text beside them: a letter for a letter
    or a digit. "scheme://user:password@<host>" is found by the letter after the "@". Between them
    are NUL characters, which are in no value, so a long stand-in does not lower the entropy of a
    key the model wrote beside it."""
    if len(stand_in) < 5:
        return _LETTER_OR_DIGIT.sub("x", stand_in)
    edges = _LETTER_OR_DIGIT.sub("x", stand_in[:2] + stand_in[-2:])
    return edges[:2] + "\0" * (len(stand_in) - 4) + edges[2:]


def _shown(text: str, vault: Any) -> Tuple[List[Tuple[int, int]], str]:
    """Where the stand-ins of this request are in `text`, and the text the detectors read: a filler
    stands in their place (`_as_shown`), so nothing can find a stand-in, or a part of one, or join a
    number beside it to it. A stand-in that is a word, such as a name, stays readable, because it can
    be part of an address the model wrote."""
    stand_ins_in = getattr(vault, "stand_ins_in", None)
    kinds = getattr(vault, "_token_types", None) or {}
    own = [
        (start, end)
        for start, end in (stand_ins_in(text) if stand_ins_in is not None else ())
        if not _is_a_word(text[start:end], kinds)
    ]
    if not own:
        return own, text
    parts: List[str] = []
    cursor = 0
    for start, end in own:
        parts += text[cursor:start], _as_shown(text[start:end])
        cursor = end
    return own, "".join(parts) + text[cursor:]


def _of_the_model(text: str, findings: List[Finding], own: List[Tuple[int, int]], vault: Any) -> List[Finding]:
    """The part of `findings` that the model wrote. Of a value found around a stand-in, only the
    parts beside it are the model's."""
    known = getattr(vault, "token_to_original", None) or {}
    found: List[Finding] = []
    at = 0
    for start, end, entity_type, matched_text in findings:
        while at < len(own) and own[at][1] <= start:
            at += 1
        if at == len(own) or own[at][0] >= end:
            if not _is_own_token(matched_text, known):
                found.append((start, end, entity_type, matched_text))
            continue
        # The findings do not overlap, but the next one can start inside this stand-in.
        inside = at
        while start < end:
            stop, resume = own[inside] if inside < len(own) and own[inside][0] < end else (end, end)
            part = text[start:stop]
            if any(map(str.isalnum, part)) and not _is_own_token(part, known):
                found.append((start, stop, entity_type, part))
            start, inside = max(resume, start), inside + 1
    return found


def _normalized_parts(text: str) -> Iterator[Tuple[str, int, int, bool]]:
    """(normalized, start, end, same) for each part of `text`. The normalized parts together are the
    normalized text. `same` says that the part is not changed, so its characters map one to one."""
    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle

    cursor = 0
    for match in _NOT_ASCII.finditer(text):
        run, start = match[0], match.start()
        yield text[cursor:start], cursor, start, True
        cursor = match.end()
        normalized = normalize_and_desmuggle(run)
        if normalized == run:
            yield run, start, cursor, True
            continue
        # One character with its combining marks at a time, where that gives the same text.
        cuts = [i for i in range(len(run)) if not i or not unicodedata.combining(run[i])] + [len(run)]
        parts = [normalize_and_desmuggle(run[a:b]) for a, b in zip(cuts, cuts[1:])]
        if "".join(parts) == normalized:
            for part, a, b in zip(parts, cuts, cuts[1:]):
                yield part, start + a, start + b, False
        else:
            yield normalized, start, cursor, False
    yield text[cursor:], cursor, len(text), True


def _found_when_normalized(shown: str, entropy: bool = True) -> List[Finding]:
    """What the detectors find once an unusual character is read as the plain one it stands for, or
    an invisible one is left out ("bob@example.org" with a full-width "@"). At the place in `shown`
    it came from."""
    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, pii_engine

    if shown.isascii():
        return []
    normalized = normalize_and_desmuggle(shown)
    if normalized == shown:
        return []
    findings = pii_engine.detect_spans(normalized, metered=False, entropy_tier=entropy)
    if not findings:
        return []
    parts = [part for part in _normalized_parts(shown) if part[0]]
    starts = [0]
    for part in parts:
        starts.append(starts[-1] + len(part[0]))
    placed: List[Finding] = []
    for start, end, entity_type, matched_text in findings:
        first, last = bisect_right(starts, start) - 1, bisect_left(starts, end) - 1
        _, begins, _, same = parts[first]
        if same:
            begins += start - starts[first]
        _, last_begins, ends, same = parts[last]
        if same:
            ends = last_begins + end - starts[last]
        placed.append((begins, ends, entity_type, matched_text))
    return placed


def _joined(written: List[Finding], normalized: List[Finding], shown: str) -> List[Finding]:
    """Both lists in one, in order. Findings that overlap become one."""
    joined: List[Finding] = []
    for finding in sorted(written + normalized, key=lambda finding: (finding[0], -finding[1])):
        start, end, _entity_type, _matched = finding
        if not joined or start >= joined[-1][1]:
            joined.append(finding)
        elif end > joined[-1][1]:
            first = joined[-1]
            joined[-1] = (first[0], end, first[2], shown[first[0] : end])
    return joined


def _read_on(alone: List[Finding], read_on: List[Finding], at: int, text: str) -> List[Finding]:
    """Both lists in one: what is found in `text[at:]` alone, and in `text` as it goes on. The rest of a
    value from before `at` and a value found alone in the same place are one, with a marker of its own:
    the field can be one that is sent anew in each event."""
    alone, rest = list(alone), []
    for finding in read_on:
        start, end, entity_type, matched = finding
        if start < at < end and alone and alone[0][0] < end:
            alone[0] = (at, max(alone[0][1], end), entity_type, matched)
        elif end > at:
            rest.append(finding)
    return _joined(alone, rest, text)


class ReplyScanFailed(Exception):
    """The scan of a reply failed under SHIELD_FAILURE_MODE=FAIL_CLOSED: the text it was reading must
    not reach the client. A type of its own, so that no reader takes it for a text it cannot read."""


def refuse_unscanned(exc: Exception) -> ReplyScanFailed:
    """What a scan raises under FAIL_CLOSED after `exc`, which is logged by its type: its message
    can quote the text."""
    logger.error("Response PII scan failed (FAIL_CLOSED): %s; the text is not sent", type(exc).__name__)
    return ReplyScanFailed("The reply scan failed")


class ReplyScan:
    """Replaces the personal data and secrets that the model wrote itself with markers, in a whole
    text or in one that a stream sends piece by piece.

    Reply text is not request text, so it is not charged to the request's scan budget
    (`metered=False`, here and in the other reply-side scans).
    """

    def __init__(
        self,
        vault: Any,
        raise_on_error: bool = False,
        half_length: Callable[[str], int] = lambda _text: 0,
        one_step: bool = False,
        holds: bool = True,
        entropy: bool = True,
    ) -> None:
        """A failed scan raises ReplyScanFailed under FAIL_CLOSED, and forwards the text under
        FAIL_OPEN; with `raise_on_error` the caller gets the exception there too.
        `half_length`: how many characters at the end of a text can be the start of a stand-in.
        `one_step`: the text that is held is all that the next step will know (the guard route).
        `holds`: False for a field beside the text, of which nothing is held (see `_at_once`).
        `entropy`: False reads the text with every detector but the one for long random strings."""
        self._vault = vault
        self._raise_on_error = raise_on_error
        self._half_length = half_length
        self._one_step = one_step
        self._holds = holds
        self._entropy = entropy
        self.start_again()

    def start_again(self) -> None:
        """The next text is the start of a text."""
        self.pending = ""  # the model's text not decided yet
        self._json = JsonReader()  # has read what was decided
        self.forget_sent()

    def forget_sent(self) -> None:
        """What was decided last is not what stands before the pending text."""
        self._context = ""  # the end of the model's text already decided
        self._open = False  # whether that text ends inside a value, whose marker is written

    @property
    def state(self) -> Tuple[str, str, bool, JsonReader]:
        return self.pending, self._context, self._open, copy.copy(self._json)

    @state.setter
    def state(self, state: Tuple[str, str, bool, JsonReader]) -> None:
        self.pending, self._context, self._open, self._json = state

    def feed(self, text: str, final: bool) -> str:
        """The next part of the text, scanned (see `_next`)."""
        try:
            return self._next(text, final) if self._holds else self._at_once(text)
        except Exception as exc:  # noqa: BLE001
            if settings.SHIELD_FAILURE_MODE == "FAIL_OPEN":
                raise
            raise refuse_unscanned(exc) from None

    def _next(self, text: str, final: bool) -> str:
        """The next part of the text, with a marker in place of each finding. `final`: `text` ends
        it. Else what comes after can still change the decision about the end, which is held.

        In JSON text a marker at a number's place is written as a string, so the text stays JSON.
        """
        self.pending += text
        context = len(self._context)
        text = self._context + self.pending
        cut = len(text)
        if final and not self.pending:
            self.start_again()
            return ""
        if not final:
            cut -= max(settings.RESPONSE_PII_SCAN_WINDOW, self._half_length(self.pending))
            if cut - context < _STEP:
                return ""
        own, findings = self._find(text)
        if not final:
            cut = self._cut(text, cut, own, findings)
            if cut <= context:
                return ""
        found = _of_the_model(text, findings, own, self._vault)
        out = self._marked(text, cut, found, self._json)
        if final:
            self.start_again()
            return out
        # The state changes only here, in one step: after a failure above, all of the text is still pending.
        read = copy.copy(self._json)
        read.read(out)
        is_open = any(first < cut < end for first, end, *_ in found)
        self.state = text[cut:], text[max(0, cut - _CONTEXT) : cut], is_open, read
        return out

    def _at_once(self, fragment: str) -> str:
        """The next part of a field beside the text. All of it leaves now, so a value is cut wherever
        the event ends, and a stand-in of the caller cut over two events is not restored.

        A field can go on from event to event, or be sent anew in each. So what is found in the fragment
        alone counts too, and the context is the text as SENT: a value found before stands there as its
        marker, and no word of a new text is taken for the rest of it.
        """
        at = len(self._context)
        text = self._context + fragment
        own, findings = self._find(fragment)
        alone = _of_the_model(fragment, findings, own, self._vault)
        found = [(start + at, end + at, entity_type, matched) for start, end, entity_type, matched in alone]
        reach = max(_CONTEXT, settings.RESPONSE_PII_SCAN_WINDOW)
        if at and fragment:
            near = text[: at + reach]
            own, findings = self._find(near)
            if findings and findings[-1][1] == len(near) < len(text):  # a long value: read to its end
                near = text
                own, findings = self._find(near)
            # What the end of a stand-in of the caller looks like alone does not count.
            own_end = next((end for start, end in own if start < at < end), at)
            found = [finding for finding in found if finding[0] >= own_end]
            # A word after "password:" that ends the event can be the start of ordinary text.
            joined = [
                f
                for f in _of_the_model(near, findings, own, self._vault)
                if not (f[0] >= at and f[1] == len(text) and text[f[0] : f[1]].isalpha())
            ]
            found = _read_on(found, joined, at, text)
        out = self._marked(text, len(text), found, JsonReader())
        self._context, self._open = (text[:at] + out)[-reach:], False
        return out

    def _marked(self, text: str, cut: int, found: List[Finding], json_reader: JsonReader) -> str:
        """The text after the context, up to `cut`, with a marker in place of each value found."""
        context = len(self._context)
        start = context
        if self._open:  # the rest of a value has no second marker
            start = min(cut, next((end for first, end, *_ in found if first < context < end), context))
        out = text[start:cut]
        # Built in one pass: splicing each marker in was quadratic in the number of findings.
        markers = [
            (max(first, start) - start, min(end, cut) - start, f"[{entity_type}_REDACTED]")
            for first, end, entity_type, _matched in found
            if max(first, start) < min(end, cut)
        ]
        if markers:
            pieces: List[str] = []
            cursor = 0
            for first, end, marker in keep_reply_json(out, markers, json_reader, text[cut:]):
                pieces += out[cursor:first], marker
                cursor = end
            out = "".join(pieces) + out[cursor:]
        return out

    def _find(self, text: str) -> Tuple[List[Tuple[int, int]], List[Finding]]:
        """The places of the caller's stand-ins in `text`, and everything the detectors find."""
        from llm_shield_proxy.engines.pii_engine import pii_engine

        try:
            own, shown = _shown(text, self._vault)
            findings = pii_engine.detect_spans(shown, metered=False, entropy_tier=self._entropy)
        except Exception as exc:  # noqa: BLE001
            if self._raise_on_error or settings.SHIELD_FAILURE_MODE != "FAIL_OPEN":
                raise
            # FAIL_OPEN: the text is forwarded and the failure is logged, so the gap is visible.
            # Type name only: a traceback renders the exception message, which can quote the text.
            logger.warning("Response PII scan failed (%s); forwarding unscanned text", type(exc).__name__)
            return [], []
        try:
            if hidden := _found_when_normalized(shown, self._entropy):
                findings = _joined(findings, hidden, shown)
        except Exception as exc:  # noqa: BLE001
            if self._raise_on_error or settings.SHIELD_FAILURE_MODE != "FAIL_OPEN":
                raise
            logger.warning("Normalized response scan failed (%s); forwarding raw scan", type(exc).__name__)
        return own, findings

    def _cut(self, text: str, cut: int, own: List[Tuple[int, int]], findings: List[Finding]) -> int:
        """`cut`, moved back to where the text can be cut in two: not in a stand-in, a found value,
        a number of JSON text, or before a combining mark.

        For all but a stand-in it moves back by the scan window at most. A match that keeps growing
        (a run of digits, an encoded file) would hold the stream back for ever.
        """
        context = len(self._context)
        floor = max(context, cut - settings.RESPONSE_PII_SCAN_WINDOW)
        is_json = self._json.goes_on_as_json(self.pending)
        moved_from = -1
        while cut != moved_from and cut > context:
            moved_from = cut
            for start, end, *_ in findings:
                if floor <= start < cut < end:
                    cut = start
            for start, end in own:
                if start < cut < end:
                    cut = start
            if is_json:
                cut = context + number_start(self.pending, cut - context, floor - context)
            while floor < cut and unicodedata.combining(text[cut]):
                cut -= 1
            if self._one_step:
                cut = self._before_its_label(text, cut, findings)
        return cut

    @staticmethod
    def _before_its_label(text: str, cut: int, findings: List[Finding]) -> int:
        """`cut`, or a place before the label of the value that follows it: the start of its line, or
        the end of the value before it, at most _LABEL characters before the value."""
        value = next((start for start, *_ in findings if start >= cut), None)
        if value is None or value - cut >= _LABEL:
            return cut
        earlier = max((end for _, end, *_ in findings if end <= value), default=0)
        return min(cut, max(value - _LABEL, text.rfind("\n", 0, value) + 1, earlier))
