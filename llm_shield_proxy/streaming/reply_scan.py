"""The reply scan (ENABLE_RESPONSE_PII_REDACTION): which parts of a reply the model wrote itself,
and which of them are personal data or secrets.

`ReplyScan.feed` decides for a whole reply and for each piece of a streamed one. Every finding is a
place in the text as the model wrote it, so only the value is replaced and the rest stays as it is.
"""

from __future__ import annotations

import logging
import re
import unicodedata
from bisect import bisect_left, bisect_right
from typing import Any, Dict, Iterator, List, Optional, Tuple

from llm_shield_proxy.engines import sent_values
from llm_shield_proxy.engines.json_text import JsonReader, keep_reply_json

logger = logging.getLogger(__name__)

# (start, end, type, the text the detectors matched)
Finding = Tuple[int, int, str, str]

# The kinds whose stand-in is read as a word, compared whole. PERSON is the only one the engine gives
# to a name: the local model (pii_engine.TIER3_NER_ENTITIES), and the name service, whose labels PER,
# PERSNAME and so on become PERSON (ner_plugin._person_spans). It has no kind for a place. A custom
# rule's own kind, such as USERNAME, is none of these.
_WORD_KINDS = frozenset({"PERSON"})
_LETTER_OR_DIGIT = re.compile(r"[^\W_]")

# The ellipsis character is common, and "..." in its place shows no value.
_ELLIPSIS = str.maketrans({"\u2026": "..."})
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


def _shown(text: str, vault: Any, after: str = "") -> Tuple[List[Tuple[int, int]], str]:
    """Where the stand-ins of this request are in `text`, and the text the detectors read: a filler
    stands in their place (`_as_shown`), so nothing can find a stand-in, or a part of one, or join a
    number beside it to it. A stand-in that is a word, such as a name, stays readable, because it can
    be part of an address the model wrote.

    `after` is the text a stream holds after `text`. A stand-in that goes on into it, or starts right
    there, is read whole."""
    stand_ins_in = getattr(vault, "stand_ins_in", None)
    whole = text + after
    kinds = getattr(vault, "_token_types", None) or {}
    own = [
        (start, end)
        for start, end in (stand_ins_in(whole) if stand_ins_in is not None else ())
        if start <= len(text) and not _is_a_word(whole[start:end], kinds)
    ]
    if not own:
        return own, text
    parts: List[str] = []
    cursor = 0
    for start, end in own:
        parts += text[cursor:start], _as_shown(whole[start:end])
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


def model_values(text: str, vault: Any) -> List[Finding]:
    """What the detectors find in `text`, as it is written, that the model wrote. In order.
    A failed scan raises."""
    from llm_shield_proxy.engines.pii_engine import pii_engine

    own, shown = _shown(text, vault)
    return _of_the_model(text, pii_engine.detect_spans(shown, metered=False), own, vault)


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


def _found_when_normalized(shown: str) -> List[Finding]:
    """What the detectors find once an unusual character is read as the plain one it stands for, or
    an invisible one is left out ("bob@example.org" with a full-width "@"). At the place in `shown`
    it came from."""
    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, pii_engine

    if shown.isascii():
        return []
    normalized = normalize_and_desmuggle(shown)
    if normalized == shown or normalized == shown.translate(_ELLIPSIS):
        return []
    findings = pii_engine.detect_spans(normalized, metered=False)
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


class ReplyScan:
    """Replaces the personal data and secrets that the model wrote itself with markers.

    Reply text is not request text, so it is not charged to the request's scan budget
    (`metered=False`, here and in the other reply-side scans).
    """

    def __init__(self, vault: Any, before: Optional[JsonReader] = None, raise_on_error: bool = False) -> None:
        """`before` has read the text that came before this piece of a stream. A failed scan forwards
        the text; with `raise_on_error` the caller gets the exception."""
        self._vault = vault
        self._before = before or JsonReader()
        self._raise_on_error = raise_on_error

    def feed(self, text: str, final: bool, after: str = "") -> str:
        """`text` with a marker in place of each finding. `final`: it is a whole text, or the end of
        one. Else a stream goes on, and `after` is what it holds after `text`.

        In JSON text a marker at a number's place is written as a string, so the text stays JSON.
        """
        if not text:
            return text
        from llm_shield_proxy.engines.pii_engine import pii_engine

        if final:
            after = ""
        try:
            own, shown = _shown(text, self._vault, after)
            findings = pii_engine.detect_spans(shown, metered=False)
        except Exception as exc:  # noqa: BLE001
            if self._raise_on_error:
                raise
            # Deliberately NOT fail-closed, unlike the request path. Failing closed here
            # means emitting nothing to the client, which breaks the response for a
            # scanner error rather than for a leak. The text is forwarded and the failure
            # is logged, so the gap is visible rather than silent.
            # Type name only: a traceback renders the exception message, which can quote the text.
            logger.warning("Response PII scan failed (%s); forwarding unscanned text", type(exc).__name__)
            return text
        try:
            if hidden := _found_when_normalized(shown):
                findings = _joined(findings, hidden, shown)
        except Exception as exc:  # noqa: BLE001
            if self._raise_on_error:
                raise
            logger.warning("Normalized response scan failed (%s); forwarding raw scan", type(exc).__name__)
        found = _of_the_model(text, findings, own, self._vault)
        if not found:
            return text
        # Built in one pass: splicing each marker in was quadratic in the number of findings.
        markers = [(start, end, f"[{entity_type}_REDACTED]") for start, end, entity_type, _matched in found]
        pieces: List[str] = []
        cursor = 0
        for start, end, marker in keep_reply_json(text, markers, self._before, after):
            pieces += text[cursor:start], marker
            cursor = end
        return "".join(pieces) + text[cursor:]
