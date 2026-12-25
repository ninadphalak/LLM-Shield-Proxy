"""Enterprise Zero-Leakage Streaming & SSE Rehydration Engine.

Implements prefix-free sliding-window buffering for Server-Sent Events (SSE) streams,
using bounded cross-chunk matching for supported bracketed
and realistic synthetic unbracketed entities.
"""

from __future__ import annotations

import asyncio
import codecs
import copy
import json as stdlib_json
import logging
import math
import re
from collections import Counter
from typing import AbstractSet, Any, AsyncGenerator, AsyncIterator, Callable, Dict, Iterator, List, Optional, Set, Tuple

from llm_shield_proxy.adapters.anthropic_adapter import finish_reason as openai_finish_reason
from llm_shield_proxy.core import jsonio as json
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import sent_values
from llm_shield_proxy.engines.crypto_vault import TOKEN_PREFIX as STATELESS_TOKEN_PREFIX
from llm_shield_proxy.engines.json_text import JsonReader, keep_reply_json, number_start
from llm_shield_proxy.engines.reply_urls import MAX_OWN_URL, URL_MAY_START, after_a_gap, text_to_keep, without_middle
from llm_shield_proxy.engines.vault import Vault, open_json_escape_length, text_before_next
from llm_shield_proxy.observability.metrics import token_count
from llm_shield_proxy.observability.tracing import tracer
from llm_shield_proxy.security.canary import (
    body_holds_canary,
    canary_hold_length,
    json_holds_canary,
    text_holds_canary,
)
from llm_shield_proxy.streaming.citations import restore_citation
from llm_shield_proxy.streaming.json_lexer import StreamingJSONLexer
from llm_shield_proxy.streaming.logprobs import in_arguments, match_text, without_logprobs

logger = logging.getLogger(__name__)

class StreamCapacityExceeded(ValueError):
    """A deliberate safety limit was hit, which must never be forgiven by FAIL_OPEN."""


class CanaryTripped(StreamCapacityExceeded):
    """The canary token appeared in the decoded reply text. Never forgiven by FAIL_OPEN."""


class _UnreadEvent(Exception):
    """A stream event that is not JSON, or a bare number, true, false or null: handled as text."""


def event_json(event: Any) -> str:
    """An event as JSON text."""
    return json.dumps(event).decode("utf-8")


def is_output_limit(exc: Exception) -> bool:
    """True for the plain ValueError `Vault.rehydrate` raises past its output limit."""
    return isinstance(exc, ValueError) and "maximum safe length" in str(exc)


# Event keys whose values are structural.
_SSE_STRUCTURAL_KEYS = frozenset(
    {"id", "object", "model", "role", "type", "finish_reason", "index", "created"}
)

# Sealed values: the provider verifies them byte for byte when the client replays the turn,
# and they are opaque (encrypted or signed), not text the model wrote. Response redaction
# leaves them alone. By name where the name is unambiguous; by the object's `type` where it
# is not, so a tool argument the model calls `signature` or `data` is still scanned.
_SEALED_KEYS = frozenset({"encrypted_content", "thoughtSignature", "thought_signature"})
_SEALED_KEYS_BY_TYPE = {
    "thinking": frozenset({"signature"}),
    "signature_delta": frozenset({"signature"}),
    "reasoning.text": frozenset({"signature"}),
    "redacted_thinking": frozenset({"data"}),
    "reasoning.encrypted": frozenset({"data"}),
}


def sealed_keys(node: Dict[str, Any]) -> frozenset:
    """The keys of `node` whose string values are sealed (see _SEALED_KEYS)."""
    kind = node.get("type")
    return _SEALED_KEYS | _SEALED_KEYS_BY_TYPE.get(kind, frozenset()) if isinstance(kind, str) else _SEALED_KEYS


def _is_sealed(key: str, value: Any, sealed: frozenset) -> bool:
    return key in sealed and isinstance(value, str)


# The ordered channels the retention buffer owns.
_BUFFERED_CHANNEL_KEYS = frozenset({"content", "text", "arguments"})

# Chat-delta fields that carry a model's reasoning as streamed prose. They are ordered text
# exactly like `content`, so each gets its own retention window: scanned only per event,
# a value delivered one token per event left all but its last pieces with the client.
# Not added to `_BUFFERED_CHANNEL_KEYS`, so the sibling sweep still scans them wherever
# they appear in a shape this routing does not cover; where a window handled them, the
# event's own text is set aside from that sweep, like content.
_REASONING_DELTA_KEYS = ("reasoning_content", "reasoning")

# The text fields of one streamed `reasoning_details` entry, and the fields that say which
# entry it is. Each entry's text is an ordered channel with its own window.
_REASONING_DETAIL_TEXT_KEYS = ("text", "summary")
_REASONING_DETAIL_IDENTITY_KEYS = ("type", "index", "id", "format")

# Every field of the chunk an OpenAI provider adds at the end of a stream when the request
# asked for usage: `choices` is empty and `usage` holds the counts. A chunk with any other
# field is not this one (Azure's prompt_filter_results chunk, for one).
_USAGE_CHUNK_KEYS = frozenset(
    {"id", "object", "created", "model", "system_fingerprint", "service_tier", "obfuscation", "choices", "usage"}
)


def _is_usage_chunk(event: Any) -> bool:
    """True for the usage-only chunk a provider sends when the request asked for usage."""
    return (
        isinstance(event, dict)
        and event.get("choices") == []
        and isinstance(event.get("usage"), dict)
        and event.keys() <= _USAGE_CHUNK_KEYS
    )


def _container(root: Any, path: Tuple[Any, ...]) -> Any:
    """The object that holds the last key of `path`, below `root`."""
    for step in path[:-1]:
        root = root[step]
    return root


def _is_sealed_reasoning(entry: dict) -> bool:
    """Encrypted reasoning the provider verifies byte for byte. Never rewritten."""
    kind = entry.get("type")
    return isinstance(kind, str) and kind.endswith("encrypted")

# The kinds whose stand-in is read as a word, compared whole. PERSON is the only one the engine gives
# to a name: the local model (pii_engine.TIER3_NER_ENTITIES), and the name service, whose labels PER,
# PERSNAME and so on become PERSON (ner_plugin._person_spans). It has no kind for a place. A custom
# rule's own kind, such as USERNAME, is none of these.
_WORD_KINDS = frozenset({"PERSON"})
_LETTER_OR_DIGIT = re.compile(r"[^\W_]")

# How many retention windows one stream may open.
MAX_STREAM_WINDOWS = 256

# Field lines (`event:`, `id:`, `retry:`) held for one event until its `data:` line, by count
# and by UTF-8 bytes. Past either, the held lines are written through in order. SSE allows any
# number of field lines before the data, so without a bound an upstream could grow the hold
# for ever. Comment lines are never held.
MAX_HELD_FIELD_LINES = 64
MAX_HELD_FIELD_BYTES = 16 * 1024
# The container for that hold; a module name so a test can observe it.
_new_field_hold = list

# How many distinct sibling JSON paths one stream may keep a cross-event tail for.
MAX_SIBLING_PATHS = 64

# How many distinct Anthropic content-block indices one stream may hand ordinals to.
MAX_ANTHROPIC_TOOL_ORDINALS = 256

# The event types of an Anthropic Messages stream. For an OpenAI client each is written as
# an OpenAI chunk or left out, and none keeps its `event:` header.
_ANTHROPIC_EVENT_TYPES = frozenset(
    {
        "message_start",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "message_delta",
        "message_stop",
        "ping",
        "error",
    }
)

# A retention window's identity: `(choice index, tool-call index or None)`.
_WindowKey = tuple


def _entry_index(entry: Any) -> int:
    """The `index` an SSE choice or tool-call delta is matched by across events."""
    raw = entry.get("index", 0) if isinstance(entry, dict) else 0
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    return 0


def _list_entry_identity(item: Any, position: int) -> str:
    """Identifies one list entry so its path stays the same across events."""
    if isinstance(item, dict):
        raw = item.get("index")
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            return f"i{raw}"
    return f"p{position}"


def _tool_argument_fragments(delta: Any) -> Iterator[tuple]:
    """Yields `(tool-call index, function object)` for each tool call with arguments in a delta."""
    entries = delta.get("tool_calls") if isinstance(delta, dict) else None
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, dict):
            continue
        function = entry.get("function")
        if isinstance(function, dict) and "arguments" in function:
            yield _entry_index(entry), function


def _json_string_body(value: str) -> str:
    """`value` as it must appear INSIDE a JSON string, without the quotes."""
    return json.dumps(value).decode("utf-8")[1:-1]


class _JsonStringVaultView:
    """A vault whose restored values are escaped for a JSON string context."""

    # Bound as class attributes so `type(vault).rehydrate is Vault.rehydrate` still
    # holds and a stream restores with this view's escaped values.
    rehydrate = Vault.rehydrate
    restore_prefix = Vault.restore_prefix

    def __init__(self, vault: Any, json_text: bool = True) -> None:
        self._vault = vault
        self.json_text = json_text
        self._escaped: Dict[str, str] = {}
        self._escaped_from = -1

    def __getattr__(self, name: str) -> Any:
        # Everything else -- the lock, session id, max_token_length -- is the real vault's.
        return getattr(self._vault, name)

    @property
    def token_to_original(self) -> Dict[str, str]:
        source = getattr(self._vault, "token_to_original", None) or {}
        # Rebuilt only when the vault gained tokens, so this stays off the per-delta
        # path: the response phase does not mint tokens (invariant 2).
        if len(source) != self._escaped_from:
            self._escaped = {token: _json_string_body(original) for token, original in source.items()}
            self._escaped_from = len(source)
        return self._escaped


def json_escaped_vault(vault: Any, json_text: bool = True) -> Any:
    """A vault whose restored values are escaped for a JSON string context. `json_text` says
    whether the URLs of the text are read as in JSON text too (see `reply_urls`)."""
    if getattr(vault, "restores_arguments", False):
        return vault.for_json(json_text)
    return _JsonStringVaultView(vault, json_text)


def _append_tool_arguments(delta: dict, tool_index: int, text: str) -> int:
    """Appends flushed `arguments` text to a delta, on the tool call that owns it.

    Returns the position of that tool call in `delta["tool_calls"]`.
    """
    entries = delta.get("tool_calls")
    if not isinstance(entries, list):
        entries = []
        delta["tool_calls"] = entries
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict) or _entry_index(entry) != tool_index:
            continue
        function = entry.get("function")
        held = function.get("arguments") if isinstance(function, dict) else None
        if not isinstance(function, dict) or not (held is None or isinstance(held, str)):
            continue
        # Appended rather than assigned: a fragment for this call may already have been
        # restored into this same event, and the flush belongs after it.
        function["arguments"] = (held or "") + text
        return position
    entries.append({"index": tool_index, "function": {"arguments": text}})
    return len(entries) - 1


def _is_own_token(matched_text: str, known: Any) -> bool:
    """Whether the reply scan leaves this text: a number or hash that this request sent as written,
    or exactly a stand-in the detectors were shown, such as a name (see `_model_values`)."""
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


def _model_values(text: str, vault: Any, after: str = "") -> List[Tuple[int, int, str, str]]:
    """What the detectors find in `text` that the model wrote: (start, end, type, text), in order.

    The one place that tells the caller's values from the model's. The vault says first where the
    stand-ins of this request are. The detectors read a filler there (`_as_shown`), so they cannot
    find a stand-in, or a part of one, or join a number beside it to it. Of a value found around a
    stand-in, only the parts beside it are the model's. A stand-in that is a word, such as a name,
    stays readable, because it can be part of an address the model wrote.

    `after` is the text a stream holds after `text`. A stand-in that goes on into it, or starts right
    there, is read whole. A failed scan raises.
    """
    from llm_shield_proxy.engines.pii_engine import pii_engine

    stand_ins_in = getattr(vault, "stand_ins_in", None)
    whole = text + after
    kinds = getattr(vault, "_token_types", None) or {}
    own = [
        (start, end)
        for start, end in (stand_ins_in(whole) if stand_ins_in is not None else ())
        if start <= len(text) and not _is_a_word(whole[start:end], kinds)
    ]
    read = text
    if own:
        parts: List[str] = []
        cursor = 0
        for start, end in own:
            parts += text[cursor:start], _as_shown(whole[start:end])
            cursor = end
        read = "".join(parts) + text[cursor:]

    known = getattr(vault, "token_to_original", None) or {}
    found: List[Tuple[int, int, str, str]] = []
    at = 0
    for start, end, entity_type, matched_text in pii_engine.detect_spans(read, metered=False):
        while at < len(own) and own[at][1] <= start:
            at += 1
        if at == len(own) or own[at][0] >= end:
            if not _is_own_token(matched_text, known):
                found.append((start, end, entity_type, matched_text))
            continue
        # The spans do not overlap, but the next one can start inside this stand-in.
        inside = at
        while start < end:
            stop, resume = own[inside] if inside < len(own) and own[inside][0] < end else (end, end)
            part = text[start:stop]
            if any(map(str.isalnum, part)) and not _is_own_token(part, known):
                found.append((start, stop, entity_type, part))
            start, inside = max(resume, start), inside + 1
    return found


def redact_model_originated_text(
    text: str, vault: "Vault", raise_on_error: bool = False, before: Optional[JsonReader] = None, after: str = ""
) -> str:
    """Redact PII the model produced, leaving this vault's own tokens alone.

    In JSON text a marker at a number's place is written as a string, so the text stays JSON.
    `before` has read the text that came before this piece of a stream, `after` is held after it.

    A failed scan forwards the text; with `raise_on_error` the caller gets the exception.

    Reply text is not request text, so it is not charged to the request's scan budget
    (`metered=False`, here and in the other reply-side scans in this module).
    """
    if not text:
        return text
    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle

    try:
        spans = _model_values(text, vault, after)
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        # Deliberately NOT fail-closed, unlike the request path. Failing closed here
        # means emitting nothing to the client, which breaks the response for a
        # scanner error rather than for a leak. The text is forwarded and the failure
        # is logged, so the gap is visible rather than silent.
        # Type name only: a traceback renders the exception message, which can quote the text.
        logger.warning("Response PII scan failed (%s); forwarding unscanned text", type(exc).__name__)
        return text

    def _apply(source: str, found: list) -> str:
        # Built in one pass from the spans, which are sorted and do not overlap. Splicing
        # each marker into a list of characters was quadratic in the number of matches.
        markers = [(start, end, f"[{entity_type}_REDACTED]") for start, end, entity_type, _matched in found]
        if not markers:
            return source
        pieces: List[str] = []
        cursor = 0
        for start, end, marker in keep_reply_json(source, markers, before or JsonReader(), after):
            pieces.append(source[cursor:start])
            pieces.append(marker)
            cursor = end
        pieces.append(source[cursor:])
        return "".join(pieces)

    redacted = _apply(text, spans)

    # The request path normalizes before scanning; this path did not, so a zero-width
    # space or a fullwidth `@` inside a value passed straight through. Normalizing here
    # unconditionally is not an option because it shifts the offsets the spans point at.
    #
    # So: scan the raw text, then scan the normalized form as well. If normalizing
    # reveals PII the raw scan missed, the normalized-and-redacted text is what the
    # client gets. Text with nothing hidden in it takes neither branch and is returned
    # byte for byte.
    normalized = normalize_and_desmuggle(text)
    if normalized != text:
        try:
            normalized_spans = _model_values(normalized, vault)
        except Exception as exc:  # noqa: BLE001
            if raise_on_error:
                raise
            logger.warning("Normalized response scan failed (%s); forwarding raw scan", type(exc).__name__)
            return redacted
        # Compare OCCURRENCE COUNTS, not membership. The test used to be "does this
        # value appear anywhere in the raw text", which a duplicate defeats: a response
        # carrying both `bob@example.com` and its fullwidth-@ twin made that true for
        # every normalized match, so the raw result was returned and the obfuscated copy
        # reached the client, where it renders as an ordinary address.
        #
        # Normalization revealing something means strictly MORE matches of a value than
        # the raw scan found, which is true for the duplicate case and false for text
        # with nothing hidden in it.
        raw_counts = Counter(span[3] for span in spans)
        normalized_counts = Counter(span[3] for span in normalized_spans)
        if any(count > raw_counts[value] for value, count in normalized_counts.items()):
            return _apply(normalized, normalized_spans)

    return redacted


def redact_model_originated_tree(
    node: Any,
    vault: "Vault",
    skip_keys: frozenset = frozenset(),
    arguments: bool = False,
    raise_on_error: bool = False,
) -> Any:
    """Recursively redact model-originated PII in EVERY string a response carries.

    Shape-following walkers are how response redaction gets quietly bypassed. A walker
    that visits `message.content`, tool-call arguments and Anthropic `text` blocks looks
    complete against today's schemas and silently misses list-valued content parts,
    `refusal`, `reasoning_content`, and Anthropic `thinking` / `tool_use` inputs -- every
    one of them model-generated text that reaches the client. Each new provider field is
    then a leak until someone remembers to add it here.

    So the default is to scan, and the exception list is explicit: `_SSE_STRUCTURAL_KEYS`
    values are left alone because rewriting them changes what the response MEANS rather
    than what it discloses (an id, a model name, a finish_reason is not PII, and mangling
    them breaks clients for no privacy gain). This is the non-streaming counterpart of
    `_redact_sibling_strings`, which applies the same rule per SSE event.

    `skip_keys` exists for the streaming caller, whose ordered content channel is already
    handled by the retention buffer. The non-streaming caller passes nothing: there is no
    buffer, so content must be scanned here or not at all. `arguments` is True inside a tool
    call's decoded arguments, where a key named `logprobs` is the caller's own.
    `raise_on_error` is passed to the text scan.
    """
    if isinstance(node, dict):
        sealed = sealed_keys(node)
        out = {
            key: (
                value
                if key in _SSE_STRUCTURAL_KEYS or key in skip_keys or _is_sealed(key, value, sealed)
                else redact_model_originated_tree(
                    value, vault, skip_keys, arguments or key in ("input", "args", "arguments"), raise_on_error
                )
            )
            for key, value in node.items()
        }
        if not arguments and (node.get("logprobs") or node.get("logprobsResult")):
            match_text(out, out != node, lambda text: redact_model_originated_text(text, vault, raise_on_error))
        return out
    if isinstance(node, list):
        return [redact_model_originated_tree(item, vault, skip_keys, arguments, raise_on_error) for item in node]
    if isinstance(node, str):
        return redact_model_originated_text(node, vault, raise_on_error)
    return node


def _redact_across_join(tail: str, fragment: str, vault: Any) -> str:
    """Redact the part of a value that this fragment COMPLETES across an event boundary.

    `tail` is text already emitted on this JSON path, `fragment` is the text about to be
    emitted on it. Neither matched a detector alone -- that is why the leak exists -- but
    their concatenation does, and a client that appends the field reconstructs the value.

    The probe is a scratch view and is never emitted. Only spans that STRADDLE the join
    are acted on: a span lying wholly in `tail` was already emitted and cannot be recalled,
    and a span lying wholly in `fragment` is the caller's per-event scan's job and has
    already been handled by the time this runs. Redacting the completing half is enough,
    because the prefix was emitted precisely because nothing matched it; what the client
    keeps is a partial identifier, not a recoverable value. That residue is a documented
    reduction in disclosure, not an elimination of it.

    Both halves of the probe are clipped to the retention window, the same bound the
    ordered content channel holds back at its own emit boundary. A straddling span longer
    than that window is out of scope for the content channel too, and clipping is what
    keeps this constant-cost per path per event instead of proportional to field length.
    """
    if not tail or not fragment:
        return fragment
    window = settings.RESPONSE_PII_SCAN_WINDOW
    head = tail[-window:] if len(tail) > window else tail
    probe = head + (fragment[:window] if len(fragment) > window else fragment)
    join = len(head)

    try:
        spans = _model_values(probe, vault)
    except Exception as exc:  # noqa: BLE001
        # Same fail-open posture as `redact_model_originated_text`, and for the same
        # reason: a scanner error must not blank the client's response. Logged, not silent.
        # Type name only: a traceback renders the exception message, which can quote the text.
        logger.warning(
            "Cross-event sibling scan failed (%s); forwarding fragment unscanned", type(exc).__name__
        )
        return fragment

    # Every straddling span starts before the join, so they all cover the same prefix of
    # `fragment`; the one reaching furthest subsumes the rest and one slice replaces them
    # all. No per-character list is built on this path.
    furthest_end = -1
    entity = None
    for start, end, entity_type, _matched in spans:
        if start >= join or end <= join:
            continue
        if end > furthest_end:
            furthest_end = end
            entity = entity_type
    if entity is None:
        return fragment
    return f"[{entity}_REDACTED]{fragment[furthest_end - join:]}"


# The `jsonrpc` member of every JSON-RPC message. The protocol allows no other value.
_JSON_RPC_VERSION = "2.0"


class _SiblingPathTails:
    """Bounded, per-stream memory of what each sibling JSON path already emitted.

    Keyed by JSON PATH rather than by key name, because that is the only join a client
    actually performs: two events agreeing on `choices[0].delta.note` are the same field,
    while `note` under two different parents are two different fields and joining them
    would invent a value nobody ever sees.

    Bounded because the keys are upstream-chosen. Insertion order IS recency order here --
    `record` pops before it sets -- so the oldest key is the least recently seen and
    eviction is `next(iter(...))`. Evictions are counted and surfaced, never silent.
    """

    __slots__ = ("_tails", "_max_paths", "evictions")

    def __init__(self, max_paths: Optional[int] = None) -> None:
        self._tails: Dict[str, str] = {}
        self._max_paths = MAX_SIBLING_PATHS if max_paths is None else max_paths
        self.evictions = 0

    def __len__(self) -> int:
        return len(self._tails)

    @property
    def tracked_paths(self) -> tuple:
        """The paths currently held, oldest-seen first. For tests and diagnostics."""
        return tuple(self._tails)

    def scan(self, path: str, fragment: str, vault: Any) -> str:
        """Redacts what `fragment` completes on `path`, then remembers what it emits.

        One `pop` and one assignment per path per event, and one slice to build the tail.
        An empty fragment is not an emission and must not erase the tail: a provider that
        sends `""` on a field between two halves of a value would otherwise clear the very
        memory this exists for.

        The tail ACCUMULATES and is then clipped, rather than being replaced by the latest
        fragment. A value split three ways puts nothing usable in any single fragment, so a
        tail that remembered only the last one would never see the first, and the event
        that completes the value would probe a join that does not exist.
        """
        if not fragment:
            return fragment
        tails = self._tails
        # pop, not get: re-inserting below is what moves this path to the recency end.
        previous = tails.pop(path, "")
        if fragment == previous == _JSON_RPC_VERSION and path.endswith(".jsonrpc"):
            # One constant in every event, not a text that grows: "2.02.02.0" is no address.
            previous = ""
        emitted = _redact_across_join(previous, fragment, vault)
        window = settings.RESPONSE_PII_SCAN_WINDOW
        joined = previous + emitted
        tails[path] = joined[-window:] if len(joined) > window else joined
        if len(tails) > self._max_paths:
            self._evict_oldest()
        return emitted

    def _evict_oldest(self) -> None:
        tails = self._tails
        while len(tails) > self._max_paths:
            del tails[next(iter(tails))]
            self.evictions += 1
        logger.warning(
            "SSE stream exceeded %d tracked sibling JSON paths; evicted least-recently-seen "
            "(cross-event split detection is reduced on evicted paths)",
            self._max_paths,
        )
        try:
            from llm_shield_proxy.observability.metrics import (
                llm_shield_sse_sibling_paths_evicted_total,
            )

            llm_shield_sse_sibling_paths_evicted_total.inc()
        except Exception as exc:  # noqa: BLE001
            # Metrics must never be able to break a response stream.
            logger.debug("Could not record a sibling-path eviction (%s)", type(exc).__name__)


def _redact_sibling_strings(
    node: Any,
    buffer: "SSERehydrationBuffer",
    skip_content: bool = True,
    tails: Optional[_SiblingPathTails] = None,
    path: str = "",
    aside: AbstractSet[Tuple[int, str]] = frozenset(),
) -> Any:
    """Redact model-originated PII in event fields OTHER than the delta content.

    The content field is the ordered stream and is handled by the retention buffer, which
    reassembles values split across events. Everything else in the event JSON was
    previously forwarded untouched, so a value carried in a sibling field reached the
    client unscanned however obvious it was. Measured at LeakRate 1.00 for that carrier
    by the v2 conformance profile, against LeakRate 0.00 for delta content.

    This is the response-path counterpart of the deep request walk added in 1.5.1: the
    request body is walked recursively, and until now the response was not.

    `tails` closes the cross-event half of that gap. Sibling fields are still never
    buffered or delayed -- an arbitrary JSON field has no defined concatenation semantics,
    and withholding the tail of a field a client may treat as "last value wins" would
    delay or corrupt a value rather than protect one. Instead each path remembers a bounded
    tail of what it ALREADY emitted, and a fragment that completes a value across that
    boundary is redacted on its way out. See `_redact_across_join`.

    REMAINING LIMIT, still declared rather than hidden: the already-emitted prefix stays
    with the client. It is a partial identifier and not a recoverable value, but it is
    residue, and the fix is a reduction in disclosure rather than an elimination of it.
    Passing no `tails` keeps the older chunk-local behaviour, which is what the
    non-streaming callers want: they have no stream to join across.

    The token lists of log probabilities are dropped: the text they repeat is held back and
    leaves in other events.

    `aside` names the fields of this event a retention window scanned and restored, as
    (id of the object, key) while the event is alive: a field elsewhere with the same name
    is scanned.
    """
    if isinstance(node, dict):
        place = id(node)
        if (node.get("logprobs") or node.get("logprobsResult")) and not in_arguments(path):
            node = without_logprobs(node)
        sealed = sealed_keys(node)
        return {
            key: (
                value
                if key in _SSE_STRUCTURAL_KEYS
                or (skip_content and key in _BUFFERED_CHANNEL_KEYS)
                or (place, key) in aside
                or _is_sealed(key, value, sealed)
                # Structural keys are skipped BEFORE the path is extended, so an `id` or a
                # `model` never becomes a tracked path. They are stable across events, so
                # probing them would join a value to itself and match on every event.
                else _redact_sibling_strings(
                    value, buffer, skip_content, tails, f"{path}.{key}", aside
                )
            )
            for key, value in node.items()
        }
    if isinstance(node, list):
        # Keyed by the entry's own `index`, not its position. `choices[0]` can be index 0
        # in one event and index 1 in the next, and keying by position would then join
        # text from two different answers.
        return [
            _redact_sibling_strings(
                item,
                buffer,
                skip_content,
                tails,
                f"{path}[{_list_entry_identity(item, position)}]",
                aside,
            )
            for position, item in enumerate(node)
        ]
    if isinstance(node, str):
        # Chunk-local first: a value whole inside this fragment is redacted here, and the
        # cross-boundary probe then runs over the text as it will actually be EMITTED,
        # which is also what the path's tail must remember.
        emitted = buffer._redact_model_originated(node)
        if tails is not None:
            emitted = tails.scan(path, emitted, buffer.vault)
        return emitted
    return node


# What parse_lenient returns for text that is not JSON (None is a JSON value).
NOT_JSON: Any = object()
_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def one_line(text: str) -> str:
    """Restored text for a line of a stream: a value's own line breaks must not start a new line."""
    return _LINE_BREAK.sub(" ", text)


def _finite_or_none(number: str) -> Optional[float]:
    value = float(number)
    return value if math.isfinite(value) else None


def parse_lenient(text: str) -> Any:
    """JSON as common clients read it: what the strict reader refuses but Python's own parser takes.

    NaN, Infinity and numbers past the float range become null, and half a surrogate pair
    becomes U+FFFD, so the event can be written back as valid JSON. NOT_JSON when it is not.
    """
    try:
        loose = stdlib_json.loads(text, parse_constant=lambda _name: None, parse_float=_finite_or_none)
        clean = stdlib_json.dumps(loose, ensure_ascii=False)
        return json.loads(clean.encode("utf-16", "surrogatepass").decode("utf-16", "replace"))
    except (ValueError, RecursionError):
        return NOT_JSON


async def _parse_loose(data: str, large: int) -> Any:
    """Data the strict reader refused; past `large` characters the slow parser runs in a worker thread."""
    node = await asyncio.to_thread(parse_lenient, data) if len(data) > large else parse_lenient(data)
    if node is NOT_JSON:
        raise _UnreadEvent
    return node


def _is_json_body(text: str) -> bool:
    return text.lstrip()[:1] in ("{", "[") and parse_lenient(text) is not NOT_JSON


def repeats_a_key(data: str) -> bool:
    """True when an object in `data` holds one key twice: a parser keeps the last value, and the
    client may read the first, which nothing here has seen. Also when that cannot be told."""
    repeated = False

    def pairs(items: List[Tuple[str, Any]]) -> None:
        nonlocal repeated
        repeated = repeated or len({key for key, _ in items}) != len(items)

    try:
        stdlib_json.loads(data, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        return True
    return repeated


async def event_repeats_a_key(data: str) -> bool:
    """`repeats_a_key`, in a worker thread for a large event."""
    large = len(data) > 64 * 1024
    return await asyncio.to_thread(repeats_a_key, data) if large else repeats_a_key(data)


class _UpstreamPieces:
    """The upstream's pieces, with an empty one in between when `again` is set: lines already
    read are waiting to be handled. After the last piece, a line break when `ends_open()`: the
    last line is a whole JSON body with no line break of its own."""

    def __init__(self, source: AsyncIterator[bytes], ends_open: Callable[[], bool]) -> None:
        self._source = source.__aiter__()
        self._ends_open = ends_open
        self.again = False

    def __aiter__(self) -> "_UpstreamPieces":
        return self

    async def __anext__(self) -> bytes:
        if self.again:
            self.again = False
            return b""
        try:
            return await self._source.__anext__()
        except StopAsyncIteration:
            if self._ends_open():
                return b"\n"
            raise


class _EventBudget:
    """The output one event may restore to. Past it the stream ends (StreamCapacityExceeded)."""

    def __init__(self, limit: int) -> None:
        self.remaining = limit

    def rehydrate(self, vault: Any, text: str) -> str:
        limit = max(self.remaining, 0)
        try:
            if getattr(type(vault), "rehydrate", None) is Vault.rehydrate:
                out = vault.rehydrate(text, max_output_bytes=limit)
            else:
                out = vault.rehydrate(text)
        except ValueError as exc:
            if is_output_limit(exc):
                raise StreamCapacityExceeded("Rehydrated event exceeded maximum safe length") from exc
            raise
        if out != text:
            self.remaining -= len(out.encode("utf-8"))
            if self.remaining < 0:
                raise StreamCapacityExceeded("Rehydrated event exceeded maximum safe length")
        return out


def restore_unread_event(
    data: str, vault: Any, tails: _SiblingPathTails, max_output_bytes: int, canary: Optional[str], redact: bool
) -> str:
    """The data of an event no reader of its format could take, scanned and restored whole.

    `data` is the data of one line, and so is the result. An event that is JSON is scanned (with `redact`) and restored in every
    string, and always written again from what was read, never sent as received. An event that
    is not JSON is scanned and restored as text. It has no window, so a stand-in must be whole
    inside it; `tails` catches the second part of a value the model cuts across two such events.
    """
    if canary and body_holds_canary(data, canary):
        raise CanaryTripped("Canary token found in a stream event")
    try:
        node = json.loads(data)
    except json.JSONDecodeError:
        node = parse_lenient(data)
    text, is_json = data, isinstance(node, (dict, list, str))
    if is_json:
        # Imported here: that module builds on this one.
        from llm_shield_proxy.streaming.reply_restore import restore_reply

        try:
            if redact:
                node = _redact_sibling_strings(node, SSERehydrationBuffer(vault), skip_content=False, tails=tails)
            return event_json(restore_reply(node, vault, _EventBudget(max_output_bytes)))
        except StreamCapacityExceeded:
            raise
        except Exception as exc:  # noqa: BLE001  # nested too deep to walk: its text is handled below
            logger.warning("A stream event could not be restored by field (%s); restored as text", type(exc).__name__)
        text = event_json(node)
        if getattr(vault, "sent_url", ""):
            return one_line(text)  # which of its strings goes on with the open URL is not known
    if redact:
        text = tails.scan("", redact_model_originated_text(text, vault), vault)
    # Text that opens a JSON object or array gets the values escaped for a JSON string.
    as_json = (is_json or data.lstrip()[:1] in ("{", "[")) and hasattr(vault, "token_to_original")
    try:
        text = _EventBudget(max_output_bytes).rehydrate(json_escaped_vault(vault, is_json) if as_json else vault, text)
    except StreamCapacityExceeded:
        raise
    except Exception as exc:  # noqa: BLE001
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            raise
        # FAIL_OPEN: this event goes out scanned, with its stand-ins.
        logger.error("A stream event could not be restored (FAIL_OPEN): %s", type(exc).__name__)
    return text if text == data else one_line(text)


def restore_past_windows(
    windows: List["SSERehydrationBuffer"], past_url: str, vault: Any, restore: Callable[[Any], str]
) -> Tuple[str, str]:
    """An event that reaches the client without its windows (FAIL_OPEN): `restore(vault)`, and the
    URL its text leaves open. `past_url` is the one the last such event left open.

    The channel of its text is not known, so a URL that is open in any window counts as open
    before it, and one it leaves open counts for every window after it.
    """
    sent = next((window.sent_end for window in windows if window.url_is_open), past_url)
    if sent:
        vault = copy.copy(vault)
        vault.sent_url = sent
    text = restore(vault)
    from llm_shield_proxy.streaming.reply_restore import ReplyTooDeep, _strings_of

    node = parse_lenient(text)
    try:
        strings = [text] if node is NOT_JSON else [string for part in _strings_of(node) for string in part]
    except ReplyTooDeep:
        strings = [text]
    past_url = next(filter(None, (after_a_gap(sent + string, False) for string in strings)), "")
    for window in windows:
        window.forget_sent(past_url)
    return text, past_url


def drain_window(window: "SSERehydrationBuffer") -> str:
    """The text a window still holds, at the end of its channel.

    If restoring it fails, FAIL_OPEN sends it scanned, with its stand-ins, after the same check of
    its images that restored text gets.
    """
    try:
        return window.process_delta_text("", is_final=True)
    except StreamCapacityExceeded:
        raise
    except Exception as exc:  # noqa: BLE001
        if is_output_limit(exc):
            raise StreamCapacityExceeded("Rehydrated text exceeded maximum safe length") from None
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            raise
        logger.error("Held stream text could not be restored (FAIL_OPEN): %s", type(exc).__name__)
        text, image, mark = window.held
        window.held = ("", "", "")
        window.forget_sent()
        check = getattr(window.vault, "block_image_exfiltration", None)
        return check(mark + image + text)[len(mark) :] if check else text


class _BoundedOutputCoalescer:
    """Aggregate small output pieces without making write boundaries a memory risk."""

    _MAX_PARTS = 1024

    def __init__(self, byte_budget: int) -> None:
        if byte_budget <= 0:
            raise ValueError("SSE coalescing byte budget must be positive")
        self.byte_budget = byte_budget
        self._parts: list[bytes] = []
        self._size = 0

    def push(self, piece: bytes) -> tuple[bytes, ...]:
        if not piece:
            return ()

        if len(piece) > self.byte_budget:
            if self._parts:
                ready = b"".join(self._parts)
                self._parts.clear()
                self._size = 0
                # At most two references: the bounded aggregate and one
                # indivisible oversized line.
                return (ready, piece)
            # Do not copy, truncate, or split one encoded line merely to satisfy
            # the aggregation target.
            return (piece,)

        if self._parts and (
            self._size + len(piece) > self.byte_budget
            or len(self._parts) >= self._MAX_PARTS
        ):
            ready = b"".join(self._parts)
            self._parts.clear()
            self._parts.append(piece)
            self._size = len(piece)
            return (ready,)

        # Hot path: retain the already-encoded bytes object. No copy and no
        # temporary result collection is allocated before the empty return.
        self._parts.append(piece)
        self._size += len(piece)
        return ()

    def drain(self) -> tuple[bytes, ...]:
        if not self._parts:
            return ()
        ready = b"".join(self._parts)
        self._parts.clear()
        self._size = 0
        return (ready,)


# The longest piece of text a stream holds back because a Markdown image in it is not finished.
MAX_HELD_IMAGE = 2048


class SSERehydrationBuffer:
    """Sliding-window buffer preventing partial entity token leakage across SSE stream chunks."""

    MAX_TAG_LENGTH: int = 64

    def __init__(
        self, vault: Vault, max_output_bytes: Optional[int] = None, canary: Optional[str] = None
    ) -> None:
        self.vault: Vault = vault
        # Restored text not sent yet: a Markdown image that is not finished, whose address is
        # checked whole. `_mark` is the "!" sent last, which a "[" may make an image.
        self._image: str = ""
        self._mark: str = ""
        # The model's text not sent yet, as it came: nothing restored is kept here.
        self.content_buffer: str = ""
        # The end of the model's text already sent, from the start of a URL that is not complete.
        # A stand-in at the start of the buffer is read with what came before it, as in a whole
        # reply.
        self._sent_end: str = ""
        self.lexer: StreamingJSONLexer = StreamingJSONLexer()
        # The model's text already sent, read as JSON (response redaction only).
        self._json = JsonReader()
        self.max_output_bytes = max_output_bytes
        # The canary token, when the tripwire is on. A model streams it in pieces, one
        # JSON event per piece, so the raw-bytes check upstream of this never sees it
        # whole. It is matched here, in the decoded text, and any tail that could be its
        # start is held back so no part of it is emitted before the match.
        self.canary: Optional[str] = canary or None

    @property
    def is_holding(self) -> bool:
        """Whether text is not sent yet."""
        return bool(self.content_buffer or self._image)

    @property
    def image_is_open(self) -> bool:
        """Whether the text so far ends in a Markdown image that is not finished."""
        return bool(self._image or (self._mark and self.content_buffer.startswith("[")))

    @property
    def url_is_open(self) -> bool:
        """Whether the text sent so far ends in a URL, or in what can be the start of one."""
        sent = self._sent_end
        return bool(sent) and bool(URL_MAY_START.search(sent) or after_a_gap(sent, self.vault.json_text))

    @property
    def held(self) -> Tuple[str, str, str]:
        """The text not sent yet, to put back after an event that failed and is sent whole."""
        return self.content_buffer, self._image, self._mark

    @held.setter
    def held(self, state: Tuple[str, str, str]) -> None:
        self.content_buffer, self._image, self._mark = state

    @property
    def sent_end(self) -> str:
        return self._sent_end

    def forget_sent(self, past_url: str = "") -> None:
        """For text that reached the client past this buffer: what the buffer sent last is no
        longer what stands before its next text, which is read as the start of a text. A URL that
        is not complete stays open, and so does `past_url`, one that the other text left open."""
        self._sent_end = after_a_gap(self._sent_end, getattr(self.vault, "json_text", False)) or past_url

    def _hold_unfinished_image(self, restored: str, is_final: bool) -> str:
        """`restored` after the text held before it, with its images checked as in a whole reply,
        up to an image that is not finished. That one is held, up to MAX_HELD_IMAGE characters."""
        text, start = self.vault.check_images(self._mark + self._image + restored)
        if is_final:
            start = len(text)
        elif len(text) - start > MAX_HELD_IMAGE:
            # No image is finished from here on, so none is cut at a later "![".
            start = text.find("![", len(text) - MAX_HELD_IMAGE)
            start = len(text) if start < 0 else start
        sent = len(self._mark)
        self._image = text[max(start, sent) :]
        if start:
            self._mark = "!" if not self._image and text.endswith("!") else ""
        return text[sent:start]

    def _restore_start(self, retention_length: int, is_final: bool = False) -> str:
        """Restores the buffer up to the hold and keeps the rest, as it came."""
        restored, consumed = self.vault.restore_prefix(
            self.content_buffer,
            retention_length=retention_length,
            max_output_bytes=self.max_output_bytes,
            preceding=self._sent_end,
            more=not is_final,
        )
        # A vault without a token map (STATELESS_CRYPTO) has no image check of its own.
        if tokens := getattr(self.vault, "token_to_original", None):
            restored = self._hold_unfinished_image(restored, is_final)
        if tokens or tokens is None:
            sent = self._sent_end + self.content_buffer[:consumed]
            self._sent_end = text_to_keep(sent, self.vault.json_text)
            if len(self._sent_end) > 2 * MAX_OWN_URL:
                self._sent_end = without_middle(self._sent_end, text_before_next(sent), self.vault.json_text)
        if settings.ENABLE_RESPONSE_PII_REDACTION:
            self._json.read(self.content_buffer[:consumed])
        self.content_buffer = self.content_buffer[consumed:]
        return restored

    def _response_retention_length(self, text: str) -> int:
        """Characters to hold back so a detectable value cannot straddle the boundary.

        The last ``RESPONSE_PII_SCAN_WINDOW`` characters are held, not just the last word.
        Holding only the text after the last space let a value that contains spaces (a
        card or IBAN printed in groups) leave one group at a time whenever chunks ended at
        those spaces, as a one-token-per-event stream does: each group passed the scan
        alone. The cut is then moved forward to the end of the word it falls in, so a word
        is never split, and back to the start of any detected value it would cut, so a
        complete value is always scanned in one piece. A value is protected when it is at
        most the window long; that is the documented bound. The hold never exceeds twice the
        window, so a match that keeps growing cannot hold the stream back.
        """
        if not text:
            return 0
        window = settings.RESPONSE_PII_SCAN_WINDOW
        if len(text) <= window:
            return len(text)
        cut = len(text) - window
        if not text[cut - 1].isspace() and not text[cut].isspace():
            for index in range(cut, len(text)):
                if text[index].isspace():
                    cut = index
                    break
        from llm_shield_proxy.engines.pii_engine import pii_engine

        try:
            # Every detection, kept or not: the hold is the same with REDACTION_* settings.
            spans = pii_engine.detect_spans(text, metered=False, operator_choices=False)
        except Exception:  # noqa: BLE001
            # The prefix scan that follows fails the same way and logs it; holding the
            # window here keeps this path no worse than that one.
            return len(text) - cut
        # A value up to the window long that crosses the cut starts no earlier than this.
        # Never moving the cut back past it keeps the hold bounded: an open-ended match (a
        # digit run or encoded blob still growing) would otherwise pin the cut at its start,
        # and the buffer, and the rescan of it on every event, would grow with the stream.
        floor = max(0, len(text) - 2 * window)
        # A marker at a JSON number's place takes the place of the whole number, sign included.
        is_json = self._json.goes_on_as_json(text)
        moved = True
        while moved:
            moved = False
            for start, end, _entity_type, _matched in spans:
                if floor <= start < cut < end:
                    cut = start
                    moved = True
            if is_json and (start := number_start(text, cut, floor)) < cut:
                cut = start
                moved = True
        return len(text) - cut

    def _redact_model_originated(self, text: str, before: Optional[JsonReader] = None, after: str = "") -> str:
        """Delegate to the module-level scanner so the non-streaming path can reuse it."""
        return redact_model_originated_text(text, self.vault, before=before, after=after)

    def _calculate_retention_length(self, text: str) -> int:
        """Calculates the minimum trailing retention boundary needed for text."""
        if not text:
            return 0

        max_k = 0
        token_to_original = getattr(self.vault, "token_to_original", None)
        is_word_char = getattr(self.vault, "_is_word_char", None)
        # A Vault answers from a prefix index (cost bounded by its longest token); the
        # per-token loop below is kept for other vault types.
        tail_hold = getattr(self.vault, "tail_hold_length", None)
        if tail_hold is not None:
            max_k, token_to_original = tail_hold(text), None
        if token_to_original:
            for token in token_to_original:
                # Check prefix lengths up to min(len(text), len(token) - 1)
                limit = min(len(text), len(token) - 1)
                for k in range(limit, max_k, -1):
                    if text.endswith(token[:k]):
                        max_k = k
                        break

                # A COMPLETE token match sitting at the very tail of the buffer is
                # still boundary-ambiguous if the token ends in a word character:
                # more characters may arrive next chunk that extend it into a
                # longer, unrelated word (e.g. token "Maya" + next-chunk "ns" ->
                # legitimate word "Mayans"). Retain the full token until a
                # non-word character (or stream end) resolves the right boundary,
                # instead of rehydrating it prematurely.
                if is_word_char and len(token) <= len(text) and is_word_char(token[-1]) and text.endswith(token):
                    max_k = max(max_k, len(token))

        # A backslash at the end may start an escape ("\" now, "n" and a placeholder in the
        # next chunk). Emitting it alone would leave the "n" as a word character before the
        # placeholder, which is then not restored. Only when there is something to restore.
        if getattr(self.vault, "token_to_original", None):
            max_k = max(max_k, open_json_escape_length(text))

        if self.canary:
            # Written plainly or with JSON escapes, the start of the canary is never emitted.
            max_k = max(max_k, canary_hold_length(text, self.canary))

        # Check for partial stateless tokens for StatelessCryptoVault
        if type(self.vault).__name__ == "StatelessCryptoVault":
            last_bracket_idx = text.rfind("[")
            if last_bracket_idx != -1:
                suffix = text[last_bracket_idx:]
                prefix = STATELESS_TOKEN_PREFIX
                if prefix.startswith(suffix) or (suffix.startswith(prefix) and "]" not in suffix):
                    max_k = max(max_k, len(suffix))

        return max_k

    def process_delta_text(self, delta_text: str, is_final: bool = False) -> str:
        """Processes incoming delta text chunk and emits safe, rehydrated content."""
        # No span here. This runs once per SSE delta; a span here would emit one
        # span per token to any collector. rehydrate_sse_stream opens one span for
        # the whole stream.
        emitted_parts = []
        # A vault of another kind has its own `rehydrate`, which may take two arguments only:
        # it has no byte ceiling, and its output is checked before it is queued.
        stateless = type(self.vault).__name__ == "StatelessCryptoVault"
        one_pass = stateless or getattr(type(self.vault), "rehydrate", None) is Vault.rehydrate

        if delta_text:
            self.content_buffer += delta_text

            if self.canary and text_holds_canary(self.content_buffer, self.canary):
                raise CanaryTripped("Canary token found in the streamed reply")

            # Enforce maximum safety length on the buffer
            if len(self.content_buffer) > 64 * 1024:
                raise StreamCapacityExceeded("SSE buffer exceeded maximum safety threshold (backpressure protection)")

            # Fast path: with nothing to restore and no response scan, there is no work.
            # The response scan must still run when the vault is empty: a request that
            # carried no PII leaves the vault empty, and skipping here forwarded every
            # model-originated value except the held-back tail.
            token_to_original = getattr(self.vault, "token_to_original", None)
            idle = (
                token_to_original is not None
                and not token_to_original
                and type(self.vault).__name__ != "StatelessCryptoVault"
                and not settings.ENABLE_RESPONSE_PII_REDACTION
            )
            # Calculate dynamic prefix retention bound
            retention_length = self._calculate_retention_length(self.content_buffer)
            response_hold = 0
            if not idle and settings.ENABLE_RESPONSE_PII_REDACTION:
                # Widen the hold-back so a MODEL-originated value cannot straddle the
                # emit boundary. The vault bound covers only this session's own
                # tokens, and a value the model invented is not among them.
                retention_length = max(
                    retention_length, self._response_retention_length(self.content_buffer)
                )
                # Everything from here on is unscanned and must stay held below.
                response_hold = retention_length
                scanned_to = len(self.content_buffer) - retention_length
                if scanned_to > 0:
                    self.content_buffer = (
                        self._redact_model_originated(
                            self.content_buffer[:scanned_to], self._json, self.content_buffer[scanned_to:]
                        )
                        + self.content_buffer[scanned_to:]
                    )

            if one_pass:
                # What is restored is sent at once. The buffer keeps only the model's text: a
                # restored value is never read for a stand-in again, and the next delta's
                # hold is measured on the model's text alone.
                emitted_parts.append(self._restore_start(retention_length))
            else:
                # A vault of another kind returns one text: what it restored and what it
                # held. The hold is measured again on that text.
                if not idle:
                    self.content_buffer = self.vault.rehydrate(
                        self.content_buffer, retention_length=retention_length
                    )
                retention_length = self._calculate_retention_length(self.content_buffer)
                if settings.ENABLE_RESPONSE_PII_REDACTION:
                    # Redaction rewrote only the scanned prefix; the held tail is unchanged, so
                    # the same hold applies. Never shorter, or an unscanned suffix is emitted.
                    if not response_hold:
                        response_hold = self._response_retention_length(self.content_buffer)
                    retention_length = max(retention_length, response_hold)

                if retention_length == 0 or len(self.content_buffer) <= retention_length:
                    if retention_length == 0:
                        emitted_parts.append(self.content_buffer)
                        self.content_buffer = ""
                else:
                    emitted = self.content_buffer[:-retention_length]
                    self.content_buffer = self.content_buffer[-retention_length:]
                    self._json.read(emitted)
                    emitted_parts.append(emitted)

        if is_final and self.is_holding:
            # The retained tail has never been scanned. At end of stream no further
            # context is coming, so scan it now or it leaves the proxy unexamined --
            # which is exactly where a value deliberately placed at the end would sit.
            # This holds on the final call too: a caller that passes its last text with
            # `is_final=True` (the ext_proc body hook does) gets its tail scanned here.
            if settings.ENABLE_RESPONSE_PII_REDACTION:
                self.content_buffer = self._redact_model_originated(self.content_buffer, self._json)
            if one_pass:
                emitted_parts.append(self._restore_start(0, is_final=True))
            else:
                emitted_parts.append(self.vault.rehydrate(self.content_buffer, retention_length=0))
            self.content_buffer = ""
        if is_final:
            self._sent_end = self._mark = ""
            self._json = JsonReader()

        return "".join(emitted_parts)


async def rehydrate_sse_stream(
    raw_stream: AsyncIterator[bytes],
    vault: Any,
    watermark_text: Optional[str] = None,
    path: str = "v1/chat/completions",
    request_id: Optional[str] = None,
    client_format: str = "openai",
    hide_added_usage: bool = False,
    finish: Optional[Callable[[bytes], bytes]] = None,
) -> AsyncGenerator[bytes, None]:
    """Asynchronous generator consuming raw SSE bytes and yielding rehydrated SSE chunks.

    `client_format` is the API the CLIENT spoke. "openai" (the default) translates an
    Anthropic event stream into OpenAI chunks, for an OpenAI client the proxy routed to
    Anthropic. "anthropic" keeps Anthropic events as they are and restores values inside
    them, for a client of the Anthropic Messages API, whatever upstream answers it.

    `hide_added_usage` is True when the proxy, not the client, asked the provider for
    usage. Metering still reads it, but the client gets the stream the provider would have
    sent it without the request: no usage-only chunk and no `"usage": null` on a chunk
    that carries choices.

    `finish` is applied to each piece of output, last (see `json_rpc.py`).
    """
    native_anthropic = client_format == "anthropic"
    from llm_shield_proxy.security.attestation import StreamDigestReceipt

    # Imported here: that module builds on the classes above.
    from llm_shield_proxy.streaming.responses_api import (
        RESPONSES_INLINE_EVENT_CHARS,
        ResponsesStreamRestorer,
        is_responses_event,
    )

    session_id = getattr(vault, "session_id", "stateless-session")
    attestation = StreamDigestReceipt(session_id=session_id)

    async def _inner_stream() -> AsyncGenerator[bytes, None]:
        nonlocal watermark_text
        line_accumulator = ""
        client_disconnected = False
        stream_aborted = False
        max_line_length = settings.MAX_SSE_LINE_LENGTH
        # One accepted upstream line can contain a token representing data from
        # one accepted request. Allow that request-bounded value plus the input
        # line's own framing, but fail closed on repeated-token amplification.
        max_output_piece_bytes = settings.MAX_PAYLOAD_SIZE_BYTES + max_line_length
        # One retention window PER CHANNEL, not one per stream.
        buffers: Dict[_WindowKey, SSERehydrationBuffer] = {}
        # Choice indices that stream legacy completions (`choice.text`, no `delta`), so their
        # held-back text is flushed in that shape rather than as a chat delta.
        completion_choices: set = set()
        # Per-path memory for the sibling scan.
        sibling_tails = _SiblingPathTails()
        # One escaping view for the whole stream.
        json_vault: Any = None
        # reasoning_details windows -> (text field, the entry's identity fields), so a held
        # tail is flushed as an entry of the same type and index.
        reasoning_detail_shapes: Dict[_WindowKey, Tuple[str, Dict[str, Any]]] = {}
        # id, object, created and model of the provider's first chunk with choices. Held text
        # flushed in a chunk of its own carries them: openai-python's stream helper skips
        # a chunk whose object is not "chat.completion.chunk".
        chunk_envelope: Dict[str, Any] = {}

        def _channel_vault(key: _WindowKey) -> Any:
            """The vault a channel restores against: escaped for JSON, raw for prose."""
            nonlocal json_vault
            if key[1] is None or isinstance(key[1], str):
                return vault
            if json_vault is None:
                json_vault = json_escaped_vault(vault)
            return json_vault

        # FAIL_OPEN only: what each window held before the event being handled. An event that
        # fails is then sent whole, so its text is taken out of the windows again.
        held_before: Dict[_WindowKey, Tuple[str, str, str]] = {}
        # The URL the last such event left open (see `restore_past_windows`).
        past_url = ""

        def _buffer_for(key: _WindowKey) -> SSERehydrationBuffer:
            """The retention window for one channel, created on first sight."""
            existing = buffers.get(key)
            if existing is not None:
                return existing
            if len(buffers) >= MAX_STREAM_WINDOWS:
                # Fail closed. Reusing another channel's window here would reintroduce
                # exactly the splicing this keying exists to prevent.
                raise StreamCapacityExceeded(
                    f"SSE stream opened more than {MAX_STREAM_WINDOWS} retention windows"
                )
            created = SSERehydrationBuffer(
                _channel_vault(key), max_output_bytes=max_output_piece_bytes, canary=canary_token
            )
            created.forget_sent(past_url)
            buffers[key] = created
            return created

        def _sent_past_windows() -> None:
            """Text of no known channel reached the client on its own (see `forget_sent`)."""
            for window in buffers.values():
                window.forget_sent()
            responses_events.forget_sent()

        def _sent_past_window(key: _WindowKey, value: Any) -> None:
            """A channel's text in a shape its window does not read reached the client as `value`."""
            if value and key in buffers:
                buffers[key].forget_sent()

        def _flush_window(key: _WindowKey) -> str:
            """Drains one window, or returns empty if it was never opened."""
            window = buffers.get(key)
            return drain_window(window) if window is not None else ""

        def _tool_windows_of(choice_index: int) -> tuple:
            """This choice's tool-call windows, in tool-call index order."""
            return tuple(sorted(k for k in buffers if k[0] == choice_index and isinstance(k[1], int)))

        def _flush_tool_windows_into(
            delta: dict, choice_index: int, choice_position: int, drained: List[Tuple[int, Tuple[Any, ...]]]
        ) -> Optional[SSERehydrationBuffer]:
            """Empties this choice's tool-call windows INTO the event that finishes it.

            Where the restored text went is recorded in `drained` (choice position, path
            inside the delta).
            """
            flushed = None
            for key in _tool_windows_of(choice_index):
                remaining = _flush_window(key)
                if remaining:
                    position = _append_tool_arguments(delta, key[1], remaining)
                    drained.append((choice_position, ("tool_calls", position, "function", "arguments")))
                    flushed = buffers[key]
            return flushed

        def _flush_text_windows_into(
            delta: dict,
            choice_index: int,
            choice_position: int,
            windowed: List[Tuple[int, Tuple[Any, ...], str]],
            drained: List[Tuple[int, Tuple[Any, ...]]],
        ) -> Optional[SSERehydrationBuffer]:
            """Empties this choice's content and reasoning windows INTO the event that finishes it.

            Reasoning text added here is recorded in `windowed`, so the sibling sweep sets it
            aside as it does the rest of the event's reasoning. Every path that received
            restored text is recorded in `drained`.
            """
            flushed = None
            for key in sorted((k for k in buffers if k[0] == choice_index and not isinstance(k[1], int)), key=str):
                details = key in reasoning_detail_shapes
                name = "reasoning_details" if details else ("content" if key[1] is None else key[1])
                if delta.get(name) is not None and not isinstance(delta[name], list if details else str):
                    # The event holds another shape there (content parts, say). Its held
                    # text leaves at the end of the stream instead, as it did before.
                    continue
                remaining = _flush_window(key)
                if not remaining:
                    continue
                flushed = buffers[key]
                if details:
                    field, identity = reasoning_detail_shapes[key]
                    entries = delta.get("reasoning_details")
                    if not isinstance(entries, list):
                        entries = delta["reasoning_details"] = []
                    entries.append({**identity, field: remaining})
                    windowed.append((choice_position, ("reasoning_details", len(entries) - 1, field), remaining))
                    drained.append((choice_position, ("reasoning_details", len(entries) - 1, field)))
                    continue
                held = delta.get(name)
                delta[name] = (held if isinstance(held, str) else "") + remaining
                drained.append((choice_position, (name,)))
                if key[1] is not None:
                    windowed[:] = [w for w in windowed if w[:2] != (choice_position, (name,))]
                    windowed.append((choice_position, (name,), delta[name]))
            return flushed

        def _flush_all_windows() -> Iterator[bytes]:
            """Drains every window still open, one event per channel, tagged with its keys.

            Driven by the windows rather than by the last event seen: a choice that
            finished earlier is not named in the terminal event, and flushing only what
            that event carries would drop its held text and truncate its answer. Tool-call
            windows are normally already empty here, having been flushed into their
            finishing event; this is the net for a stream that stopped without one.
            """
            # Per choice: reasoning first, then content, then tool calls in ordinal order.
            def _order(k: _WindowKey) -> tuple:
                if isinstance(k[1], str):
                    return (k[0], 0, 0, k[1])
                if k[1] is None:
                    return (k[0], 1, 0, "")
                return (k[0], 2, k[1], "")

            for key in sorted(buffers, key=_order):
                remaining = _flush_window(key)
                if not remaining:
                    continue
                choice_index, tool_index = key
                if key in reasoning_detail_shapes:
                    # The held end of one reasoning_details entry, in that entry's own shape.
                    field, identity = reasoning_detail_shapes[key]
                    entry = {**identity, field: remaining}
                    flush_obj = {**chunk_envelope, "choices": [{"index": choice_index, "delta": {"reasoning_details": [entry]}}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if isinstance(tool_index, str):
                    flush_obj = {**chunk_envelope, "choices": [{"index": choice_index, "delta": {tool_index: remaining}}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if tool_index is None and choice_index in completion_choices:
                    flush_obj: dict = {**chunk_envelope, "choices": [{"index": choice_index, "text": remaining}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if tool_index is None:
                    delta: dict = {"content": remaining}
                else:
                    delta = {}
                    _append_tool_arguments(delta, tool_index, remaining)
                flush_obj = {**chunk_envelope, "choices": [{"index": choice_index, "delta": delta}]}
                yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()

        # Anthropic block index -> the OpenAI tool-call ordinal it translates to. Anthropic
        # numbers tool blocks in the same space as text blocks, so a reply whose first block
        # is prose would otherwise open a tool call at index 1 with no index 0 in front of
        # it. Clients concatenate by index, so ordinals are handed out densely from 0.
        anthropic_tool_ordinals: Dict[int, int] = {}

        def _anthropic_tool_ordinal(block_index: int) -> int:
            """The tool-call ordinal for one Anthropic content block, stable per stream.

            Past MAX_ANTHROPIC_TOOL_ORDINALS this RAISES, which the chunk handler turns
            into a fail-closed abort with an error event and a terminator. That is
            exactly what `_buffer_for` already does past MAX_STREAM_WINDOWS, and the two
            caps guard the same class of upstream: one inventing indices without limit.

            Two rejected alternatives, both of which traded this bug for a worse one:

            Recycling the last ordinal kept the stream well-formed but that ordinal
            already belongs to a real block, so every over-cap block shared its
            retention window and its client-visible tool-call index -- two distinct tool
            calls silently merged into one.

            Leaving the block untranslated avoided the merge but emitted a native
            Anthropic event into an OpenAI-shaped stream, which no client on that
            contract can parse, and dropped the block onto the chunk-local sweep, which
            has no cross-event retention -- so a value split across two `partial_json`
            fragments would not be caught.

            Refusing the stream is the only one of the three that keeps the output
            contract, the cross-event guarantee and the memory bound at once.
            """
            existing = anthropic_tool_ordinals.get(block_index)
            if existing is not None:
                return existing
            if len(anthropic_tool_ordinals) >= MAX_ANTHROPIC_TOOL_ORDINALS:
                raise StreamCapacityExceeded(
                    f"Anthropic stream opened more than {MAX_ANTHROPIC_TOOL_ORDINALS} "
                    "tool-block indices"
                )
            assigned = len(anthropic_tool_ordinals)
            anthropic_tool_ordinals[block_index] = assigned
            return assigned

        def _tool_call_line(ordinal: int, arguments: str, opener: Optional[dict] = None) -> str:
            """One OpenAI-shaped SSE line carrying a tool-call fragment.

            `opener` is the Anthropic `content_block` that started the call, and supplies
            the `id` and `name` an OpenAI client needs once, on the call's first event.
            """
            function: Dict[str, Any] = {"arguments": arguments}
            call: Dict[str, Any] = {"index": ordinal, "function": function}
            if opener is not None:
                call["id"] = opener.get("id")
                call["type"] = "function"
                function["name"] = opener.get("name")
            chunk = {
                "id": cached_id,
                "object": "chat.completion.chunk",
                "created": cached_created,
                "model": cached_model,
                "choices": [{"index": 0, "delta": {"tool_calls": [call]}}],
            }
            return f"data: {json.dumps(chunk).decode('utf-8')}"

        def _openai_chunk_line(delta: Dict[str, Any], finish: Any) -> str:
            """One OpenAI chunk for choice 0, for an Anthropic event that has no text of its own."""
            chunk = {
                "id": cached_id,
                "object": "chat.completion.chunk",
                "created": cached_created,
                "model": cached_model,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            return f"data: {json.dumps(chunk).decode('utf-8')}"

        # Anthropic-client streams: which block the text and thinking windows belong to,
        # and how many blocks the upstream opened (the watermark block goes after them).
        native_text_index = 0
        native_thinking_index = 0
        native_block_count = 0

        def _native_frame(body: dict) -> Tuple[str, str]:
            return (str(body["type"]), f"data: {json.dumps(body).decode('utf-8')}")

        def _native_tails(block_index: Optional[int]) -> List[Tuple[str, str]]:
            """The held text of one block (or of every block, for None) as its own deltas."""
            frames: List[Tuple[str, str]] = []
            if block_index is None or block_index == native_text_index:
                tail = _flush_window((0, None))
                if tail:
                    frames.append(_native_frame({
                        "type": "content_block_delta", "index": native_text_index,
                        "delta": {"type": "text_delta", "text": tail},
                    }))
            if block_index is None or block_index == native_thinking_index:
                tail = _flush_window((0, "thinking"))
                if tail:
                    frames.append(_native_frame({
                        "type": "content_block_delta", "index": native_thinking_index,
                        "delta": {"type": "thinking_delta", "thinking": tail},
                    }))
            for tool_block, ordinal in sorted(anthropic_tool_ordinals.items()):
                if block_index is not None and tool_block != block_index:
                    continue
                tail = _flush_window((0, ordinal))
                if tail:
                    frames.append(_native_frame({
                        "type": "content_block_delta", "index": tool_block,
                        "delta": {"type": "input_json_delta", "partial_json": tail},
                    }))
            return frames

        def _native_watermark_block() -> List[Tuple[str, str]]:
            """The watermark as a text block of its own, once, after the model's blocks."""
            nonlocal watermark_text, native_block_count
            if not watermark_text:
                return []
            index = native_block_count
            native_block_count += 1
            frames = [
                _native_frame({"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}}),
                _native_frame({"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": watermark_text}}),
                _native_frame({"type": "content_block_stop", "index": index}),
            ]
            watermark_text = ""
            return frames

        def _borrowed_window() -> SSERehydrationBuffer:
            """Any open window, for a scan scoped to the vault; a new one only when none is open.

            Past the window ceiling `_buffer_for` raises StreamCapacityExceeded: the stream
            ends rather than pass on an event that was not scanned.
            """
            window = next(iter(buffers.values()), None)
            if window is None:
                window = _buffer_for((0, None))
            return window

        def _native_line(event: Dict[str, Any], holder: Dict[str, Any], field: str, tails: Optional[_SiblingPathTails]) -> str:
            """A Messages event as its line. `holder[field]` went through its window; with response
            redaction on, every other field of the event is scanned here."""
            if settings.ENABLE_RESPONSE_PII_REDACTION:
                aside = {(id(holder), field)}
                event = _redact_sibling_strings(event, _borrowed_window(), skip_content=False, tails=tails, aside=aside)
            return f"data: {event_json(event)}"

        def _restore_whole(text: str) -> str:
            """A field that arrives whole in one event, restored under the stream's output bound."""
            try:
                if getattr(type(vault), "rehydrate", None) is Vault.rehydrate:
                    return vault.rehydrate(text, max_output_bytes=max_output_piece_bytes)
                return vault.rehydrate(text)
            except ValueError as exc:
                if "maximum safe length" in str(exc):
                    raise StreamCapacityExceeded("Rehydrated citation exceeded maximum safe length") from exc
                raise

        # A byte order mark before the first line is not part of it.
        decoder = codecs.getincrementaldecoder("utf-8-sig")(errors="replace")

        def _bounded_output(piece: bytes) -> bytes:
            if len(piece) > max_output_piece_bytes:
                raise StreamCapacityExceeded("Rehydrated SSE output exceeded maximum safe length")
            return piece

        cached_id = "chatcmpl-watermark"
        cached_object = "chat.completion.chunk"
        cached_created = 0
        cached_model = "unknown"
        is_anthropic_stream = False
        # True once `data: [DONE]` has gone out. An Anthropic stream sends none; an OpenAI
        # client routed to Anthropic gets one at the end.
        done_sent = False
        # The field lines of the event being read (`event:`, `id:`, `retry:`), held until
        # its `data:` line. A frame the proxy inserts before that event (a held-back tail)
        # is written first, with its own header, so each header stays with its own data.
        # Bounded by MAX_HELD_FIELD_LINES and MAX_HELD_FIELD_BYTES.
        held_fields: List[str] = _new_field_hold()
        held_bytes = 0
        upstream_pieces = _UpstreamPieces(raw_stream, lambda: _is_json_body(line_accumulator))
        stream_has_event_headers = False
        # True after a usage chunk the client did not ask for was dropped: the blank line
        # that ends its event goes with it.
        drop_blank_line = False

        def _take_held_fields() -> str:
            """The held field lines of the current event, ready to precede its data."""
            nonlocal held_bytes
            held = "".join(field + "\n" for field in held_fields)
            held_fields.clear()
            held_bytes = 0
            return held

        canary_token = settings.CANARY_TOKEN if settings.ENABLE_CANARY_TRIPWIRE else None
        canary_tail = ""
        canary_len = len(canary_token) if canary_token else 0
        responses_events = ResponsesStreamRestorer(vault, max_output_piece_bytes, canary_token, sibling_tails)

        async def _restore_failed_event(exc: Exception, data: str, received: str) -> str:
            """The line to send for an event the branches below could not handle.

            Text that is not JSON is handled whole. JSON that could not be handled ends the
            stream under FAIL_CLOSED: sent on its own it could complete, unseen, a value that
            began or ends in another event. FAIL_OPEN accepts that and sends it whole.
            """
            if not isinstance(exc, _UnreadEvent):
                if isinstance(exc, StreamCapacityExceeded) or settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
                    raise exc
                # Type name only: the message can quote the event.
                logger.warning("A stream event could not be handled (%s); restored whole", type(exc).__name__)
                for window_key, window in buffers.items():
                    window.held = held_before.get(window_key, ("", "", ""))
            return await _restore_unread(data, received, sibling_tails, failed=True)

        def _restore_past(data: str, _vault: Any, *args: Any) -> str:
            """`restore_unread_event` after what the windows sent."""
            nonlocal past_url
            windows = [*buffers.values(), *responses_events.windows()]
            text, past_url = restore_past_windows(
                windows, past_url, vault, lambda after_url: restore_unread_event(data, after_url, *args)
            )
            responses_events.past_url = past_url
            return text

        async def _restore_unread(data: str, received: str, tails: _SiblingPathTails, failed: bool = False) -> str:
            """`received` with `data`, the part of it that is not white space or a field name, restored."""
            restore = _restore_past if failed and data else restore_unread_event
            args = (data, vault, tails, max_output_piece_bytes, canary_token, settings.ENABLE_RESPONSE_PII_REDACTION)
            if len(data) > RESPONSES_INLINE_EVENT_CHARS:
                # As for a large Responses event: off the event loop, and awaited, so in order.
                restored = await asyncio.to_thread(restore, *args)
            else:
                restored = restore(*args)
            if restored == data:
                return received
            # The data is the end of the line but for white space.
            head, _, rest = received.rpartition(data)
            return head + restored + rest

        async def _restore_plain_line(line: str, stripped: str) -> str:
            """A line that is no `data:` line: a comment, an unknown field, or part of a reply that
            is not a stream. Its JSON is one event of many; its text belongs to no other line."""
            tails = _SiblingPathTails()
            if stripped[0] in "{[":
                tails = sibling_tails
                _sent_past_windows()
            return await _restore_unread(stripped, line, tails)

        def _responses_tails() -> Iterator[bytes]:
            """Held Responses API text, as delta events, for a stream that ends early."""
            for event_name, frame in responses_events.flush_all():
                header = f"event: {event_name}\n" if stream_has_event_headers else ""
                yield (header + frame + "\n\n").encode("utf-8")

        try:
            async for chunk in upstream_pieces:
                from llm_shield_proxy.api.main import app_state
                if app_state.is_draining:
                    import logging
                    logging.getLogger("llm_shield").warning("Pod is draining. Aborting stalled stream to emit WORM receipt.")
                    break

                # Lines produced from THIS upstream chunk, emitted in bounded writes.
                outgoing = _BoundedOutputCoalescer(max_line_length)
                # Start of the first unprocessed line in line_accumulator.
                line_offset = 0

                def _queue_output(piece: bytes) -> tuple[bytes, ...]:
                    return outgoing.push(_bounded_output(piece))

                try:
                    chunk_text = decoder.decode(chunk, final=False)

                    if canary_token:
                        if canary_token in chunk_text or (canary_tail and canary_token in (canary_tail + chunk_text[:canary_len - 1])):
                            import logging

                            from llm_shield_proxy.observability.audit import AuditLogger
                            logging.getLogger("llm_shield").critical("Canary Tripwire triggered in SSE stream. Aborting connection natively.")
                            AuditLogger.log_tripwire_event(
                                session_id=getattr(vault, "session_id", "ephemeral"),
                                path=path,
                                virtual_key_id=getattr(vault, "virtual_key_id", "unknown"),
                                request_id=request_id
                            )
                            # Abort means abort. Keeps the `finally` block from flushing.
                            stream_aborted = True
                            break
                        if chunk_text:
                            canary_tail = (canary_tail + chunk_text)[-(canary_len - 1):] if canary_len > 1 else ""

                    line_accumulator += chunk_text

                    if len(line_accumulator) > max_line_length:
                        raise StreamCapacityExceeded("Line accumulator exceeded maximum safe length (Slowloris protection)")

                    # Offset-based framing: split("\n", 1) per line re-copied the
                    # remainder each time, quadratic in lines per chunk.
                    while True:
                        newline_at = line_accumulator.find("\n", line_offset)
                        if newline_at == -1:
                            break
                        line = line_accumulator[line_offset:newline_at]
                        line_offset = newline_at + 1
                        stripped = line.strip()
                        # Frames this event must emit BEFORE itself, as (event name or
                        # None, data line). A name is written as the frame's own header when
                        # the upstream stream uses headers.
                        pre_lines: List[Tuple[Optional[str], str]] = []
                        # Bytes this event must emit before its pre_lines (held text drained
                        # ahead of a translated finishing chunk).
                        pre_pieces: List[bytes] = []
                        # True once a branch has written this Anthropic event as an OpenAI chunk.
                        translated_line = False

                        if stripped.startswith(":"):
                            # A comment pairs with nothing: written at once.
                            line = await _restore_plain_line(line, stripped)
                            for ready in _queue_output((line + "\n").encode("utf-8")):
                                yield ready
                            continue

                        if stripped and not stripped.startswith("data:"):
                            # A field of the event being read. Held, not written, so a frame
                            # inserted before this event cannot be written under its header.
                            if stripped.startswith("event:"):
                                stream_has_event_headers = True
                            elif not stripped.startswith(("id:", "retry:")):
                                line = await _restore_plain_line(line, stripped)
                            size = len(line.encode("utf-8")) + 1
                            if held_fields and (
                                len(held_fields) >= MAX_HELD_FIELD_LINES
                                or held_bytes + size > MAX_HELD_FIELD_BYTES
                            ):
                                # Past the bound: what is held goes out in order, unpaired.
                                for ready in _queue_output(_take_held_fields().encode("utf-8")):
                                    yield ready
                            if size > MAX_HELD_FIELD_BYTES:
                                for ready in _queue_output((line + "\n").encode("utf-8")):
                                    yield ready
                                continue
                            held_fields.append(line)
                            held_bytes += size
                            continue

                        # The space after `data:` is optional in the SSE spec.
                        sse_payload = stripped[5:].lstrip() if stripped.startswith("data:") else None
                        if sse_payload is not None:
                            drop_blank_line = False
                        if sse_payload is not None and sse_payload != "[DONE]":
                            drop_event = False
                            received = line
                            if settings.SHIELD_FAILURE_MODE == "FAIL_OPEN":
                                held_before.clear()
                                held_before.update((key, window.held) for key, window in buffers.items())
                            try:
                                # True once a branch has routed this event's content into a retention window.
                                scanned_line = False
                                # (choice position, path inside its delta) of each value a finishing
                                # choice took from its windows: restored text, not the model's.
                                drained_paths: List[Tuple[int, Tuple[Any, ...]]] = []
                                json_str = sse_payload
                                try:
                                    data_obj = json.loads(json_str)
                                except json.JSONDecodeError:
                                    data_obj = await _parse_loose(json_str, RESPONSES_INLINE_EVENT_CHARS)
                                if not isinstance(data_obj, dict):
                                    # A list or a string is no event of any format: a failed one.
                                    raise TypeError if isinstance(data_obj, (list, str)) else _UnreadEvent

                                if canary_token and "\\" in json_str and json_holds_canary(data_obj, canary_token):
                                    # Written with escapes in a field no window reads (a tool name, an id):
                                    # the raw-bytes check above cannot see it, the client will.
                                    raise CanaryTripped("Canary token found in a decoded stream event")

                                if isinstance(data_obj, dict) and data_obj.get("type") in (
                                    "message_start",
                                    "content_block_delta",
                                    "content_block_start",
                                ):
                                    is_anthropic_stream = True

                                if "id" in data_obj and cached_id == "chatcmpl-watermark":
                                    cached_id = data_obj.get("id", cached_id)
                                    cached_object = data_obj.get("object", cached_object)
                                    cached_created = data_obj.get("created", cached_created)
                                    cached_model = data_obj.get("model", cached_model)

                                # FinOps Stream Usage Extraction
                                if settings.ENABLE_FINOPS_METERING and "usage" in data_obj and isinstance(data_obj["usage"], dict):
                                    usage = data_obj["usage"]
                                    if usage:
                                        prompt_tokens = usage.get("prompt_tokens", 0)
                                        completion_tokens = usage.get("completion_tokens", 0)
                                        total_tokens = usage.get("total_tokens", 0)
                                        model = cached_model
                                        v_id = getattr(vault, "virtual_key_id", "default-tenant")
                                        s_id = getattr(vault, "session_id", None)

                                        def _record_sse_metrics(vk_id: str, mdl: str, p_tok: int, c_tok: int, t_tok: Any, sess_id: Optional[str]) -> None:
                                            try:
                                                from llm_shield_proxy.observability.metrics import (
                                                    llm_shield_tokens_total,
                                                )
                                                llm_shield_tokens_total.labels(virtual_key_id=vk_id, model=mdl, type="prompt").inc(p_tok)
                                                llm_shield_tokens_total.labels(virtual_key_id=vk_id, model=mdl, type="completion").inc(c_tok)
                                            except Exception as e:
                                                import logging
                                                logging.getLogger("llm_shield").error("Failed to record SSE token metrics (%s)", type(e).__name__)
                                            from llm_shield_proxy.observability.audit import AuditLogger
                                            AuditLogger.log_finops_metered(sess_id, vk_id, mdl, p_tok, c_tok, t_tok)

                                        if token_count(total_tokens) != 0:
                                            # Reference retained via app_state.background_tasks so
                                            # this can't be garbage-collected mid-flight.
                                            app_state.spawn_background_task(
                                                asyncio.to_thread(_record_sse_metrics, v_id, model, prompt_tokens, completion_tokens, total_tokens, s_id)
                                            )
                                if hide_added_usage and _is_usage_chunk(data_obj):
                                    # Read above for metering; the client did not ask for it.
                                    drop_event = True

                                # 1. OpenAI Chat Completion Delta
                                choices = data_obj.get("choices", [])
                                if is_responses_event(data_obj):
                                    # 0. OpenAI Responses API events, restored in their own shape.
                                    scanned_line = True
                                    if len(sse_payload) > RESPONSES_INLINE_EVENT_CHARS:
                                        # A large event (the whole answer again, in a .done event or
                                        # response.completed) is restored in a worker thread, off the
                                        # event loop. Awaited here, so no later event overtakes it.
                                        frames, restored_event = await asyncio.to_thread(
                                            responses_events.process, data_obj, settings.ENABLE_RESPONSE_PII_REDACTION
                                        )
                                    else:
                                        frames, restored_event = responses_events.process(
                                            data_obj, settings.ENABLE_RESPONSE_PII_REDACTION
                                        )
                                    pre_lines.extend(frames)
                                    if restored_event is not None:
                                        line = f"data: {event_json(restored_event)}"
                                elif choices and isinstance(choices, list):
                                    if hide_added_usage and "usage" in data_obj and data_obj["usage"] is None:
                                        # Only there because the proxy asked for usage.
                                        del data_obj["usage"]
                                    if not chunk_envelope:
                                        chunk_envelope.update(
                                            (k, data_obj[k]) for k in ("id", "object", "created", "model") if k in data_obj
                                        )
                                    # Every choice the event carries, not just the first.
                                    sibling_buffer = None
                                    # Reasoning text this event already sent through its window:
                                    # (choice position, path inside the delta, text). Set aside
                                    # from the sibling sweep below, as content is.
                                    windowed_reasoning: List[Tuple[int, Tuple[Any, ...], str]] = []
                                    # The other fields a window handled in this event, for the same
                                    # reason: (id of the object that holds the text, its key).
                                    aside: Set[Tuple[int, str]] = set()
                                    # Choices with log probabilities, and what they held as received.
                                    with_logprobs: List[Tuple[Dict[str, Any], str]] = []
                                    for choice_position, choice in enumerate(choices):
                                        if not isinstance(choice, dict):
                                            continue
                                        if choice.get("logprobs"):
                                            with_logprobs.append((choice, event_json(without_logprobs(choice))))
                                        # Legacy /v1/completions: the text is the choice's own
                                        # channel, and a finished choice takes its tail with it.
                                        if "delta" not in choice and isinstance(choice.get("text"), str):
                                            scanned_line = True
                                            choice_index = _entry_index(choice)
                                            completion_choices.add(choice_index)
                                            text_window = _buffer_for((choice_index, None))
                                            text = text_window.process_delta_text(choice["text"])
                                            if choice.get("finish_reason") is not None:
                                                text += _flush_window((choice_index, None))
                                            choice["text"] = text
                                            aside.add((id(choice), "text"))
                                            sibling_buffer = text_window
                                            continue
                                        delta = choice.get("delta")
                                        if not isinstance(delta, dict):
                                            continue
                                        choice_index = _entry_index(choice)
                                        if isinstance(delta.get("content"), str):
                                            scanned_line = True
                                            content_window = _buffer_for((choice_index, None))
                                            delta["content"] = content_window.process_delta_text(delta["content"])
                                            aside.add((id(delta), "content"))
                                            sibling_buffer = content_window
                                        else:
                                            _sent_past_window((choice_index, None), delta.get("content"))
                                        # Streamed reasoning is ordered prose too: one window per field.
                                        for reasoning_key in _REASONING_DELTA_KEYS:
                                            if isinstance(delta.get(reasoning_key), str):
                                                scanned_line = True
                                                reasoning_window = _buffer_for((choice_index, reasoning_key))
                                                delta[reasoning_key] = reasoning_window.process_delta_text(
                                                    delta[reasoning_key]
                                                )
                                                windowed_reasoning.append(
                                                    (choice_position, (reasoning_key,), delta[reasoning_key])
                                                )
                                                sibling_buffer = sibling_buffer or reasoning_window
                                            else:
                                                _sent_past_window((choice_index, reasoning_key), delta.get(reasoning_key))
                                        # reasoning_details entries: each entry's text is its own
                                        # ordered channel. Sealed entries are not touched.
                                        details = delta.get("reasoning_details")
                                        for detail_position, entry in enumerate(details if isinstance(details, list) else ()):
                                            if not isinstance(entry, dict) or _is_sealed_reasoning(entry):
                                                continue
                                            for field in _REASONING_DETAIL_TEXT_KEYS:
                                                if not isinstance(entry.get(field), str):
                                                    continue
                                                scanned_line = True
                                                detail_key = (
                                                    choice_index,
                                                    f"reasoning_details:{_list_entry_identity(entry, detail_position)}:{field}",
                                                )
                                                detail_window = _buffer_for(detail_key)
                                                reasoning_detail_shapes.setdefault(
                                                    detail_key,
                                                    (field, {k: entry[k] for k in _REASONING_DETAIL_IDENTITY_KEYS if k in entry}),
                                                )
                                                restored_detail = detail_window.process_delta_text(entry[field])
                                                entry[field] = restored_detail
                                                windowed_reasoning.append(
                                                    (choice_position, ("reasoning_details", detail_position, field), restored_detail)
                                                )
                                                sibling_buffer = sibling_buffer or detail_window
                                        # Tool arguments are model-generated text on their own ordered channel.
                                        for tool_index, function in _tool_argument_fragments(delta):
                                            if not isinstance(function["arguments"], str):
                                                _sent_past_window((choice_index, tool_index), function["arguments"])
                                                continue
                                            scanned_line = True
                                            tool_window = _buffer_for((choice_index, tool_index))
                                            function["arguments"] = tool_window.process_delta_text(
                                                function["arguments"]
                                            )
                                            aside.add((id(function), "arguments"))
                                            sibling_buffer = tool_window
                                        # A finished choice takes its held text and parses its
                                        # arguments now, inside this event: a client that builds
                                        # the message from the chunks may stop at the finish.
                                        if choice.get("finish_reason") is not None:
                                            text_drained = _flush_text_windows_into(
                                                delta, choice_index, choice_position, windowed_reasoning, drained_paths
                                            )
                                            drained = (
                                                _flush_tool_windows_into(delta, choice_index, choice_position, drained_paths)
                                                or text_drained
                                            )
                                            # Borrow the drained window rather than opening one.
                                            sibling_buffer = sibling_buffer or drained
                                        choice["delta"] = delta
                                    for choice, as_received in with_logprobs:
                                        # Tokens of a text that changed, or that is still held.
                                        index = _entry_index(choice)
                                        held = any(w.is_holding for key, w in buffers.items() if key[0] == index)
                                        changed = held or event_json(without_logprobs(choice)) != as_received
                                        match_text(choice, changed, _restore_whole)
                                    if sibling_buffer is None:
                                        # An event can carry only sibling fields.
                                        sibling_buffer = next(iter(buffers.values()), None)
                                        if sibling_buffer is None:
                                            try:
                                                sibling_buffer = _buffer_for((0, None))
                                            except ValueError:
                                                logger.warning(
                                                    "SSE window ceiling reached; sibling "
                                                    "fields in this event were not scanned"
                                                )
                                    if sibling_buffer is not None:
                                        if settings.ENABLE_RESPONSE_PII_REDACTION:
                                            # Sibling fields of the event. Text a window already
                                            # scanned and restored is set aside, or the sweep would
                                            # treat the caller's restored value as the model's.
                                            for c_pos, field_path, _text in windowed_reasoning:
                                                _container(choices[c_pos]["delta"], field_path).pop(field_path[-1], None)
                                            for c_pos, field_path in drained_paths:
                                                holder = _container(choices[c_pos]["delta"], field_path)
                                                aside.add((id(holder), field_path[-1]))
                                            data_obj = _redact_sibling_strings(
                                                data_obj, sibling_buffer, skip_content=False, tails=sibling_tails, aside=aside
                                            )
                                            scanned_line = True
                                            for c_pos, field_path, text in windowed_reasoning:
                                                _container(data_obj["choices"][c_pos]["delta"], field_path)[field_path[-1]] = text
                                        line = f"data: {event_json(data_obj)}"
                                elif data_obj.get("type") in ("message_delta", "message_stop") and native_anthropic:
                                    # A block the upstream never stopped still gets its held text,
                                    # and the watermark is a text block of its own, before the end.
                                    pre_lines.extend(_native_tails(None))
                                    pre_lines.extend(_native_watermark_block())
                                # 2. Anthropic Content Block Delta
                                elif "delta" in data_obj and isinstance(data_obj["delta"], dict):
                                    delta = data_obj["delta"]
                                    if "text" in delta and isinstance(delta["text"], str) and native_anthropic:
                                        # The client reads Anthropic events: the value is restored
                                        # in place and the event keeps its shape.
                                        scanned_line = True
                                        native_text_index = _entry_index(data_obj)
                                        delta["text"] = _buffer_for((0, None)).process_delta_text(delta["text"])
                                        line = _native_line(data_obj, delta, "text", sibling_tails)
                                    elif "text" in delta and isinstance(delta["text"], str):
                                        scanned_line = True
                                        raw_content = delta["text"]
                                        # One window for the whole Anthropic stream.
                                        rehydrated_content = _buffer_for((0, None)).process_delta_text(raw_content)
                                        translated_line = True
                                        openai_chunk = {
                                            "id": cached_id,
                                            "object": "chat.completion.chunk",
                                            "created": cached_created,
                                            "model": cached_model,
                                            "choices": [
                                                {
                                                    # An OpenAI client has one choice. The Anthropic
                                                    # index counts content blocks, not choices.
                                                    "index": 0,
                                                    "delta": {"content": rehydrated_content},
                                                }
                                            ],
                                        }
                                        line = f"data: {json.dumps(openai_chunk).decode('utf-8')}"
                                    elif isinstance(delta.get("partial_json"), str):
                                        # Anthropic streams tool input as `partial_json` fragments.
                                        scanned_line = True
                                        tool_ordinal = _anthropic_tool_ordinal(_entry_index(data_obj))
                                        restored = _buffer_for((0, tool_ordinal)).process_delta_text(
                                            delta["partial_json"]
                                        )
                                        if native_anthropic:
                                            delta["partial_json"] = restored
                                            line = _native_line(data_obj, delta, "partial_json", sibling_tails)
                                        else:
                                            translated_line = True
                                            line = _tool_call_line(tool_ordinal, restored)
                                    elif isinstance(delta.get("thinking"), str):
                                        # Streamed thinking is ordered prose: its own window, so a
                                        # value sent one token per event is scanned whole. The event
                                        # keeps its shape; the held tail leaves at the block's stop.
                                        scanned_line = True
                                        native_thinking_index = _entry_index(data_obj)
                                        delta["thinking"] = _buffer_for((0, "thinking")).process_delta_text(
                                            delta["thinking"]
                                        )
                                        if native_anthropic:
                                            line = _native_line(data_obj, delta, "thinking", sibling_tails)
                                        else:
                                            # An OpenAI client reads thinking as reasoning_content.
                                            translated_line = True
                                            line = _openai_chunk_line({"reasoning_content": delta["thinking"]}, None)
                                    elif native_anthropic and delta.get("type") == "citations_delta":
                                        # One whole citation per event: no window. With response
                                        # redaction on, the event is scanned first and the restored
                                        # values are not scanned again. Scanned whole, without the
                                        # cross-event tails: two citations are two objects, and joining
                                        # one's text to the next read a false value at the join.
                                        scanned_line = True
                                        citation_event = data_obj
                                        if settings.ENABLE_RESPONSE_PII_REDACTION:
                                            citation_event = _redact_sibling_strings(
                                                data_obj, _borrowed_window(), skip_content=False
                                            )
                                        citation_changed = restore_citation(
                                            citation_event["delta"].get("citation"), _restore_whole
                                        )
                                        if citation_changed or citation_event != data_obj:
                                            # Unchanged events keep the provider's bytes.
                                            line = f"data: {event_json(citation_event)}"
                                    else:
                                        pass  # Skip deltas carrying neither text nor tool input
                                # 3. Anthropic Content Block Start / Generic text delta
                                elif "content_block" in data_obj and isinstance(data_obj["content_block"], dict):
                                    cb = data_obj["content_block"]
                                    native_block_count = max(native_block_count, _entry_index(data_obj) + 1)
                                    if "text" in cb and isinstance(cb["text"], str) and native_anthropic:
                                        scanned_line = True
                                        native_text_index = _entry_index(data_obj)
                                        cb["text"] = _buffer_for((0, None)).process_delta_text(cb["text"])
                                        # No cross-event tails: a block's start is an object of its own, as a citation is.
                                        line = _native_line(data_obj, cb, "text", None)
                                    elif "text" in cb and isinstance(cb["text"], str):
                                        scanned_line = True
                                        raw_content = cb["text"]
                                        # Same single window as the delta branch above.
                                        rehydrated_content = _buffer_for((0, None)).process_delta_text(raw_content)
                                        translated_line = True
                                        openai_chunk = {
                                            "id": cached_id,
                                            "object": "chat.completion.chunk",
                                            "created": cached_created,
                                            "model": cached_model,
                                            "choices": [
                                                {
                                                    # An OpenAI client has one choice. The Anthropic
                                                    # index counts content blocks, not choices.
                                                    "index": 0,
                                                    "delta": {"content": rehydrated_content},
                                                }
                                            ],
                                        }
                                        line = f"data: {json.dumps(openai_chunk).decode('utf-8')}"
                                    elif cb.get("type") == "tool_use" and native_anthropic:
                                        # Registers the block's window; the event goes out as sent.
                                        _anthropic_tool_ordinal(_entry_index(data_obj))
                                    elif cb.get("type") == "tool_use":
                                        # Opens the call so the client learns its id and name once.
                                        scanned_line = True
                                        tool_ordinal = _anthropic_tool_ordinal(_entry_index(data_obj))
                                        translated_line = True
                                        line = _tool_call_line(tool_ordinal, "", opener=cb)
                                    else:
                                        pass  # Skip start blocks carrying neither
                                elif data_obj.get("type") == "content_block_stop" and native_anthropic:
                                    # Everything held for this block leaves inside it, before its stop.
                                    pre_lines.extend(_native_tails(_entry_index(data_obj)))
                                elif data_obj.get("type") == "content_block_stop":
                                    # This block's arguments are complete here.
                                    stopped = anthropic_tool_ordinals.get(_entry_index(data_obj))
                                    thinking_tail = _flush_window((0, "thinking"))
                                    if thinking_tail and is_anthropic_stream:
                                        pre_lines.append(
                                            (None, _openai_chunk_line({"reasoning_content": thinking_tail}, None))
                                        )
                                    elif thinking_tail:
                                        thinking_event = {
                                            "type": "content_block_delta",
                                            "index": data_obj.get("index", 0),
                                            "delta": {"type": "thinking_delta", "thinking": thinking_tail},
                                        }
                                        pre_lines.append(
                                            ("content_block_delta", f"data: {json.dumps(thinking_event).decode('utf-8')}")
                                        )
                                    if stopped is not None:
                                        stopped_tail = _flush_window((0, stopped))
                                        if stopped_tail:
                                            # OpenAI-shaped, so it takes no Anthropic header.
                                            pre_lines.append((None, _tool_call_line(stopped, stopped_tail)))
                                elif data_obj.get("type") in ("message_stop", "message_delta", "ping"):
                                    pass  # We let [DONE] be handled at stream end

                                if (
                                    not native_anthropic
                                    and is_anthropic_stream
                                    and isinstance(data_obj.get("type"), str)
                                    and data_obj["type"] in _ANTHROPIC_EVENT_TYPES
                                ):
                                    # An OpenAI client routed to Anthropic reads OpenAI chunks
                                    # only: no `event:` header, and no Anthropic-shaped event.
                                    _take_held_fields()
                                    event_type = data_obj.get("type")
                                    if event_type == "message_start":
                                        scanned_line = True
                                        message = data_obj.get("message")
                                        if isinstance(message, dict):
                                            if isinstance(message.get("id"), str):
                                                cached_id = message["id"]
                                            if isinstance(message.get("model"), str):
                                                cached_model = message["model"]
                                        chunk_envelope.update({
                                            "id": cached_id,
                                            "object": "chat.completion.chunk",
                                            "created": cached_created,
                                            "model": cached_model,
                                        })
                                        line = _openai_chunk_line({"role": "assistant", "content": ""}, None)
                                    elif event_type == "message_delta":
                                        # Held text leaves before the chunk that finishes the choice.
                                        scanned_line = True
                                        pre_pieces.extend(_flush_all_windows())
                                        delta_obj = data_obj.get("delta")
                                        stop_reason = delta_obj.get("stop_reason") if isinstance(delta_obj, dict) else None
                                        line = _openai_chunk_line({}, openai_finish_reason(stop_reason))
                                    elif event_type == "error":
                                        # Kept as it came, without its header: an OpenAI client
                                        # raises on a chunk that carries `error`.
                                        pass
                                    elif not translated_line:
                                        # content_block_stop, message_stop, ping, and blocks with
                                        # no OpenAI form. What a stop releases is in pre_lines.
                                        scanned_line = True
                                        drop_event = True

                                # Scan by default. The branches above route the shapes we know.
                                if (
                                    not scanned_line
                                    and settings.ENABLE_RESPONSE_PII_REDACTION
                                ):
                                    # This scan is vault-scoped, so ANY open window answers.
                                    # Calling `_buffer_for` directly could trip the
                                    # fail-closed window cap on finishing events, abruptly
                                    # cutting off completing streams. We borrow an existing
                                    # window instead.
                                    sweep_buffer = next(iter(buffers.values()), None)
                                    if sweep_buffer is None:
                                        try:
                                            sweep_buffer = _buffer_for((0, None))
                                        except ValueError:
                                            logger.warning(
                                                "SSE window ceiling reached; this event was "
                                                "not scanned"
                                            )
                                    if sweep_buffer is not None:
                                        # With the per-path tails, so a value this shape carries
                                        # across events is caught at the join, not only whole.
                                        swept = _redact_sibling_strings(
                                            data_obj, sweep_buffer, skip_content=False, tails=sibling_tails
                                        )
                                        if swept != data_obj:
                                            line = f"data: {event_json(swept)}"
                                if (
                                    line is received
                                    and not drop_event
                                    and settings.ENABLE_RESPONSE_PII_REDACTION
                                    and await event_repeats_a_key(sse_payload)
                                ):
                                    # Written again from what was scanned.
                                    line = f"data: {event_json(data_obj)}"
                            except Exception as exc:  # noqa: BLE001
                                line = await _restore_failed_event(exc, sse_payload, received)
                                # Held text this event had released is back in its window, but
                                # for Responses text: those windows are closed, so it goes out.
                                pre_lines = [pre for pre in pre_lines if (pre[0] or "").startswith("response.")]
                                pre_pieces.clear()

                            for pre_piece in pre_pieces:
                                for ready in _queue_output(pre_piece):
                                    yield ready
                            for pre_event, pre_line in pre_lines:
                                # A frame of its own: its own header, its own blank line.
                                header = f"event: {pre_event}\n" if pre_event and stream_has_event_headers else ""
                                for ready in _queue_output((header + pre_line + "\n\n").encode("utf-8")):
                                    yield ready
                            if drop_event:
                                # Its field lines and the blank line after it go with it.
                                _take_held_fields()
                                drop_blank_line = True
                                continue
                            for ready in _queue_output((_take_held_fields() + line + "\n").encode("utf-8")):
                                yield ready
                        elif sse_payload == "[DONE]":
                            done_sent = True
                            # With or without the optional space after `data:`. Held text
                            # leaves before it: a client stops reading at [DONE].
                            if native_anthropic:
                                # Anthropic events, each with its own header, before the signal.
                                for event_name, frame in _native_tails(None) + _native_watermark_block():
                                    header = f"event: {event_name}\n" if stream_has_event_headers else ""
                                    for ready in _queue_output((header + frame + "\n\n").encode("utf-8")):
                                        yield ready
                            for flush_piece in _responses_tails():
                                for ready in _queue_output(flush_piece):
                                    yield ready
                            # Flush every choice's window BEFORE yielding the [DONE] signal
                            for flush_piece in _flush_all_windows():
                                for ready in _queue_output(flush_piece):
                                    yield ready

                            if watermark_text:
                                if is_anthropic_stream:
                                    anthropic_chunk = {
                                        "id": cached_id,
                                        "object": "chat.completion.chunk",
                                        "created": cached_created,
                                        "model": cached_model,
                                        "choices": [
                                            {"index": 0, "delta": {"content": watermark_text}, "finish_reason": None}
                                        ],
                                    }
                                    watermark_piece = (
                                        f"data: {json.dumps(anthropic_chunk).decode('utf-8')}\n\n".encode()
                                    )
                                else:
                                    watermark_obj = {
                                        "id": cached_id,
                                        "object": cached_object,
                                        "created": cached_created,
                                        "model": cached_model,
                                        "choices": [
                                            {"index": 0, "delta": {"content": watermark_text}, "finish_reason": None}
                                        ],
                                    }
                                    watermark_piece = (
                                        f"data: {json.dumps(watermark_obj).decode('utf-8')}\n\n".encode()
                                    )
                                for ready in _queue_output(watermark_piece):
                                    yield ready
                                watermark_text = ""  # prevent double yield

                            for ready in _queue_output((_take_held_fields() + line + "\n").encode("utf-8")):
                                yield ready
                        elif drop_blank_line and not stripped:
                            drop_blank_line = False
                        else:
                            # A blank line ends the event; any other data line is its own.
                            for ready in _queue_output((_take_held_fields() + line + "\n").encode("utf-8")):
                                yield ready

                    line_accumulator = line_accumulator[line_offset:]
                    line_offset = 0

                    for ready in outgoing.drain():
                        yield ready

                except Exception as e:
                    import logging

                    # Lines before the offset were already handled.
                    line_accumulator = line_accumulator[line_offset:]
                    line_offset = 0

                    if isinstance(e, CanaryTripped):
                        # Same as the raw-bytes match above: abort, emit nothing more.
                        from llm_shield_proxy.observability.audit import AuditLogger

                        logging.getLogger("llm_shield").critical(
                            "Canary Tripwire triggered in SSE content. Aborting connection natively."
                        )
                        AuditLogger.log_tripwire_event(
                            session_id=getattr(vault, "session_id", "ephemeral"),
                            path=path,
                            virtual_key_id=getattr(vault, "virtual_key_id", "unknown"),
                            request_id=request_id,
                        )
                        stream_aborted = True
                        # What was queued before the match is already restored and safe: the
                        # canary's possible start is held back in the window, never queued.
                        for ready in outgoing.drain():
                            yield ready
                        return

                    buffered = outgoing.drain()
                    if buffered:
                        # Already rehydrated and safe.
                        for ready in buffered:
                            yield ready

                    # A deliberate safety limit is never forgiven by FAIL_OPEN.
                    # Limits bound work an upstream controls; treating them as ordinary
                    # failures turns them into a redaction bypass (e.g., opening 257 choice
                    # indices to flip the handler into raw passthrough).
                    capacity_breach = isinstance(e, StreamCapacityExceeded)
                    if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED" or capacity_breach:
                        # Type name only.
                        logging.getLogger(__name__).error(
                            "Streaming rehydration failed (%s): %s",
                            "capacity" if capacity_breach else "FAIL_CLOSED",
                            type(e).__name__,
                        )
                        stream_aborted = True
                        # Fail closed, but not silently.
                        error_event = {
                            "error": {
                                "message": (
                                    "The response stream was stopped by LLM-Shield-Proxy "
                                    "because it could not be safely processed."
                                ),
                                "type": "shield_stream_aborted",
                                "code": "stream_aborted",
                            }
                        }
                        yield f"data: {json.dumps(error_event).decode('utf-8')}\n\n".encode()
                        yield b"data: [DONE]\n\n"
                        return
                    else:
                        logging.getLogger(__name__).error(
                            "Streaming rehydration failed (FAIL_OPEN): %s", type(e).__name__
                        )
                        # Only the event that failed is given up, with its field lines and its
                        # blank line. Lines already read after it are handled next.
                        _take_held_fields()
                        drop_blank_line = True
                        upstream_pieces.again = "\n" in line_accumulator
                        continue

        except (GeneratorExit, asyncio.CancelledError):
            client_disconnected = True
            raise
        finally:
            if not client_disconnected and not stream_aborted:
                trailing_text = decoder.decode(b"", final=True)
                if trailing_text:
                    line_accumulator += trailing_text

                if held_fields:
                    # Fields of an event whose data never came: closed with a blank line,
                    # so nothing flushed below is written under them.
                    yield (_take_held_fields() + "\n").encode("utf-8")

                if native_anthropic:
                    # An upstream that ended without message_stop: held text and the
                    # watermark still leave as Anthropic events.
                    for event_name, frame in _native_tails(None) + _native_watermark_block():
                        header = f"event: {event_name}\n" if stream_has_event_headers else ""
                        yield (header + frame + "\n\n").encode("utf-8")

                for flush_piece in _responses_tails():
                    yield flush_piece
                for flush_piece in _flush_all_windows():
                    yield flush_piece

                if watermark_text:
                    if is_anthropic_stream:
                        anthropic_chunk = {
                            "id": cached_id,
                            "object": "chat.completion.chunk",
                            "created": cached_created,
                            "model": cached_model,
                            "choices": [{"index": 0, "delta": {"content": watermark_text}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(anthropic_chunk).decode('utf-8')}\n\n".encode()
                    else:
                        watermark_obj = {
                            "id": cached_id,
                            "object": cached_object,
                            "created": cached_created,
                            "model": cached_model,
                            "choices": [{"index": 0, "delta": {"content": watermark_text}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(watermark_obj).decode('utf-8')}\n\n".encode()
                    watermark_text = ""

                if is_anthropic_stream and not native_anthropic and not done_sent:
                    # The OpenAI stream's end, after everything held and the watermark.
                    yield b"data: [DONE]\n\n"

                if line_accumulator:
                    # An upstream that stops mid-line leaves a fragment here.
                    logger.warning(
                        "Upstream stream ended mid-line; dropped %d unterminated bytes "
                        "rather than forwarding them unscanned",
                        len(line_accumulator.encode("utf-8")),
                    )
                    line_accumulator = ""

    # One span for the whole stream, replacing one span per delta.
    flush_span = tracer.start_span("buffer_flush")
    emitted_chunks = 0
    try:
        async for outgoing_chunk in _inner_stream():
            emitted_chunks += 1
            if finish is not None:
                outgoing_chunk = finish(outgoing_chunk)
            attestation.update(outgoing_chunk)
            yield outgoing_chunk
    finally:
        try:
            flush_span.set_attribute("sse.emitted_chunks", emitted_chunks)
        finally:
            flush_span.end()
        attestation.emit_audit_receipt()
