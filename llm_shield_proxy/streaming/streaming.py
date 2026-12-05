"""Enterprise Zero-Leakage Streaming & SSE Rehydration Engine.

Implements prefix-free sliding-window buffering for Server-Sent Events (SSE) streams,
using bounded cross-chunk matching for supported bracketed
and realistic synthetic unbracketed entities.
"""

from __future__ import annotations

import asyncio
import codecs
import logging
import time
from collections import Counter
from typing import Any, AsyncGenerator, AsyncIterator, Dict, Iterator, List, Optional, Tuple, cast

import orjson as json

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.crypto_vault import TOKEN_PREFIX as STATELESS_TOKEN_PREFIX
from llm_shield_proxy.engines.reply_restore import restore_leaves, restore_responses_event
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability.tracing import tracer
from llm_shield_proxy.streaming.json_lexer import StreamingJSONLexer

logger = logging.getLogger(__name__)

class StreamCapacityExceeded(ValueError):
    """A deliberate safety limit was hit, which must never be forgiven by FAIL_OPEN."""


class CanaryTripped(StreamCapacityExceeded):
    """The canary token appeared in the decoded reply text. Never forgiven by FAIL_OPEN."""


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

# Other chat-delta fields that stream prose, by path inside the delta: a refusal, and the
# transcript of an audio reply. Each is an ordered channel with its own window, keyed by
# the joined path.
_CHAT_PROSE_DELTA_PATHS = (("refusal",), ("audio", "transcript"))

# The text fields of one streamed `reasoning_details` entry, and the fields that say which
# entry it is. Each entry's text is an ordered channel with its own window.
_REASONING_DETAIL_TEXT_KEYS = ("text", "summary")
_REASONING_DETAIL_IDENTITY_KEYS = ("type", "index", "id", "format")


def _container(root: Any, path: Tuple[Any, ...]) -> Any:
    """The object that holds the last key of `path`, below `root`."""
    for step in path[:-1]:
        root = root[step]
    return root


def _is_sealed_reasoning(entry: dict) -> bool:
    """Encrypted reasoning the provider verifies byte for byte. Never rewritten."""
    kind = entry.get("type")
    return isinstance(kind, str) and kind.endswith("encrypted")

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

# A retention window's identity: `(choice index, tool-call index or None)`.
_WindowKey = tuple

# OpenAI Responses API delta events, and whether the text they stream is JSON (so a
# restored value is escaped). Each (event type, item, part) is one ordered channel.
_RESPONSES_DELTA_EVENTS = {
    "response.output_text.delta": False,
    "response.refusal.delta": False,
    "response.reasoning_summary_text.delta": False,
    "response.reasoning_text.delta": False,
    "response.function_call_arguments.delta": True,
    "response.mcp_call_arguments.delta": True,
    "response.custom_tool_call_input.delta": False,
    "response.code_interpreter_call_code.delta": False,
}
_RESPONSES_CHANNEL_KEYS = ("item_id", "output_index", "content_index", "summary_index")
# Events after which no Responses channel streams again.
_RESPONSES_FINAL_EVENTS = frozenset({"response.completed", "response.failed", "response.incomplete", "error"})


# Anthropic Messages stream events, translated into Chat Completions chunks for an
# OpenAI client.
_ANTHROPIC_STREAM_EVENTS = frozenset(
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

# Anthropic stop_reason -> Chat Completions finish_reason.
_ANTHROPIC_FINISH_REASONS = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "pause_turn": "stop",
    "max_tokens": "length",
    "model_context_window_exceeded": "length",
    "tool_use": "tool_calls",
    "refusal": "content_filter",
}


def _dict_field(node: Dict[str, Any], key: str) -> Dict[str, Any]:
    """`node[key]` when it is an object, else an empty one."""
    value = node.get(key)
    return value if isinstance(value, dict) else {}


def _is_responses_event(data_obj: Any) -> bool:
    kind = data_obj.get("type") if isinstance(data_obj, dict) else None
    return isinstance(kind, str) and (kind.startswith("response.") or (kind == "error" and "sequence_number" in data_obj))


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
    """Yields `(tool-call index, function object)` for each argument fragment in a delta."""
    for entry in (delta.get("tool_calls") if isinstance(delta, dict) else None) or ():
        if not isinstance(entry, dict):
            continue
        function = entry.get("function")
        if isinstance(function, dict) and isinstance(function.get("arguments"), str):
            yield _entry_index(entry), function


def _json_string_body(value: str) -> str:
    """`value` as it must appear INSIDE a JSON string, without the quotes."""
    return json.dumps(value).decode("utf-8")[1:-1]


class _JsonStringVaultView:
    """A vault whose restored values are escaped for a JSON string context."""

    # Bound as a class attribute so `type(vault).rehydrate is Vault.rehydrate` still
    # holds and `SSERehydrationBuffer._rehydrate` keeps passing its byte ceiling.
    rehydrate = Vault.rehydrate

    def __init__(self, vault: Any) -> None:
        self._vault = vault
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


def json_escaped_vault(vault: Any) -> Any:
    """A vault whose restored values are escaped for a JSON string context."""
    return _JsonStringVaultView(vault)


def _append_tool_arguments(delta: dict, tool_index: int, text: str) -> None:
    """Appends flushed `arguments` text to a delta, on the tool call that owns it."""
    entries = delta.get("tool_calls")
    if not isinstance(entries, list):
        entries = []
        delta["tool_calls"] = entries
    for entry in entries:
        if not isinstance(entry, dict) or _entry_index(entry) != tool_index:
            continue
        function = entry.get("function")
        if not isinstance(function, dict):
            continue
        # Appended rather than assigned: a fragment for this call may already have been
        # restored into this same event, and the flush belongs after it.
        function["arguments"] = f"{function.get('arguments', '')}{text}"
        return
    entries.append({"index": tool_index, "function": {"arguments": text}})


def redact_model_originated_text(text: str, vault: "Vault") -> str:
    """Redact PII the model produced, leaving this vault's own tokens alone.

    Reply text is not request text, so it is not charged to the request's scan budget
    (`metered=False`, here and in the other reply-side scans in this module).
    """
    if not text:
        return text
    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, pii_engine

    try:
        spans = pii_engine.detect_spans(text, metered=False)
    except Exception as exc:  # noqa: BLE001
        # Deliberately NOT fail-closed, unlike the request path. Failing closed here
        # means emitting nothing to the client, which breaks the response for a
        # scanner error rather than for a leak. The text is forwarded and the failure
        # is logged, so the gap is visible rather than silent.
        # Type name only: a traceback renders the exception message, which can quote the text.
        logger.warning("Response PII scan failed (%s); forwarding unscanned text", type(exc).__name__)
        return text

    known = getattr(vault, "token_to_original", None) or {}

    def _apply(source: str, found: list) -> str:
        # Built in one pass from the spans, which are sorted and do not overlap. Splicing
        # each marker into a list of characters was quadratic in the number of matches.
        pieces: List[str] = []
        cursor = 0
        for start, end, entity_type, matched_text in found:
            if matched_text in known:
                continue
            pieces.append(source[cursor:start])
            pieces.append(f"[{entity_type}_REDACTED]")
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
            normalized_spans = pii_engine.detect_spans(normalized, metered=False)
        except Exception as exc:  # noqa: BLE001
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
        raw_counts = Counter(span[3] for span in spans if span[3] not in known)
        normalized_counts = Counter(
            span[3] for span in normalized_spans if span[3] not in known
        )
        if any(count > raw_counts[value] for value, count in normalized_counts.items()):
            return _apply(normalized, normalized_spans)

    return redacted


def redact_model_originated_tree(node: Any, vault: "Vault", skip_keys: frozenset = frozenset()) -> Any:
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
    buffer, so content must be scanned here or not at all.
    """
    if isinstance(node, dict):
        sealed = sealed_keys(node)
        return {
            key: (
                value
                if key in _SSE_STRUCTURAL_KEYS or key in skip_keys or _is_sealed(key, value, sealed)
                else redact_model_originated_tree(value, vault, skip_keys)
            )
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [redact_model_originated_tree(item, vault, skip_keys) for item in node]
    if isinstance(node, str):
        return redact_model_originated_text(node, vault)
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
    from llm_shield_proxy.engines.pii_engine import pii_engine

    window = settings.RESPONSE_PII_SCAN_WINDOW
    head = tail[-window:] if len(tail) > window else tail
    probe = head + (fragment[:window] if len(fragment) > window else fragment)
    join = len(head)

    try:
        spans = pii_engine.detect_spans(probe, metered=False)
    except Exception:  # noqa: BLE001
        # Same fail-open posture as `redact_model_originated_text`, and for the same
        # reason: a scanner error must not blank the client's response. Logged, not silent.
        logger.warning("Cross-event sibling scan failed; forwarding fragment unscanned", exc_info=True)
        return fragment

    known = getattr(vault, "token_to_original", None) or {}
    # Every straddling span starts before the join, so they all cover the same prefix of
    # `fragment`; the one reaching furthest subsumes the rest and one slice replaces them
    # all. No per-character list is built on this path.
    furthest_end = -1
    entity = None
    for start, end, entity_type, matched_text in spans:
        if start >= join or end <= join or matched_text in known:
            continue
        if end > furthest_end:
            furthest_end = end
            entity = entity_type
    if entity is None:
        return fragment
    return f"[{entity}_REDACTED]{fragment[furthest_end - join:]}"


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
        except Exception:  # noqa: BLE001
            # Metrics must never be able to break a response stream.
            logger.debug("Could not record a sibling-path eviction", exc_info=True)


def _redact_sibling_strings(
    node: Any,
    buffer: "SSERehydrationBuffer",
    skip_content: bool = True,
    tails: Optional[_SiblingPathTails] = None,
    path: str = "",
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
    """
    if isinstance(node, dict):
        sealed = sealed_keys(node)
        return {
            key: (
                value
                if key in _SSE_STRUCTURAL_KEYS
                or (skip_content and key in _BUFFERED_CHANNEL_KEYS)
                or _is_sealed(key, value, sealed)
                # Structural keys are skipped BEFORE the path is extended, so an `id` or a
                # `model` never becomes a tracked path. They are stable across events, so
                # probing them would join a value to itself and match on every event.
                else _redact_sibling_strings(
                    value, buffer, skip_content, tails, f"{path}.{key}"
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


class GeminiChunkRestorer:
    """Restores the caller's values in a sequence of Gemini `GenerateContentResponse` chunks.

    Used for both stream forms: SSE (`alt=sse`), one chunk per event, and the JSON array a
    stream returns without `alt=sse`, read whole. Each candidate's answer text and thought
    text is an ordered channel with its own retention window, so a placeholder split
    across two chunks is put back together. Function call arguments, code and code output
    arrive whole in one part and are restored at once. `thoughtSignature` is sealed.

    The held end of a channel leaves in the chunk that finishes its candidate
    (`finishReason`). What is still held when the chunks run out is returned by
    `finish_chunk` (a stream) or added to the channel's last part by `finish_in_place`
    (an array read whole).
    """

    def __init__(self, buffer_for: Any, restore_whole: Any, charge: Any = None, whole_text: bool = False) -> None:
        # buffer_for(key) -> the SSERehydrationBuffer of a channel; restore_whole(node) ->
        # the node with every string leaf restored (decoded JSON, so no escaping);
        # charge(text) -> accounts restored window output against a reply-wide budget;
        # whole_text: one complete reply, so text is restored whole, without windows.
        self._buffer_for = buffer_for
        self._restore_whole = restore_whole
        self._charge = charge
        self._whole_text = whole_text
        self._open: Dict[_WindowKey, Optional[dict]] = {}

    def _window(self, key: _WindowKey, text: str, is_final: bool = False) -> str:
        out = self._buffer_for(key).process_delta_text(text, is_final=is_final)
        if self._charge is not None and out:
            self._charge(out)
        return out

    @staticmethod
    def is_chunk(node: Any) -> bool:
        return isinstance(node, dict) and isinstance(node.get("candidates"), list)

    @staticmethod
    def owns(key: _WindowKey) -> bool:
        return isinstance(key[1], str) and key[1].startswith("gemini:")

    def _flush(self, key: _WindowKey) -> str:
        return self._window(key, "", is_final=True)

    def restore_chunk(self, chunk: dict) -> None:
        """Restores one chunk in place."""
        for position, candidate in enumerate(chunk.get("candidates") or ()):
            if not isinstance(candidate, dict):
                continue
            raw_index = candidate.get("index", position)
            index = raw_index if isinstance(raw_index, int) and not isinstance(raw_index, bool) else position
            content = candidate.get("content")
            parts = content.get("parts") if isinstance(content, dict) else None
            for part in parts if isinstance(parts, list) else ():
                if not isinstance(part, dict):
                    continue
                if isinstance(part.get("text"), str) and self._whole_text:
                    part["text"] = self._restore_whole(part["text"])
                elif isinstance(part.get("text"), str):
                    key = (index, "gemini:thought" if part.get("thought") else "gemini:text")
                    part["text"] = self._window(key, part["text"])
                    self._open[key] = part
                for field, inner in (("functionCall", "args"), ("executableCode", "code"), ("codeExecutionResult", "output")):
                    holder = part.get(field)
                    if isinstance(holder, dict) and inner in holder:
                        holder[inner] = self._restore_whole(holder[inner])
            if candidate.get("finishReason"):
                for key in [k for k in self._open if k[0] == index]:
                    tail = self._flush(key)
                    last = self._open.pop(key)
                    if not tail:
                        continue
                    if last is not None and isinstance(parts, list) and any(p is last for p in parts):
                        # This chunk streamed into the channel too: the tail joins that part.
                        last["text"] = f"{last.get('text', '')}{tail}"
                        continue
                    if not isinstance(parts, list):
                        parts = []
                        if not isinstance(content, dict):
                            content = {"role": "model"}
                            candidate["content"] = content
                        content = cast(Dict[str, Any], content)
                        content["parts"] = parts
                    new_part: Dict[str, Any] = {"text": tail}
                    if key[1] == "gemini:thought":
                        new_part["thought"] = True
                    parts.append(new_part)

    def finish_chunk(self) -> Optional[dict]:
        """Held text of every channel still open, as one more chunk, or None."""
        candidates: Dict[int, List[dict]] = {}
        for key in list(self._open):
            tail = self._flush(key)
            self._open.pop(key)
            if tail:
                part: Dict[str, Any] = {"text": tail}
                if key[1] == "gemini:thought":
                    part["thought"] = True
                candidates.setdefault(key[0], []).append(part)
        if not candidates:
            return None
        return {
            "candidates": [
                {"index": index, "content": {"role": "model", "parts": parts}} for index, parts in sorted(candidates.items())
            ]
        }

    def finish_in_place(self) -> None:
        """Adds each open channel's held text to the last part it streamed into."""
        for key, part in list(self._open.items()):
            tail = self._flush(key)
            self._open.pop(key)
            if tail and part is not None:
                part["text"] = f"{part.get('text', '')}{tail}"


class SSERehydrationBuffer:
    """Sliding-window buffer preventing partial entity token leakage across SSE stream chunks."""

    MAX_TAG_LENGTH: int = 64

    def __init__(
        self, vault: Vault, max_output_bytes: Optional[int] = None, canary: Optional[str] = None
    ) -> None:
        self.vault: Vault = vault
        self.content_buffer: str = ""
        self.lexer: StreamingJSONLexer = StreamingJSONLexer()
        self.max_output_bytes = max_output_bytes
        # The canary token, when the tripwire is on. A model streams it in pieces, one
        # JSON event per piece, so the raw-bytes check upstream of this never sees it
        # whole. It is matched here, in the decoded text, and any tail that could be its
        # start is held back so no part of it is emitted before the match.
        self.canary: Optional[str] = canary or None

    def _rehydrate(self, text: str, retention_length: int) -> str:
        # Only the built-in implementation declares the allocation-time cap.
        # Vault subclasses/adapters may preserve the historical two-argument
        # rehydrate contract; the encoded-output boundary below still checks
        # their returned piece before it is queued.
        if getattr(type(self.vault), "rehydrate", None) is Vault.rehydrate:
            return self.vault.rehydrate(
                text,
                retention_length=retention_length,
                max_output_bytes=self.max_output_bytes,
            )
        return self.vault.rehydrate(text, retention_length=retention_length)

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
            spans = pii_engine.detect_spans(text, metered=False)
        except Exception:  # noqa: BLE001
            # The prefix scan that follows fails the same way and logs it; holding the
            # window here keeps this path no worse than that one.
            return len(text) - cut
        # A value up to the window long that crosses the cut starts no earlier than this.
        # Never moving the cut back past it keeps the hold bounded: an open-ended match (a
        # digit run or encoded blob still growing) would otherwise pin the cut at its start,
        # and the buffer, and the rescan of it on every event, would grow with the stream.
        floor = max(0, len(text) - 2 * window)
        moved = True
        while moved:
            moved = False
            for start, end, _entity_type, _matched in spans:
                if floor <= start < cut < end:
                    cut = start
                    moved = True
        return len(text) - cut

    def _redact_model_originated(self, text: str) -> str:
        """Delegate to the module-level scanner so the non-streaming path can reuse it."""
        return redact_model_originated_text(text, self.vault)

    def _calculate_retention_length(self, text: str) -> int:
        """Calculates the minimum trailing retention boundary needed for text."""
        if not text:
            return 0

        max_k = 0
        token_to_original = getattr(self.vault, "token_to_original", None)
        is_word_char = getattr(self.vault, "_is_word_char", None)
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

        if self.canary:
            for k in range(min(len(text), len(self.canary) - 1), max_k, -1):
                if text.endswith(self.canary[:k]):
                    max_k = k
                    break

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

        if delta_text:
            self.content_buffer += delta_text

            if self.canary and self.canary in self.content_buffer:
                raise CanaryTripped("Canary token found in the streamed reply")

            # Enforce maximum safety length on the buffer
            if len(self.content_buffer) > 64 * 1024:
                raise StreamCapacityExceeded("SSE buffer exceeded maximum safety threshold (backpressure protection)")

            # Fast path: with nothing to restore and no response scan, there is no work.
            # The response scan must still run when the vault is empty: a request that
            # carried no PII leaves the vault empty, and skipping here forwarded every
            # model-originated value except the held-back tail.
            token_to_original = getattr(self.vault, "token_to_original", None)
            response_hold = 0
            if (
                token_to_original is not None
                and not token_to_original
                and type(self.vault).__name__ != "StatelessCryptoVault"
                and not settings.ENABLE_RESPONSE_PII_REDACTION
            ):
                pass
            else:
                # Calculate dynamic prefix retention bound
                retention_length = self._calculate_retention_length(self.content_buffer)

                if settings.ENABLE_RESPONSE_PII_REDACTION:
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
                            self._redact_model_originated(self.content_buffer[:scanned_to])
                            + self.content_buffer[scanned_to:]
                        )

                # Apply boundary-aware rehydration up to the retention boundary
                self.content_buffer = self._rehydrate(
                    self.content_buffer, retention_length=retention_length
                )

            # Recalculate retention in case replacements modified the tail
            retention_length = self._calculate_retention_length(self.content_buffer)
            if settings.ENABLE_RESPONSE_PII_REDACTION:
                # Redaction rewrote only the scanned prefix; the held tail is unchanged, so
                # the same hold applies. Never shorter, or an unscanned suffix is emitted.
                # This holds on the final call too: a caller that passes its last text with
                # `is_final=True` (the ext_proc body hook does) gets the tail scanned by the
                # end-of-stream branch below instead of emitted here unscanned.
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
                emitted_parts.append(emitted)

        if is_final and self.content_buffer:
            # The retained tail has never been scanned. At end of stream no further
            # context is coming, so scan it now or it leaves the proxy unexamined --
            # which is exactly where a value deliberately placed at the end would sit.
            if settings.ENABLE_RESPONSE_PII_REDACTION:
                self.content_buffer = self._redact_model_originated(self.content_buffer)
            emitted_parts.append(self._rehydrate(self.content_buffer, retention_length=0))
            self.content_buffer = ""

        return "".join(emitted_parts)


async def rehydrate_sse_stream(
    raw_stream: AsyncIterator[bytes],
    vault: Any,
    watermark_text: Optional[str] = None,
    path: str = "v1/chat/completions",
    request_id: Optional[str] = None,
    client_format: str = "openai",
    include_usage: bool = False,
) -> AsyncGenerator[bytes, None]:
    """Asynchronous generator consuming raw SSE bytes and yielding rehydrated SSE chunks.

    `client_format` is the API the CLIENT spoke. "openai" (the default) translates an
    Anthropic event stream into OpenAI chunks, for an OpenAI client the proxy routed to
    Anthropic. "anthropic" keeps Anthropic events as they are and restores values inside
    them, for a client of the Anthropic Messages API, whatever upstream answers it.

    `include_usage` is whether the OpenAI client asked for a usage chunk
    (`stream_options.include_usage`); it is sent at the end of a translated stream.
    """
    native_anthropic = client_format == "anthropic"
    from llm_shield_proxy.security.attestation import StreamDigestReceipt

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
        json_vault: Optional[_JsonStringVaultView] = None
        # reasoning_details windows -> (text field, the entry's identity fields), so a held
        # tail is flushed as an entry of the same type and index.
        reasoning_detail_shapes: Dict[_WindowKey, Tuple[str, Dict[str, Any]]] = {}

        def _channel_vault(key: _WindowKey) -> Any:
            """The vault a channel restores against: escaped for JSON, raw for prose."""
            nonlocal json_vault
            if (key[1] is None or isinstance(key[1], str)) and key not in responses_json_windows:
                return vault
            if json_vault is None:
                json_vault = _JsonStringVaultView(vault)
            return json_vault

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
            buffers[key] = created
            return created

        def _flush_window(key: _WindowKey) -> str:
            """Drains one window, or returns empty if it was never opened."""
            window = buffers.get(key)
            return window.process_delta_text("", is_final=True) if window is not None else ""

        def _tool_windows_of(choice_index: int) -> tuple:
            """This choice's tool-call windows, in tool-call index order."""
            return tuple(sorted(k for k in buffers if k[0] == choice_index and isinstance(k[1], int)))

        def _flush_tool_windows_into(
            delta: dict, choice_index: int
        ) -> Optional[SSERehydrationBuffer]:
            """Empties this choice's tool-call windows INTO the event that finishes it."""
            flushed = None
            for key in _tool_windows_of(choice_index):
                remaining = _flush_window(key)
                if remaining:
                    _append_tool_arguments(delta, key[1], remaining)
                    flushed = buffers[key]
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
                if key in responses_channels or GeminiChunkRestorer.owns(key):
                    continue  # flushed in their own shape, by _responses_tail_frames and the Gemini restorer
                remaining = _flush_window(key)
                if not remaining:
                    continue
                choice_index, tool_index = key
                if key in reasoning_detail_shapes:
                    # The held end of one reasoning_details entry, in that entry's own shape.
                    field, identity = reasoning_detail_shapes[key]
                    entry = {**identity, field: remaining}
                    flush_obj = {"choices": [{"index": choice_index, "delta": {"reasoning_details": [entry]}}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if tool_index == "audio.transcript":
                    flush_obj = {"choices": [{"index": choice_index, "delta": {"audio": {"transcript": remaining}}}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if isinstance(tool_index, str):
                    flush_obj = {"choices": [{"index": choice_index, "delta": {tool_index: remaining}}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if tool_index is None and choice_index in completion_choices:
                    flush_obj: dict = {"choices": [{"index": choice_index, "text": remaining}]}
                    yield f"data: {json.dumps(flush_obj).decode('utf-8')}\n\n".encode()
                    continue
                if tool_index is None:
                    delta: dict = {"content": remaining}
                else:
                    delta = {}
                    _append_tool_arguments(delta, tool_index, remaining)
                flush_obj = {"choices": [{"index": choice_index, "delta": delta}]}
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

        # Anthropic-client streams: which block the text and thinking windows belong to,
        # and how many blocks the upstream opened (the watermark block goes after them).
        native_text_index = 0
        native_thinking_index = 0
        native_block_count = 0

        # OpenAI Responses streams. Each delta channel's window, and the fields that name
        # it (event type, item_id, output_index, content_index or summary_index).
        responses_channels: Dict[_WindowKey, Dict[str, Any]] = {}
        responses_json_windows: set = set()
        # A delta event whose window still holds text, kept back (fields and data, ready to
        # write) until the next data line. If that line ends the channel, the held text is
        # released INSIDE this delta, so no event is inserted and every sequence_number
        # stays as the upstream sent it. At most one at a time.
        responses_pending: List[Tuple[_WindowKey, Dict[str, Any], str]] = []
        # Set when the event kept back above had its own blank line: the upstream's blank
        # line that follows it is then not written a second time.
        swallow_blank = False

        def _responses_channel_key(event: Dict[str, Any]) -> _WindowKey:
            identity = {k: event[k] for k in _RESPONSES_CHANNEL_KEYS if k in event}
            key = (0, "responses:" + json.dumps([event["type"], identity]).decode("utf-8"))
            if key not in responses_channels:
                responses_channels[key] = {"type": event["type"], **identity}
                if _RESPONSES_DELTA_EVENTS[event["type"]]:
                    responses_json_windows.add(key)
            return key

        def _responses_ends(event: Any, key: _WindowKey) -> bool:
            """True when `event` closes the Responses channel `key`: nothing more streams on it."""
            kind = event.get("type") if isinstance(event, dict) else None
            if kind in _RESPONSES_FINAL_EVENTS:
                return True
            if not isinstance(kind, str) or not kind.endswith(".done"):
                return False
            return event.get("output_index") == responses_channels[key].get("output_index")

        def _release_responses_pending(flush: bool) -> str:
            """The kept-back delta event, ready to write; with its window's held text if `flush`."""
            if not responses_pending:
                return ""
            key, event, fields = responses_pending.pop()
            if flush:
                event["delta"] = f"{event.get('delta', '')}{_flush_window(key)}"
            return f"{fields}data: {json.dumps(event).decode('utf-8')}\n\n"

        def _responses_tail_frames(closing: Any) -> List[Tuple[str, str]]:
            """Held text no kept-back delta can carry, as delta events of its own channel.

            Only reached when another event came between a channel's last delta and its end
            (an annotation, for example). The inserted delta takes the sequence_number of
            the event that closes the channel, so the order stays non-decreasing.
            """
            frames: List[Tuple[str, str]] = []
            sequence = closing.get("sequence_number") if isinstance(closing, dict) else None
            for key, identity in responses_channels.items():
                if closing is not None and not _responses_ends(closing, key):
                    continue
                tail = _flush_window(key)
                if not tail:
                    continue
                event: Dict[str, Any] = {**identity, "delta": tail}
                if sequence is not None:
                    event["sequence_number"] = sequence
                frames.append((identity["type"], f"data: {json.dumps(event).decode('utf-8')}"))
            return frames

        def _restore_whole(target_vault: Any, text: str) -> str:
            """A complete text restored at once, within the per-piece output bound."""
            if getattr(type(target_vault), "rehydrate", None) is Vault.rehydrate:
                return target_vault.rehydrate(text, max_output_bytes=max_output_piece_bytes)
            return target_vault.rehydrate(text)

        def _gemini_whole_value(node: Any) -> Any:
            """A Gemini value that arrives whole (call arguments, code): redacted, then restored."""
            if settings.ENABLE_RESPONSE_PII_REDACTION:
                node = redact_model_originated_tree(node, vault)
            return restore_leaves(node, lambda text: _restore_whole(vault, text))

        # Gemini streams (`alt=sse`): one restorer for the whole stream.
        gemini_restorer = GeminiChunkRestorer(_buffer_for, _gemini_whole_value)

        def _gemini_end_frame() -> str:
            """Held Gemini text at the end of the stream, as one more chunk."""
            extra = gemini_restorer.finish_chunk()
            return f"data: {json.dumps(extra).decode('utf-8')}\n\n" if extra is not None else ""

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

        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        def _bounded_output(piece: bytes) -> bytes:
            if len(piece) > max_output_piece_bytes:
                raise StreamCapacityExceeded("Rehydrated SSE output exceeded maximum safe length")
            return piece

        cached_id = "chatcmpl-watermark"
        cached_object = "chat.completion.chunk"
        cached_created = 0
        cached_model = "unknown"
        is_anthropic_stream = False
        failed_open = False
        # The field lines of the event being read (`event:`, `id:`, `retry:`), held until
        # its `data:` line. A frame the proxy inserts before that event (a held-back tail)
        # is written first, with its own header, so each header stays with its own data.
        # Bounded by MAX_HELD_FIELD_LINES and MAX_HELD_FIELD_BYTES.
        held_fields: List[str] = _new_field_hold()
        held_bytes = 0
        stream_has_event_headers = False

        # OpenAI client, Anthropic upstream: the stream is rebuilt as Chat Completions
        # chunks. Each content block's type, by index; the usage reported so far; and
        # whether `data: [DONE]` has been written.
        translated_blocks: Dict[int, str] = {}
        translated_usage: Dict[str, int] = {}
        translated_done = False

        def _openai_chunk(delta: Dict[str, Any], finish_reason: Optional[str] = None) -> str:
            chunk = {
                "id": cached_id,
                "object": "chat.completion.chunk",
                "created": cached_created,
                "model": cached_model,
                "choices": [{"index": 0, "delta": delta, "logprobs": None, "finish_reason": finish_reason}],
            }
            return f"data: {json.dumps(chunk).decode('utf-8')}"

        def _translated_tails(block_index: Optional[int]) -> List[str]:
            """Held text of one block (or of every block, for None), as Chat Completions chunks."""
            lines: List[str] = []
            if block_index is None or translated_blocks.get(block_index) == "thinking":
                tail = _flush_window((0, "reasoning_content"))
                if tail:
                    lines.append(_openai_chunk({"reasoning_content": tail}))
            if block_index is None or translated_blocks.get(block_index) == "text":
                tail = _flush_window((0, None))
                if tail:
                    lines.append(_openai_chunk({"content": tail}))
            for tool_block, ordinal in sorted(anthropic_tool_ordinals.items()):
                if block_index is not None and tool_block != block_index:
                    continue
                tail = _flush_window((0, ordinal))
                if tail:
                    lines.append(_tool_call_line(ordinal, tail))
            return lines

        def _translated_end() -> List[str]:
            """Everything still held, and the watermark, before the stream's last chunks."""
            nonlocal watermark_text
            lines = _translated_tails(None)
            if watermark_text:
                lines.append(_openai_chunk({"content": watermark_text}))
                watermark_text = ""
            return lines

        def _translate_anthropic_event(event: Dict[str, Any]) -> List[str]:
            """One Anthropic stream event as the Chat Completions data lines it becomes.

            Text, thinking and client tool input go through their retention windows.
            Server and MCP tool blocks, signatures, citations and pings have no Chat
            Completions form and are dropped.
            """
            nonlocal cached_id, cached_created, cached_model, translated_done
            kind = event.get("type")
            index = _entry_index(event)
            if kind == "message_start":
                message = _dict_field(event, "message")
                cached_id = str(message.get("id") or cached_id)
                cached_model = str(message.get("model") or cached_model)
                cached_created = int(time.time())
                translated_usage.update({k: v for k, v in _dict_field(message, "usage").items() if isinstance(v, int)})
                return [_openai_chunk({"role": "assistant", "content": ""})]
            if kind == "content_block_start":
                block = _dict_field(event, "content_block")
                if index not in translated_blocks and len(translated_blocks) >= MAX_ANTHROPIC_TOOL_ORDINALS:
                    # Same bound, same fail-closed abort as the tool ordinals: an upstream
                    # inventing block indices without limit.
                    raise StreamCapacityExceeded(
                        f"Anthropic stream opened more than {MAX_ANTHROPIC_TOOL_ORDINALS} content blocks"
                    )
                translated_blocks[index] = str(block.get("type"))
                if block.get("type") == "tool_use":
                    return [_tool_call_line(_anthropic_tool_ordinal(index), "", opener=block)]
                if block.get("type") == "text" and isinstance(block.get("text"), str) and block["text"]:
                    restored = _buffer_for((0, None)).process_delta_text(block["text"])
                    return [_openai_chunk({"content": restored})] if restored else []
                return []
            if kind == "content_block_delta":
                delta = _dict_field(event, "delta")
                block_type = translated_blocks.get(index)
                if isinstance(delta.get("text"), str):
                    restored = _buffer_for((0, None)).process_delta_text(delta["text"])
                    return [_openai_chunk({"content": restored})] if restored else []
                if isinstance(delta.get("thinking"), str):
                    restored = _buffer_for((0, "reasoning_content")).process_delta_text(delta["thinking"])
                    return [_openai_chunk({"reasoning_content": restored})] if restored else []
                if isinstance(delta.get("partial_json"), str) and block_type == "tool_use":
                    ordinal = _anthropic_tool_ordinal(index)
                    restored = _buffer_for((0, ordinal)).process_delta_text(delta["partial_json"])
                    return [_tool_call_line(ordinal, restored)] if restored else []
                return []
            if kind == "content_block_stop":
                return _translated_tails(index)
            if kind == "message_delta":
                translated_usage.update({k: v for k, v in _dict_field(event, "usage").items() if isinstance(v, int)})
                delta = _dict_field(event, "delta")
                stop_reason = delta.get("stop_reason")
                lines = _translated_end()
                if stop_reason is not None:
                    lines.append(_openai_chunk({}, _ANTHROPIC_FINISH_REASONS.get(str(stop_reason), "stop")))
                return lines
            if kind == "message_stop":
                lines = _translated_end()
                if include_usage:
                    prompt = sum(
                        translated_usage.get(k, 0)
                        for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
                    )
                    completion = translated_usage.get("output_tokens", 0)
                    usage_chunk = {
                        "id": cached_id,
                        "object": "chat.completion.chunk",
                        "created": cached_created,
                        "model": cached_model,
                        "choices": [],
                        "usage": {
                            "prompt_tokens": prompt,
                            "completion_tokens": completion,
                            "total_tokens": prompt + completion,
                            "prompt_tokens_details": {"cached_tokens": translated_usage.get("cache_read_input_tokens", 0)},
                        },
                    }
                    lines.append(f"data: {json.dumps(usage_chunk).decode('utf-8')}")
                lines.append("data: [DONE]")
                translated_done = True
                return lines
            if kind == "error":
                error = _dict_field(event, "error")
                body = {"error": {"message": str(error.get("message", "")), "type": str(error.get("type", "error"))}}
                # Held text first; the error is the last thing the client reads.
                lines = _translated_tails(None)
                lines.append(f"data: {json.dumps(body).decode('utf-8')}")
                translated_done = True
                return lines
            return []  # ping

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

        try:
            async for chunk in raw_stream:
                from llm_shield_proxy.api.main import app_state
                if app_state.is_draining:
                    import logging
                    logging.getLogger("llm_shield").warning("Pod is draining. Aborting stalled stream to emit WORM receipt.")
                    break

                if failed_open:
                    yield chunk
                    continue

                # Lines produced from THIS upstream chunk, emitted in bounded writes.
                outgoing = _BoundedOutputCoalescer(max_line_length)
                # Start of the first unprocessed line in line_accumulator.
                line_offset = 0
                # Start of the line being processed: under FAIL_OPEN a line whose processing
                # failed is forwarded as received, never dropped.
                line_start = 0
                # A kept-back Responses event released for the line being processed, until
                # it is written.
                release_text = ""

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
                        line_start = line_offset
                        line_offset = newline_at + 1
                        stripped = line.strip()
                        # Frames this event must emit BEFORE itself, as (event name or
                        # None, data line). A name is written as the frame's own header when
                        # the upstream stream uses headers.
                        pre_lines: List[Tuple[Optional[str], str]] = []

                        if stripped.startswith(":"):
                            # A comment pairs with nothing: written straight through.
                            for ready in _queue_output((line + "\n").encode("utf-8")):
                                yield ready
                            continue

                        if stripped and not stripped.startswith("data:"):
                            # A field of the event being read. Held, not written, so a frame
                            # inserted before this event cannot be written under its header.
                            if stripped.startswith("event:"):
                                stream_has_event_headers = True
                            size = len(line.encode("utf-8")) + 1
                            if responses_pending and (
                                size > MAX_HELD_FIELD_BYTES
                                or len(held_fields) >= MAX_HELD_FIELD_LINES
                                or held_bytes + size > MAX_HELD_FIELD_BYTES
                            ):
                                # Field lines are about to be written through: the event kept
                                # back before them goes out first, so the two never merge.
                                for ready in _queue_output(_release_responses_pending(flush=False).encode("utf-8")):
                                    yield ready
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
                        if sse_payload is not None and sse_payload != "[DONE]":
                            swallow_blank = False
                            # A kept-back Responses delta, written before this event.
                            release_text = ""
                            # The window of this event, when this event is the one kept back.
                            hold_key: Optional[_WindowKey] = None
                            # Set when this event is replaced by the frames in pre_lines.
                            drop_event = False
                            data_obj: Any = None
                            try:
                                # True once a branch has routed this event's content into a retention window.
                                scanned_line = False
                                json_str = sse_payload
                                data_obj = json.loads(json_str)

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

                                        def _record_sse_metrics(vk_id: str, mdl: str, p_tok: int, c_tok: int, t_tok: int, sess_id: Optional[str]) -> None:
                                            try:
                                                from llm_shield_proxy.observability.metrics import (
                                                    llm_shield_tokens_total,
                                                )
                                                llm_shield_tokens_total.labels(virtual_key_id=vk_id, model=mdl, type="prompt").inc(p_tok)
                                                llm_shield_tokens_total.labels(virtual_key_id=vk_id, model=mdl, type="completion").inc(c_tok)
                                            except Exception as e:
                                                import logging
                                                logging.getLogger("llm_shield").error(f"Failed to record SSE token metrics: {e}")
                                            from llm_shield_proxy.observability.audit import AuditLogger
                                            AuditLogger.log_finops_metered(sess_id, vk_id, mdl, p_tok, c_tok, t_tok)

                                        if total_tokens > 0:
                                            # Reference retained via app_state.background_tasks so
                                            # this can't be garbage-collected mid-flight.
                                            app_state.spawn_background_task(
                                                asyncio.to_thread(_record_sse_metrics, v_id, model, prompt_tokens, completion_tokens, total_tokens, s_id)
                                            )

                                if responses_pending:
                                    # Released with its held text when this event ends its channel.
                                    release_text = _release_responses_pending(
                                        flush=_responses_ends(data_obj, responses_pending[0][0])
                                    )

                                choices = data_obj.get("choices", []) if isinstance(data_obj, dict) else []
                                # 0. OpenAI Responses API events
                                if _is_responses_event(data_obj):
                                    scanned_line = True
                                    event_type = data_obj["type"]
                                    if event_type in _RESPONSES_DELTA_EVENTS and isinstance(data_obj.get("delta"), str):
                                        channel = _responses_channel_key(data_obj)
                                        channel_window = _buffer_for(channel)
                                        restored_delta = channel_window.process_delta_text(data_obj["delta"])
                                        if settings.ENABLE_RESPONSE_PII_REDACTION:
                                            # The other fields of the event; the delta was scanned
                                            # by its window and is set aside, like content.
                                            data_obj.pop("delta")
                                            data_obj = _redact_sibling_strings(
                                                data_obj, channel_window, tails=sibling_tails
                                            )
                                        data_obj["delta"] = restored_delta
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                        if channel_window.content_buffer:
                                            hold_key = channel
                                    else:
                                        # Held text of channels this event ends, then the event:
                                        # model-originated values redacted first, then restored.
                                        pre_lines.extend(_responses_tail_frames(data_obj))
                                        if settings.ENABLE_RESPONSE_PII_REDACTION:
                                            data_obj = redact_model_originated_tree(data_obj, vault)
                                        restore_responses_event(
                                            data_obj,
                                            lambda text: _restore_whole(vault, text),
                                            lambda text: _restore_whole(_channel_vault((0, 0)), text),
                                        )
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                # 0b. Gemini GenerateContentResponse chunks (alt=sse)
                                elif GeminiChunkRestorer.is_chunk(data_obj):
                                    scanned_line = True
                                    gemini_restorer.restore_chunk(data_obj)
                                    if settings.ENABLE_RESPONSE_PII_REDACTION:
                                        # Fields beside the candidates' content (citations,
                                        # grounding); content was scanned above.
                                        sweep = next(iter(buffers.values()), None) or _buffer_for((0, "gemini:text"))
                                        data_obj = _redact_sibling_strings(data_obj, sweep, tails=sibling_tails)
                                    line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                # 1. OpenAI Chat Completion Delta
                                elif choices and isinstance(choices, list):
                                    # Every choice the event carries, not just the first.
                                    sibling_buffer = None
                                    # Reasoning text this event already sent through its window:
                                    # (choice position, path inside the delta, text). Set aside
                                    # from the sibling sweep below, as content is.
                                    windowed_reasoning: List[Tuple[int, Tuple[Any, ...], str]] = []
                                    for choice_position, choice in enumerate(choices):
                                        if not isinstance(choice, dict):
                                            continue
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
                                            sibling_buffer = content_window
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
                                        # Refusals and audio transcripts: ordered prose, one window each.
                                        for prose_path in _CHAT_PROSE_DELTA_PATHS:
                                            holder = delta.get(prose_path[0]) if len(prose_path) > 1 else delta
                                            if not isinstance(holder, dict) or not isinstance(holder.get(prose_path[-1]), str):
                                                continue
                                            scanned_line = True
                                            prose_window = _buffer_for((choice_index, ".".join(prose_path)))
                                            holder[prose_path[-1]] = prose_window.process_delta_text(holder[prose_path[-1]])
                                            windowed_reasoning.append((choice_position, prose_path, holder[prose_path[-1]]))
                                            sibling_buffer = sibling_buffer or prose_window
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
                                            scanned_line = True
                                            tool_window = _buffer_for((choice_index, tool_index))
                                            function["arguments"] = tool_window.process_delta_text(
                                                function["arguments"]
                                            )
                                            sibling_buffer = tool_window
                                        # A finished choice parses its arguments now.
                                        if choice.get("finish_reason") is not None:
                                            drained = _flush_tool_windows_into(delta, choice_index)
                                            # Borrow the drained window rather than opening one.
                                            sibling_buffer = sibling_buffer or drained
                                        choice["delta"] = delta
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
                                            data_obj = _redact_sibling_strings(
                                                data_obj, sibling_buffer, tails=sibling_tails
                                            )
                                            for c_pos, field_path, text in windowed_reasoning:
                                                _container(data_obj["choices"][c_pos]["delta"], field_path)[field_path[-1]] = text
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                # 1b. Anthropic events for an OpenAI client: rebuilt as Chat
                                # Completions chunks, with no event names.
                                elif not native_anthropic and data_obj.get("type") in _ANTHROPIC_STREAM_EVENTS:
                                    scanned_line = True
                                    is_anthropic_stream = True
                                    pre_lines.extend((None, out) for out in _translate_anthropic_event(data_obj))
                                    drop_event = True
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
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                    elif "text" in delta and isinstance(delta["text"], str):
                                        scanned_line = True
                                        raw_content = delta["text"]
                                        # One window for the whole Anthropic stream.
                                        rehydrated_content = _buffer_for((0, None)).process_delta_text(raw_content)
                                        openai_chunk = {
                                            "id": cached_id,
                                            "object": "chat.completion.chunk",
                                            "created": cached_created,
                                            "model": cached_model,
                                            "choices": [
                                                {
                                                    "index": data_obj.get("index", 0),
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
                                            line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                        else:
                                            line = _tool_call_line(tool_ordinal, restored)
                                    elif isinstance(delta.get("citation"), dict) and isinstance(
                                        delta["citation"].get("cited_text"), str
                                    ):
                                        # A citation arrives whole, in one event: redacted, then
                                        # restored, so the restored passage is not redacted again.
                                        scanned_line = True
                                        if settings.ENABLE_RESPONSE_PII_REDACTION:
                                            delta["citation"] = redact_model_originated_tree(delta["citation"], vault)
                                        delta["citation"]["cited_text"] = _restore_whole(vault, delta["citation"]["cited_text"])
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                    elif isinstance(delta.get("thinking"), str):
                                        # Streamed thinking is ordered prose: its own window, so a
                                        # value sent one token per event is scanned whole. The event
                                        # keeps its shape; the held tail leaves at the block's stop.
                                        scanned_line = True
                                        native_thinking_index = _entry_index(data_obj)
                                        delta["thinking"] = _buffer_for((0, "thinking")).process_delta_text(
                                            delta["thinking"]
                                        )
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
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
                                        line = f"data: {json.dumps(data_obj).decode('utf-8')}"
                                    elif "text" in cb and isinstance(cb["text"], str):
                                        scanned_line = True
                                        raw_content = cb["text"]
                                        # Same single window as the delta branch above.
                                        rehydrated_content = _buffer_for((0, None)).process_delta_text(raw_content)
                                        openai_chunk = {
                                            "id": cached_id,
                                            "object": "chat.completion.chunk",
                                            "created": cached_created,
                                            "model": cached_model,
                                            "choices": [
                                                {
                                                    "index": data_obj.get("index", 0),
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
                                    if thinking_tail:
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
                                            line = f"data: {json.dumps(swept).decode('utf-8')}"
                            except (json.JSONDecodeError, TypeError, KeyError):
                                pass

                            if responses_pending:
                                # Not released above (this line did not parse): goes out as it is.
                                release_text += _release_responses_pending(flush=False)
                            if release_text:
                                for ready in _queue_output(release_text.encode("utf-8")):
                                    yield ready
                                release_text = ""
                            for pre_event, pre_line in pre_lines:
                                # A frame of its own: its own header, its own blank line.
                                header = f"event: {pre_event}\n" if pre_event and stream_has_event_headers else ""
                                for ready in _queue_output((header + pre_line + "\n\n").encode("utf-8")):
                                    yield ready
                            if drop_event:
                                # Its frames went out above; its own fields and blank line do not.
                                _take_held_fields()
                                swallow_blank = True
                                continue
                            if hold_key is not None and isinstance(data_obj, dict):
                                # Kept back with its own fields and blank line until the next
                                # data line says whether its channel ends.
                                responses_pending.append((hold_key, data_obj, _take_held_fields()))
                                swallow_blank = True
                                continue
                            for ready in _queue_output((_take_held_fields() + line + "\n").encode("utf-8")):
                                yield ready
                        elif sse_payload == "[DONE]":
                            # With or without the optional space after `data:`. Held text
                            # leaves before it: a client stops reading at [DONE].
                            swallow_blank = False
                            responses_end = _release_responses_pending(flush=True)
                            for event_name, frame in _responses_tail_frames(None):
                                header = f"event: {event_name}\n" if stream_has_event_headers else ""
                                responses_end += header + frame + "\n\n"
                            responses_end += _gemini_end_frame()
                            for ready in _queue_output(responses_end.encode("utf-8")):
                                yield ready
                            if native_anthropic:
                                # Anthropic events, each with its own header, before the signal.
                                for event_name, frame in _native_tails(None) + _native_watermark_block():
                                    header = f"event: {event_name}\n" if stream_has_event_headers else ""
                                    for ready in _queue_output((header + frame + "\n\n").encode("utf-8")):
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
                        else:
                            if swallow_blank and not stripped:
                                # The kept-back event already carries its blank line.
                                swallow_blank = False
                                continue
                            # A blank line ends the event; any other data line is its own.
                            for ready in _queue_output((_take_held_fields() + line + "\n").encode("utf-8")):
                                yield ready

                    line_accumulator = line_accumulator[line_offset:]
                    line_offset = 0
                    line_start = 0

                    for ready in outgoing.drain():
                        yield ready

                except Exception as e:
                    import logging

                    # Lines before the offset were already handled, except the one that failed.
                    failed_line = line_accumulator[line_start:line_offset]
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
                        failed_open = True
                        # A kept-back event is restored and safe; it goes out first, whole.
                        released = release_text + _release_responses_pending(flush=True)
                        release_text = ""
                        if released:
                            yield released.encode("utf-8")
                        # Fields already read from the accumulator go out ahead of it, then
                        # the line that failed, as received.
                        held = _take_held_fields()
                        if held or failed_line or line_accumulator:
                            yield (held + failed_line + line_accumulator).encode("utf-8")
                        line_accumulator = ""
                        continue

        except (GeneratorExit, asyncio.CancelledError):
            client_disconnected = True
            raise
        finally:
            if not client_disconnected and not failed_open and not stream_aborted:
                trailing_text = decoder.decode(b"", final=True)
                if trailing_text:
                    line_accumulator += trailing_text

                # A kept-back Responses delta takes its channel's held text with it, and
                # held text no delta can carry leaves as delta events of its own channel.
                responses_end = _release_responses_pending(flush=True)
                for event_name, frame in _responses_tail_frames(None):
                    header = f"event: {event_name}\n" if stream_has_event_headers else ""
                    responses_end += header + frame + "\n\n"
                responses_end += _gemini_end_frame()
                if is_anthropic_stream and not native_anthropic and not translated_done:
                    # A translated stream cut before message_stop: the held text still
                    # leaves as chunks, and no [DONE] claims a clean end.
                    responses_end += "".join(line + "\n\n" for line in _translated_end())
                if responses_end:
                    yield responses_end.encode("utf-8")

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
            attestation.update(outgoing_chunk)
            yield outgoing_chunk
    finally:
        try:
            flush_span.set_attribute("sse.emitted_chunks", emitted_chunks)
        finally:
            flush_span.end()
        attestation.emit_audit_receipt()
