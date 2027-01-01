"""Restores the caller's values in OpenAI Responses API replies (`/v1/responses`).

A Responses reply keeps its text in `output[]` items, not in `choices[]`, and its stream is a
series of typed `response.*` events, not chat chunks. This module restores the events: the
field walk below is for the response object an event carries (`response.completed`). A reply
that is not streamed is restored by `reply_restore.restore_reply`, in every string.

Restored: message text and refusal parts, function_call `arguments` (as JSON text, so they
still parse), custom_tool_call `input`, reasoning summary and reasoning text, local_shell_call
commands, the `revised_prompt` of a generated picture, and the `output_text` convenience field. Everything else passes through as sent:
ids, status, usage, annotations, `encrypted_content`, the echoed `instructions` and `tools`.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from llm_shield_proxy.core import jsonio as json
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.security.canary import text_holds_canary
from llm_shield_proxy.streaming.logprobs import drop_logprobs, match_text
from llm_shield_proxy.streaming.provider_values import ROOT, Place
from llm_shield_proxy.streaming.streaming import (
    MAX_STREAM_WINDOWS,
    CanaryTripped,
    SSERehydrationBuffer,
    StreamCapacityExceeded,
    _redact_sibling_strings,
    _SiblingPathTails,
    drain_window,
    json_escaped_vault,
    vault_for_tool_input,
)

logger = logging.getLogger(__name__)

Restore = Callable[[str], str]

# Streamed text channels: event name prefix -> (the event's sub-index field, the field of the
# `.done` event that carries the whole text, True when the text is JSON).
_CHANNELS: Dict[str, Tuple[Optional[str], str, bool]] = {
    "response.output_text": ("content_index", "text", False),
    "response.refusal": ("content_index", "refusal", False),
    "response.function_call_arguments": (None, "arguments", True),
    "response.custom_tool_call_input": (None, "input", False),
    "response.reasoning_summary_text": ("summary_index", "text", False),
    "response.reasoning_text": ("content_index", "text", False),
}

# Events longer than this (in characters of their JSON) are restored in a worker thread, not on
# the event loop. The same size as a delta window's ceiling, so the work one event may do on the
# loop is bounded as on the chat stream.
RESPONSES_INLINE_EVENT_CHARS = 64 * 1024

# Events that carry a whole response object, and the events that end a stream.
_RESPONSE_EVENTS = frozenset({
    "response.created", "response.in_progress", "response.queued",
    "response.completed", "response.incomplete", "response.failed",
})
_FINAL_EVENTS = frozenset({"response.completed", "response.incomplete", "response.failed", "error"})

# Events after which nothing more arrives for one output item or one part of it, and the
# channels (with the sub-index field) a part's end closes.
_PART_END_EVENTS = {
    "response.content_part.done": "content_index",
    "response.reasoning_summary_part.done": "summary_index",
}


def _list(value: Any) -> List[Any]:
    """`value` when the provider sent a list there, else nothing to walk."""
    return value if isinstance(value, list) else []


def _restore_part(part: Any, restore: Restore) -> None:
    """A content or summary part: its `text` or `refusal`, in place."""
    if not isinstance(part, dict):
        return
    before = dict(part) if part.get("logprobs") else None
    for key in ("text", "refusal"):
        if isinstance(part.get(key), str):
            part[key] = restore(part[key])
    if before is not None:
        match_text(part, part != before, restore)


def restore_output_item(item: Any, restore: Restore, restore_json: Restore, restore_input: Optional[Restore] = None) -> None:
    """One `output[]` item, in place. Item types not listed here pass through as sent."""
    if not isinstance(item, dict):
        return
    kind = item.get("type")
    if kind == "message":
        for part in _list(item.get("content")):
            _restore_part(part, restore)
    elif kind == "function_call" and isinstance(item.get("arguments"), str):
        item["arguments"] = restore_json(item["arguments"])
    elif kind == "custom_tool_call" and isinstance(item.get("input"), str):
        item["input"] = (restore_input or restore)(item["input"])
    elif kind == "image_generation_call" and isinstance(item.get("revised_prompt"), str):
        item["revised_prompt"] = restore(item["revised_prompt"])
    elif kind == "reasoning":
        # The summary and the reasoning text; `encrypted_content` is sealed and never touched.
        for key in ("summary", "content"):
            for part in _list(item.get(key)):
                _restore_part(part, restore)
    elif kind == "local_shell_call" and isinstance(item.get("action"), dict):
        command = item["action"].get("command")
        if isinstance(command, list):
            item["action"]["command"] = [restore(arg) if isinstance(arg, str) else arg for arg in command]


def restore_response_object(response: Dict[str, Any], restore: Restore, restore_json: Restore, restore_input: Optional[Restore] = None) -> None:
    """A whole Responses API response object, in place."""
    for item in _list(response.get("output")):
        restore_output_item(item, restore, restore_json, restore_input)
    if isinstance(response.get("output_text"), str):
        response["output_text"] = restore(response["output_text"])


def is_responses_event(event: Any) -> bool:
    """True for a Responses API stream event (`type` is `response.*` or `error`)."""
    if not isinstance(event, dict):
        return False
    kind = event.get("type")
    return isinstance(kind, str) and (kind.startswith("response.") or (kind == "error" and "error" not in event))


def _index(event: Dict[str, Any], field: Optional[str]) -> Any:
    """An index field as a window key: an int or a string as sent, anything else None."""
    value = event.get(field) if field else None
    return value if isinstance(value, (int, str)) and not isinstance(value, bool) else None


class ResponsesStreamRestorer:
    """Restores values in one Responses API event stream.

    Each delta channel (one text part, one tool call's arguments, one summary) gets its own
    `SSERehydrationBuffer`, the window the chat path uses, with the same hold-back rules, the
    same canary match and the same bounds: at most MAX_STREAM_WINDOWS open at once, each held
    to its 64 KiB ceiling. A window's held tail is sent as one more delta event, with the
    channel's ids, just before the event that closes the channel. That event carries no
    `sequence_number`, so every number the provider sent stays as it was.
    """

    def __init__(self, vault: Any, max_output_bytes: int, canary: Optional[str], tails: _SiblingPathTails,
                 place: Place = ROOT) -> None:
        self._vault = vault
        self.past_url = ""  # see `streaming.restore_past_windows`
        self._json_vault: Any = json_escaped_vault(vault)
        self._input_vault: Any = vault_for_tool_input(vault)
        self._max_output_bytes = max_output_bytes
        self._canary = canary
        self._tails = tails
        self._place = place  # of every event, from the path (`provider_values.reply_place`)
        # (output_index, channel, sub-index) -> (window, identity fields of its delta events).
        self._windows: Dict[Tuple[Any, ...], Tuple[SSERehydrationBuffer, Dict[str, Any]]] = {}
        # The response scan of fields outside the delta channels borrows this window.
        self._plain = SSERehydrationBuffer(vault, max_output_bytes=max_output_bytes)
        self._changed = False
        # Output bytes the whole strings of one event may still add, across all its fields.
        self._budget = max_output_bytes

    def _restorer(self, vault: Any) -> Restore:
        """Restores one whole string (a `.done` text, an item field) within the event's budget."""

        def restore(text: str) -> str:
            if self._canary and text_holds_canary(text, self._canary):
                raise CanaryTripped("Canary token found in the streamed reply")
            try:
                if getattr(type(vault), "rehydrate", None) is Vault.rehydrate:
                    out = vault.rehydrate(text, retention_length=0, max_output_bytes=max(self._budget, 0))
                else:
                    out = vault.rehydrate(text, retention_length=0)
            except ValueError as exc:
                if "maximum safe length" in str(exc):
                    raise StreamCapacityExceeded("Rehydrated Responses event exceeded maximum safe length") from exc
                raise
            if out != text:
                self._changed = True
                self._budget -= len(out.encode("utf-8"))
                if self._budget < 0:
                    raise StreamCapacityExceeded("Rehydrated Responses event exceeded maximum safe length")
            return out

        return restore

    def _window(self, key: Tuple[Any, ...], event: Dict[str, Any], sub_key: Optional[str], is_json: bool) -> SSERehydrationBuffer:
        existing = self._windows.get(key)
        if existing is not None:
            return existing[0]
        if len(self._windows) >= MAX_STREAM_WINDOWS:
            raise StreamCapacityExceeded(f"Responses stream opened more than {MAX_STREAM_WINDOWS} retention windows")
        is_input = key[1] == "response.custom_tool_call_input"
        window = SSERehydrationBuffer(
            self._json_vault if is_json else self._input_vault if is_input else self._vault, max_output_bytes=self._max_output_bytes, canary=self._canary
        )
        window.forget_sent(self.past_url)
        identity: Dict[str, Any] = {"type": f"{key[1]}.delta"}
        for field in ("item_id", "output_index", sub_key):
            if field and field in event:
                identity[field] = event[field]
        if "logprobs" in event:
            identity["logprobs"] = []
        self._windows[key] = (window, identity)
        return window

    def _flush(self, match: Callable[[Tuple[Any, ...]], bool]) -> List[Tuple[str, str]]:
        """Closes the matching windows; their held text as delta events, in opening order."""
        frames: List[Tuple[str, str]] = []
        for key in [k for k in self._windows if match(k)]:
            window, identity = self._windows.pop(key)
            tail = drain_window(window)
            if tail:
                frame = {**identity, "delta": tail}
                frames.append((identity["type"], f"data: {json.dumps(frame).decode('utf-8')}"))
        return frames

    def windows(self) -> List[SSERehydrationBuffer]:
        return [window for window, _identity in self._windows.values()]

    def forget_sent(self) -> None:
        """See `SSERehydrationBuffer.forget_sent`: for every open window."""
        for window, _identity in self._windows.values():
            window.forget_sent()

    def flush_all(self) -> List[Tuple[str, str]]:
        """Every window still open, for a stream that ends without closing its channels."""
        return self._flush(lambda key: True)

    def process(self, event: Dict[str, Any], redact: bool) -> Tuple[List[Tuple[str, str]], Optional[Dict[str, Any]]]:
        """Frames to send before `event`, and `event` restored (None when it is unchanged).

        With `redact` (ENABLE_RESPONSE_PII_REDACTION) the event's other fields are scanned
        before anything is restored, so a restored value is never scanned as the model's.
        """
        self._changed = False
        kind = str(event.get("type"))
        prefix, _, suffix = kind.rpartition(".")
        channel = _CHANNELS.get(prefix)
        frames: List[Tuple[str, str]] = []

        if channel is not None and suffix == "delta" and isinstance(event.get("delta"), str):
            sub_key, _, is_json = channel
            key = (_index(event, "output_index"), prefix, _index(event, sub_key))
            window = self._window(key, event, sub_key, is_json)
            delta = event["delta"]
            if redact:
                # The delta is scanned by its window; the event's other fields here.
                event = _redact_sibling_strings({**event, "delta": ""}, window, skip_content=False, tails=self._tails)
            restored = window.process_delta_text(delta)
            event["delta"] = restored
            changed = redact or restored != delta
            if event.get("logprobs") and (changed or window.is_holding):
                # Their tokens repeat a text that changed or is still held.
                changed = drop_logprobs(event) or changed
            return frames, event if changed else None

        if redact:
            # Only a delta goes on from the event before it. Any other event holds whole texts, and the
            # next one of its type is about another part or call.
            tails = self._tails if suffix == "delta" else None
            swept = _redact_sibling_strings(event, self._plain, skip_content=False, tails=tails, place=self._place)
            self._changed = swept != event
            event = swept
        self._budget = self._max_output_bytes
        restore, restore_json = self._restorer(self._vault), self._restorer(self._json_vault)
        restore_input = self._restorer(self._input_vault)
        output_index = _index(event, "output_index")

        if channel is not None and suffix == "delta" and event.get("delta"):
            # Not text, so not read by its window, but it reached the client on that channel.
            past = self._windows.get((output_index, prefix, _index(event, channel[0])))
            if past is not None:
                past[0].forget_sent()
        elif channel is not None and suffix == "done":
            sub_key, field, is_json = channel
            key = (output_index, prefix, _index(event, sub_key))
            frames = self._flush(lambda k: k == key)
        elif kind in _PART_END_EVENTS:
            sub_key = _PART_END_EVENTS[kind]
            part = _index(event, sub_key)
            frames = self._flush(lambda k: k[0] == output_index and _CHANNELS[k[1]][0] == sub_key and k[2] == part)
        elif kind == "response.output_item.done":
            frames = self._flush(lambda k: k[0] == output_index)
        elif kind in _FINAL_EVENTS:
            frames = self.flush_all()

        # The held text (frames) and the scan above are kept whatever happens below: a shape
        # the walk does not expect leaves the rest of the event unrestored, never unscanned.
        try:
            if channel is not None and suffix == "done" and isinstance(event.get(channel[1]), str):
                text = event[channel[1]]
                event[channel[1]] = (restore_json if channel[2] else restore_input if channel[1] == "input" else restore)(text)
                if event.get("logprobs"):
                    match_text(event, event[channel[1]] != text, restore)
            if isinstance(event.get("item"), dict):
                restore_output_item(event["item"], restore, restore_json, restore_input)
            if isinstance(event.get("part"), dict):
                _restore_part(event["part"], restore)
            if kind in _RESPONSE_EVENTS and isinstance(event.get("response"), dict):
                restore_response_object(event["response"], restore, restore_json, restore_input)
        except (TypeError, KeyError, AttributeError) as exc:
            logger.warning("A Responses event was not fully restored (%s); sent as scanned", type(exc).__name__)
        return frames, event if self._changed else None
