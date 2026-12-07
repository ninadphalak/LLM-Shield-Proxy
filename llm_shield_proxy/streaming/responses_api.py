"""Restores the caller's values in OpenAI Responses API replies (`/v1/responses`).

A Responses reply keeps its text in `output[]` items, not in `choices[]`, and its stream is a
series of typed `response.*` events, not chat chunks. This module covers both: the field walk
for a whole response object, and a per-stream restorer for the events.

Restored: message text and refusal parts, function_call `arguments` (as JSON text, so they
still parse), custom_tool_call `input`, reasoning summary and reasoning text, local_shell_call
commands, and the `output_text` convenience field. Everything else passes through as sent:
ids, status, usage, annotations, `encrypted_content`, the echoed `instructions` and `tools`.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

import orjson as json

from llm_shield_proxy.streaming.streaming import (
    MAX_STREAM_WINDOWS,
    SSERehydrationBuffer,
    StreamCapacityExceeded,
    _JsonStringVaultView,
    _redact_sibling_strings,
    _SiblingPathTails,
)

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

# Events that carry a whole response object, and the events that end a stream.
_RESPONSE_EVENTS = frozenset({
    "response.created", "response.in_progress", "response.queued",
    "response.completed", "response.incomplete", "response.failed",
})
_FINAL_EVENTS = frozenset({"response.completed", "response.incomplete", "response.failed", "error"})

# Events after which nothing more arrives for one output item.
_ITEM_END_EVENTS = frozenset({
    "response.output_item.done", "response.content_part.done", "response.reasoning_summary_part.done",
})


def _restore_part(part: Any, restore: Restore) -> None:
    """A content or summary part: its `text` or `refusal`, in place."""
    if not isinstance(part, dict):
        return
    for key in ("text", "refusal"):
        if isinstance(part.get(key), str):
            part[key] = restore(part[key])


def restore_output_item(item: Any, restore: Restore, restore_json: Restore) -> None:
    """One `output[]` item, in place. Item types not listed here pass through as sent."""
    if not isinstance(item, dict):
        return
    kind = item.get("type")
    if kind == "message":
        for part in item.get("content") or ():
            _restore_part(part, restore)
    elif kind == "function_call" and isinstance(item.get("arguments"), str):
        item["arguments"] = restore_json(item["arguments"])
    elif kind == "custom_tool_call" and isinstance(item.get("input"), str):
        item["input"] = restore(item["input"])
    elif kind == "reasoning":
        # The summary and the reasoning text; `encrypted_content` is sealed and never touched.
        for key in ("summary", "content"):
            for part in item.get(key) or ():
                _restore_part(part, restore)
    elif kind == "local_shell_call" and isinstance(item.get("action"), dict):
        command = item["action"].get("command")
        if isinstance(command, list):
            item["action"]["command"] = [restore(arg) if isinstance(arg, str) else arg for arg in command]


def restore_response_object(response: Dict[str, Any], restore: Restore, restore_json: Restore) -> None:
    """A whole Responses API response object, in place."""
    for item in response.get("output") or ():
        restore_output_item(item, restore, restore_json)
    if isinstance(response.get("output_text"), str):
        response["output_text"] = restore(response["output_text"])


def is_responses_event(event: Any) -> bool:
    """True for a Responses API stream event (`type` is `response.*` or `error`)."""
    if not isinstance(event, dict):
        return False
    kind = event.get("type")
    return isinstance(kind, str) and (kind.startswith("response.") or (kind == "error" and "error" not in event))


class ResponsesStreamRestorer:
    """Restores values in one Responses API event stream.

    Each delta channel (one text part, one tool call's arguments, one summary) gets its own
    `SSERehydrationBuffer`, the window the chat path uses, with the same hold-back rules, the
    same canary match and the same bounds: at most MAX_STREAM_WINDOWS open at once, each held
    to its 64 KiB ceiling. A window's held tail is sent as one more delta event, with the
    channel's ids, just before the event that closes the channel. That event carries no
    `sequence_number`, so every number the provider sent stays as it was.
    """

    def __init__(self, vault: Any, max_output_bytes: int, canary: Optional[str], tails: _SiblingPathTails) -> None:
        self._vault = vault
        self._json_vault = _JsonStringVaultView(vault)
        self._max_output_bytes = max_output_bytes
        self._canary = canary
        self._tails = tails
        # (output_index, channel, sub-index) -> (window, identity fields of its delta events).
        self._windows: Dict[Tuple[Any, ...], Tuple[SSERehydrationBuffer, Dict[str, Any]]] = {}
        # Whole strings (`.done` events, items, response objects) restore without a hold-back.
        self._plain = SSERehydrationBuffer(vault, max_output_bytes=max_output_bytes)
        self._plain_json = SSERehydrationBuffer(self._json_vault, max_output_bytes=max_output_bytes)
        self._changed = False

    def _restorer(self, window: SSERehydrationBuffer) -> Restore:
        def restore(text: str) -> str:
            out = window._rehydrate(text, retention_length=0)
            if out != text:
                self._changed = True
            return out

        return restore

    def _window(self, key: Tuple[Any, ...], event: Dict[str, Any], sub_key: Optional[str], is_json: bool) -> SSERehydrationBuffer:
        existing = self._windows.get(key)
        if existing is not None:
            return existing[0]
        if len(self._windows) >= MAX_STREAM_WINDOWS:
            raise StreamCapacityExceeded(f"Responses stream opened more than {MAX_STREAM_WINDOWS} retention windows")
        window = SSERehydrationBuffer(
            self._json_vault if is_json else self._vault, max_output_bytes=self._max_output_bytes, canary=self._canary
        )
        identity = {"type": f"{key[1]}.delta"}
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
            tail = window.process_delta_text("", is_final=True)
            if tail:
                frame = {**identity, "delta": tail}
                frames.append((identity["type"], f"data: {json.dumps(frame).decode('utf-8')}"))
        return frames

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
            key = (event.get("output_index"), prefix, event.get(sub_key) if sub_key else None)
            window = self._window(key, event, sub_key, is_json)
            delta = event["delta"]
            if redact:
                # The delta is scanned by its window; the event's other fields here.
                event = _redact_sibling_strings({**event, "delta": ""}, window, skip_content=False, tails=self._tails)
            restored = window.process_delta_text(delta)
            event["delta"] = restored
            return frames, event if (redact or restored != delta) else None

        if redact:
            swept = _redact_sibling_strings(event, self._plain, skip_content=False, tails=self._tails)
            self._changed = swept != event
            event = swept
        restore, restore_json = self._restorer(self._plain), self._restorer(self._plain_json)

        if channel is not None and suffix == "done":
            sub_key, field, is_json = channel
            key = (event.get("output_index"), prefix, event.get(sub_key) if sub_key else None)
            frames = self._flush(lambda k: k == key)
            if isinstance(event.get(field), str):
                event[field] = (restore_json if is_json else restore)(event[field])
        elif kind in _ITEM_END_EVENTS:
            output_index = event.get("output_index")
            frames = self._flush(lambda k: k[0] == output_index)
        elif kind in _FINAL_EVENTS:
            frames = self.flush_all()

        if isinstance(event.get("item"), dict):
            restore_output_item(event["item"], restore, restore_json)
        if isinstance(event.get("part"), dict):
            _restore_part(event["part"], restore)
        if kind in _RESPONSE_EVENTS and isinstance(event.get("response"), dict):
            restore_response_object(event["response"], restore, restore_json)
        return frames, event if self._changed else None
