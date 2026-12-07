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

from typing import Any, Callable, Dict

Restore = Callable[[str], str]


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
