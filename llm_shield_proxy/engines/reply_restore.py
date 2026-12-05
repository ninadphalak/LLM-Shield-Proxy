"""Where OpenAI Responses and Gemini replies carry text, for restoring the caller's values.

Restoring puts back only this session's restorable tokens: the functions here decide WHERE
to look, and the `restore` callables passed in decide WHAT may come back (the session
vault, with its output budget). A one-way token stays a token, and a placeholder the
session never minted is left as text.

Sealed values are never rewritten: the provider verifies them byte for byte when the
client sends them back (Responses `encrypted_content`, Gemini `thoughtSignature`).
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict

logger = logging.getLogger(__name__)

Restore = Callable[[str], str]

# A bound on the walk, not a schema: output items nest a handful deep.
MAX_REPLY_DEPTH = 40

# Responses API keys whose values are identifiers, enum values or sealed data, never
# model text. `logprobs` holds token pieces, which never contain a whole placeholder.
_RESPONSES_UNRESTORED_KEYS = frozenset(
    {
        "id",
        "item_id",
        "call_id",
        "response_id",
        "previous_response_id",
        "type",
        "status",
        "role",
        "object",
        "model",
        "name",
        "server_label",
        "encrypted_content",
        "signature",
        "logprobs",
        "sequence_number",
        "delta",
    }
)

# Responses API keys whose string value is JSON text: a restored value must be escaped.
_RESPONSES_JSON_TEXT_KEYS = frozenset({"arguments"})


def _too_deep() -> None:
    # Names no content (invariant 4 holds in log records too).
    logger.warning(
        "Reply nesting exceeded %d levels; text below that depth keeps its placeholders.",
        MAX_REPLY_DEPTH,
    )


def _restore_responses_tree(node: Any, restore: Restore, restore_json: Restore, depth: int) -> Any:
    if depth > MAX_REPLY_DEPTH:
        _too_deep()
        return node
    if isinstance(node, dict):
        out: Dict[Any, Any] = {}
        for key, value in node.items():
            if key in _RESPONSES_UNRESTORED_KEYS:
                out[key] = value
            elif key in _RESPONSES_JSON_TEXT_KEYS and isinstance(value, str):
                out[key] = restore_json(value)
            else:
                out[key] = _restore_responses_tree(value, restore, restore_json, depth + 1)
        return out
    if isinstance(node, list):
        return [_restore_responses_tree(item, restore, restore_json, depth + 1) for item in node]
    if isinstance(node, str):
        return restore(node)
    return node


def restore_leaves(node: Any, restore: Restore, depth: int = 0) -> Any:
    """Every string leaf of a decoded JSON value, restored (Gemini call arguments, code)."""
    if depth > MAX_REPLY_DEPTH:
        _too_deep()
        return node
    if isinstance(node, dict):
        return {key: restore_leaves(value, restore, depth + 1) for key, value in node.items()}
    if isinstance(node, list):
        return [restore_leaves(item, restore, depth + 1) for item in node]
    if isinstance(node, str):
        return restore(node)
    return node


def is_responses_object(node: Any) -> bool:
    """True for an OpenAI Responses API `response` object."""
    return isinstance(node, dict) and node.get("object") == "response" and isinstance(node.get("output"), list)


def restore_responses_object(response: Dict[str, Any], restore: Restore, restore_json: Restore) -> None:
    """Restores, in place, the model output of a Responses API `response` object.

    Every output item type is covered by one walk: message text and refusals, function,
    custom, MCP and shell tool calls, reasoning summaries and reasoning text. Identifiers,
    enum values and `encrypted_content` are left as sent. The echoed request fields
    (`instructions`, `tools`, `metadata`) are not model output and are not touched.
    """
    response["output"] = _restore_responses_tree(response.get("output"), restore, restore_json, 0)
    if isinstance(response.get("output_text"), str):
        response["output_text"] = restore(response["output_text"])


def restore_responses_event(event: Dict[str, Any], restore: Restore, restore_json: Restore) -> None:
    """Restores, in place, a streamed Responses event other than a delta.

    `.done` events repeat a channel's full text, `output_item.done` and `content_part.done`
    repeat an item or part, and `response.completed` carries the whole response again.
    The `delta` of a delta event is not restored here: it goes through a retention window.
    """
    for key, value in list(event.items()):
        if key == "response" and isinstance(value, dict):
            if isinstance(value.get("output"), list):
                restore_responses_object(value, restore, restore_json)
        elif key in _RESPONSES_UNRESTORED_KEYS:
            continue
        elif key in _RESPONSES_JSON_TEXT_KEYS and isinstance(value, str):
            event[key] = restore_json(value)
        else:
            event[key] = _restore_responses_tree(value, restore, restore_json, 0)
