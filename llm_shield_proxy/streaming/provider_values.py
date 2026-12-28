"""Which strings of a reply the reply scan leaves alone because the provider made them: ids the
client sends back on its next request, embeddings, and the pictures of the images endpoint.

To the detector for long random strings all of these look like keys. Rewriting an id makes the next
request fail; rewriting an embedding or a picture gives the client wrong numbers or a broken file.

An id is known by its place: what its object is (`type`, `object`, `role`), and every key above it is
one under which a provider puts its own structure (`place_below`). JSON that the model wrote can
arrive decoded under any other key, or be the reply itself: a file it made, an answer that is an
object, an agent's data. It gets no such place, and is scanned like any text. Where an id is, only the
detector for long random strings is left out: an address, a number or a key of a known kind is still
replaced.

An embedding or a picture is known by the route the client called. A reply of these routes holds no
text of a chat model at that place, so the value is not read at all.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional

from llm_shield_proxy.streaming.reply_scan import ReplyScan


class Where(NamedTuple):
    """Where an object of a reply sits: the kind of the object that holds it and the key it is under,
    through any lists."""

    kind: str = ""
    key: str = ""
    route: str = ""  # what `reply_place` read from the path: the reply itself, or its `data`; Gemini: every step


# None where the model's or a tool's JSON can be.
Place = Optional[Where]
ROOT: Place = Where()

# Where a provider puts its own structure: a key, and the kinds of the objects that hold a list (or an
# object) of it there. `choices` is not here: the ids of a chat reply are named `id`, which is never
# scanned, and its `content` can be an object. Nor is the `content` of a tool's result, which the tool wrote.
_LISTS: Dict[str, FrozenSet[str]] = {
    "output": frozenset({"response", "response.compaction"}),
    "content": frozenset({"message", "thread.message", "code_execution_result", "bash_code_execution_result"}),
    "annotations": frozenset({"output_text"}),
    "citations": frozenset({"text"}),
    "results": frozenset({"file_search_call"}),
    "attachments": frozenset({"thread.message"}),
}
_OBJECTS: Dict[str, FrozenSet[str]] = {
    "item": frozenset({"response.output_item.added", "response.output_item.done"}),
    "part": frozenset({"response.content_part.added", "response.content_part.done"}),
    "annotation": frozenset({"response.output_text.annotation.added"}),
    "content_block": frozenset({"content_block_start"}),
    "delta": frozenset({"content_block_delta", "thread.message.delta"}),
    "citation": frozenset({"citations_delta"}),
    "caller": frozenset({"tool_use", "server_tool_use"}),  # and every `*tool_result`
    "content": frozenset({"code_execution_tool_result", "bash_code_execution_tool_result"}),
    "text": frozenset({"text"}),  # Assistants, and the five below
    "file_citation": frozenset({"file_citation"}),
    "file_path": frozenset({"file_path"}),
    "image_file": frozenset({"image_file"}),
    "step_details": frozenset({"thread.run.step"}),
    "message_creation": frozenset({"message_creation"}),
}
# The same for objects that do not say what they are: known by where they are, (kind of the holder, key).
_UNNAMED_LISTS = frozenset({
    ("", "message", "content"),  # Bedrock Converse
    ("thread.message.delta", "delta", "content"),
    ("text", "text", "annotations"),  # Assistants
})
_UNNAMED_OBJECTS = frozenset({("", "output", "message"), ("", "content", "toolUse")})  # Bedrock Converse

# Gemini native: the last segment of the path is `<model>:<method>`. Its objects do not say what they
# are, so every step from the top is named: (key of the holder, "" at the top; key). A candidate's
# `content`, where the model writes, is no step.
GEMINI_METHODS = frozenset({"generateContent", "streamGenerateContent"})
GEMINI_ROOT: Place = Where(route="gemini")
_GEMINI_STEPS = frozenset({
    ("", "candidates"),
    ("candidates", "groundingMetadata"),
    ("groundingMetadata", "groundingChunks"),
    ("groundingChunks", "maps"),
    ("groundingChunks", "retrievedContext"),
    ("maps", "placeAnswerSources"),
    ("placeAnswerSources", "reviewSnippets"),
})
_GEMINI_IDS: Dict[str, FrozenSet[str]] = {
    "": frozenset({"responseId"}),
    "candidates": frozenset({"continuationToken"}),
    "groundingMetadata": frozenset({"googleMapsWidgetContextToken"}),
    "maps": frozenset({"placeId"}),
    "retrievedContext": frozenset({"fileSearchStore", "mediaId"}),
    "reviewSnippets": frozenset({"reviewId"}),
}

# The images endpoints: the last two segments of the path.
_IMAGES = frozenset({"generations", "edits", "variations"})
# The field of `data[]` that holds encoded data, by route. An image's `revised_prompt` is text.
_ROUTE_FIELD = {"embeddings": "embedding", "images": "b64_json"}

_NONE: FrozenSet[str] = frozenset()
_FILE = frozenset({"file_id"})
_RUN = frozenset({"thread_id", "assistant_id", "run_id"})
# By the object's `type`, or its `object`.
_BY_KIND: Dict[str, FrozenSet[str]] = {
    "file_citation": _FILE,
    "file_path": _FILE,
    "container_file_citation": frozenset({"file_id", "container_id"}),
    "code_execution_output": _FILE,
    "bash_code_execution_output": _FILE,
    "batch": frozenset({"input_file_id", "output_file_id", "error_file_id"}),
    "fine_tuning.job": frozenset({"training_file", "validation_file", "result_files"}),
    "thread.message": _RUN,
    "thread.run": _RUN,
    "thread.run.step": _RUN,
    "vector_store.file": frozenset({"vector_store_id"}),
    "vector_store.file_batch": frozenset({"vector_store_id"}),
}
# By the key the object is under.
_BY_HOLDER: Dict[str, FrozenSet[str]] = {
    "caller": frozenset({"tool_id"}),  # Anthropic: the call that made this one
    "toolUse": frozenset({"toolUseId"}),  # Bedrock Converse
    "file_citation": _FILE,  # Assistants, and the four below
    "file_path": _FILE,
    "image_file": _FILE,
    "attachments": _FILE,
    "message_creation": frozenset({"message_id"}),
}
# An id that is a UUID, with at most a word in front ("call_"): its groups of digits can read as a
# phone or card number. One with no letter in it is scanned, and so is a UUID in a longer text.
_UUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
_UUID_LENGTH = 36
_WORD = re.compile(r"[A-Za-z][A-Za-z_-]*")
_MAX_WORD = 32


def reply_place(path: str, is_post: bool = True) -> Place:
    """The place of a whole reply to a request on `path` (decoded, without its query)."""
    if path.rstrip("/").endswith("/content"):  # a file, which the model can have written
        return None
    # The last segments: a base URL or a provider may put a prefix before them.
    *_, fourth, third, second, last = ["", "", "", "", *path.removesuffix("/").rsplit("/", 4)]
    if fourth == "conversations" and third and second == "items" and last:
        return Where(route="item")  # one item of a conversation: the reply is the item itself
    if is_post and last == "embeddings":
        return Where(route="embeddings")
    if is_post and second == "images" and last in _IMAGES:
        return Where(route="images")
    if is_post and ":" in last and last.rpartition(":")[2] in GEMINI_METHODS:
        return GEMINI_ROOT
    return ROOT


def _kind(node: Dict[str, Any]) -> str:
    kind = node.get("type")
    if not isinstance(kind, str):
        kind = node.get("object")
    return kind if isinstance(kind, str) else ""


def place_below(node: Dict[str, Any], key: Any, place: Place) -> Place:
    """The place of what `node`, itself at `place`, holds under `key`: None unless a provider puts
    its own structure there."""
    if place is None:
        return None
    is_gemini = place.route == "gemini"
    if is_gemini and (place.key, key) in _GEMINI_STEPS:
        return Where("", key, place.route)
    if is_gemini and place.key:
        return None
    # The top of a reply on a Gemini path: another server there can answer in another format.
    value, kind, is_top = node.get(key), _kind(node), not place.key
    if isinstance(value, list):
        known = (
            kind in _LISTS.get(key, _NONE)
            or (not kind and (place.kind, place.key, key) in _UNNAMED_LISTS)
            or (key == "data" and is_top and (kind == "list" or (bool(place.route) and not is_gemini) or "has_more" in node))
        )
    elif isinstance(value, dict):
        known = (
            kind in _OBJECTS.get(key, _NONE)
            or (not kind and (place.kind, place.key, key) in _UNNAMED_OBJECTS)
            or (key == "caller" and kind.endswith("tool_result"))
            or (key == "response" and is_top and kind.startswith("response."))
            or (key == "output" and is_top and not kind and isinstance(value.get("message"), dict))
        )
    else:
        known = False
    return Where(kind, key, place.route if key == "data" and is_top and not is_gemini else "") if known else None


def id_keys(node: Dict[str, Any], place: Place) -> FrozenSet[str]:
    """The keys of `node`, an object of a reply at `place`, under which the provider puts an id."""
    if place is None:
        return _NONE
    gemini = _GEMINI_IDS.get(place.key, _NONE) if place.route == "gemini" else _NONE
    if place.route == "gemini" and place.key:
        return gemini
    kind = _kind(node)
    keys = _BY_KIND.get(kind, _NONE) | _BY_HOLDER.get(place.key, _NONE) | gemini
    if kind == "web_search_result_location":
        keys |= {"encrypted_index"}
    if kind.endswith(("_call", "_call_output")):  # every tool call item of the Responses API
        keys |= {"call_id"}
    elif kind.endswith("tool_result"):  # Anthropic: web_search_tool_result, mcp_tool_result, ...
        keys |= {"tool_use_id"}
    elif kind.startswith("response."):  # an event of a Responses stream
        keys |= {"item_id"}
    if (place.kind, place.key) == ("file_search_call", "results"):
        keys |= _FILE
    if node.get("role") == "tool":
        keys |= {"tool_call_id"}
    if "has_more" in node:  # one page of a list: where the next one starts
        keys |= {"first_id", "last_id"}
    # A provider sends a call or its result inside a reply. As the reply itself it is anybody's JSON.
    return keys if place.key or place.route == "item" else keys - {"call_id", "tool_use_id", "tool_call_id"}


def is_provider_value(
    key: Any, value: Any, ids: FrozenSet[str], place: Place, vault: Any, raise_on_error: bool = False
) -> bool:
    """True when `value`, under `key` of an object at `place` with these `ids` (`id_keys`), is left
    alone. For an id, a string or a list of them, every detector but the one for long random strings
    must agree; else it is scanned like any text."""
    if place is not None and place.key and place.route and key == _ROUTE_FIELD.get(place.route):
        return isinstance(value, str)
    if key not in ids:
        return False
    items: List[Any] = value if isinstance(value, list) else [value]
    return all(isinstance(item, str) and _reads_as_id(item, vault, raise_on_error) for item in items)


def _reads_as_id(value: str, vault: Any, raise_on_error: bool) -> bool:
    return _is_uuid_id(value) or (
        ReplyScan(vault, raise_on_error=raise_on_error, entropy=False).feed(value, final=True) == value
    )


def _is_uuid_id(value: str) -> bool:
    """See `_UUID`. The length comes first, so a long text is not read."""
    if not _UUID_LENGTH <= len(value) <= _UUID_LENGTH + _MAX_WORD:
        return False
    word, number = value[:-_UUID_LENGTH], value[-_UUID_LENGTH:]
    if word and not (len(word) > 1 and word[-1] in "_-" and _WORD.fullmatch(word)):
        return False
    return bool(_UUID.fullmatch(number)) and not number.replace("-", "").isdigit()
