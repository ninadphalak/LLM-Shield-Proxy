"""Which strings of a reply the reply scan leaves alone because the provider made them: ids the
client sends back on its next request, embeddings, and the pictures of the images endpoint.

To the detector for long random strings all of these look like keys. Rewriting an id makes the next
request fail; rewriting an embedding or a picture gives the client wrong numbers or a broken file.

An id is known by its place: what its object is (`type`, `object`, `role`) or where that sits in the
reply, never inside an object the model or a tool wrote (`WRITTEN_KEYS`). JSON that the model wrote
can have the same shape and arrive decoded at a place no list foresees, such as a file it made. So
only the detector for long random strings is left out there: an address, a number or a key of a
known kind is still replaced.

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
    route: str = ""  # "embeddings" or "images": the reply itself, or its `data`, on such a route


# None inside an object the model or a tool wrote.
Place = Optional[Where]
ROOT: Place = Where()

# Keys whose value is JSON the model or a tool wrote, or the caller's own labels.
WRITTEN_KEYS = frozenset({
    "input", "args", "arguments", "parameters", "partialArgs", "parsed", "structuredContent", "json",
    "functionResponse", "function_response", "metadata",
})

# The end of the path the client called; a base URL or a provider may put a prefix before it.
_ROUTE = re.compile(r"(?:.*/)?(?:(embeddings)|images/(?:generations|edits|variations))/?", re.DOTALL)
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
_UUID_ID = re.compile(
    r"(?:[A-Za-z][A-Za-z_-]{0,30}[_-])?(?=[0-9-]*[A-Fa-f])[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
)


def reply_place(path: str) -> Place:
    """The place of a whole reply to a request on `path` (decoded, without its query)."""
    route = _ROUTE.fullmatch(path)
    return Where(route=route[1] or "images") if route else ROOT


def _kind(node: Dict[str, Any]) -> str:
    kind = node.get("type")
    if not isinstance(kind, str):
        kind = node.get("object")
    return kind if isinstance(kind, str) else ""


def place_below(node: Dict[str, Any], key: Any, place: Place) -> Place:
    """The place of what `node`, itself at `place`, holds under `key`."""
    if place is None or key in WRITTEN_KEYS:
        return None
    return Where(_kind(node), key, place.route if key == "data" and not place.key else "")


def id_keys(node: Dict[str, Any], place: Place) -> FrozenSet[str]:
    """The keys of `node`, an object of a reply at `place`, under which the provider puts an id."""
    if place is None:
        return _NONE
    kind = _kind(node)
    keys = _BY_KIND.get(kind, _NONE) | _BY_HOLDER.get(place.key, _NONE) | {"encrypted_index"}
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
    return keys


def is_provider_value(
    key: Any, value: Any, ids: FrozenSet[str], place: Place, vault: Any, raise_on_error: bool = False
) -> bool:
    """True when `value`, under `key` of an object at `place` with these `ids` (`id_keys`), is left
    alone. For an id, a string or a list of them, every detector but the one for long random strings
    must agree; else it is scanned like any text."""
    if place is not None and place.route and place.key and key == _ROUTE_FIELD[place.route]:
        return isinstance(value, str)
    if key not in ids:
        return False
    items: List[Any] = value if isinstance(value, list) else [value]
    return all(isinstance(item, str) and _reads_as_id(item, vault, raise_on_error) for item in items)


def _reads_as_id(value: str, vault: Any, raise_on_error: bool) -> bool:
    return bool(_UUID_ID.fullmatch(value)) or (
        ReplyScan(vault, raise_on_error=raise_on_error, entropy=False).feed(value, final=True) == value
    )
