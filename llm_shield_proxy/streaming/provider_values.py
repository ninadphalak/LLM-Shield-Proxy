"""Which strings of a reply the reply scan leaves alone because the provider made them: ids the
client sends back on its next request, embeddings, pictures and sound, and the links of a search.

To the detector for long random strings all of these look like keys. Rewriting an id makes the next
request fail; rewriting an embedding, a picture or a link gives the client wrong numbers, a broken file
or a dead link.

An id is known by its place: what its object is (`type`, `object`, `role`), and every key above it is
one under which a provider puts its own structure: by the kinds of the objects (`_place_by_kind`), or
because the path names a resource whose replies are written down step by step (`_RESOURCES`). JSON that the model wrote can
arrive decoded under any other key, or be the reply itself: a file it made, an answer that is an
object, an agent's data. It gets no such place, and is scanned like any text. Where an id is, only the
detector for long random strings is left out: an address, a number or a key of a known kind is still
replaced.

An embedding or a picture is known by the route the client called. A reply of these routes holds no
text of a chat model at that place, so the value is not read at all.

A picture or a sound inside a chat, Responses or Gemini reply is known by both: the route, and its place
(`_is_media`). For chat and Gemini that is every step from the top of the reply to the field. For
Responses it is any known provider holder (`place_below`). It is not read either, so text that was
encoded into it is passed on. A field whose own type says that it holds text is scanned: a CSV file, an
SVG picture. The links of a Gemini search are treated as ids are.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional

from llm_shield_proxy.streaming.reply_scan import ReplyScan


class Fields(NamedTuple):
    """One object in the replies of a resource: the keys of its ids, and what it holds below."""

    ids: FrozenSet[str]
    below: Dict[str, Any]  # key -> Fields


class Where(NamedTuple):
    """Where an object of a reply sits: the kind of the object that holds it and the key it is under,
    through any lists."""

    kind: str = ""
    key: str = ""
    # What `reply_place` read from the path: the reply itself, or its `data`. "gemini" and "chat": every
    # step from the top. "responses": any known provider holder. "resource": only `at` knows this place.
    route: str = ""
    at: Optional[Fields] = None  # the same object in the table of the resource that the path names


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
# are, so every step from the top is named: (key of the holder, "" at the top; key). In a candidate's
# `content`, where the model writes, only a picture, a sound or a stored file has a place.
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
    ("placeAnswerSources", "reviewSnippet"),
    ("reviewSnippets", "authorAttribution"),
    ("reviewSnippet", "authorAttribution"),
    ("retrievedContext", "ragChunk"),
    ("groundingMetadata", "sourceFlaggingUris"),
    ("candidates", "citationMetadata"),
    ("citationMetadata", "citationSources"),
    ("groundingChunks", "web"),
    ("groundingChunks", "image"),
    ("groundingMetadata", "searchEntryPoint"),
    ("candidates", "content"),
    ("content", "parts"),
    ("parts", "inlineData"),
    ("parts", "fileData"),
})
_REVIEW = frozenset({"reviewId", "googleMapsUri", "flagContentUri"})
_GEMINI_IDS: Dict[str, FrozenSet[str]] = {
    "": frozenset({"responseId"}),
    "candidates": frozenset({"continuationToken"}),
    "groundingMetadata": frozenset({"googleMapsWidgetContextToken"}),
    "maps": frozenset({"placeId", "uri"}),
    "retrievedContext": frozenset({"fileSearchStore", "mediaId", "uri", "documentName"}),
    "ragChunk": frozenset({"fileId", "chunkId"}),
    "placeAnswerSources": frozenset({"flagContentUri"}),
    "reviewSnippets": _REVIEW,
    "reviewSnippet": _REVIEW,
    "authorAttribution": frozenset({"uri", "photoUri"}),
    "sourceFlaggingUris": frozenset({"sourceId", "flagContentUri"}),
    "citationSources": frozenset({"uri"}),
    "fileData": frozenset({"fileUri"}),
    "web": frozenset({"uri"}),
    "image": frozenset({"sourceUri", "imageUri"}),
    "searchEntryPoint": frozenset({"sdkBlob"}),  # base64 of the search terms and links: read decoded
}
# Chat completions: the steps to the sound of a spoken answer.
_CHAT_STEPS = frozenset({
    ("", "choices"), ("choices", "message"), ("choices", "delta"), ("message", "audio"), ("delta", "audio"),
})
_STEPS = {"gemini": _GEMINI_STEPS, "chat": _CHAT_STEPS}

# The events of a stream that hold a picture or a sound at their top, by route: (`type`, key).
_MEDIA_EVENTS = {
    "responses": frozenset({
        ("response.image_generation_call.partial_image", "partial_image_b64"), ("response.audio.delta", "delta"),
    }),
    "images": frozenset(
        (f"{task}.{state}", "b64_json") for task in ("image_generation", "image_edit") for state in ("partial_image", "completed")
    ),
}
_MEDIA_KEYS = frozenset({"data", "result", "partial_image_b64", "delta", "b64_json"})
_MEDIA_TYPES = ("image/", "audio/", "video/")
_TEXT_TYPES = ("image/svg", "video/text")
_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")

# The images endpoints: the last two segments of the path.
_IMAGES = frozenset({"generations", "edits", "variations"})
# The field of `data[]` that holds encoded data, by route. An image's `revised_prompt` is text.
_ROUTE_FIELD = {"embeddings": "embedding", "images": "b64_json"}
_ANY_DATA = frozenset({"embeddings", "images", "item"})  # the routes whose `data` needs no other sign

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


# The replies of each resource, by the last two words of the path or the first known word in it (`/v1/vector_stores/{id}/search`):
# {the steps from the top of the reply to an object, through any lists: the ids that object holds}.
# A list of a resource holds the same objects one step down, in `data` (`_listed`). What is not named has
# no place: `metadata`, `attributes`, arguments, what a tool returned.
# tests/test_every_id_of_the_sdks_is_kept.py compares this with the response types of the SDKs.
def _listed(fields: Dict[str, str]) -> Dict[str, str]:
    below = {f"data.{steps}" if steps else "data": ids for steps, ids in fields.items()}
    return {**fields, **below, "": fields.get("", "") + " first_id last_id next_page"}


def _under(steps: str, fields: Dict[str, str]) -> Dict[str, str]:
    return {f"{steps}.{further}" if further else steps: ids for further, ids in fields.items()}


_TOOL = {
    "": "tunnel_id vector_store_ids", "container": "file_ids", "environment": "container_id file_ids",
    "environment.skills": "skill_id", "input_image_mask": "file_id",
}
_TOOL_FILES = {"tool_resources.code_interpreter": "file_ids", "tool_resources.file_search": "vector_store_ids"}
_MESSAGE_PART = {
    "image_file": "file_id", "text.annotations.file_citation": "file_id", "text.annotations.file_path": "file_id",
}
_STEP_DETAILS = {
    "message_creation": "message_id", "tool_calls.code_interpreter.outputs.image": "file_id",
    "tool_calls.file_search.results": "file_id",
}
# An item of the Responses API. Not its `output`: a tool wrote that.
_ITEM = {
    "": "call_id approval_request_id container_id file_id video_id", "caller": "caller_id", "content": "file_id video_id",
    "content.annotations": "file_id container_id", "results": "file_id", "environment": "container_id",
    **_under("tools", _TOOL), **_under("tools.add.definition", _TOOL), **_under("tools.replace.definition", _TOOL),
}
_RESPONSE = {
    "": "previous_response_id", "prompt_cache_options": "comparison_response_id",
    **_under("output", _ITEM), **_under("instructions", _ITEM), **_under("tools", _TOOL),
}
_BLOCK = {"": "file_id tool_use_id", "caller": "tool_id", "citations": "file_id", "content.content": "file_id"}  # Anthropic
_STOPPED = {"": "fallback_credit_token", "resumption": "token"}  # the client sends these two back
_CLAUDE_REPLY = {
    **_under("content", _BLOCK), **_under("incomplete_content", _BLOCK), "container.skills": "skill_id",
    **_under("stop_details", _STOPPED),
}
_FILE_NAMES = "name uri downloadUri"
_OPERATION = {"": "name", "response": "parent documentName", "response.generateVideoResponse.generatedSamples.video": "uri"}
_GEMINI_REPLY = "(a reply of generateContent)"  # from here down, `_GEMINI_STEPS` says what is an id
_BATCH_OUTPUT = {"": "responsesFile", "inlinedResponses.inlinedResponses.response": _GEMINI_REPLY}
_MODELS = {
    **_OPERATION, "": "name nextPageToken first_id last_id", "models": "name", "tunedModels": "name",
    **_under("metadata.output", _BATCH_OUTPUT),
}
_RESOURCES: Dict[str, Dict[str, str]] = {
    # OpenAI, and Anthropic where the word is the same
    "assistants": _listed(_TOOL_FILES),
    "threads": _listed({
        "": "thread_id assistant_id run_id", "attachments": "file_id", **_TOOL_FILES, **_under("content", _MESSAGE_PART),
        **_under("delta.content", _MESSAGE_PART), **_under("step_details", _STEP_DETAILS), **_under("delta.step_details", _STEP_DETAILS),
    }),
    "audio": {"": "segment_id"},
    "batches": {"": "input_file_id output_file_id error_file_id first_id last_id name nextPageToken",
                "data": "input_file_id output_file_id error_file_id", "operations": "name",
                **_under("metadata.output", _BATCH_OUTPUT), **_under("response", _BATCH_OUTPUT),
                **_under("operations.metadata.output", _BATCH_OUTPUT), **_under("operations.response", _BATCH_OUTPUT)},
    "chat": {},  # so that `/v1/chat/completions/{id}/messages` is not read as `messages`
    "containers": _listed({"": "container_id"}),
    "conversations": _listed(_ITEM),
    "evals": _listed({
        "": "eval_id run_id", "data_source.input_messages.template.content": "file_id",
        **_under("data_source.sampling_params.tools", _TOOL),
    }),
    "fine_tuning": _listed({"": "organization_id training_file validation_file result_files fine_tuning_job_id project_id"}),
    "images": {"data": "url"},
    # A short-lived credential for a browser: handing it to the client is what these replies are for.
    "realtime/client_secrets": {"": "value", "session.tracing": "group_id", **_under("session.tools", _TOOL)},
    "translations/client_secrets": {"": "value"},
    "realtime/sessions": {"client_secret": "value", "tracing": "group_id"},  # nosec B105 - field names, not a secret
    "realtime/transcription_sessions": {"client_secret": "value"},  # nosec B105 - field names, not a secret
    "chatkit/sessions": {"": "client_secret"},
    "responses": {
        **_RESPONSE, **_under("data", _ITEM), **_under("item", _ITEM), **_under("response", _RESPONSE),
    },
    "skills": _listed({"": "skill_id skill_version_id latest_version_id"}),
    "uploads": {"": "upload_id"},
    "vector_stores": _listed({"": "vector_store_id file_id"}),
    "videos": _listed({"": "remixed_from_video_id"}),
    "messages": {
        **_listed({"": "message_batch_id results_url"}), **_CLAUDE_REPLY, **_under("message", _CLAUDE_REPLY),
        **_under("content_block", _BLOCK), "delta.citation": "file_id", "delta.container.skills": "skill_id",
        **_under("delta.stop_details", _STOPPED),
    },
    # Gemini: a stored object is called by its `name`, such as `cachedContents/abc`
    "auth_tokens": {"": "name"},
    "cachedContents": {"": "name nextPageToken", "cachedContents": "name"},
    "files": {"": f"{_FILE_NAMES} nextPageToken next_page first_id last_id", "files": _FILE_NAMES, "file": _FILE_NAMES},
    "fileSearchStores": {**_OPERATION, "": "name nextPageToken", "fileSearchStores": "name", "documents": "name"},
    "models": _MODELS,
    "operations": _OPERATION,
    "tunedModels": _MODELS,
}


def _fields(table: Dict[str, str]) -> Fields:
    top: Dict[str, Any] = {}
    for steps, ids in table.items():
        node, keys = top, steps.split(".") if steps else []
        for key in keys:
            node = node.setdefault(key, {})
        node[""] = ids
    return _built(top)


def _built(node: Dict[str, Any]) -> Fields:
    ids = node.get("", "")
    return Fields(frozenset([ids] if ids == _GEMINI_REPLY else ids.split()), {key: _built(held) for key, held in node.items() if key})


_RESOURCE_FIELDS = {word: _fields(table) for word, table in _RESOURCES.items()}

# An id that is a UUID, with at most a word in front ("call_"): its groups of digits can read as a
# phone or card number. One with no letter in it is scanned, and so is a UUID in a longer text.
_UUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
_UUID_LENGTH = 36
_WORD = re.compile(r"[A-Za-z][A-Za-z_-]*")
_MAX_WORD = 32


def reply_place(path: str, is_post: bool = True) -> Place:
    """The place of a whole reply to a request on `path` (decoded, without its query)."""
    if _is_file(path.strip("/")):
        return None
    words = [word.partition(":")[0] for word in path.strip("/").split("/")]
    place = _place_by_route(path, is_post)
    if place.route in _STEPS:  # every step is named there
        return place
    return place._replace(at=next((_RESOURCE_FIELDS[word] for word in ("/".join(words[-2:]), *words) if word in _RESOURCE_FIELDS), None))


def _is_file(path: str) -> bool:
    """True when the reply is what a file holds, which the user, the model or a tool wrote."""
    if path.endswith(("/content", ":download")):
        return True
    words = path.split("/")
    # Gemini: `fileSearchStores/{store}/media/{id}`, and `environments/{id}/files/{path of the file}`
    for holder, kind in (("fileSearchStores", "media"), ("environments", "files")):
        below = words[words.index(holder) + 2 :] if holder in words else []
        if len(below) > 1 and below[0] == kind:
            return True
    return False


def _place_by_route(path: str, is_post: bool) -> Where:
    # The last segments: a base URL or a provider may put a prefix before them.
    *_, fourth, third, second, last = ["", "", "", "", *path.removesuffix("/").rsplit("/", 4)]
    if fourth == "conversations" and third and second == "items" and last:
        return Where(route="item")  # one item of a conversation: the reply is the item itself
    if is_post and last == "embeddings":
        return Where(route="embeddings")
    if is_post and second == "images" and last in _IMAGES:
        return Where(route="images")
    if second == "chat" and last == "completions":
        return Where(route="chat")
    if "responses" in (second, last) or (third == "conversations" and last == "items"):
        return Where(route="responses")
    if is_post and ":" in last and last.rpartition(":")[2] in GEMINI_METHODS:
        return Where(route="gemini")
    return Where()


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
    known = _place_by_kind(node, key, place) if place.route != "resource" else None
    at = place.at.below.get(key) if place.at else None
    if at and _GEMINI_REPLY in at.ids:
        return GEMINI_ROOT
    return known._replace(at=at) if known else at and Where("", key, "resource", at)


def _place_by_kind(node: Dict[str, Any], key: Any, place: Where) -> Place:
    steps = _STEPS.get(place.route)
    if steps is not None and (place.key, key) in steps:
        return Where("", key, place.route)
    if steps is not None and place.key:
        return None
    # The top of a reply on a Gemini or chat path: another server there can answer in another format.
    value, kind, is_top = node.get(key), _kind(node), not place.key
    if isinstance(value, list):
        known = (
            kind in _LISTS.get(key, _NONE)
            or (not kind and (place.kind, place.key, key) in _UNNAMED_LISTS)
            or (key == "data" and is_top and (kind == "list" or place.route in _ANY_DATA or "has_more" in node))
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
    if not known:
        return None
    keeps_route = place.route == "responses" or (key == "data" and is_top and steps is None)
    return Where(kind, key, place.route if keeps_route else "")


def id_keys(node: Dict[str, Any], place: Place) -> FrozenSet[str]:
    """The keys of `node`, an object of a reply at `place`, under which the provider puts an id."""
    if place is None:
        return _NONE
    listed = place.at.ids if place.at else _NONE
    return listed if place.route == "resource" else listed | _ids_by_kind(node, place)


def _ids_by_kind(node: Dict[str, Any], place: Where) -> FrozenSet[str]:
    gemini = _GEMINI_IDS.get(place.key, _NONE) if place.route == "gemini" else _NONE
    if place.route in _STEPS and place.key:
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


def _is_media(node: Dict[str, Any], key: Any, value: Any, place: Where) -> bool:
    """True when `value`, under `key` of `node`, is a picture or a sound that the provider made: by its
    place, and by the type the provider gives beside it where that can also be a text. What is not
    written in base64 is scanned there too."""
    route, kind = place.route, _kind(node)
    if route == "gemini":
        named = node.get("mimeType")
        named = named.lower() if isinstance(named, str) else ""
        known = (place.key, key) == ("inlineData", "data") and named.startswith(_MEDIA_TYPES) and not named.startswith(_TEXT_TYPES)
    elif route == "chat":
        known = (place.key, key) == ("audio", "data")
    elif not place.key and (kind, key) in _MEDIA_EVENTS.get(route, _NONE):
        known = node.get("output_format") != "svg"
    else:
        # As the reply itself, an item is the provider's only on the path of one item.
        is_item = route == "item" if not place.key else route == "responses" and place.key in ("output", "item", "data")
        known = is_item and (kind, key) == ("image_generation_call", "result") and node.get("output_format") != "svg"
    return known and isinstance(value, str) and bool(_BASE64.fullmatch(value))


def is_provider_value(
    node: Dict[str, Any], key: Any, value: Any, ids: FrozenSet[str], place: Place, vault: Any, raise_on_error: bool = False
) -> bool:
    """True when `value`, under `key` of `node`, an object at `place` with these `ids` (`id_keys`), is left
    alone. For an id, a string or a list of them, every detector but the one for long random strings
    must agree; else it is scanned like any text."""
    if place is not None and place.key and place.route and key == _ROUTE_FIELD.get(place.route):
        return isinstance(value, str)
    if key in _MEDIA_KEYS and place is not None and _is_media(node, key, value, place):
        return True
    if key not in ids:
        return False
    if key == "sdkBlob":
        try:
            value = base64.b64decode(value, validate=True).decode()
        except (TypeError, ValueError):  # no text in base64: scanned as it is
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
