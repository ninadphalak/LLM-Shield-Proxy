"""The request walk: which parts of a request body are scanned, and how.

One recursive walk (`RequestWalk`) and one table (the rows in the first half of this file).
The walk knows no provider. The table says, for each place in a request body that the proxy
treats in its own way, what to do with the value found there, by its JSON type:

- scan it as text, restorable (the reply gets the value back) or one-way (it does not);
- walk it as an object of a known shape (a `Shape` row: its fields in order, then the rest);
- walk it as a value of unknown type (`Value`: strings are text, numbers are checked, objects
  get the "other fields" rule below);
- walk it as a tree (`Tree`: every string under it, with the rule the row names);
- read it as a request of its own (`Request`), or leave it as sent (`KEEP`).

Every field no row names gets the "other fields" rule (`_others`): protected keys go out as
sent, identifiers and signatures get the reference scan, media payloads are recognised by
shape, and everything else is walked as a tree. That rule, the tree walk and the value walk
are the same for every shape.

The order of the rows is the order the walk visits the fields in, and the order decides how
stand-ins are numbered. Some rows describe behaviour that looks odd: each such row says it is
kept on purpose. They are what the request walk did before this table, and changing any of
them is a behaviour change, not part of this walk.

Depth: each object shape is walked at a depth. `deeper=n` walks the child n levels below it,
under the request's nesting limit (`max_depth`). `restart=n` starts the count again at n with
a limit of 20, as the walk before this table did for content blocks, input items, tool input
and tool results: so the nesting limit holds per segment of the body, not for the body as a
whole (kept on purpose).
"""

from __future__ import annotations

import contextlib
import contextvars
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Mapping, Optional, Pattern, Tuple, Union

from llm_shield_proxy.core.config import DEFAULT_PROTECTED_PAYLOAD_KEYS, request_policy_ctx, settings
from llm_shield_proxy.engines import document_scan
from llm_shield_proxy.engines.european_addresses import address_field
from llm_shield_proxy.engines.header_scan import is_credential_header
from llm_shield_proxy.engines.pii_engine import (
    _SCHEMA_NUMBER_KEYWORDS,
    _THOUGHT_SIGNATURE_KEYS,
    BLOB_BOUNDARY_SCAN_CHARS,
    INDIRECT_PROMPT_INJECTION_PATTERN,
    SCHEMA_CONTAINER_KEYS,
    CompiledProfile,
    UnmappedBlobError,
    _file_text,
    _file_text_span_counts,
    _is_base64_data_uri,
    _is_blob,
    _is_media_field,
    _known_values,
    _ReadText,
    _reference_memo,
    _scan_budget,
    _token_minter,
    answers_in,
    field_label,
    is_binary,
    is_text_format,
    is_text_media_type,
    labeled_field_kind,
    names_a_number,
    request_scan_budget,
)
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.provider_values import _is_uuid_id

# ---------------------------------------------------------------------------------------------
# The table, part 1: key sets the rows and the generic rules use.
# ---------------------------------------------------------------------------------------------

# Indirect prompt injection markers (pii_engine.INDIRECT_PROMPT_INJECTION_PATTERN), replaced in
# tool output before it is scanned. Applied to the text of a message whose role is `tool` or
# `function` only (INJECTION_FILTER_ROLES). An Anthropic `tool_result` block arrives in a
# `user` turn and is not filtered: kept on purpose.
INJECTION_FILTER_ROLES: Tuple[str, ...] = ("tool", "function")
INJECTION_FILTER_MARK = "[SYSTEM_OVERRIDE_BLOCKED]"

# Turns the application writes, not the caller. Their values are redacted one-way, like a
# tool description: a caller who gets the model to echo the placeholder must receive the
# placeholder, not the application's value. SYSTEM_PROMPT_VALUES=restore turns this off for the
# system prompt: these turns, the `one_way` rows and ONE_WAY_PROVIDER_TEXT_KEYS (_one_way_prompt).
PRIVILEGED_ROLES: frozenset[str] = frozenset({"system", "developer"})

# The request fields the rows of REQUEST below walk by shape. The rest of the request (and
# the key rename at its top level) leaves them alone, so a value is never redacted twice:
# redacting a stand-in would mint a second one, and the reply would get the first stand-in
# back instead of the value.
REQUEST_SHAPE_KEYS: frozenset[str] = frozenset(
    {"messages", "prompt", "system", "input", "instructions", "tools", "functions"}
)

# Identifiers the application sets for its end user, walked one-way by their REQUEST rows.
END_USER_ID_KEYS: frozenset[str] = frozenset({"user", "safety_identifier"})

# Message text of the other provider shapes the proxy routes: Gemini (`contents`,
# `systemInstruction`, embedding `content` and `requests`), Cohere v1 (`message`,
# `chat_history`, `preamble`, `documents`, embed `texts`, rerank `query`) and Bedrock's
# native Titan body (`inputText`). Walked whatever ENABLE_DEEP_PAYLOAD_REDACTION says: that
# setting governs fields no shape claims, and these are messages.
PROVIDER_TEXT_KEYS: frozenset[str] = frozenset(
    {
        "contents", "systemInstruction", "system_instruction", "content", "requests",
        "message", "chat_history", "preamble", "documents", "texts", "query",
        "inputText",
    }
)

# Tool definitions and tool results of the other shapes: Bedrock Converse `toolConfig` (Gemini's
# field of that name, `tool_config` too, names the functions to call) and Cohere v1
# `tool_results`. Walked whatever ENABLE_DEEP_PAYLOAD_REDACTION says, like `tools`.
PROVIDER_TOOL_KEYS: frozenset[str] = frozenset({"toolConfig", "tool_config", "tool_results"})

# The fields that hold a conversation, in every shape the proxy routes, and the fields that tell
# a message. With the deep walk off, an object inside an unrecognised field is walked as a
# request when one of the first holds a list with a message in it (_holds_conversation).
CONVERSATION_KEYS: Tuple[str, ...] = ("messages", "contents", "chat_history")
MESSAGE_KEYS: frozenset[str] = frozenset({"role", "content", "parts", "message", "text", "tool_calls", "function_call"})
# Field names that say nothing of what their value is.
VALUE_KEYS: frozenset[str] = frozenset({"value", "number", "raw", "formatted", "digits"})
_SCHEMA_TYPES: frozenset[str] = frozenset({"object", "array", "string", "number", "integer", "boolean", "null"})

# The application's own instructions in those shapes, one-way like `system` and
# `instructions`: a model that echoes a placeholder from them gets the placeholder back.
ONE_WAY_PROVIDER_TEXT_KEYS: frozenset[str] = frozenset({"systemInstruction", "system_instruction", "preamble"})

# Numeric request settings. A random `seed` can pass every check of a card number, so a number is left as
# sent at the places the table below lists, and only there.
NUMERIC_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "seed", "max_tokens", "max_completion_tokens", "max_output_tokens", "budget_tokens",
        "n", "top_k", "top_logprobs", "dimensions", "created", "logprobs",
    }
)

# ---------------------------------------------------------------------------------------------
# The table of places: where a number, or an id the provider issued, is left as sent. Everywhere else
# a number is data and is checked, and a string is text.
# ---------------------------------------------------------------------------------------------
#
# There is one table per request format, and the ROUTE says which one a request gets
# (request_format): never the body. A route no format is known for gets none, so every number is checked.
#
# A place is a full path from the real request body, as the provider's API defines it. The walk
# starts at the format's table (BODIES) and takes one step in it per field or list item (field_place,
# item_place). A step the table does not have leads to None, and nothing leads back from None:
# a field of the same name in a message, a tool's input or metadata has no place.
#
# In a path `a.b` is the field `b` of the object `a`, `a[]` an item of the list `a`, `a[x]` an item whose
# own `type` is `x` (it has the places of `a[]` too), `a(x)` the object `a` itself when its `type` is `x`, and
# `a.*` any field of `a`. Kinds of place:
# - NUMBER: a number directly here is left as sent (a setting, a token id).
# - SCHEMA: a JSON schema. Numbers below a schema keyword (bounds, `default`, `enum`) are.
# - TOOLS: a list of tool definitions. Every number is.
# - ID: an id the provider issued and the client sends back. A string directly here is left as sent
#   when only the detector for long random strings finds something in it (_is_provider_id).
# - SEALED: a value the provider wrote, and checks byte for byte when it comes back: a signature, encrypted
#   content, the key of a citation. Left as sent when it is encoded binary, as a `signature` is everywhere
#   (is_binary), or when it passes as an ID. Any other string is text.
# - CREDENTIAL: the token the client gives the provider for a remote MCP server. Never read, sent as written:
#   the provider has to show that token to that server.
# - HEADERS: the headers the provider sends to such a server. One whose name is that of a credential
#   (header_scan.is_credential_header) is a CREDENTIAL. The others are text.
# tests/test_every_sdk_id_field_has_a_place.py reads the fields of the installed SDKs and fails when
# one that holds an id, a sealed value or such a token has no row here.
NUMBER, SCHEMA, TOOLS, ID = "number", "schema", "tools", "id"
SEALED, CREDENTIAL, HEADERS = "sealed", "credential", "headers"
# A longer string at an ID place is no id. A gateway packs the model and the provider's id into one of a few hundred.
_MAX_ID = 1024


class Place:
    """One place of the table: its kind (None: on the way to one) and the places below it."""

    __slots__ = ("kind", "fields", "items", "typed_items", "typed")

    def __init__(self) -> None:
        self.kind: Optional[str] = None
        self.fields: Dict[str, Place] = {}
        self.items: Optional[Place] = None
        self.typed_items: Dict[str, Place] = {}
        self.typed: Dict[str, Place] = {}

    def add(self, path: str, kind: str) -> None:
        place = self
        for segment in re.findall(r"\[[^\]]*\]|\([^)]*\)|[^.\[\]()]+", path):
            if segment.startswith("("):
                place = place.typed.setdefault(segment[1:-1], Place())
            elif segment == "[]":
                place.items = place.items or Place()
                place = place.items
            elif segment.startswith("["):
                place = place.typed_items.setdefault(segment[1:-1], Place())
            else:
                place = place.fields.setdefault(segment, Place())
        place.kind = kind

    def complete(self) -> None:
        """Gives each item of a named type the places of any item of its list."""
        for below in (*self.fields.values(), *self.typed_items.values(), *self.typed.values(), *filter(None, [self.items])):
            below.complete()
        for typed in self.typed_items.values():
            if self.items is not None:
                typed.take(self.items)

    def take(self, other: "Place") -> None:
        self.kind = self.kind or other.kind
        for mine, others in ((self.fields, other.fields), (self.typed_items, other.typed_items), (self.typed, other.typed)):
            for key, below in others.items():
                mine.setdefault(key, Place()).take(below)
        if other.items is not None:
            self.items = self.items or Place()
            self.items.take(other.items)


Rows = Tuple[Tuple[str, Tuple[str, ...]], ...]


def _below(body: str, rows: Rows) -> Rows:
    """The rows of a body that is itself at the path `body`."""
    return tuple((kind, tuple(f"{body}.{path}" for path in paths)) for kind, paths in rows)


def _each(bodies: Tuple[str, ...], rows: Rows) -> Rows:
    """The rows of the same object at each of the paths `bodies`."""
    return tuple(row for body in bodies for row in _below(body, rows))


_TOKEN_IDS = tuple(f"{field}{items}" for field in ("prompt", "input") for items in ("", "[]", "[][]"))
_CHAT_SETTINGS = ("seed", "n", "max_tokens", "max_completion_tokens", "top_k", "logprobs", "top_logprobs")
# `response_format` in the OpenAI, Cohere and TGI shapes, and the schema fields vLLM adds to its OpenAI routes.
_OPENAI_SCHEMAS = (
    "response_format.json_schema", "response_format.schema", "response_format.value", "structured_outputs.json",
    "guided_json",
)
_ANTHROPIC: Rows = (
    (NUMBER, ("max_tokens", "top_k", "thinking.budget_tokens")),
    (SCHEMA, ("output_config.format.schema", "output_format.schema")),
)
# A content block, and the blocks and results inside one.
_ANTHROPIC_BLOCK: Rows = (
    (ID, (
        "id", "tool_use_id", "caller.tool_id", "file_id", "source.file_id", "citations[].file_id",
        "tabs[].tab_id", "state_changes[].tab_id", "state_changes[].download_id",
    )),
    (SEALED, (
        "signature", "encrypted_content", "encrypted_stdout", "citations[].encrypted_index",
    )),
)
_ANTHROPIC_BLOCKS: Rows = _each(
    (
        "content[]", "content[].source.content[]", "content[].content", "content[].content[]",
        "content[].content[].content[]", "content[].content[].source.content[]", "content[].content.content",
        "content[].content.content[]", "content[].content.content.source.content[]",
    ),
    _ANTHROPIC_BLOCK,
)
# Of the Messages API itself: a request, and each one in a batch.
_ANTHROPIC_IDS: Rows = (
    (ID, (
        "container", "container.id", "container.skills[].skill_id", "thread.previous_message_id",
        "diagnostics.previous_message_id", "user_profile_id", "workspace_id",
    )),
    (SEALED, ("fallback_credit_token", "fallback_credit_token.token", "resumption.token")),
    (CREDENTIAL, ("mcp_servers[].authorization_token",)),
    (SEALED, ("messages[].content[redacted_thinking].data",)),
    *_below("messages[]", _ANTHROPIC_BLOCKS),
    *_below("system[]", _ANTHROPIC_BLOCK),
)
_GEMINI: Rows = tuple(
    (kind, tuple(f"{config}.{path}" for config in ("generationConfig", "generation_config") for path in paths))
    for kind, paths in (
        (NUMBER, ("seed",)),
        (SCHEMA, (
            "responseSchema", "response_schema", "responseJsonSchema", "response_json_schema", "_responseJsonSchema",
            "responseFormat.text.schema", "response_format.text.schema",
        )),
    )
)
# The schemas of the tools of a body inside a batch: the walk reads other numbers of those tools as data.
_GEMINI_NESTED: Rows = (*_GEMINI, (SCHEMA, tuple(
    f"tools[].{declarations}[].{schema}"
    for declarations in ("functionDeclarations", "function_declarations")
    for schema in (
        "parameters", "response", "parametersJsonSchema", "parameters_json_schema", "responseJsonSchema",
        "response_json_schema",
    )
)))
_GEMINI_PART: Rows = (
    (ID, tuple(
        f"{part}.id"
        for part in ("functionCall", "functionResponse", "toolCall", "toolResponse", "executableCode", "codeExecutionResult")
    )),
    (SEALED, ("thoughtSignature",)),
)
_VOICE = "voiceConfig.replicatedVoiceConfig.voiceConsentSignature.signature"
_GEMINI_IDS: Rows = (
    *_each(("contents[].parts[]", "systemInstruction.parts[]"), _GEMINI_PART),
    (ID, ("cachedContent", "tools[].fileSearch.fileSearchStoreNames[]")),
    (HEADERS, ("tools[].mcpServers[].streamableHttpTransport.headers",)),
    (SEALED, tuple(
        f"generationConfig.speechConfig.{voice}"
        for voice in (_VOICE, f"multiSpeakerVoiceConfig.speakerVoiceConfigs[].{_VOICE}")
    )),
)


def _in_snake_case_too(rows: Rows) -> Rows:
    """Gemini takes both spellings of a name."""
    snake = ((kind, tuple(re.sub("[A-Z]", lambda m: f"_{m[0].lower()}", path) for path in paths)) for kind, paths in rows)
    return (*rows, *snake)


# A tool of the Responses API, by its type: in the request's own list, or in a list or a change of the input.
_RESPONSES_TOOLS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (ID, "file_search", ("vector_store_ids[]",)),
    (ID, "code_interpreter", ("container", "container.file_ids[]")),
    (ID, "image_generation", ("input_image_mask.file_id",)),
    (ID, "shell", ("environment.container_id", "environment.file_ids[]", "environment.skills[].skill_id")),
    (ID, "mcp", ("tunnel_id",)),
    (CREDENTIAL, "mcp", ("authorization",)),
    (HEADERS, "mcp", ("headers",)),
)


def _tools_at(*lists: str) -> Rows:
    return tuple(
        (kind, tuple(f"{tools}[{name}].{path}" for path in paths))
        for tools in lists for kind, name, paths in _RESPONSES_TOOLS
    )


# One item of a conversation: `input` of a request, `items` of a stored conversation.
_CITED = ("annotations[].file_id", "annotations[].container_id")
_RESPONSES_ITEM: Rows = (
    (ID, (
        "id", "call_id", "caller.caller_id", "container_id", "approval_request_id", "video_id", "fingerprint",
        "environment.container_id", "pending_safety_checks[].id", "acknowledged_safety_checks[].id", "output.file_id",
        "results[].file_id",
        *(f"{parts}[].{path}" for parts in ("content", "output") for path in ("file_id", "video_id", *_CITED)),
    )),
    (SEALED, ("encrypted_content", "content[].encrypted_content", "output[].encrypted_content")),
)


def _items_at(items: str) -> Rows:
    changed = tuple(f"{items}[configuration_update].tools.{change}[].definition" for change in ("add", "replace"))
    return (  # a changed tool is one object, `definition`, which says its type itself
        *_below(f"{items}[]", _RESPONSES_ITEM),
        *_tools_at(f"{items}[additional_tools].tools", f"{items}[tool_search_output].tools"),
        *((kind, tuple(f"{tool}({name}).{path}" for path in paths)) for tool in changed for kind, name, paths in _RESPONSES_TOOLS),
    )


# The stored files of an assistant or a thread, and a message of a thread.
_TOOL_RESOURCES = tuple(
    f"tool_resources.{path}"
    for path in ("code_interpreter.file_ids[]", "file_search.vector_store_ids[]", "file_search.vector_stores[].file_ids[]")
)
_THREAD_MESSAGE = ("attachments[].file_id", "content[].image_file.file_id")
_THREAD = (*_TOOL_RESOURCES, *(f"messages[].{path}" for path in _THREAD_MESSAGE))
_REALTIME: Rows = (
    (ID, ("audio.output.voice.id", "tracing.group_id", "prompt.id", "prompt.variables.*.file_id")),
    *_tools_at("tools"),
)
# Google's Interactions API.
_SOURCES = ("annotations[].media_id", "annotations[].place_id", "annotations[].review_snippets[].review_id")
_INTERACTION_TOOLS: Rows = (
    (ID, ("file_search_store_names[]", "rag_store_config.rag_resources[].rag_file_ids[]")), (HEADERS, ("headers",)),
)
_INTERACTION: Rows = (
    (ID, (
        "previous_interaction_id", "cached_content", "environment", "environment.environment_id",
        "agent_config.session_id", "agent_config.find_request.finding_id", "agent_config.fix_request.finding_id",
        "input[google_maps_result].result[].places[].place_id",
        "input[google_maps_result].result[].places[].review_snippets[].review_id",
        *(f"input{part}.{path}" for part in ("", "[]", "[].content[]", "[].summary[]", "[].result[]") for path in _SOURCES),
        "input[].id", "input[].call_id",
    )),
    (SEALED, ("continuation_token", "input[google_maps_result].result[].widget_context_token")),
    *_each(("tools[]", "input[].added_tools[]", "input[].removed_tools[]"), _INTERACTION_TOOLS),
)
# Requests about stored objects: the route (a pattern) and the ids in its body. The rest of such a body has no
# place of its own.
_ID_ROUTES: Dict[str, Tuple[str, ...]] = {
    "vector_stores": ("file_ids[]",),
    "vector_stores/[^/]+/files": ("file_id",),
    "vector_stores/[^/]+/file_batches": ("file_ids[]", "files[].file_id"),
    "batches": ("input_file_id",),
    "fine_tuning/jobs": ("training_file", "validation_file"),
    "fine_tuning/checkpoints/[^/]+/permissions": ("project_ids[]",),
    "uploads/[^/]+/complete": ("part_ids[]",),
    "containers": ("file_ids[]", "skills[].skill_id"),
    "audio/speech": ("voice.id",),
    "chatkit/sessions": ("workflow.id",),
    "assistants(?:/[^/]+)?": _TOOL_RESOURCES,
    "threads(?:/(?!runs$)[^/]+)?": _THREAD,
    "threads/[^/]+/messages": _THREAD_MESSAGE,
    "threads/runs": ("assistant_id", *_TOOL_RESOURCES, *(f"thread.{path}" for path in _THREAD)),
    "threads/[^/]+/runs": ("assistant_id", *(f"additional_messages[].{path}" for path in _THREAD_MESSAGE)),
    "threads/[^/]+/runs/[^/]+/submit_tool_outputs": ("tool_outputs[].tool_call_id",),
    "[^/]+:importFile": ("fileName", "file_name"),
    "tunedModels": ("preTunedModel.checkpointId",),
}
_CONVERSE_TOOLS = "toolConfig.tools[].toolSpec.inputSchema.json"

FORMAT_PLACES: Dict[str, Rows] = {
    "openai chat": (
        (NUMBER, _CHAT_SETTINGS), (TOOLS, ("tools", "functions")), (SCHEMA, _OPENAI_SCHEMAS), (ID, ("audio.voice.id",)),
    ),
    "openai completions": ((NUMBER, (*_CHAT_SETTINGS, *_TOKEN_IDS[:3])), (SCHEMA, _OPENAI_SCHEMAS)),
    # Input items that list tools: functions, MCP tools, and functions in a namespace.
    "openai responses": (
        (NUMBER, ("seed", "max_output_tokens", "top_logprobs")),
        (TOOLS, ("tools",)),
        (SCHEMA, (
            "text.format.schema", "input[mcp_list_tools].tools[].input_schema",
            "input[tool_search_output].tools[].parameters", "input[tool_search_output].tools[].tools[].parameters",
            "input[additional_tools].tools[].parameters", "input[additional_tools].tools[].tools[].parameters",
        )),
        (ID, (
            "previous_response_id", "conversation", "conversation.id", "background_options.continuation_id",
            "prompt_cache_options.comparison_response_id",
        )),
        *_tools_at("tools"),
        *_items_at("input"),
    ),
    "openai conversations": _items_at("items"),
    "openai realtime": (*_REALTIME, *_below("session", _REALTIME)),
    "openai embeddings": ((NUMBER, ("dimensions", *_TOKEN_IDS[3:])),),
    "llama.cpp completion": ((NUMBER, ("seed", "top_k", *_TOKEN_IDS[:3])), (SCHEMA, ("json_schema",))),
    "anthropic": (*_ANTHROPIC, (TOOLS, ("tools",)), *_ANTHROPIC_IDS),
    "anthropic batch": (
        *_below("requests[].params", (*_ANTHROPIC, (SCHEMA, ("tools[].input_schema",)), *_ANTHROPIC_IDS)),
        (ID, ("requests[].custom_id",)),
    ),
    "gemini": (
        *_GEMINI, (TOOLS, ("tools",)), *_below("generateContentRequest", _GEMINI_NESTED),
        *_in_snake_case_too((*_GEMINI_IDS, *_below("generateContentRequest", _GEMINI_IDS))),
    ),
    "gemini batch": (
        *_below("batch.input_config.requests.requests[].request", _GEMINI_NESTED),
        *_below("batch.inputConfig.requests.requests[].request", _GEMINI_NESTED),
        # google-genai writes some fields of the request beside it.
        *_in_snake_case_too((
            (ID, ("batch.inputConfig.fileName",)),
            *_each(("batch.inputConfig.requests.requests[].request", "batch.inputConfig.requests.requests[]"), _GEMINI_IDS),
        )),
    ),
    "gemini cached content": _in_snake_case_too(_GEMINI_IDS),
    "gemini embeddings": _in_snake_case_too((
        *_each(
            tuple(f"{body}content.parts[]" for body in ("", "requests[].", "batch.inputConfig.requests.requests[].request.")),
            _GEMINI_PART,
        ),
        (ID, ("batch.inputConfig.fileName",)),
    )),
    "gemini interactions": _INTERACTION,
    # The fields of the model's own API go in `additionalModelRequestFields`.
    "bedrock converse": (
        *_below("additionalModelRequestFields", (*_ANTHROPIC, (SCHEMA, ("tools[].input_schema",)))),
        (NUMBER, ("additionalModelRequestFields.seed", "additionalModelRequestFields.reasoning_config.budget_tokens")),
        (SCHEMA, (_CONVERSE_TOOLS,)),
        (ID, ("messages[].content[].toolUse.toolUseId", "messages[].content[].toolResult.toolUseId")),
        (SEALED, tuple(
            f"messages[].content[].reasoningContent.{path}" for path in ("reasoningText.signature", "redactedContent")
        )),
    ),
    "amazon": ((NUMBER, ("imageGenerationConfig.seed",)), (SCHEMA, (_CONVERSE_TOOLS,))),
    "cohere": (
        (NUMBER, ("seed", "max_tokens")),
        (TOOLS, ("tools",)),
        (SCHEMA, ("response_format.json_schema", "response_format.schema")),
    ),
    "ollama": ((NUMBER, ("options.seed", "options.top_k")), (TOOLS, ("tools",)), (SCHEMA, ("format",))),
    "tgi, vertex predict": ((NUMBER, ("parameters.seed", "parameters.top_k")), (SCHEMA, ("parameters.grammar.value",))),
    **{f"ids of {route}": ((ID, paths),) for route, paths in _ID_ROUTES.items()},
}

# The route of each format, by the end of the path the client called: a base URL may put a prefix before
# it (`/openai/v1/...`, `/api/v1/...`). The first match counts. Bedrock's invoke route names the model.
_ROUTES: Tuple[Tuple[Pattern[str], str], ...] = tuple(
    (re.compile(rf"(?:.*/)?(?:{route})", re.DOTALL), name)
    for route, name in (
        ("chat/completions", "openai chat"),
        ("completions", "openai completions"),
        ("responses(?:/input_tokens|/compact)?", "openai responses"),
        ("api/(?:chat|generate|embeddings)", "ollama"),
        ("embeddings", "openai embeddings"),
        ("completion", "llama.cpp completion"),
        ("v1/messages(?:/count_tokens)?", "anthropic"),
        ("v1/messages/batches", "anthropic batch"),
        ("publishers/anthropic/models/[^/]*:(?:rawPredict|streamRawPredict)", "anthropic"),
        ("[^/]+:(?:generateContent|streamGenerateContent|countTokens)", "gemini"),
        ("[^/]+:batchGenerateContent", "gemini batch"),
        ("model/[^/]+(?:/[^/]+)?/converse(?:-stream)?", "bedrock converse"),
        (r"model/(?:[^/]+/)?(?:[^/]*\.)?anthropic\.[^/]*/invoke(?:-with-response-stream)?", "anthropic"),
        (r"model/(?:[^/]+/)?(?:[^/]*\.)?amazon\.[^/]*/invoke(?:-with-response-stream)?", "amazon"),
        ("v[12]/chat", "cohere"),
        ("generate|generate_stream|[^/]+:predict", "tgi, vertex predict"),
        ("conversations(?:/[^/]+/items)?", "openai conversations"),
        ("realtime/(?:sessions|client_secrets|calls/[^/]+/accept)", "openai realtime"),
        ("cachedContents", "gemini cached content"),
        ("[^/]+:(?:embedContent|batchEmbedContents|asyncBatchEmbedContent)", "gemini embeddings"),
        ("interactions", "gemini interactions"),
        *((route, f"ids of {route}") for route in _ID_ROUTES),
    )
)


def request_format(path: Optional[str]) -> Optional[str]:
    """The request format of a route (a key of FORMAT_PLACES), or None: `path` is decoded, without its query.
    A path longer than any route is not read."""
    route = (path or "").strip("/")
    if len(route) > 1024:
        return None
    return next((name for pattern, name in _ROUTES if pattern.fullmatch(route)), None)


def _places(*rows: Tuple[str, str]) -> Place:
    root = Place()
    for kind, path in rows:
        root.add(path, kind)
    root.complete()
    return root


def _body_table(name: str) -> Place:
    rows = FORMAT_PLACES[name]
    if name.startswith("openai"):  # a gateway merges `extra_body` into the request it sends
        rows = (*rows, *_below("extra_body", rows))
    return _places(*((kind, path) for kind, paths in rows for path in paths))


BODIES: Dict[str, Place] = {name: _body_table(name) for name in FORMAT_PLACES}

# A JSON-RPC body (stateless_mutation_engine/ast_mutator.py): the schemas MCP defines, by method. A
# result has no method.
RPC_PLACES: Dict[Optional[str], Place] = {
    None: _places((SCHEMA, "result.tools[].inputSchema"), (SCHEMA, "result.tools[].outputSchema")),
    "sampling/createMessage": _places((SCHEMA, "params.tools[].inputSchema"), (SCHEMA, "params.tools[].outputSchema")),
    "elicitation/create": _places((SCHEMA, "params.requestedSchema")),
}


def field_place(place: Optional[Place], key: Any) -> Optional[Place]:
    """The place of the field `key` of an object at `place`. A schema is one down to its leaves."""
    if place is None or place.kind == SCHEMA:
        return place
    return place.fields.get(key) or place.fields.get("*")


def item_place(place: Optional[Place], item: Any) -> Optional[Place]:
    """The place of `item`, an element of a list at `place`."""
    if place is None or place.kind == SCHEMA:
        return place
    kind = item.get("type") if place.typed_items and isinstance(item, dict) else None
    return (place.typed_items.get(kind) if isinstance(kind, str) else None) or place.items


def _list_of(place: Optional[Place]) -> Optional[Place]:
    """The place of a list whose one item is at `place`."""
    if place is None:
        return None
    holder = Place()
    holder.items = place
    return holder


def leaves_numbers(place: Optional[Place], key: Any, value: Any) -> bool:
    """True when the numbers in `value`, the field `key` of an object at `place`, are left as sent:
    a number at a NUMBER place, or anything below a schema keyword of a SCHEMA place."""
    if place is None:
        return False
    if place.kind == SCHEMA:
        return key in _SCHEMA_NUMBER_KEYWORDS
    below = place.fields.get(key)
    return below is not None and below.kind == NUMBER and _is_number(value)


# `logit_bias` maps token ids to weights. It is left as sent only when it is such a map (see
# _is_token_weights); any other value under the key is walked like an unknown field.
TOKEN_WEIGHT_KEYS: frozenset[str] = frozenset({"logit_bias"})
_TOKEN_ID = re.compile(r"[0-9]{1,8}")

# A number under one of these is checked where it stands, unless its place says otherwise: the
# rules for the key (a setting, a structural key) are about other values.
NAMED_NUMBER_KEYS: frozenset[str] = NUMERIC_SETTING_KEYS | DEFAULT_PROTECTED_PAYLOAD_KEYS

# Inside a tool definition, the keywords that hold caller-authored prose. Values redacted out of
# them are one-way, unless TOOL_DESCRIPTION_VALUES=restore (_one_way_tools). Everything else
# in a definition stays restorable, because `enum`, `const`, `default` and `examples` hold values the
# model sends back as tool arguments.
TOOL_PROSE_KEYS: frozenset[str] = frozenset({"description", "title"})

# JSON Schema keywords whose value maps names to subschemas. The keys of that map are
# property names, not keywords, so protected keys do not apply to them: a tool property
# called `type` or `format` is a subschema whose description is caller text like any other.
SCHEMA_NAME_MAPS: frozenset[str] = frozenset(
    {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"}
)

# JSON Schema keywords whose value is JSON data rather than schema. No key inside that data
# is structural, so the BUILT-IN protected keys do not apply there, and no key is a prose
# keyword. Keys an operator protected, and policy skip keys, still hold.
SCHEMA_VALUE_KEYWORDS: frozenset[str] = frozenset({"enum", "const", "examples", "default"})

# A DIRECT field of a message, content block or input item (the "other fields" rule) whose
# STRING value gets the reference scan: identifiers that link a tool result to its call or
# name a tool, and blobs the provider verifies byte for byte. Rewriting a real one breaks
# the request, and their high entropy is what Tier 2 flags.
OPAQUE_FIELD_KEYS: frozenset[str] = frozenset(
    {
        "id", "tool_call_id", "tool_use_id", "call_id", "name", "signature", "thought_signature",
        "thoughtSignature", "data", "encrypted_content", "file_id",
    }
)

# Identifier keys whose STRING values get the reference scan at any depth below a direct
# field: an `audio.id`, an annotation's `file_id`, a nested tool `call_id`. `name` and `data`
# are not here: below a direct field they are ordinary data (`metadata.name`).
NESTED_REFERENCE_KEYS: frozenset[str] = frozenset(
    {"id", "call_id", "tool_call_id", "tool_use_id", "file_id", "thought_signature", "thoughtSignature"}
)

# Gemini's inline media part. It sits inside `contents`, which is walked as a tree, so the
# tree walk recognises it by shape too.
INLINE_MEDIA_KEYS: frozenset[str] = frozenset({"inlineData", "inline_data"})

# Bedrock Converse's inline media: the `source` of a document, image, audio or video block is
# `{"bytes": <base64>}`. Recognised by shape in the tree walk (RequestWalk._converse_bytes).
CONVERSE_SOURCE_KEY = "source"
CONVERSE_BYTES_KEY = "bytes"

# Fields that hold a file as bare base64 besides the media shapes, each only in its place:
# `file_data` of a Responses `input_file` part, an OpenAI file part whose `file` has a field the
# media shape does not name, `images` of an Ollama message or generate request, the `result` of a
# replayed Responses image_generation_call (_part_file_field), and the `data` of a Gemini inline part
# that has a field the media shape does not name (GEMINI_PART). Elsewhere the names are ordinary data.
PART_FILE_KEYS: frozenset[str] = frozenset({"file_data", "file", "images", "result"})
# The walk labels of a Gemini part: in a body's text fields, a function response, or a batch.
# A key of the body can be long and is part of a label, so the names are repeated in atomic
# groups of up to 500: a plain repeat of a group keeps memory for each round.
GEMINI_PART = re.compile(
    r"(?:(?>(?:(?:batch|input_config|inputConfig|requests|request|generateContentRequest)(?:\[\d+\])?\.){1,500}))*"
    r"(?:contents?|systemInstruction|system_instruction)(?:\[\d+\])?\.parts(?:\[\d+\])?"
    r"(?:\.(?:functionResponse|function_response)\.parts(?:\[\d+\])?)?"
)

# Replayed model and caller text found by the "other fields" rule. Scanned whole whatever its
# length: past the blob ceiling only a string's edges are inspected, and a long reasoning
# trace is text, not an attachment.
REPLAYED_TEXT_KEYS: frozenset[str] = frozenset(
    {"reasoning_content", "reasoning", "refusal", "thinking", "transcript", "cited_text", "text"}
)

# A field a row handles, whose value is a string when a client follows the API. A row only
# touches the string form, so an object or list under one of these is walked as a value of
# unknown type instead of going out as sent.
TEXT_VALUED_KEYS: frozenset[str] = frozenset(
    {"role", "type", "text", "name", "id", "title", "context", "url", "media_type"}
)

# Anthropic document sources that hold media or a reference: read like media.
MEDIA_SOURCE_TYPES: Tuple[str, ...] = ("base64", "url", "file")

# ---------------------------------------------------------------------------------------------
# The table, part 2: the steps a row can name.
# ---------------------------------------------------------------------------------------------


class Step:
    """What the walk does with one value. The subclasses below are the whole vocabulary."""

    __slots__ = ()


@dataclass(frozen=True)
class Text(Step):
    """Scan the string as text. `filtered`: the injection filter first, for the roles in
    INJECTION_FILTER_ROLES. `name_rule`: a participant name (see RequestWalk._name)."""

    filtered: bool = False
    name_rule: bool = False


@dataclass(frozen=True)
class Keep(Step):
    """Leave the value as sent."""


@dataclass(frozen=True)
class Value(Step):
    """Walk a value of unknown type (RequestWalk._value), `deeper` levels below, or at depth
    `restart` with a limit of 20. `path` replaces the walk label (it appears in the
    unmapped-blob audit record and decides the number rules)."""

    deeper: int = 0
    restart: Optional[int] = None
    path: Optional[str] = None


@dataclass(frozen=True)
class Each(Step):
    """Apply `item` to every element of a list, at the same depth and label."""

    item: Step


@dataclass(frozen=True)
class EachValue(Step):
    """Apply `item` to every value of an object; its keys go out as sent."""

    item: Step


@dataclass(frozen=True)
class Enter(Step):
    """Walk the value as an object of the shape `shape` (a non-object: the shape's
    `not_object` step)."""

    shape: "Shape"
    deeper: int = 0
    restart: Optional[int] = None
    path: Optional[str] = None


@dataclass(frozen=True)
class Request(Step):
    """Walk the object as a request of its own (the REQUEST shape), `deeper` levels below.
    `every_field`: its unrecognised fields are walked with the deep walk off too."""

    deeper: int = 1
    every_field: bool = False


@dataclass(frozen=True)
class TreeRule:
    """How a tree walk (RequestWalk._tree) treats a subtree.

    `protected`: the request's protected keys apply (else no key is protected). `blob_ceiling`:
    a string past PAYLOAD_MAX_REDACT_STRING_LENGTH that is encoded binary gets the unmapped-blob
    policy (else every string is text). `restorable`: what is found is restorable. `one_way_keys`:
    strings under these keys are one-way.
    """

    protected: bool = True
    blob_ceiling: bool = True
    restorable: bool = True
    one_way_keys: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Tree(Step):
    rule: TreeRule
    deeper: int = 0
    restart: Optional[int] = None
    path: Optional[str] = None


@dataclass(frozen=True)
class Media(Step):
    """A media payload or a document's media source (PIIEngine._redact_media), under `key`."""

    key: str


@dataclass(frozen=True)
class NestedBlocks(Step):
    """Content blocks whose `nested` field holds further blocks (Anthropic `tool_result`).

    Walked breadth first, level by level: the blocks of one level, then the blocks nested in
    them. More than `levels` levels is refused with the nesting error. The bound and the order
    are what the walk before this table did (kept on purpose): stand-ins are numbered in that
    order.
    """

    block: "Shape"
    nested: str
    levels: int
    restart: int
    path: str


_UNSET: Any = object()


@dataclass(frozen=True)
class ByType(Step):
    """A step per JSON type of the value. A type not given gets `otherwise` (default KEEP)."""

    string: Step = _UNSET
    array: Step = _UNSET
    obj: Step = _UNSET
    null: Step = _UNSET
    other: Step = _UNSET  # numbers and booleans
    otherwise: Step = _UNSET

    def __post_init__(self) -> None:
        fallback = KEEP if self.otherwise is _UNSET else self.otherwise
        for name in ("string", "array", "obj", "null", "other"):
            if getattr(self, name) is _UNSET:
                object.__setattr__(self, name, fallback)

    def step_for(self, value: Any) -> Step:
        if isinstance(value, str):
            return self.string
        if isinstance(value, list):
            return self.array
        if isinstance(value, dict):
            return self.obj
        if value is None:
            return self.null
        return self.other


class Field:
    """One field of a shape: its key, a step per JSON type, and two flags.

    `one_way`: a system prompt, everything found under it is one-way unless SYSTEM_PROMPT_VALUES
    says otherwise (_one_way_prompt). `unless_protected`: skipped when the key is protected
    (PAYLOAD_PROTECTED_KEYS or the role's `payload_skip_keys`, as read at the shape's
    READ_SETTINGS row).
    """

    __slots__ = ("key", "steps", "one_way", "unless_protected")

    def __init__(self, key: str, *, one_way: bool = False, unless_protected: bool = False, **steps: Step) -> None:
        self.key = key
        self.steps = ByType(**steps)
        self.one_way = one_way
        self.unless_protected = unless_protected


@dataclass(frozen=True)
class ReadSettings:
    """A row among a shape's fields, not a field: where the walk reads the protected keys
    (PAYLOAD_PROTECTED_KEYS and the role's `payload_skip_keys`) and the blob ceiling, once for
    the object. The `unless_protected` checks and tree steps of the fields after it, and the
    request's rest, use what was read."""


READ_SETTINGS = ReadSettings()


@dataclass(frozen=True)
class Others:
    """The "other fields" rule (RequestWalk._others) for the fields no Field names.

    `also_handled`: keys the shape owns without a Field. They go out as sent, except that a
    built-in structural key (`type`, `role`) gets the reference scan and TEXT_VALUED_KEYS walks
    an object or a list. `reference`: other handled keys whose string gets the reference scan
    (a built-in structural key needs no entry here). `deeper`: levels below the shape.
    """

    also_handled: Tuple[str, ...] = ()
    reference: Tuple[str, ...] = ()
    deeper: int = 0


@dataclass(frozen=True)
class RequestRest:
    """The rest of a request's top level; see RequestWalk._request_rest."""


Rest = Union[Others, RequestRest, None]


@dataclass(frozen=True)
class Tagged:
    """A variant chosen by a string field: `cases` maps its value to a shape or a step."""

    key: str
    cases: Mapping[str, Union["Shape", Step]]


@dataclass(frozen=True)
class Holding:
    """A variant chosen by the presence of a key: an object holding `key` gets `step`."""

    key: str
    step: Step


@dataclass(frozen=True)
class Shape:
    """An object of a known shape.

    `fields` are visited in order, each only when present; then `rest` (None: every other
    field goes out as sent). A READ_SETTINGS row among them reads the settings it names, whatever
    fields are present; an `unless_protected` field must come after it. `restorable`:
    "inherit" (as the parent), "always", "role" (one-way when its `role` is privileged,
    whatever the parent) or "inherit and role". `not_object`: the step for a value that is not
    an object. `variant`: a different shape or step for some objects, chosen before anything
    is walked.
    """

    name: str
    fields: Tuple[Union[Field, ReadSettings], ...] = ()
    rest: Rest = Others()
    restorable: str = "inherit"
    not_object: Step = Value()
    variant: Optional[Union[Tagged, Holding]] = None
    handled: frozenset[str] = field(default=frozenset(), init=False)
    reference: frozenset[str] = field(default=frozenset(), init=False)

    def __post_init__(self) -> None:
        read = False
        for row in self.fields:
            if isinstance(row, ReadSettings):
                if read:
                    raise ValueError(f"{self.name}: more than one READ_SETTINGS row")
                read = True
            elif row.unless_protected and not read:
                raise ValueError(f"{self.name}.{row.key}: unless_protected needs a READ_SETTINGS row before it")
        if isinstance(self.rest, RequestRest) and not read:
            raise ValueError(f"{self.name}: the request's rest needs a READ_SETTINGS row")
        keys = frozenset(row.key for row in self.fields if isinstance(row, Field))
        also = self.rest.also_handled if isinstance(self.rest, Others) else ()
        object.__setattr__(self, "handled", keys | frozenset(also))
        refs = self.rest.reference if isinstance(self.rest, Others) else ()
        object.__setattr__(self, "reference", frozenset(refs))


TEXT = Text()
FILTERED_TEXT = Text(filtered=True)
NAME = Text(name_rule=True)
KEEP = Keep()

# ---------------------------------------------------------------------------------------------
# The table, part 3: the rows. Read from the bottom (REQUEST) up, or top down from the leaves.
# ---------------------------------------------------------------------------------------------

# Tool definitions (`tools`, `functions`): caller prose one-way (_one_way_tools), the rest
# restorable (enum values come back as tool arguments). No blob ceiling: it exists to skip base64 attachments,
# and a definition is text. Numbers there are schema bounds, defaults and enums: left as sent in the
# body's own tools (the TOOLS places), not in an object that only looks like a body.
TOOL_DEFINITIONS = TreeRule(blob_ceiling=False, one_way_keys=TOOL_PROSE_KEYS)

# End-user identifiers: one-way whatever their type; only a detected value is replaced.
END_USER = TreeRule(restorable=False)

# A tool call's JSON `input` (Anthropic `tool_use`, `server_tool_use`, `mcp_tool_use`). No key
# is protected: they are the tool's own argument names, so `type` there holds a caller value.
# Restorable even in a system turn (kept on purpose).
TOOL_INPUT = Tree(TreeRule(protected=False), restart=0, path="tool_use.input")

# A content block of a text-only list: Anthropic `system` blocks, Responses content parts.
TEXT_BLOCK = Shape(
    "text block",
    fields=(Field("text", string=TEXT),),
    rest=Others(also_handled=("type",)),
)
TEXT_BLOCKS = Each(Enter(TEXT_BLOCK, restart=0, path="content"))
ONE_TEXT_BLOCK = Enter(TEXT_BLOCK, restart=0, path="content")  # one block where a list was expected

# A replayed code interpreter output: its `logs` text; an image output's `url` is the
# provider's own file reference and gets the reference scan.
INTERPRETER_OUTPUT = Shape(
    "interpreter output",
    fields=(Field("logs", string=TEXT, null=KEEP, otherwise=Value(deeper=1)),),
    rest=Others(also_handled=("type", "url"), reference=("url",)),
)

# One Responses API input item (also each `instructions` item). A system or developer item is
# one-way. function_call / mcp_call hold `arguments`, their outputs `output` (a string or
# content parts), a custom_tool_call its `input`, a code_interpreter_call its `code` and
# `outputs`, a reasoning item quotes the conversation in `summary`. These fields are owned by
# this row, so a value of another type under one of them is walked as a value of unknown type.
INPUT_ITEM = Shape(
    "input item",
    fields=(
        Field("content", string=TEXT, array=TEXT_BLOCKS, obj=ONE_TEXT_BLOCK),
        Field("summary", array=TEXT_BLOCKS, null=KEEP, otherwise=Value()),
        Field("arguments", string=TEXT, null=KEEP, otherwise=Value()),
        Field("output", string=TEXT, array=TEXT_BLOCKS, null=KEEP, otherwise=Value()),
        Field("input", string=TEXT, null=KEEP, otherwise=Value()),
        Field("code", string=TEXT, null=KEEP, otherwise=Value()),
        Field("outputs", array=Each(Enter(INTERPRETER_OUTPUT, restart=0)), null=KEEP, otherwise=Value()),
    ),
    rest=Others(also_handled=("role", "type")),
    restorable="inherit and role",
    not_object=ByType(string=TEXT, otherwise=Value()),
)
INPUT_ITEMS = Enter(INPUT_ITEM, restart=0, path="input")

# An Anthropic document's source. A base64, url or file source holds binary or a reference:
# read like media. A text or content source (or a type not known here): its text is scanned.
DOCUMENT_SOURCE = Shape(
    "document source",
    fields=(
        Field("data", string=TEXT, null=KEEP, otherwise=Value(deeper=1)),
        Field("content", string=TEXT, array=TEXT_BLOCKS, obj=ONE_TEXT_BLOCK),
    ),
    rest=Others(also_handled=("type", "media_type"), reference=("media_type",)),
    variant=Tagged("type", {kind: Media("source") for kind in MEDIA_SOURCE_TYPES}),
)

# The fields of a document block besides those of any block: its prose and its source.
_DOCUMENT_FIELDS = (
    Field("title", string=TEXT),
    Field("context", string=TEXT),
    Field("source", obj=Enter(DOCUMENT_SOURCE, restart=1, path="document.source"), null=KEEP,
          otherwise=Value(restart=1, path="document.source")),
)

# A block nested in a tool_result's `content`. Like a message's content block, with two
# differences kept on purpose: no injection filter on its text, and its own `content` is
# walked by NestedBlocks (breadth first) after its other fields.
TOOL_RESULT_DOCUMENT_BLOCK = Shape(
    "tool_result document block",
    fields=(Field("text", string=TEXT), *_DOCUMENT_FIELDS, Field("input", otherwise=TOOL_INPUT)),
    rest=Others(also_handled=("type", "content")),
)
TOOL_RESULT_BLOCK = Shape(
    "tool_result block",
    fields=(Field("text", string=TEXT), Field("input", otherwise=TOOL_INPUT)),
    rest=Others(also_handled=("type", "content")),
    variant=Tagged("type", {"document": TOOL_RESULT_DOCUMENT_BLOCK}),
)

# An Anthropic tool_result's own `content`: a string, or blocks nesting further blocks. At
# most 8 levels (its own bound, kept on purpose), each walked at depth 0 (restart).
TOOL_RESULT_CONTENT = NestedBlocks(TOOL_RESULT_BLOCK, nested="content", levels=8, restart=0,
                                   path="tool_result.content")

# One content block of a chat message: text (with the injection filter), a replayed tool
# call's JSON `input` (any block that has one), a tool_result's nested `content` (any block
# that has one), a document's prose and source.
_BLOCK_FIELDS_AFTER_TEXT = (Field("input", otherwise=TOOL_INPUT), Field("content", otherwise=TOOL_RESULT_CONTENT))
DOCUMENT_BLOCK = Shape(
    "document block",
    fields=(Field("text", string=FILTERED_TEXT), *_DOCUMENT_FIELDS, *_BLOCK_FIELDS_AFTER_TEXT),
    rest=Others(also_handled=("type",)),
)
CONTENT_BLOCK = Shape(
    "content block",
    fields=(Field("text", string=FILTERED_TEXT), *_BLOCK_FIELDS_AFTER_TEXT),
    rest=Others(also_handled=("type",)),
    variant=Tagged("type", {"document": DOCUMENT_BLOCK}),
)

# A `function` or `function_call` object: `arguments` is JSON text when a client follows the
# API. Restorable whatever the role of the turn (kept on purpose).
FUNCTION = Shape(
    "function",
    fields=(Field("arguments", string=TEXT, null=KEEP, otherwise=Value(deeper=1)),),
    rest=Others(also_handled=("name",), reference=("name",)),
    restorable="always",
)

# A custom (free-form) tool call carries its text in `custom.input`.
CUSTOM_TOOL_CALL = Shape(
    "custom tool call",
    fields=(Field("input", string=TEXT, null=KEEP, otherwise=Value(deeper=1)),),
    rest=Others(also_handled=("name",), reference=("name",)),
)

# One entry of a message's `tool_calls`. Restorable whatever the role (kept on purpose).
TOOL_CALL = Shape(
    "tool call",
    fields=(
        Field("function", otherwise=Enter(FUNCTION, deeper=1)),
        Field("custom", obj=Enter(CUSTOM_TOOL_CALL, deeper=1), otherwise=Value(deeper=1)),
    ),
    rest=Others(also_handled=("id", "type"), reference=("id",)),
    restorable="always",
)

# One chat message. One-way when the role is system or developer. An object holding its own
# `messages` is a request of its own, and its other fields are still a message's: all are walked
# whatever ENABLE_DEEP_PAYLOAD_REDACTION says. The other fields of a message
# (`reasoning_content`, `refusal`, `audio.transcript` and whatever a provider adds next) get the
# other-fields rule one level below it. `role` gets the reference scan there through the
# built-in structural-key rule; `name` has its own rule.
MESSAGE = Shape(
    "message",
    fields=(
        Field("content", string=FILTERED_TEXT, array=Each(Enter(CONTENT_BLOCK, deeper=2)),
              obj=Enter(CONTENT_BLOCK, deeper=2), null=KEEP, otherwise=Value(deeper=2)),
        Field("name", string=NAME),
        Field("tool_calls", array=Each(Enter(TOOL_CALL, deeper=2)), otherwise=Enter(TOOL_CALL, deeper=2)),
        Field("function_call", otherwise=Enter(FUNCTION, deeper=2)),
    ),
    rest=Others(also_handled=("role", "messages"), deeper=1),
    restorable="role",
    not_object=Value(deeper=1),
    variant=Holding("messages", Request(deeper=1, every_field=True)),
)

# A Responses API prompt object: its `variables` are the caller's values. Its `id` gets the
# reference scan and any other field is walked like an unknown field. The variable names go out
# as sent (kept on purpose).
PROMPT = Shape(
    "prompt object",
    fields=(
        Field("variables", obj=EachValue(ByType(string=TEXT, otherwise=Value(deeper=1))), null=KEEP,
              otherwise=Value(deeper=1)),
    ),
)

# The request itself, field by field in this order (stand-ins are numbered in it), then the
# rest of its fields in payload order (RequestRest), then its keys.
REQUEST = Shape(
    "request",
    fields=(
        # OpenAI / Anthropic messages. Any other type is walked here or not at all.
        Field("messages", array=Each(Enter(MESSAGE)), null=KEEP, otherwise=Value(deeper=1)),
        # Legacy completions prompt: text, a list (token-id lists hold only integers, which the
        # value walk leaves alone at this place), or a Responses prompt object. A number directly
        # under `prompt` of the real body goes out unscanned (kept on purpose).
        Field("prompt", string=TEXT, array=Each(ByType(string=TEXT, otherwise=Value(deeper=1))),
              obj=Enter(PROMPT, deeper=1), otherwise=KEEP),
        # Anthropic top-level system prompt: one-way.
        Field("system", one_way=True, string=TEXT, array=TEXT_BLOCKS, otherwise=Value(deeper=1)),
        # Responses API instructions: one-way like `system`.
        Field("instructions", one_way=True, string=TEXT, array=Each(INPUT_ITEMS), otherwise=Value(deeper=1)),
        # Embeddings, moderation and Responses input. A number directly under `input` of the real
        # body goes out unscanned (kept on purpose).
        Field("input", string=TEXT, array=Each(INPUT_ITEMS), obj=INPUT_ITEMS, otherwise=KEEP),
        # The protected keys and the blob ceiling are read here, once, whatever fields are
        # present, as the walk before this table did (kept on purpose): a settings reload that
        # lands while a request is walked is seen from here on, and nowhere before.
        READ_SETTINGS,
        Field("tools", unless_protected=True, otherwise=Tree(TOOL_DEFINITIONS, deeper=1)),
        Field("functions", unless_protected=True, otherwise=Tree(TOOL_DEFINITIONS, deeper=1)),
        Field("user", unless_protected=True, otherwise=Tree(END_USER, deeper=1)),
        Field("safety_identifier", unless_protected=True, otherwise=Tree(END_USER, deeper=1)),
        # A gateway such as LiteLLM merges `extra_body` into the provider request, so it can
        # carry `system` and `tools` too: walked as a request of its own. Not an object: a
        # value of unknown type.
        Field("extra_body", unless_protected=True, obj=Request(deeper=1), otherwise=Value(deeper=1)),
    ),
    rest=RequestRest(),
)

NESTING_ERROR = "Maximum payload nesting depth exceeded"

# ---------------------------------------------------------------------------------------------
# Rules that read settings or the request's policy.
# ---------------------------------------------------------------------------------------------

# The keys skipped whole for the request being walked (_explicit_keys), set by redact_payload.
_request_explicit_keys: contextvars.ContextVar[Optional[frozenset[str]]] = contextvars.ContextVar(
    "pii_request_explicit_keys", default=None
)

# True while a body is read as if ENABLE_DEEP_PAYLOAD_REDACTION were on, whatever it says (every_field_scope).
_every_field: contextvars.ContextVar[bool] = contextvars.ContextVar("pii_every_field", default=False)


@contextlib.contextmanager
def every_field_scope(on: bool) -> Iterator[None]:
    """With `on`, the walk reads every field of a body, also with ENABLE_DEEP_PAYLOAD_REDACTION off, and
    those of its `extra_body` and of the conversations in it. What the walk finds without it, it finds too."""
    token = _every_field.set(on)
    try:
        yield
    finally:
        _every_field.reset(token)


@dataclass(frozen=True)
class _Settings:
    """The settings a READ_SETTINGS row read."""

    protected: frozenset[str]
    ceiling: int


def _read_settings() -> _Settings:
    return _Settings(
        settings.payload_protected_keys_set | _policy_skip_keys(), settings.PAYLOAD_MAX_REDACT_STRING_LENGTH
    )


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_token_weights(value: Any) -> bool:
    """True for a flat map of token ids to weights, the shape the API gives `logit_bias`."""
    return isinstance(value, dict) and all(
        isinstance(token, str)
        and _TOKEN_ID.fullmatch(token) is not None
        and isinstance(weight, (int, float))
        and not isinstance(weight, bool)
        and -100 <= weight <= 100
        for token, weight in value.items()
    )


def _says_text(holder: Dict[str, Any]) -> bool:
    """True when the object that holds a file says it is text, by its file name or media type."""
    name = holder.get("filename")
    if isinstance(name, str) and "." in name and is_text_format(name.rsplit(".", 1)[1]):
        return True
    return is_text_media_type(holder.get("mimeType", holder.get("mime_type")))


def _part_file_field(node: Dict[str, Any], key: str, json_path: str) -> Optional[bool]:
    """None when `node[key]` is not a file field (PART_FILE_KEYS), else whether the file is said to be
    text. `node` is an object of a known shape, `json_path` its walk label."""
    kind, value = node.get("type"), node[key]
    if key == "file_data" and kind == "input_file":
        return _says_text(node)
    if key == "file" and kind == "file" and isinstance(value, dict):
        return _says_text(value)
    if (key == "images" and json_path == "messages") or (
        key == "result" and kind == "image_generation_call" and json_path == "input"
    ):
        return False
    return None


def _holds_conversation(value: Dict[str, Any]) -> bool:
    return any(
        isinstance(value.get(key), list)
        and any(isinstance(item, dict) and not MESSAGE_KEYS.isdisjoint(item) for item in value[key])
        for key in CONVERSATION_KEYS
    )


def _message_texts(message: Dict[str, Any]) -> List[str]:
    """The texts of a message in any provider's shape, without its other parts (a picture, the
    reasoning, the result of a tool)."""
    content = next((message[key] for key in ("content", "parts", "message", "text") if message.get(key)), "")
    parts = content if isinstance(content, list) else [content]
    texts = [part.get("text") if isinstance(part, dict) else part for part in parts]
    return [text for text in texts if isinstance(text, str)]


def _turns(request: Dict[str, Any]) -> List[Tuple[str, List[str]]]:
    """The texts of each message of the user, with the nearest earlier message of the model."""
    turns: List[Tuple[str, List[str]]] = []
    for key in (*CONVERSATION_KEYS, "input"):
        messages = request.get(key)
        if not isinstance(messages, list):
            continue
        if key == "chat_history" and isinstance(request.get("message"), str):
            messages = [*messages, {"role": "user", "message": request["message"]}]  # Cohere v1
        question = ""
        for message in messages:
            if not isinstance(message, dict):
                continue
            role = str(message.get("role", "user")).lower()
            texts = _message_texts(message)
            if role in ("assistant", "model", "chatbot"):
                question = "\n".join(texts) or question
            elif role == "user" and question and texts:
                turns.append((question, texts))
    return turns


def _is_schema_container(key: Any, value: Any) -> bool:
    """True for a field that holds a JSON schema: `response_format`, or a schema container such
    as a tool's `parameters` whose value is a schema and not other data."""
    if key == "response_format":
        return True
    if key not in SCHEMA_CONTAINER_KEYS or not isinstance(value, dict):
        return False
    kind = value.get("type")
    return isinstance(value.get("properties"), dict) or (isinstance(kind, str) and kind.lower() in _SCHEMA_TYPES)


def _one_way_prompt() -> bool:
    """True unless SYSTEM_PROMPT_VALUES (the role's value) says the reply gets the values of the
    system prompt back. Tool descriptions have a setting of their own (_one_way_tools), and
    end-user ids are one-way whatever the two say."""
    return settings.SYSTEM_PROMPT_VALUES != "restore"


def _one_way_tools() -> bool:
    """True unless TOOL_DESCRIPTION_VALUES (the role's value) says the reply gets the values of
    the descriptions and titles in `tools` and `functions` back."""
    return settings.TOOL_DESCRIPTION_VALUES != "restore"


def _is_one_way_turn(role: Any) -> bool:
    """Type-safe membership: a client can send `role` as a list, which is unhashable."""
    return isinstance(role, str) and role in PRIVILEGED_ROLES and _one_way_prompt()


def _policy_skip_keys() -> frozenset[str]:
    """Keys the active virtual key's policy claims, so deep redaction leaves them alone."""
    policy = request_policy_ctx.get() or {}
    declared = policy.get("payload_skip_keys")
    if isinstance(declared, str):
        declared = [part.strip() for part in declared.split(",")]
    if not isinstance(declared, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(str(key) for key in declared if str(key).strip())


def _explicit_keys() -> frozenset[str]:
    """The keys an operator put in PAYLOAD_PROTECTED_KEYS or a role in `payload_skip_keys`.

    Read once per request (redact_payload sets _request_explicit_keys): the settings and the
    role do not change while one request is walked.
    """
    cached = _request_explicit_keys.get()
    if cached is not None:
        return cached
    return settings.payload_operator_protected_keys_set | _policy_skip_keys()


def _protected_inside_schema_data(protected: frozenset[str]) -> frozenset[str]:
    """`protected` minus the built-in structural keys nobody also listed explicitly."""
    explicit = settings.payload_operator_protected_keys_set | _policy_skip_keys()
    return protected - (DEFAULT_PROTECTED_PAYLOAD_KEYS - explicit)


def _skips_whole_value(key: Any, value: Any, protected: frozenset[str]) -> bool:
    """True when the value under a protected key goes out unchanged, unscanned.

    A built-in structural key such as `format` normally holds a word ("json", "float"). When
    it holds an object or a list instead, that is data (Anthropic's `output_config.format`,
    the Responses API's `text.format`, Ollama's `format` hold a JSON schema), so it is walked.
    A key an operator listed in PAYLOAD_PROTECTED_KEYS, or a role in `payload_skip_keys`, is
    skipped whatever it holds.
    """
    if key not in protected:
        return False
    if not isinstance(value, (dict, list)) or key not in DEFAULT_PROTECTED_PAYLOAD_KEYS:
        return True
    return key in settings.payload_operator_protected_keys_set or key in _policy_skip_keys()


def _is_named_structure(key: Any, value: Any, explicit: Optional[frozenset[str]] = None) -> bool:
    """A string under a built-in structural key (`model`, `type`, `format`) nobody listed.

    It gets the reference scan, so an email or key written there is replaced. A key an
    operator or a role listed (`explicit`, read when not given) is still skipped whole.
    """
    if not isinstance(value, str) or key not in DEFAULT_PROTECTED_PAYLOAD_KEYS:
        return False
    return key not in (_explicit_keys() if explicit is None else explicit)


# ---------------------------------------------------------------------------------------------
# The walk.
# ---------------------------------------------------------------------------------------------


class RequestWalk:
    """The one request walk, run on a PIIEngine's detectors (one per engine)."""

    def __init__(self, engine: Any) -> None:
        self.engine = engine

    # -- entries --------------------------------------------------------------------------

    def redact_payload(
        self,
        payload: Dict[str, Any],
        vault: Vault,
        active_profile: Optional[CompiledProfile] = None,
        depth: int = 0,
        max_depth: int = 20,
        every_field: bool = False,
        place: Optional[Place] = None,
    ) -> Dict[str, Any]:
        """A redacted copy of a request object; see PIIEngine.redact_payload. `place`: that of the
        object: the table of the route's format for the body of the request itself, None for data."""
        with request_scan_budget():
            # One reference-scan result per distinct value in this request (_redact_reference).
            memo = _reference_memo.set({}) if _reference_memo.get() is None else None
            explicit = _request_explicit_keys.set(_explicit_keys()) if memo is not None else None
            try:
                if settings.DOCUMENT_SCAN != "off":
                    # PDF and Word documents: replaced by their text when it holds personal
                    # data, so the walk below redacts it (engines/document_scan.py).
                    payload = document_scan.prepare(payload, self.engine, active_profile)
                return self._request(payload, vault, active_profile, depth, max_depth, place, every_field)
            finally:
                if explicit is not None:
                    _request_explicit_keys.reset(explicit)
                if memo is not None:
                    _reference_memo.reset(memo)

    def redact_value(
        self,
        value: Any,
        vault: Vault,
        active_profile: Optional[CompiledProfile],
        depth: int = 0,
        max_depth: int = 20,
        json_path: str = "$",
        restorable: bool = True,
    ) -> Any:
        """A value of unknown type, walked by the value walk (a JSON body that is not an
        object, a field of a media payload no shape names)."""
        return self._value(value, vault, active_profile, depth, max_depth, json_path, restorable)

    # -- the request ------------------------------------------------------------------------

    def _request(
        self,
        payload: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        place: Optional[Place],
        every_field: bool = False,
    ) -> Any:
        if depth > max_depth:
            raise ValueError(NESTING_ERROR)
        if not isinstance(payload, dict):
            return payload
        node = payload.copy()
        with answers_in(_turns(payload)):
            read = self._fields(node, REQUEST, vault, profile, depth, max_depth, "", True, "", place)
            assert read is not None  # REQUEST has a READ_SETTINGS row
            return self._request_rest(
                node, read.protected, read.ceiling, vault, profile, depth, max_depth, place, every_field
            )

    def _conversations(
        self,
        value: Any,
        protected: frozenset[str],
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        place: Optional[Place],
    ) -> Any:
        """An unrecognised field with the deep walk off: every object in it that holds a
        conversation (_holds_conversation) is walked as a request, the rest goes out as sent. A
        JSON schema holds no conversation: a property named `messages` is not one.

        A conversation below the nesting limit is refused there; nesting with none is not.
        """
        if isinstance(value, dict):
            if _holds_conversation(value):
                return self._request(value, vault, profile, depth, max_depth, place)
            return {
                key: item if not isinstance(item, (dict, list))
                or _skips_whole_value(key, item, protected)
                or _is_schema_container(key, item)
                else self._conversations(item, protected, vault, profile, depth + 1, max_depth, field_place(place, key))
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._conversations(item, protected, vault, profile, depth + 1, max_depth, item_place(place, item))
                for item in value
            ]
        return value

    def _request_rest(
        self,
        node: Dict[str, Any],
        protected: frozenset[str],
        ceiling: int,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        place: Optional[Place],
        every_field: bool = False,
    ) -> Dict[str, Any]:
        """Every top-level field no REQUEST row walked, in payload order, then the keys.

        The other providers' message text and tool fields (PROVIDER_TEXT_KEYS, PROVIDER_TOOL_KEYS)
        always, everything else unless ENABLE_DEEP_PAYLOAD_REDACTION is off (`every_field`: then
        too). With it off, a conversation nested in one of the others is still walked
        (_conversations), and in an every_field_scope the rest of that field as well. A string under a
        built-in structural key gets the reference scan (deep walk on); end-user keys are left alone,
        and a number is left as sent where its place says so (leaves_numbers).
        """
        engine = self.engine
        known_only = not (every_field or settings.ENABLE_DEEP_PAYLOAD_REDACTION)
        deep = not known_only or _every_field.get()
        for key in list(node):
            value = node[key]
            below = field_place(place, key)
            if _is_number(value) and (key in ("prompt", "input") or (deep and key in NAMED_NUMBER_KEYS)):
                if not leaves_numbers(place, key, value) and key not in _explicit_keys():
                    node[key] = engine._redact_number(value, vault, profile)
                continue
            if key in REQUEST_SHAPE_KEYS or key == "extra_body":
                continue
            if _skips_whole_value(key, value, protected):
                if deep and _is_named_structure(key, value):
                    node[key] = engine._redact_reference_field(key, value, vault, profile)
                continue
            if key in END_USER_ID_KEYS:
                continue
            unknown = known_only and key not in PROVIDER_TEXT_KEYS and key not in PROVIDER_TOOL_KEYS
            conversations = unknown and not _is_schema_container(key, value)
            if unknown and not deep:
                if conversations:
                    node[key] = self._conversations(value, protected, vault, profile, depth + 1, max_depth, below)
                continue
            node[key] = self._tree(
                value, vault, profile, protected, ceiling, depth + 1, max_depth, key,
                restorable=key not in ONE_WAY_PROVIDER_TEXT_KEYS or not _one_way_prompt(),
                reference_keys=_THOUGHT_SIGNATURE_KEYS,
                place=below,
                # The name of a phone or id only: a setting named like a key keeps its value here.
                label=key if names_a_number(key) and labeled_field_kind(key) is None else None,
                # An Ollama generate request's images. `node` is a request here, not a message.
                file_text=False if key == "images" and "messages" not in node and "model" in node else None,
                conversations=conversations,
            )
        if deep:
            # A key is forwarded like a value, so an identifier used as a key is scanned.
            node = self._rename_keys(node, REQUEST_SHAPE_KEYS | protected, vault, profile)
        return node

    # -- shapes and steps -----------------------------------------------------------------

    def _fields(
        self,
        node: Dict[str, Any],
        shape: Shape,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        path: str,
        restorable: bool,
        role: Any,
        place: Optional[Place],
    ) -> Optional[_Settings]:
        """The shape's rows, in order, on `node` in place. Returns the settings its READ_SETTINGS
        row read (None when it has none)."""
        read: Optional[_Settings] = None
        for row in shape.fields:
            if isinstance(row, ReadSettings):
                read = _read_settings()
                continue
            key = row.key
            if key not in node:
                continue
            if row.unless_protected and read is not None and key in read.protected:
                continue
            value = node[key]
            step = row.steps.step_for(value)
            if step is KEEP:
                continue
            node[key] = self._do(
                step, value, vault, profile, depth, max_depth,
                f"{path}.{key}" if path else key, restorable and not (row.one_way and _one_way_prompt()), role,
                field_place(place, key), read,
            )
        return read

    def _fill(
        self,
        node: Dict[str, Any],
        shape: Shape,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        path: str,
        restorable: bool,
        role: Any,
        place: Optional[Place] = None,
    ) -> None:
        """A shape's fields, then its other fields, on `node` (a copy) in place."""
        self._fields(node, shape, vault, profile, depth, max_depth, path, restorable, role, place)
        rest = shape.rest
        if isinstance(rest, Others):
            self._others(
                node, shape.handled, shape.reference, vault, profile, depth + rest.deeper, max_depth, path,
                restorable, place,
            )

    def _shape(
        self,
        shape: Shape,
        value: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        path: str,
        restorable: bool,
        role: Any,
        place: Optional[Place] = None,
    ) -> Any:
        if not isinstance(value, dict):
            if shape.restorable == "always":
                # A tool call or function that is not an object is restorable too, whatever
                # the role of the turn (kept on purpose, as for an object).
                restorable = True
            return self._do(shape.not_object, value, vault, profile, depth, max_depth, path, restorable, role, place)
        variant = shape.variant
        if variant is not None:
            if isinstance(variant, Holding):
                if variant.key in value:
                    return self._do(
                        variant.step, value, vault, profile, depth, max_depth, path, restorable, role, place
                    )
            else:
                tag = value.get(variant.key)
                if isinstance(tag, str) and tag in variant.cases:
                    case = variant.cases[tag]
                    if not isinstance(case, Shape):
                        return self._do(case, value, vault, profile, depth, max_depth, path, restorable, role, place)
                    shape = case
        mode = shape.restorable
        if mode == "always":
            restorable = True
        elif mode == "role":
            role = value.get("role", "")
            restorable = not _is_one_way_turn(role)
        elif mode == "inherit and role":
            restorable = restorable and not _is_one_way_turn(value.get("role"))
        node = value.copy()
        self._fill(node, shape, vault, profile, depth, max_depth, path, restorable, role, place)
        return node

    def _do(
        self,
        step: Step,
        value: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        path: str,
        restorable: bool,
        role: Any,
        place: Optional[Place] = None,
        read: Optional[_Settings] = None,
    ) -> Any:
        """Applies one step of the table to `value`, which is at `place`. `read`: the settings the enclosing shape's
        READ_SETTINGS row read, for a tree step."""
        if isinstance(step, Text):
            return self._text(step, value, vault, profile, restorable, role)
        if isinstance(step, Enter):
            if step.restart is not None:
                depth, max_depth = step.restart, 20
            else:
                depth += step.deeper
            return self._shape(
                step.shape, value, vault, profile, depth, max_depth, step.path or path, restorable, role, place
            )
        if isinstance(step, Each):
            item = step.item
            return [
                self._do(
                    item, element, vault, profile, depth, max_depth, path, restorable, role, item_place(place, element)
                )
                for element in value
            ]
        if isinstance(step, Value):
            if step.restart is not None:
                depth, max_depth = step.restart, 20
            else:
                depth += step.deeper
            return self._value(value, vault, profile, depth, max_depth, step.path or path, restorable, place)
        if isinstance(step, ByType):
            chosen = step.step_for(value)
            if chosen is KEEP:
                return value
            return self._do(chosen, value, vault, profile, depth, max_depth, path, restorable, role, place)
        if isinstance(step, Keep):
            return value
        if isinstance(step, Tree):
            return self._tree_step(step, value, vault, profile, depth, max_depth, path, place, read)
        if isinstance(step, Request):
            return self.redact_payload(
                value, vault, profile, depth=depth + step.deeper, max_depth=max_depth, every_field=step.every_field,
                place=place,
            )
        if isinstance(step, EachValue):
            item = step.item
            return {
                name: self._do(item, element, vault, profile, depth, max_depth, path, restorable, role)
                for name, element in value.items()
            }
        if isinstance(step, NestedBlocks):
            return self._nested_blocks(step, value, vault, profile, restorable, place)
        if isinstance(step, Media):
            return self.engine._redact_media(step.key, value, vault, profile, restorable)
        raise TypeError(f"not a step: {type(step).__name__}")

    def _text(
        self, step: Text, value: str, vault: Vault, profile: Optional[CompiledProfile], restorable: bool, role: Any
    ) -> str:
        engine = self.engine
        if step.name_rule:
            return self._name(value, vault, profile, restorable)
        if step.filtered and role in INJECTION_FILTER_ROLES:
            value = INDIRECT_PROMPT_INJECTION_PATTERN.sub(INJECTION_FILTER_MARK, value)
        if restorable:
            return engine.redact_text(value, vault, profile)
        return engine.redact_text(value, vault, profile, restorable=False)

    def _name(self, raw: str, vault: Vault, profile: Optional[CompiledProfile], restorable: bool) -> str:
        """A message participant `name`: scanned with `_` read as a space. A name in which
        nothing is found but that starts with a capital letter is taken as a person's name."""
        spaced = raw.replace("_", " ")
        if restorable:
            redacted = self.engine.redact_text(spaced, vault, profile)
        else:
            redacted = self.engine.redact_text(spaced, vault, profile, restorable=False)
        if redacted != spaced:
            return redacted.replace(" ", "_")
        if raw and raw[0].isupper():
            return _token_minter(vault, restorable)(raw, "PERSON").replace(" ", "_")
        return raw

    def _tree_step(
        self,
        step: Tree,
        value: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        path: str,
        place: Optional[Place],
        read: Optional[_Settings] = None,
    ) -> Any:
        rule = step.rule
        if step.restart is not None:
            depth, max_depth = step.restart, 20
        else:
            depth += step.deeper
        if read is not None:
            protected, ceiling = read.protected, read.ceiling
        else:
            # A tree outside the request's own fields (tool input) reads them when it starts.
            protected = settings.payload_protected_keys_set | _policy_skip_keys() if rule.protected else frozenset()
            ceiling = settings.PAYLOAD_MAX_REDACT_STRING_LENGTH
        return self._tree(
            value, vault, profile, protected if rule.protected else frozenset(),
            ceiling if rule.blob_ceiling else None,
            depth, max_depth, step.path or path,
            one_way_keys=rule.one_way_keys if rule.one_way_keys and _one_way_tools() else frozenset(),
            restorable=rule.restorable,
            scan_numbers=place is None or place.kind != TOOLS, place=place,
        )

    def _nested_blocks(
        self,
        step: NestedBlocks,
        content: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        restorable: bool,
        place: Optional[Place] = None,
    ) -> Any:
        """A tool_result's own content: a string, or blocks walked breadth first.

        Nesting past `step.levels` raises rather than stopping: the blocks below the bound
        would otherwise reach the provider unredacted.
        """
        if isinstance(content, str):
            return self._text(TEXT, content, vault, profile, restorable, "")
        if isinstance(content, dict):
            # One block where a list was expected: walked as a one-block list.
            return self._nested_blocks(step, [content], vault, profile, restorable, _list_of(place))[0]
        start, path = step.restart, step.path
        if not isinstance(content, list):
            return self._value(content, vault, profile, start, 20, path, restorable)
        root: List[Any] = [block.copy() if isinstance(block, dict) else block for block in content]
        pending: List[Tuple[List[Any], int, Optional[Place]]] = [(root, 0, place)]
        cursor = 0
        while cursor < len(pending):
            blocks, level, blocks_place = pending[cursor]
            cursor += 1
            for position, block in enumerate(blocks):
                if not isinstance(block, dict):
                    blocks[position] = self._value(block, vault, profile, start, 20, path, restorable)
                    continue
                shape = step.block
                variant = shape.variant
                if isinstance(variant, Tagged):
                    tag = block.get(variant.key)
                    case = variant.cases.get(tag) if isinstance(tag, str) else None
                    if isinstance(case, Shape):
                        shape = case
                # Read first: a number there is replaced by the walk of the block's fields, and a
                # stand-in must not be scanned again.
                nested = block.get(step.nested)
                block_place = item_place(blocks_place, block)
                below = field_place(block_place, step.nested)
                self._fill(block, shape, vault, profile, start, 20, path, restorable, "", block_place)
                if isinstance(nested, dict):
                    # One block where a list was expected. Walked through a one-element holder
                    # so the object keeps its shape; the walk edits it in place.
                    if level + 1 >= step.levels:
                        raise ValueError(NESTING_ERROR)
                    single = nested.copy()
                    block[step.nested] = single
                    pending.append(([single], level + 1, _list_of(below)))
                elif isinstance(nested, str):
                    block[step.nested] = self._text(TEXT, nested, vault, profile, restorable, "")
                elif isinstance(nested, list) and nested:
                    if level + 1 >= step.levels:
                        raise ValueError(NESTING_ERROR)
                    copied = [item.copy() if isinstance(item, dict) else item for item in nested]
                    block[step.nested] = copied
                    pending.append((copied, level + 1, below))
        return root

    # -- the generic rules ----------------------------------------------------------------

    def _value(
        self,
        value: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        json_path: str,
        restorable: bool = True,
        place: Optional[Place] = None,
    ) -> Any:
        """A value of unknown type: where a row expected another type, or no row applies.

        Strings are text, numbers are checked (except token ids, at the NUMBER places), list items
        are walked one level deeper, and an object gets the other-fields rule with nothing handled.
        """
        if depth > max_depth:
            raise ValueError(NESTING_ERROR)
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            if place is not None and place.kind == NUMBER:
                return value
            return self.engine._redact_number(value, vault, profile, restorable)
        if isinstance(value, str):
            if restorable:
                return self.engine.redact_text(value, vault, profile)
            return self.engine.redact_text(value, vault, profile, restorable=False)
        if isinstance(value, list):
            return [
                self._value(
                    item, vault, profile, depth + 1, max_depth, f"{json_path}[{index}]", restorable,
                    item_place(place, item),
                )
                for index, item in enumerate(value)
            ]
        if isinstance(value, dict):
            node = value.copy()
            self._others(node, frozenset(), frozenset(), vault, profile, depth, max_depth, json_path, restorable)
            return node
        return value

    def _others(
        self,
        node: Dict[str, Any],
        handled: frozenset[str],
        references: frozenset[str],
        vault: Vault,
        profile: Optional[CompiledProfile],
        depth: int,
        max_depth: int,
        json_path: str,
        restorable: bool = True,
        place: Optional[Place] = None,
    ) -> None:
        """Every field of `node` (in place) no row of its shape handled.

        The default is to scan: a walk that follows known shapes forwards whatever field a
        provider adds next. Skipped: handled keys and operator- and policy-protected keys.
        Read by the structured detectors only (the reference scan): a string under a built-in
        structural key, under a handled key in `references`, under OPAQUE_FIELD_KEYS, and the
        fields of a media payload. Text under REPLAYED_TEXT_KEYS is scanned whole; anything else
        past the blob ceiling gets the unmapped-blob treatment. Numbers are checked under built-in
        structural keys and handled keys too, except the schema bounds of the tools a Responses item
        lists (`place`). Then the keys are scanned.
        """
        engine = self.engine
        explicit = _explicit_keys()
        protected = DEFAULT_PROTECTED_PAYLOAD_KEYS | explicit

        def has_pii(text: str) -> bool:
            return bool(engine.detect_spans(text, profile, formats_of_1_8=True))

        for key, value in node.items():
            if _is_number(value) and (key in NAMED_NUMBER_KEYS or key in handled):
                if key not in explicit:
                    node[key] = engine._redact_number(value, vault, profile, restorable)
                continue
            if _skips_whole_value(key, value, protected):
                if _is_named_structure(key, value, explicit):
                    node[key] = engine._redact_reference_field(key, value, vault, profile, restorable)
                continue
            if key in handled:
                if key in TEXT_VALUED_KEYS and isinstance(value, (dict, list)):
                    node[key] = self._value(value, vault, profile, depth + 1, max_depth, f"{json_path}.{key}", restorable)
                elif key in references and isinstance(value, str):
                    node[key] = engine._redact_reference_field(key, value, vault, profile, restorable)
                continue
            if _is_media_field(key, value, has_pii):
                node[key] = engine._redact_media(key, value, vault, profile, restorable)
                continue
            if key in OPAQUE_FIELD_KEYS and isinstance(value, str):
                node[key] = engine._redact_reference_field(key, value, vault, profile, restorable)
                continue
            node[key] = self._tree(
                value,
                vault,
                profile,
                protected,
                None if key in REPLAYED_TEXT_KEYS and isinstance(value, str) else settings.PAYLOAD_MAX_REDACT_STRING_LENGTH,
                depth + 1,
                max_depth,
                f"{json_path}.{key}",
                restorable=restorable,
                text_keys=REPLAYED_TEXT_KEYS,
                reference_keys=NESTED_REFERENCE_KEYS,
                place=field_place(place, key),
                label=key,
                file_text=_part_file_field(node, key, json_path)
                if key in PART_FILE_KEYS and (handled or json_path == "prompt.variables")
                else None,
            )
        # Keys are forwarded too: an identifier used as a field name is scanned.
        renamed = self._rename_keys(node, protected | handled, vault, profile, restorable)
        if renamed is not node:
            node.clear()
            node.update(renamed)

    def _tree(
        self,
        node: Any,
        vault: Vault,
        profile: Optional[CompiledProfile],
        protected: frozenset[str],
        max_string_length: Optional[int],
        depth: int,
        max_depth: int,
        json_path: str = "",
        keys_are_names: bool = False,
        one_way_keys: frozenset[str] = frozenset(),
        restorable: bool = True,
        text_keys: frozenset[str] = frozenset(),
        reference_keys: frozenset[str] = frozenset(),
        scan_numbers: bool = True,
        label: Optional[str] = None,
        file_text: Optional[bool] = None,
        place: Optional[Place] = None,
        conversations: bool = False,
    ) -> Any:
        """Every string beneath `node`, skipping structure and opaque blobs.

        `max_string_length` None means the subtree is text with no blobs in it: every string
        is scanned in full, whatever its length or prefix. Otherwise a string goes to the
        unmapped-blob policy only when _is_blob says it is an attachment (a base64 `data:`
        URI, or a base64 run past `max_string_length`); text of any length is scanned in full.

        `keys_are_names` marks a dict whose keys are property names (the value of a
        SCHEMA_NAME_MAPS keyword) rather than keywords, so protected keys do not apply to them.
        Strings under a keyword in `one_way_keys` are one-way; inside schema data
        (SCHEMA_VALUE_KEYWORDS) no key is a keyword. A string directly under a key in
        `text_keys` is scanned in full, past the blob ceiling too; one directly under a key in
        `reference_keys` gets the reference scan. `scan_numbers` False leaves every number in
        the subtree unchanged; `place`, that of `node` in the table of places, says which others are
        (leaves_numbers), and where a string is an id of the provider. `label` is the key `node` is
        the value of: a string under a key that names a password or a key is replaced whole (pii_engine.field_label). `file_text`: a
        string here is a file in base64, or an object here holds one in its `file_data` or `data`,
        and whether it is said to be text. `conversations`: an object that holds a conversation is
        walked as a request (see _conversations).
        """
        if depth > max_depth:
            raise ValueError(NESTING_ERROR)
        engine = self.engine

        if isinstance(node, str):
            if place is not None and (
                place.kind == CREDENTIAL
                or (place.kind == SEALED and is_binary(node))
                or (place.kind in (ID, SEALED) and self._is_provider_id(node, vault, profile))
            ):
                return node
            if _is_base64_data_uri(node):
                return engine._redact_data_uri(
                    node, vault, profile, restorable, json_path, unclaimed=max_string_length is not None
                )
            if file_text is not None and max_string_length is not None:
                return self._file_bytes(node, vault, profile, max_string_length, json_path, restorable, file_text)
            if max_string_length is not None and _is_blob(node, max_string_length):
                return engine._handle_unmapped_blob(node, json_path, profile)
            with field_label(label), address_field(label):
                if restorable:
                    return engine.redact_text(node, vault, profile)
                return engine.redact_text(node, vault, profile, restorable=False)

        if isinstance(node, dict):
            if conversations and _holds_conversation(node):
                return self._request(node, vault, profile, depth, max_depth, place)
            if place is not None and place.typed and isinstance(node.get("type"), str):
                place = place.typed.get(node["type"], place)
            redacted: Dict[str, Any] = {}
            file_key = None if file_text is None else "data" if label in INLINE_MEDIA_KEYS else "file_data"
            for key, value in node.items():
                structural = not keys_are_names and _skips_whole_value(key, value, protected)
                if place is not None and place.kind == HEADERS and isinstance(value, str) and is_credential_header(key):
                    new_value = value
                elif not keys_are_names and key in NAMED_NUMBER_KEYS and _is_number(value):
                    listed = key in protected and key in _explicit_keys()
                    new_value = (
                        value if listed or not scan_numbers or leaves_numbers(place, key, value)
                        else engine._redact_number(value, vault, profile, restorable)
                    )
                elif structural or (key in reference_keys and isinstance(value, str)):
                    new_value = (
                        engine._redact_reference_field(key, value, vault, profile, restorable)
                        if not structural or _is_named_structure(key, value)
                        else value
                    )
                elif not keys_are_names and key in TOKEN_WEIGHT_KEYS and _is_token_weights(value):
                    new_value = value
                elif (
                    not keys_are_names
                    and key in INLINE_MEDIA_KEYS
                    and _is_media_field(key, value, lambda text: bool(engine.detect_spans(text, profile, formats_of_1_8=True)))
                ):
                    new_value = engine._redact_media(key, value, vault, profile, restorable)
                elif (
                    max_string_length is not None
                    and key == CONVERSE_SOURCE_KEY
                    and isinstance(value, dict)
                    and len(value) == 1
                    and isinstance(value.get(CONVERSE_BYTES_KEY), str)
                ):
                    new_value = {
                        CONVERSE_BYTES_KEY: self._converse_bytes(
                            value[CONVERSE_BYTES_KEY], vault, profile, max_string_length,
                            f"{json_path}.{key}.{CONVERSE_BYTES_KEY}", restorable, is_text_format(node.get("format")),
                        )
                    }
                else:
                    schema_data = not keys_are_names and key in SCHEMA_VALUE_KEYWORDS
                    new_value = self._tree(
                        value,
                        vault,
                        profile,
                        _protected_inside_schema_data(protected) if schema_data else protected,
                        None if key in text_keys and isinstance(value, str) else max_string_length,
                        depth + 1,
                        max_depth,
                        f"{json_path}.{key}" if json_path else key,
                        keys_are_names=not keys_are_names and key in SCHEMA_NAME_MAPS,
                        one_way_keys=frozenset() if schema_data else one_way_keys,
                        restorable=restorable and (keys_are_names or key not in one_way_keys),
                        text_keys=text_keys,
                        reference_keys=reference_keys,
                        scan_numbers=scan_numbers and (keys_are_names or not leaves_numbers(place, key, value)),
                        place=field_place(place, key),
                        # "phone": {"value": "5550132"}: the name of the outer field says what it is.
                        label=None if keys_are_names else label if key in VALUE_KEYS and names_a_number(label) else key,
                        file_text=file_text if key == file_key
                        else _says_text(value)
                        if key in INLINE_MEDIA_KEYS and isinstance(value, dict) and GEMINI_PART.fullmatch(json_path)
                        else None,
                        conversations=conversations and not _is_schema_container(key, value),
                    )
                # A key is forwarded like a value: an email or card number used as a key (or as
                # a schema property name) is scanned. Structural keywords are not.
                new_key = key if structural else engine._redact_key(key, vault, profile, restorable)
                if new_key != key:
                    while new_key in redacted or new_key in node:
                        new_key = f"{new_key}_"
                redacted[new_key] = new_value
            return redacted

        if isinstance(node, list):
            return [
                self._tree(
                    item, vault, profile, protected, max_string_length, depth + 1, max_depth,
                    f"{json_path}[{index}]",
                    one_way_keys=one_way_keys, restorable=restorable, text_keys=text_keys,
                    reference_keys=reference_keys, scan_numbers=scan_numbers, label=label,
                    file_text=file_text if isinstance(item, str) else None,
                    place=item_place(place, item),
                    conversations=conversations,
                )
                for index, item in enumerate(node)
            ]

        if isinstance(node, (int, float)) and scan_numbers:
            return engine._redact_number(node, vault, profile, restorable)

        return node

    def _is_provider_id(self, value: str, vault: Vault, profile: Optional[CompiledProfile]) -> bool:
        """True when `value`, at an ID place, reads as an id: a single word that is a UUID with at most a
        word in front, or in which no detector but the one for long random strings finds anything. The
        reply side has the same rule (streaming/provider_values.py).

        Nor may it hold a value that the session knows from another text, such as a key after its label.
        It goes on the list of the texts read, so such a value found later in the request is replaced
        here too (replace_values_found_later). An id that a text quotes can be such a value.
        """
        if len(value) > _MAX_ID or not value.isascii() or not value.isprintable() or " " in value:
            return False
        if not _is_uuid_id(value) and self.engine.detect_spans(value, profile, entropy_tier=False):
            return False
        known = _known_values(vault)
        if known.find(value):
            return False
        budget = _scan_budget.get()
        if budget is not None:
            if not budget.texts:
                budget.known_before = known.added
            budget.texts.append(_ReadText(value, value, value, [], [], True))
        return True

    def _converse_bytes(
        self,
        encoded: str,
        vault: Vault,
        profile: Optional[CompiledProfile],
        ceiling: int,
        json_path: str,
        restorable: bool,
        declared_text: bool,
    ) -> str:
        """The bytes of a Converse media block: a file goes out as sent, encoded text is scanned
        as text (`declared_text`: the document's `format` is a text format).
        UNMAPPED_BLOB_POLICY=block refuses some files here (_refuse_blocked_file)."""
        if settings.UNMAPPED_BLOB_POLICY == "block" and is_binary(encoded):
            known_file = _file_text(encoded.replace("\r", "").replace("\n", "")) is not None
            self._refuse_blocked_file(encoded, profile, ceiling, json_path, edges=known_file or not declared_text)
        return self.engine._redact_bytes(encoded, vault, profile, restorable, json_path, declared_text)

    def _refuse_blocked_file(
        self, encoded: str, profile: Optional[CompiledProfile], ceiling: int, json_path: str, edges: bool = True
    ) -> None:
        """UNMAPPED_BLOB_POLICY=block for a binary file: refused past the blob ceiling and, with `edges`,
        when its start or end holds a value, by the check _handle_unmapped_blob makes under `warn`."""
        engine = self.engine
        if not _is_blob(encoded, ceiling):
            if not edges:
                return
            body = encoded.replace("\r", "").replace("\n", "")
            text = _file_text(body)
            tail = max(0, len(body) - BLOB_BOUNDARY_SCAN_CHARS) // 4 * 4
            probe = text if text is not None else f"{body[:BLOB_BOUNDARY_SCAN_CHARS]}\n{body[tail:]}"
            spans = engine.detect_spans(probe, profile, tier1_only=True, formats_of_1_8=True)
            if not any(text is None or _file_text_span_counts(span, probe) for span in spans):
                return
        raise UnmappedBlobError(json_path or "<root>", len(encoded))

    def _file_bytes(
        self,
        encoded: str,
        vault: Vault,
        profile: Optional[CompiledProfile],
        ceiling: int,
        json_path: str,
        restorable: bool,
        declared_text: bool,
    ) -> str:
        """A file as bare base64 in a field no media shape claims (PART_FILE_KEYS). Text is decoded and
        scanned, whatever the script. A binary file goes out as sent after the check a `data:` URI of
        the same bytes gets in the same field (_handle_unmapped_blob: the readable text at its edges,
        the audit record). UNMAPPED_BLOB_POLICY=block refuses it instead (_refuse_blocked_file)."""
        engine = self.engine
        compact = encoded.replace("\r", "").replace("\n", "")
        known_file = _file_text(compact) is not None
        if not known_file and (declared_text or not is_binary(encoded)):
            return engine._redact_bytes(encoded, vault, profile, restorable, json_path, declared_text)
        if settings.UNMAPPED_BLOB_POLICY == "block":
            self._refuse_blocked_file(encoded, profile, ceiling, json_path)
            return encoded
        # The edges of a known file are read from its bytes only behind a data: prefix.
        checked = f"data:application/octet-stream;base64,{compact}" if known_file else encoded
        result = engine._handle_unmapped_blob(checked, json_path, profile)
        return encoded if result == checked else result

    def _rename_keys(
        self,
        node: Dict[str, Any],
        skip: frozenset[str],
        vault: Vault,
        profile: Optional[CompiledProfile],
        restorable: bool = True,
    ) -> Dict[str, Any]:
        """`node`, or a copy whose keys outside `skip` are scanned; values are untouched."""
        renamed: Dict[str, Any] = {}
        changed = False
        engine = self.engine
        for key, value in node.items():
            new_key = key if key in skip else engine._redact_key(key, vault, profile, restorable)
            if new_key != key:
                changed = True
                while new_key in renamed or new_key in node:
                    new_key = f"{new_key}_"
            renamed[new_key] = value
        return renamed if changed else node
