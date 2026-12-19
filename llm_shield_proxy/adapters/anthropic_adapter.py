import copy
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Set once the tools warning below has been logged, so it is logged once per process.
_tools_warning_logged = False


def _warn_once_about_dropped_tools() -> None:
    """Log one WARNING per process when a converted request carries a tool with no Claude form.

    Function tools are translated. A tool of another type, such as OpenAI's `custom` tools
    with free-form input, has no equivalent in the Messages format and is left out. The log
    names no part of the request.
    """
    global _tools_warning_logged
    if _tools_warning_logged:
        return
    _tools_warning_logged = True
    logger.warning(
        "A request converted into the Anthropic Messages format carried a tool that is not a "
        "function tool. Only function tools are translated, so that tool was not sent and the "
        "model cannot call it. To send it, use native /v1/messages requests with "
        "ANTHROPIC_ADAPTER_ALL_ROUTES off, or send the request unconverted to an "
        "OpenAI-compatible endpoint (see the Anthropic adapter page). "
        "This warning is logged once per process."
    )


# What a refused request is told, by refusal code. Fixed text: it names the part of the
# request, never a value from it.
REFUSAL_MESSAGES: Dict[str, str] = {
    "function_without_name": "a function tool has no name",
    "arguments_not_text": "a tool call's arguments are not JSON text",
    "arguments_not_json": "a tool call's arguments are not valid JSON",
    "arguments_not_object": "a tool call's arguments are not a JSON object",
    "function_result_without_call": "a function message answers no open function call of its name",
    "tool_result_without_call_id": "a tool message has no tool_call_id",
    "tool_call_without_function": "a tool call has no function",
    "tool_call_without_id_or_name": "a tool call has no id or name",
    "function_call_without_name": "a function call has no name",
    "message_not_object": "a message is not an object",
    "messages_not_list": "messages is not a list",
}


class ToolConversionError(ValueError):
    """A tool part of an OpenAI request that has no faithful Messages form.

    Raised for a client's own malformed body (a tool call whose `arguments` is not a JSON
    object, a tool with no name), and answered as a 400, like any body the proxy cannot
    inspect. Guessing instead would send the model a history that is not the one the client
    holds. The argument is a key of REFUSAL_MESSAGES.
    """

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def refusal_message(error: ToolConversionError) -> str:
    """The fixed text for a refusal code."""
    return REFUSAL_MESSAGES.get(error.code, "a tool part of the request has no Claude form")


def _extract_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if content is None:
        return ""
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
            elif isinstance(block, str):
                parts.append(block)
        return "\n".join(parts)
    return str(content)


# The Messages API refuses an empty `input_schema`; a function with no parameters takes no input.
_EMPTY_SCHEMA: Dict[str, Any] = {"type": "object", "properties": {}}


def _function_to_tool(function: Any) -> Dict[str, Any]:
    """One OpenAI function definition as a Messages API tool."""
    if not isinstance(function, dict) or not isinstance(function.get("name"), str) or not function["name"]:
        raise ToolConversionError("function_without_name")
    tool: Dict[str, Any] = {"name": function["name"]}
    description = function.get("description")
    if isinstance(description, str) and description:
        tool["description"] = description
    parameters = function.get("parameters")
    tool["input_schema"] = parameters if isinstance(parameters, dict) and parameters else dict(_EMPTY_SCHEMA)
    return tool


def _convert_tools(payload: dict) -> List[Dict[str, Any]]:
    """`tools` (and the older `functions`) as Messages API tools. Other tool types are left out."""
    tools: List[Dict[str, Any]] = []
    dropped = False
    raw_tools = payload.get("tools")
    if isinstance(raw_tools, list):
        for entry in raw_tools:
            if isinstance(entry, dict) and entry.get("type", "function") == "function" and "function" in entry:
                tools.append(_function_to_tool(entry["function"]))
            else:
                dropped = True
    raw_functions = payload.get("functions")
    if isinstance(raw_functions, list):
        for function in raw_functions:
            tools.append(_function_to_tool(function))
    if dropped:
        _warn_once_about_dropped_tools()
    return tools


def _convert_tool_choice(payload: dict, tool_names: List[str]) -> Optional[Dict[str, Any]]:
    """`tool_choice` (or the older `function_call`) and `parallel_tool_calls` in the Messages form.

    auto -> auto, none -> none, required -> any, a named function -> that tool.
    `parallel_tool_calls: false` becomes `disable_parallel_tool_use`, which the Messages API
    takes on every choice but none.
    """
    choice = payload.get("tool_choice")
    if choice is None and "function_call" in payload:
        choice = payload.get("function_call")
    converted: Optional[Dict[str, Any]] = None
    if isinstance(choice, str):
        mapping = {"auto": "auto", "none": "none", "required": "any"}
        if choice in mapping:
            converted = {"type": mapping[choice]}
    elif isinstance(choice, dict):
        # {"type": "function", "function": {"name": ...}}, or the older {"name": ...}.
        named = choice.get("function") if isinstance(choice.get("function"), dict) else choice
        name = named.get("name") if isinstance(named, dict) else None
        if isinstance(name, str) and name:
            converted = {"type": "tool", "name": name}
    if not tool_names:
        # The Messages API takes tool_choice only with tools.
        return None
    if payload.get("parallel_tool_calls") is False:
        if converted is None:
            converted = {"type": "auto"}
        if converted["type"] != "none":
            converted["disable_parallel_tool_use"] = True
    return converted


def _tool_input(arguments: Any) -> Dict[str, Any]:
    """A tool call's `arguments` (JSON text) as the object the Messages API takes as `input`."""
    if arguments is None or arguments == "":
        return {}
    if isinstance(arguments, dict):
        return arguments
    if not isinstance(arguments, str):
        raise ToolConversionError("arguments_not_text")
    try:
        parsed = json.loads(arguments)
    except ValueError:
        raise ToolConversionError("arguments_not_json") from None
    if not isinstance(parsed, dict):
        raise ToolConversionError("arguments_not_object")
    return parsed


def _text_block(text: str) -> List[Dict[str, Any]]:
    # The Messages API refuses an empty text block.
    return [{"type": "text", "text": text}] if text else []


def _tool_result_content(content: Any) -> Any:
    """A tool message's content as `tool_result` content: its text, or nothing when it has none."""
    return _extract_text(content)


class _LegacyCallIds:
    """Ids for the older `function_call` / `function` messages, which carry none.

    Each call gets a made-up id, and the next `function` message with the same name answers
    the oldest call of that name still open. A message whose name matches no open call is
    refused.
    """

    def __init__(self) -> None:
        self._count = 0
        self._open: List[Tuple[str, str]] = []

    def new_call(self, name: str) -> str:
        self._count += 1
        call_id = f"toolu_legacy_{self._count}"
        self._open.append((name, call_id))
        return call_id

    def answer(self, name: Any) -> str:
        # Only a call of the same name. Pairing a result with another open call would tell
        # the model that it answers a call it does not answer, so that is refused instead.
        for position, (open_name, call_id) in enumerate(self._open):
            if open_name == name:
                del self._open[position]
                return call_id
        raise ToolConversionError("function_result_without_call")


def _message_blocks(msg: dict, legacy_ids: _LegacyCallIds) -> Tuple[str, Any]:
    """One OpenAI message as (Messages role, content): a string for plain text, else blocks."""
    role = msg.get("role", "")
    if role == "tool":
        call_id = msg.get("tool_call_id")
        if not isinstance(call_id, str) or not call_id:
            raise ToolConversionError("tool_result_without_call_id")
        return "user", [{"type": "tool_result", "tool_use_id": call_id, "content": _tool_result_content(msg.get("content"))}]
    if role == "function":
        call_id = legacy_ids.answer(msg.get("name"))
        return "user", [{"type": "tool_result", "tool_use_id": call_id, "content": _tool_result_content(msg.get("content"))}]

    text = _extract_text(msg.get("content", ""))
    if role != "assistant":
        # Anthropic only supports 'user' and 'assistant'.
        return "user", text

    tool_calls = msg.get("tool_calls")
    function_call = msg.get("function_call")
    if not tool_calls and not isinstance(function_call, dict):
        return "assistant", text
    blocks: List[Dict[str, Any]] = _text_block(text)
    if isinstance(tool_calls, list):
        for call in tool_calls:
            if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
                raise ToolConversionError("tool_call_without_function")
            function = call["function"]
            name = function.get("name")
            call_id = call.get("id")
            if not isinstance(name, str) or not name or not isinstance(call_id, str) or not call_id:
                raise ToolConversionError("tool_call_without_id_or_name")
            blocks.append({"type": "tool_use", "id": call_id, "name": name, "input": _tool_input(function.get("arguments"))})
    if isinstance(function_call, dict):
        name = function_call.get("name")
        if not isinstance(name, str) or not name:
            raise ToolConversionError("function_call_without_name")
        blocks.append(
            {"type": "tool_use", "id": legacy_ids.new_call(name), "name": name, "input": _tool_input(function_call.get("arguments"))}
        )
    return "assistant", blocks


def _as_blocks(content: Any) -> List[Dict[str, Any]]:
    return _text_block(content) if isinstance(content, str) else list(content)


def _join(earlier: Any, later: Any) -> Any:
    """Two messages of the same role as one: text joined with a blank line, or their blocks.

    In a user turn, `tool_result` blocks go first, as the Messages API requires.
    """
    if isinstance(earlier, str) and isinstance(later, str):
        return earlier + "\n\n" + later
    blocks = _as_blocks(earlier) + _as_blocks(later)
    results = [b for b in blocks if b.get("type") == "tool_result"]
    return results + [b for b in blocks if b.get("type") != "tool_result"]


# Anthropic stop reasons in the OpenAI form. Others go through as the provider sent them.
FINISH_REASONS = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "max_tokens": "length",
    "tool_use": "tool_calls",
}


def _token_count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def finish_reason(stop_reason: Any) -> Any:
    return FINISH_REASONS.get(stop_reason, stop_reason) if isinstance(stop_reason, str) else stop_reason


class AnthropicAdapter:
    MODEL_ALIASES = {
        "gpt-4o": "claude-3-5-sonnet-20241022",
        "gpt-4-turbo": "claude-3-opus-20240229",
        "gpt-3.5-turbo": "claude-3-haiku-20240307",
    }

    @staticmethod
    def transform_request(openai_payload: dict) -> dict:
        """
        Translates OpenAI JSON schema to Anthropic Messages API schema.
        - Deep copies to avoid mutating proxy state.
        - Extracts 'system' messages and concatenates them to top-level.
        - Translates function tools, tool_choice, assistant tool calls and tool messages.
        - Joins consecutive messages of the same role.
        - Enforces strictly alternating roles starting with 'user'.

        It runs on the redacted body, so tool arguments, tool results and tool schemas go up
        as the redaction left them.
        """
        payload = copy.deepcopy(openai_payload)
        anthropic_payload: Dict[str, Any] = {}

        # Model mapping
        original_model = payload.get("model", "gpt-4o")
        anthropic_payload["model"] = (
            AnthropicAdapter.MODEL_ALIASES.get(original_model, original_model) if isinstance(original_model, str) else original_model
        )

        # Top-level settings
        anthropic_payload["max_tokens"] = payload.get("max_tokens", 4096)
        if "temperature" in payload:
            anthropic_payload["temperature"] = payload["temperature"]
        if "top_p" in payload:
            anthropic_payload["top_p"] = payload["top_p"]
        if "stream" in payload:
            anthropic_payload["stream"] = payload["stream"]

        tools = _convert_tools(payload)
        if tools:
            anthropic_payload["tools"] = tools
            tool_choice = _convert_tool_choice(payload, [t["name"] for t in tools])
            if tool_choice is not None:
                anthropic_payload["tool_choice"] = tool_choice

        system_prompts = []
        messages = payload.get("messages") or []
        if not isinstance(messages, list):
            raise ToolConversionError("messages_not_list")
        filtered_messages = []
        legacy_ids = _LegacyCallIds()

        for msg in messages:
            if not isinstance(msg, dict):
                raise ToolConversionError("message_not_object")
            if msg.get("role", "") == "system":
                system_prompts.append(_extract_text(msg.get("content", "")))
                continue
            role, content = _message_blocks(msg, legacy_ids)
            filtered_messages.append({"role": role, "content": content})

        if system_prompts:
            anthropic_payload["system"] = "\n\n".join(system_prompts)

        # Collapse consecutive roles and enforce strictly alternating
        final_messages: List[Dict[str, Any]] = []
        for msg in filtered_messages:
            role = msg["role"]
            content = msg["content"]
            if not final_messages:
                if role == "assistant":
                    # Must start with user
                    final_messages.append({"role": "user", "content": "Hello"})
                final_messages.append({"role": role, "content": content})
            elif final_messages[-1]["role"] == role:
                final_messages[-1]["content"] = _join(final_messages[-1]["content"], content)
            else:
                final_messages.append({"role": role, "content": content})

        if not final_messages:
            final_messages.append({"role": "user", "content": "Hello"})

        anthropic_payload["messages"] = final_messages
        return anthropic_payload

    @staticmethod
    def transform_response(anthropic_payload: dict) -> dict:
        """
        Translates Anthropic Messages API JSON to OpenAI ChatCompletion schema.

        `tool_use` blocks become `tool_calls`, with their input as JSON text in `arguments`.
        It runs after values are restored, so the arguments carry the caller's own values,
        escaped for JSON by the serializer.
        """
        content_blocks = anthropic_payload.get("content", [])
        if not isinstance(content_blocks, list):
            content_blocks = []
        blocks = [b for b in content_blocks if isinstance(b, dict)]
        text_content = "".join([str(b.get("text", "")) for b in blocks if b.get("type") == "text"])
        tool_calls = [
            {
                "id": b.get("id"),
                "type": "function",
                "function": {
                    "name": b.get("name"),
                    "arguments": json.dumps(b.get("input", {}), ensure_ascii=False),
                },
            }
            for b in blocks
            if b.get("type") == "tool_use"
        ]

        # A reply from a gateway in front of the provider can carry `usage: null` or counts
        # that are not numbers; the reply is still converted, with counts it cannot read as 0.
        usage = anthropic_payload.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        input_tokens = _token_count(usage.get("input_tokens"))
        output_tokens = _token_count(usage.get("output_tokens"))

        message: Dict[str, Any] = {"role": "assistant", "content": text_content}
        if tool_calls:
            # As OpenAI answers a call with no text: content is null.
            message["content"] = text_content or None
            message["tool_calls"] = tool_calls

        openai_res = {
            "id": anthropic_payload.get("id", "chatcmpl-anthropic"),
            "object": "chat.completion",
            "created": 0,
            "model": anthropic_payload.get("model", "claude"),
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": finish_reason(anthropic_payload.get("stop_reason")),
                }
            ],
            "usage": {
                "prompt_tokens": input_tokens,
                "completion_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        }
        return openai_res
