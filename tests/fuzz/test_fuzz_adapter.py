"""Property tests for the OpenAI-to-Claude conversion (AnthropicAdapter).

* Any request body either converts, or is refused with ToolConversionError (answered 400
  with a fixed message). The converted body starts with a user turn, alternates roles, and
  is JSON. Before this change a body whose `messages` was null, or whose `model` was an
  object, failed with TypeError instead.
* Any reply converts to a chat completion with whole-number token counts. Before this change
  a reply with `usage: null` failed with AttributeError, and the client got the provider's
  own reply shape back instead of a chat completion.
"""

from __future__ import annotations

import json

from hypothesis import example, given
from hypothesis import strategies as st

from llm_shield_proxy.adapters.anthropic_adapter import REFUSAL_MESSAGES, AnthropicAdapter, ToolConversionError

_leaf = st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), st.text(max_size=12))
_keys = st.sampled_from(
    [
        "role", "content", "tool_calls", "function", "name", "arguments", "id", "type", "text", "tool_call_id",
        "function_call", "tools", "parameters", "tool_choice", "parallel_tool_calls", "messages", "functions",
        "model", "max_tokens", "stream", "input", "usage", "stop_reason",
    ]
)
_roles = st.sampled_from(["user", "assistant", "system", "tool", "function", "developer"])
shaped = st.recursive(
    _leaf | _roles,
    lambda inner: st.one_of(st.lists(inner, max_size=4), st.dictionaries(_keys, inner, max_size=5)),
    max_leaves=25,
)


@given(st.dictionaries(_keys, shaped, max_size=6))
@example({"messages": None})
@example({"messages": "hello"})
@example({"model": {}})
def test_any_request_converts_or_is_refused_with_a_fixed_message(payload):
    try:
        out = AnthropicAdapter.transform_request(payload)
    except ToolConversionError as refused:
        assert refused.code in REFUSAL_MESSAGES
        return
    messages = out["messages"]
    assert messages and messages[0]["role"] == "user"
    assert all(a["role"] != b["role"] for a, b in zip(messages, messages[1:]))
    json.dumps(out)


@given(st.dictionaries(_keys, shaped, max_size=6))
@example({"usage": None})
@example({"usage": {"input_tokens": "12", "output_tokens": None}})
def test_any_reply_converts_to_a_chat_completion(reply):
    out = AnthropicAdapter.transform_response(reply)
    usage = out["usage"]
    assert all(isinstance(usage[key], int) for key in ("prompt_tokens", "completion_tokens", "total_tokens"))
    assert usage["total_tokens"] == usage["prompt_tokens"] + usage["completion_tokens"]
    message = out["choices"][0]["message"]
    assert message["role"] == "assistant"
    for call in message.get("tool_calls", []):
        assert isinstance(json.loads(call["function"]["arguments"]), (dict, list, str, int, float, bool, type(None)))
