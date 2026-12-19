"""Property tests for the request walk: any JSON body, and values planted where text goes.

* Whatever JSON a client sends, the walk either returns a redacted copy or refuses the body
  with a ValueError (too deep, too much text, a blob it does not map), which the HTTP and
  ext_proc paths answer as a 4xx. It never fails with another error, which the request paths
  would treat as an engine failure (SHIELD_FAILURE_MODE).
* An email address planted in any of the places a provider reads text from (message
  content, content parts, tool call arguments, tool results, system prompts, Gemini parts,
  Responses input, a message's name) does not reach the output, whatever text surrounds it.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Callable, Dict

from hypothesis import given
from hypothesis import strategies as st

from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

EMAIL = "bob.smith@example.com"

_leaf = st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), st.text(max_size=20))
json_values = st.recursive(
    _leaf,
    lambda inner: st.one_of(st.lists(inner, max_size=4), st.dictionaries(st.text(max_size=8), inner, max_size=4)),
    max_leaves=25,
)
_keys = st.sampled_from(
    [
        "role", "content", "tool_calls", "function", "name", "arguments", "id", "type", "text", "tool_call_id",
        "input", "parts", "contents", "system", "messages", "source", "data", "tool_use_id", "file", "file_data",
    ]
)
_roles = st.sampled_from(["user", "assistant", "system", "tool", "developer", "model"])
request_shaped = st.recursive(
    _leaf | _roles,
    lambda inner: st.one_of(st.lists(inner, max_size=4), st.dictionaries(_keys, inner, max_size=5)),
    max_leaves=30,
)


def _walk(payload: Dict[str, Any]) -> Any:
    return pii_engine.redact_payload(payload, Vault(synthetic=False))


@given(json_values)
def test_any_json_under_an_unknown_key_is_redacted_or_refused(value):
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}], "extra": value}
    try:
        _walk(payload)
    except ValueError:
        pass


@given(st.dictionaries(_keys, request_shaped, max_size=6))
def test_a_body_shaped_like_a_request_is_redacted_or_refused(payload):
    original = copy.deepcopy(payload)
    try:
        _walk(payload)
    except ValueError:
        pass
    assert payload == original, "the walk changed the client's body in place"


def _openai(content: Any) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": content}]}


def _anthropic(*messages: dict, **top: Any) -> dict:
    return {"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": list(messages), **top}


def _tool_call(arguments: Any) -> dict:
    return {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": json.dumps(arguments)}}],
            }
        ],
    }


PLACES: Dict[str, Callable[[str], dict]] = {
    "message content": lambda text: _openai(text),
    "content part": lambda text: _openai([{"type": "text", "text": text}]),
    "tool call arguments": lambda text: _tool_call({"query": text}),
    "nested tool call arguments": lambda text: _tool_call({"filter": {"terms": [text]}}),
    "tool message": lambda text: {"model": "gpt-4o", "messages": [{"role": "tool", "tool_call_id": "call_1", "content": text}]},
    "message name": lambda text: {"model": "gpt-4o", "messages": [{"role": "user", "name": text, "content": "hi"}]},
    "system prompt": lambda text: _anthropic({"role": "user", "content": "hi"}, system=text),
    "Claude text block": lambda text: _anthropic({"role": "user", "content": [{"type": "text", "text": text}]}),
    "Claude tool input": lambda text: _anthropic(
        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"q": text}}]}
    ),
    "Claude tool result": lambda text: _anthropic(
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": text}]}
    ),
    "Gemini part": lambda text: {"contents": [{"role": "user", "parts": [{"text": text}]}]},
    "Responses input": lambda text: {"model": "gpt-4o", "input": text},
}


@given(
    st.sampled_from(sorted(PLACES)),
    st.text(max_size=40),
    st.text(max_size=40),
    st.sampled_from([" ", "\n", "\t", ", "]),
)
def test_an_email_planted_where_a_provider_reads_text_never_goes_out(place, before, after, separator):
    payload = PLACES[place](before + separator + EMAIL + separator + after)
    try:
        out = _walk(payload)
    except ValueError:
        return
    sent = json.dumps(out, ensure_ascii=False)
    # Also as the provider reads a JSON string inside a JSON string (tool call arguments).
    assert EMAIL not in sent and EMAIL not in json.loads(json.dumps(sent)), place
