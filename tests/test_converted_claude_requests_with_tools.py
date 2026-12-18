"""Tools on the OpenAI-to-Claude conversion path are translated, both ways.

A chat/completions request bound for an Anthropic host is converted into the Messages
format. The conversion used to drop `tools`, `tool_choice` and `functions`, send a `tool`
message up as plain user text, and drop an assistant message's `tool_calls`, so a coding
agent behind an OpenAI-style client could not use tools through the proxy. Now function
tools, the tool choice, tool calls and tool results are translated into their Messages
form, and a reply's `tool_use` blocks come back as `tool_calls`, streamed or not.

Redaction still runs first and restoring still runs last: tool arguments and tool results
go up with their values replaced, and the client's tool calls carry the original values.
A streamed reply reaches an OpenAI client as OpenAI chunks only, ending with [DONE].
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.adapters import anthropic_adapter
from llm_shield_proxy.adapters.anthropic_adapter import AnthropicAdapter, ToolConversionError
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

ANTHROPIC = "https://api.anthropic.com"
EMAIL = "keanu.akana@example.com"
OTHER_EMAIL = "leilani.kahale@example.com"
TOKEN = re.compile(r"\[EMAIL_\d+\]")
# Built at run time: a key-shaped literal is not written into the repository.
CALLER_KEY = "sk-" + "ant-" + "api03-" + "callers-test-key"
HEADERS = {"Authorization": "Bearer " + CALLER_KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
LOGGER = "llm_shield_proxy.adapters.anthropic_adapter"
TOOL_NAME = "lookup_customer_record"
TOOL_DESCRIPTION = "Find the customer record for an e-mail address"
PARAMETERS = {"type": "object", "properties": {"email": {"type": "string"}}, "required": ["email"]}


@pytest.fixture(autouse=True)
def _anthropic_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    monkeypatch.setattr(anthropic_adapter, "_tools_warning_logged", False)


def _openai_tools() -> List[Dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "parameters": PARAMETERS},
        }
    ]


def _claude_tools() -> List[Dict[str, Any]]:
    return [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "input_schema": PARAMETERS}]


def _tool_warnings(caplog) -> List[logging.LogRecord]:
    return [r for r in caplog.records if r.name == LOGGER and r.levelno == logging.WARNING]


# --- the request conversion ------------------------------------------------------------------


def test_function_tools_become_claude_tools():
    sent = AnthropicAdapter.transform_request(
        {"model": "claude-sonnet-4-5", "tools": _openai_tools(), "messages": [{"role": "user", "content": "Hi"}]}
    )
    assert sent["tools"] == _claude_tools()
    assert "tool_choice" not in sent


def test_a_function_with_no_parameters_takes_an_empty_object():
    tools = [{"type": "function", "function": {"name": "ping"}}]
    sent = AnthropicAdapter.transform_request({"tools": tools, "messages": [{"role": "user", "content": "Hi"}]})
    assert sent["tools"] == [{"name": "ping", "input_schema": {"type": "object", "properties": {}}}]


@pytest.mark.parametrize(
    ("choice", "parallel", "expected"),
    [
        pytest.param("auto", None, {"type": "auto"}, id="auto"),
        pytest.param("none", None, {"type": "none"}, id="none"),
        pytest.param("required", None, {"type": "any"}, id="required"),
        pytest.param({"type": "function", "function": {"name": TOOL_NAME}}, None, {"type": "tool", "name": TOOL_NAME}, id="named"),
        pytest.param("auto", False, {"type": "auto", "disable_parallel_tool_use": True}, id="auto-no-parallel"),
        pytest.param("required", False, {"type": "any", "disable_parallel_tool_use": True}, id="required-no-parallel"),
        pytest.param(None, False, {"type": "auto", "disable_parallel_tool_use": True}, id="no-parallel-only"),
        pytest.param("none", False, {"type": "none"}, id="none-ignores-parallel"),
        pytest.param("auto", True, {"type": "auto"}, id="parallel-true-is-the-default"),
    ],
)
def test_the_tool_choice_is_translated(choice, parallel, expected):
    body: Dict[str, Any] = {"tools": _openai_tools(), "messages": [{"role": "user", "content": "Hi"}]}
    if choice is not None:
        body["tool_choice"] = choice
    if parallel is not None:
        body["parallel_tool_calls"] = parallel
    assert AnthropicAdapter.transform_request(body)["tool_choice"] == expected


def test_a_tool_choice_without_tools_is_not_sent():
    sent = AnthropicAdapter.transform_request({"tool_choice": "required", "messages": [{"role": "user", "content": "Hi"}]})
    assert "tool_choice" not in sent and "tools" not in sent


def test_the_older_functions_and_function_call_fields_are_translated():
    sent = AnthropicAdapter.transform_request(
        {
            "functions": [_openai_tools()[0]["function"]],
            "function_call": {"name": TOOL_NAME},
            "messages": [{"role": "user", "content": "Hi"}],
        }
    )
    assert sent["tools"] == _claude_tools()
    assert sent["tool_choice"] == {"type": "tool", "name": TOOL_NAME}


def test_an_agent_loop_history_becomes_tool_use_and_tool_result_blocks():
    """Two parallel calls, their two results, then the user's next message."""
    sent = AnthropicAdapter.transform_request(
        {
            "model": "claude-sonnet-4-5",
            "tools": _openai_tools(),
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "user", "content": "Look up two customers."},
                {
                    "role": "assistant",
                    "content": "Looking them up.",
                    "tool_calls": [
                        {"id": "call_1", "type": "function", "function": {"name": TOOL_NAME, "arguments": '{"email": "a"}'}},
                        {"id": "call_2", "type": "function", "function": {"name": TOOL_NAME, "arguments": '{"email": "b"}'}},
                    ],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "Record A"},
                {"role": "tool", "tool_call_id": "call_2", "content": [{"type": "text", "text": "Record B"}]},
                {"role": "user", "content": "Now compare them."},
            ],
        }
    )
    assert sent["system"] == "Be brief."
    assert sent["messages"] == [
        {"role": "user", "content": "Look up two customers."},
        {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Looking them up."},
                {"type": "tool_use", "id": "call_1", "name": TOOL_NAME, "input": {"email": "a"}},
                {"type": "tool_use", "id": "call_2", "name": TOOL_NAME, "input": {"email": "b"}},
            ],
        },
        {
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": "call_1", "content": "Record A"},
                {"type": "tool_result", "tool_use_id": "call_2", "content": "Record B"},
                {"type": "text", "text": "Now compare them."},
            ],
        },
    ]


def test_a_tool_call_with_no_text_and_no_arguments():
    sent = AnthropicAdapter.transform_request(
        {
            "messages": [
                {"role": "user", "content": "Ping"},
                {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "ping", "arguments": ""}}]},
                {"role": "tool", "tool_call_id": "call_1", "content": "pong"},
            ]
        }
    )
    assert sent["messages"][1] == {"role": "assistant", "content": [{"type": "tool_use", "id": "call_1", "name": "ping", "input": {}}]}
    assert sent["messages"][2] == {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_1", "content": "pong"}]}


def test_tool_results_go_before_text_in_a_merged_user_turn():
    """A user message written before a tool result still leaves the result first, as Claude requires."""
    sent = AnthropicAdapter.transform_request(
        {
            "messages": [
                {"role": "user", "content": "Ping"},
                {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "ping", "arguments": "{}"}}]},
                {"role": "user", "content": "Also, hurry."},
                {"role": "tool", "tool_call_id": "c1", "content": "pong"},
            ]
        }
    )
    assert sent["messages"][2]["content"] == [
        {"type": "tool_result", "tool_use_id": "c1", "content": "pong"},
        {"type": "text", "text": "Also, hurry."},
    ]


def test_the_older_function_call_and_function_messages_are_paired():
    sent = AnthropicAdapter.transform_request(
        {
            "messages": [
                {"role": "user", "content": "Ping"},
                {"role": "assistant", "content": None, "function_call": {"name": "ping", "arguments": '{"n": 1}'}},
                {"role": "function", "name": "ping", "content": "pong"},
            ]
        }
    )
    call = sent["messages"][1]["content"][0]
    assert call["type"] == "tool_use" and call["name"] == "ping" and call["input"] == {"n": 1}
    assert sent["messages"][2]["content"] == [{"type": "tool_result", "tool_use_id": call["id"], "content": "pong"}]


def test_text_only_requests_are_converted_as_before():
    sent = AnthropicAdapter.transform_request(
        {"messages": [{"role": "user", "content": "One"}, {"role": "user", "content": "Two"}, {"role": "assistant", "content": "Three"}]}
    )
    assert sent["messages"] == [{"role": "user", "content": "One\n\nTwo"}, {"role": "assistant", "content": "Three"}]


@pytest.mark.parametrize(
    "message",
    [
        pytest.param({"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{not json"}}]}, id="arguments-not-json"),
        pytest.param({"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "[1, 2]"}}]}, id="arguments-not-an-object"),
        pytest.param({"role": "assistant", "tool_calls": [{"type": "function", "function": {"name": "f", "arguments": "{}"}}]}, id="call-without-id"),
        pytest.param({"role": "assistant", "tool_calls": [{"id": "c1", "type": "function"}]}, id="call-without-function"),
        pytest.param({"role": "tool", "content": "result"}, id="tool-message-without-call-id"),
        pytest.param({"role": "function", "name": "f", "content": "result"}, id="function-message-answering-nothing"),
    ],
)
def test_a_tool_part_with_no_faithful_form_is_refused(message):
    with pytest.raises(ToolConversionError):
        AnthropicAdapter.transform_request({"messages": [{"role": "user", "content": "Hi"}, message]})


@pytest.mark.parametrize("name", ["mismatched_name", None], ids=["other-name", "no-name"])
def test_a_function_result_is_never_paired_with_a_call_of_another_name(name):
    """Two older function calls are open; a result whose name matches neither is refused,
    not attached to the oldest call."""
    result: Dict[str, Any] = {"role": "function", "content": "result"}
    if name is not None:
        result["name"] = name
    with pytest.raises(ToolConversionError):
        AnthropicAdapter.transform_request(
            {
                "messages": [
                    {"role": "user", "content": "Hi"},
                    {"role": "assistant", "content": None, "function_call": {"name": "lookup_customer_record", "arguments": "{}"}},
                    {"role": "assistant", "content": None, "function_call": {"name": "lookup_other_record", "arguments": "{}"}},
                    result,
                ]
            }
        )


def test_function_results_answer_the_open_call_of_their_own_name():
    sent = AnthropicAdapter.transform_request(
        {
            "messages": [
                {"role": "user", "content": "Hi"},
                {"role": "assistant", "content": None, "function_call": {"name": "a", "arguments": "{}"}},
                {"role": "assistant", "content": None, "function_call": {"name": "b", "arguments": "{}"}},
                {"role": "function", "name": "b", "content": "for b"},
                {"role": "function", "name": "a", "content": "for a"},
            ]
        }
    )
    ids = {block["name"]: block["id"] for block in sent["messages"][1]["content"]}
    results = {block["content"]: block["tool_use_id"] for block in sent["messages"][2]["content"]}
    assert results == {"for b": ids["b"], "for a": ids["a"]}


def test_a_tool_that_is_not_a_function_is_left_out_with_one_warning_and_no_request_text(caplog):
    tools = _openai_tools() + [{"type": "custom", "custom": {"name": "apply_patch", "description": "Patch " + EMAIL}}]
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        first = AnthropicAdapter.transform_request({"tools": tools, "messages": [{"role": "user", "content": "Hi"}]})
        AnthropicAdapter.transform_request({"tools": tools, "messages": [{"role": "user", "content": "Hi"}]})
    assert first["tools"] == _claude_tools()
    warnings = _tool_warnings(caplog)
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert "function tool" in message and "/v1/messages" in message
    for request_text in (EMAIL, "apply_patch", "Patch", TOOL_NAME):
        assert request_text not in message


def test_function_tools_alone_log_nothing(caplog):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        AnthropicAdapter.transform_request({"tools": _openai_tools(), "messages": [{"role": "user", "content": "Hi"}]})
    assert _tool_warnings(caplog) == []


# --- the reply conversion --------------------------------------------------------------------


def _claude_reply(content: List[Dict[str, Any]], stop_reason: str = "tool_use") -> Dict[str, Any]:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-5",
        "content": content,
        "stop_reason": stop_reason,
        "usage": {"input_tokens": 3, "output_tokens": 4},
    }


def test_a_tool_use_reply_becomes_tool_calls():
    reply = AnthropicAdapter.transform_response(
        _claude_reply([{"type": "tool_use", "id": "toolu_1", "name": TOOL_NAME, "input": {"email": 'a "quoted" é'}}])
    )
    choice = reply["choices"][0]
    assert choice["finish_reason"] == "tool_calls"
    assert choice["message"]["content"] is None
    (call,) = choice["message"]["tool_calls"]
    assert call["id"] == "toolu_1" and call["type"] == "function" and call["function"]["name"] == TOOL_NAME
    assert json.loads(call["function"]["arguments"]) == {"email": 'a "quoted" é'}


def test_text_and_tool_calls_together():
    reply = AnthropicAdapter.transform_response(
        _claude_reply(
            [
                {"type": "text", "text": "Checking."},
                {"type": "tool_use", "id": "toolu_1", "name": "a", "input": {}},
                {"type": "tool_use", "id": "toolu_2", "name": "b", "input": {"x": 1}},
            ]
        )
    )
    message = reply["choices"][0]["message"]
    assert message["content"] == "Checking."
    assert [c["id"] for c in message["tool_calls"]] == ["toolu_1", "toolu_2"]
    assert [json.loads(c["function"]["arguments"]) for c in message["tool_calls"]] == [{}, {"x": 1}]


@pytest.mark.parametrize(
    ("stop_reason", "expected"),
    [("end_turn", "stop"), ("stop_sequence", "stop"), ("max_tokens", "length"), ("tool_use", "tool_calls"), ("refusal", "refusal")],
)
def test_stop_reasons_in_the_openai_form(stop_reason, expected):
    reply = AnthropicAdapter.transform_response(_claude_reply([{"type": "text", "text": "x"}], stop_reason))
    assert reply["choices"][0]["finish_reason"] == expected
    assert "tool_calls" not in reply["choices"][0]["message"]


# --- through the proxy: redaction going up, restoring coming back -------------------------------


def _agent_body(stream: bool = False) -> Dict[str, Any]:
    """A coding agent's second turn: its earlier tool call and the tool's result carry values."""
    body: Dict[str, Any] = {
        "model": "claude-sonnet-4-5",
        "tools": _openai_tools(),
        "tool_choice": "auto",
        "messages": [
            {"role": "user", "content": f"Find {EMAIL} and anyone they mention."},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": TOOL_NAME, "arguments": json.dumps({"email": EMAIL})}}
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": f"Record for {EMAIL}. Manager: {OTHER_EMAIL}."},
        ],
    }
    if stream:
        body["stream"] = True
    return body


def _second_token(sent: Dict[str, Any]) -> str:
    """The stand-in the proxy sent for OTHER_EMAIL: the model calls the tool with it."""
    result = sent["messages"][-1]["content"][0]["content"]
    tokens = TOKEN.findall(result)
    assert len(tokens) == 2, result
    return tokens[1]


def _sse(events: List[Dict[str, Any]]) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def _tool_stream(token: str) -> List[Dict[str, Any]]:
    """Text, then a tool call whose input carries the stand-in split across two fragments."""
    cut = len(token) // 2
    return [
        {"type": "message_start", "message": {"id": "msg_9", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": [], "usage": {"input_tokens": 3, "output_tokens": 0}}},
        {"type": "ping"},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Looking up " + token[:cut]}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": token[cut:] + "."}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_7", "name": TOOL_NAME, "input": {}}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"email": "' + token[:cut]}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": token[cut:] + '"}'}},
        {"type": "content_block_stop", "index": 1},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}, "usage": {"output_tokens": 9}},
        {"type": "message_stop"},
    ]


def _stub(httpx_mock, sent: List[Dict[str, Any]]) -> None:
    def callback(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        sent.append(body)
        token = _second_token(body)
        if body.get("stream"):
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(_tool_stream(token)))
        return httpx.Response(
            200,
            json=_claude_reply(
                [
                    {"type": "text", "text": f"Looking up {token}."},
                    {"type": "tool_use", "id": "toolu_7", "name": TOOL_NAME, "input": {"email": token}},
                ]
            ),
        )

    httpx_mock.add_callback(callback, method="POST", url=ANTHROPIC + "/v1/messages", is_reusable=True)


def _assert_sent_redacted_and_translated(body: Dict[str, Any]) -> None:
    raw = json.dumps(body)
    assert EMAIL not in raw and OTHER_EMAIL not in raw
    assert body["tools"] == _claude_tools()
    assert body["tool_choice"] == {"type": "auto"}
    assert body["messages"][0]["role"] == "user" and TOKEN.search(body["messages"][0]["content"])
    (tool_use,) = body["messages"][1]["content"]
    assert tool_use["type"] == "tool_use" and tool_use["id"] == "call_1" and tool_use["name"] == TOOL_NAME
    assert TOKEN.fullmatch(tool_use["input"]["email"])
    (tool_result,) = body["messages"][2]["content"]
    assert tool_result["type"] == "tool_result" and tool_result["tool_use_id"] == "call_1"


def test_a_converted_tool_call_round_trip_redacts_going_up_and_restores_coming_back(httpx_mock):
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)

    response = client.post("/v1/chat/completions", headers=HEADERS, json=_agent_body())

    assert response.status_code == 200, response.text
    _assert_sent_redacted_and_translated(sent[0])
    choice = response.json()["choices"][0]
    assert choice["finish_reason"] == "tool_calls"
    assert choice["message"]["content"] == f"Looking up {OTHER_EMAIL}."
    (call,) = choice["message"]["tool_calls"]
    assert call["id"] == "toolu_7" and call["function"]["name"] == TOOL_NAME
    assert json.loads(call["function"]["arguments"]) == {"email": OTHER_EMAIL}


def _data_lines(text: str) -> List[str]:
    return [line[len("data: "):] for line in text.split("\n") if line.startswith("data: ")]


def test_a_streamed_tool_call_reaches_an_openai_client_as_openai_chunks_only(httpx_mock):
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)

    response = client.post("/v1/chat/completions", headers=HEADERS, json=_agent_body(stream=True))

    assert response.status_code == 200, response.text
    _assert_sent_redacted_and_translated(sent[0])
    assert "event:" not in response.text
    data = _data_lines(response.text)
    assert data[-1] == "[DONE]" and data.count("[DONE]") == 1
    chunks = [json.loads(d) for d in data[:-1]]
    for chunk in chunks:
        assert chunk["object"] == "chat.completion.chunk", chunk
        assert chunk["id"] == "msg_9" and chunk["model"] == "claude-sonnet-4-5"
        assert len(chunk["choices"]) == 1 and chunk["choices"][0]["index"] == 0
    deltas = [c["choices"][0]["delta"] for c in chunks]
    assert deltas[0] == {"role": "assistant", "content": ""}
    assert "".join(d.get("content") or "" for d in deltas) == f"Looking up {OTHER_EMAIL}."
    calls = [call for d in deltas for call in d.get("tool_calls", [])]
    assert {c["index"] for c in calls} == {0}
    assert [c.get("id") for c in calls if "id" in c] == ["toolu_7"]
    assert [c["function"]["name"] for c in calls if "name" in c["function"]] == [TOOL_NAME]
    assert json.loads("".join(c["function"]["arguments"] for c in calls)) == {"email": OTHER_EMAIL}
    finishes = [c["choices"][0].get("finish_reason") for c in chunks if c["choices"][0].get("finish_reason")]
    assert finishes == ["tool_calls"]
    # Nothing follows the chunk that finishes the choice.
    assert chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"


def test_a_text_only_stream_finishes_with_stop(httpx_mock):
    def callback(request: httpx.Request) -> httpx.Response:
        token = TOKEN.search(request.content.decode())
        assert token
        events = [
            {"type": "message_start", "message": {"id": "msg_2", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hi " + token.group(0)}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}},
            {"type": "message_stop"},
        ]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(events))

    httpx_mock.add_callback(callback, method="POST", url=ANTHROPIC + "/v1/messages")
    body = {"model": "claude-sonnet-4-5", "stream": True, "messages": [{"role": "user", "content": f"Greet {EMAIL}"}]}

    response = client.post("/v1/chat/completions", headers=HEADERS, json=body)

    assert response.status_code == 200, response.text
    assert "event:" not in response.text
    data = _data_lines(response.text)
    assert data[-1] == "[DONE]"
    chunks = [json.loads(d) for d in data[:-1]]
    assert "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks) == f"Hi {EMAIL}"
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"


def test_a_tool_call_the_conversion_cannot_carry_is_refused_and_not_sent(httpx_mock):
    body = _agent_body()
    body["messages"][1]["tool_calls"][0]["function"]["arguments"] = "{not json " + EMAIL

    response = client.post("/v1/chat/completions", headers=HEADERS, json=body)

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["type"] == "invalid_request_error"
    assert "arguments" in error["message"] and "Anthropic Messages format" in error["message"]
    assert EMAIL not in response.text and "[EMAIL_" not in response.text
    assert httpx_mock.get_requests() == []


# --- the real openai SDK, when the test environment has it ------------------------------------


def _sdk_client() -> Any:
    openai = pytest.importorskip("openai")
    from openai import _base_client

    transport_lib = getattr(_base_client, "httpx2", None) or _base_client.httpx

    class ToTheProxy(transport_lib.BaseTransport):  # type: ignore[name-defined, misc]
        def handle_request(self, request: Any) -> Any:
            headers = dict(request.headers)
            headers["X-Shield-Masking-Mode"] = "STRUCTURAL_TAG"
            reply = client.request(request.method, str(request.url), headers=headers, content=request.read())
            return transport_lib.Response(reply.status_code, headers=dict(reply.headers), content=reply.content)

    return openai.OpenAI(
        api_key=CALLER_KEY, base_url="http://testserver/v1", max_retries=0,
        http_client=transport_lib.Client(transport=ToTheProxy()),
    )


def test_the_openai_sdk_reads_a_streamed_tool_call(httpx_mock):
    sdk = _sdk_client()
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)
    body = _agent_body(stream=True)

    stream = sdk.chat.completions.create(**body)
    text = ""
    arguments = ""
    names: List[Optional[str]] = []
    finish = None
    for chunk in stream:
        choice = chunk.choices[0]
        text += choice.delta.content or ""
        for call in choice.delta.tool_calls or []:
            arguments += call.function.arguments or ""
            if call.function.name:
                names.append(call.function.name)
        finish = choice.finish_reason or finish

    assert text == f"Looking up {OTHER_EMAIL}."
    assert names == [TOOL_NAME]
    assert json.loads(arguments) == {"email": OTHER_EMAIL}
    assert finish == "tool_calls"


def test_the_openai_sdk_reads_a_tool_call_reply(httpx_mock):
    sdk = _sdk_client()
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)

    completion = sdk.chat.completions.create(**_agent_body())

    message = completion.choices[0].message
    assert completion.choices[0].finish_reason == "tool_calls"
    assert json.loads(message.tool_calls[0].function.arguments) == {"email": OTHER_EMAIL}


# --- which requests are converted ------------------------------------------------------------


def test_a_native_messages_request_keeps_its_tools_and_logs_nothing(httpx_mock, caplog):
    sent: List[Dict[str, Any]] = []

    def callback(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=_claude_reply([{"type": "text", "text": "ok"}], "end_turn"))

    httpx_mock.add_callback(callback, method="POST", url=ANTHROPIC + "/v1/messages")
    tools = [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "input_schema": {"type": "object"}}]

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        response = client.post(
            "/v1/messages",
            headers={"x-api-key": CALLER_KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "tools": tools,
                "messages": [{"role": "user", "content": f"Look up {EMAIL}"}],
            },
        )

    assert response.status_code == 200, response.text
    assert sent[0]["tools"] == tools
    assert response.json()["type"] == "message"
    assert _tool_warnings(caplog) == []


def test_with_every_route_converted_a_native_request_with_tools_logs_the_warning(httpx_mock, caplog, monkeypatch):
    """ANTHROPIC_ADAPTER_ALL_ROUTES converts /v1/messages too. Its Anthropic-shaped tools are not
    OpenAI function tools, so they are left out, with the warning."""
    monkeypatch.setattr(settings, "ANTHROPIC_ADAPTER_ALL_ROUTES", True)
    sent: List[Dict[str, Any]] = []

    def callback(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return _claude_text_reply(request)

    httpx_mock.add_callback(callback, method="POST", url=ANTHROPIC + "/v1/messages")

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        response = client.post(
            "/v1/messages",
            headers={"x-api-key": CALLER_KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "tools": [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "input_schema": {"type": "object"}}],
                "messages": [{"role": "user", "content": f"Look up {EMAIL}"}],
            },
        )

    assert response.status_code == 200, response.text
    assert "tools" not in sent[0]
    assert len(_tool_warnings(caplog)) == 1


GATEWAY = "https://gateway.example.test"


def _openai_reply(request: httpx.Request) -> httpx.Response:
    token = TOKEN.search(request.content.decode())
    text = f"Found {token.group(0) if token else 'nobody'}."
    return httpx.Response(
        200,
        json={
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 1,
            "model": "m",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        },
    )


def _claude_text_reply(request: httpx.Request) -> httpx.Response:
    token = TOKEN.search(request.content.decode())
    return httpx.Response(200, json=_claude_reply([{"type": "text", "text": f"Found {token.group(0) if token else 'nobody'}."}], "end_turn"))


@pytest.mark.parametrize(
    ("upstream", "model", "default_provider", "provider_header", "converted"),
    [
        pytest.param(GATEWAY, "claude-sonnet-4-5", "openai", None, False, id="gateway-default-openai"),
        pytest.param(GATEWAY, "claude-sonnet-4-5", "anthropic", None, True, id="gateway-default-anthropic"),
        pytest.param(GATEWAY, "claude-sonnet-4-5", "openai", "anthropic", True, id="gateway-header-anthropic"),
        pytest.param(ANTHROPIC, "gpt-4o", "openai", None, False, id="anthropic-host-non-claude-model"),
        pytest.param(ANTHROPIC, "claude-sonnet-4-5", "openai", "openai", False, id="anthropic-host-header-openai"),
    ],
)
def test_the_documented_rule_for_when_a_request_is_converted(
    httpx_mock, monkeypatch, upstream, model, default_provider, provider_header, converted
):
    """The adapter page says when a chat/completions request is converted. Hold the proxy to it."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    monkeypatch.setattr(settings, "DEFAULT_UPSTREAM_PROVIDER", default_provider)
    sent: List[Dict[str, Any]] = []
    urls: List[str] = []

    def callback(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        sent.append(json.loads(request.content))
        if request.url.path.endswith("/v1/messages"):
            return _claude_text_reply(request)
        return _openai_reply(request)

    httpx_mock.add_callback(callback, method="POST", is_reusable=True)
    headers = dict(HEADERS)
    if provider_header:
        headers["X-Shield-Provider"] = provider_header
    body = {"model": model, "tools": _openai_tools(), "messages": [{"role": "user", "content": f"Look up {EMAIL}"}]}

    response = client.post("/v1/chat/completions", headers=headers, json=body)

    assert response.status_code == 200, response.text
    assert EMAIL in response.text
    assert len(sent) == 1 and EMAIL not in json.dumps(sent[0])
    if converted:
        assert urls == [upstream + "/v1/messages"]
        assert sent[0]["tools"] == _claude_tools()
    else:
        assert urls == [upstream + "/v1/chat/completions"]
        assert sent[0]["tools"] == _openai_tools()


def test_a_body_whose_messages_is_not_a_list_is_refused_with_a_fixed_message():
    for messages in ("hello", {"role": "user"}, 3):
        with pytest.raises(ToolConversionError) as caught:
            AnthropicAdapter.transform_request({"model": "gpt-4o", "messages": messages})
        assert caught.value.code == "messages_not_list"
    assert AnthropicAdapter.transform_request({"model": "gpt-4o", "messages": None})["messages"] == [
        {"role": "user", "content": "Hello"}
    ]


def test_a_reply_without_usable_usage_still_converts():
    for usage in (None, "n/a", {"input_tokens": "12", "output_tokens": None}):
        out = AnthropicAdapter.transform_response(
            {"content": [{"type": "text", "text": "hi"}], "usage": usage, "stop_reason": "end_turn"}
        )
        assert out["usage"] == {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        assert out["choices"][0]["message"]["content"] == "hi"
