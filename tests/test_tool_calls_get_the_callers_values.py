"""What an agent's user sees: the file or the lookup that a model asks for holds the caller's values.

Two forms came back with the made-up value, with no sign that it was one:

- A value right after an escaped line break: `print("Contact:\\nana@example.com")` in a file to write. In the
  arguments of the tool call the backslash is escaped itself.
- A number. `{"customer_id": 9841867543}` in the caller's text reaches the provider with another number, and
  Anthropic, Gemini and Ollama send a tool call's arguments as an object, with a number in it that is no text.

The stand-in for the provider gets the request first and builds its reply from what it received.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.streaming.reply_restore import restored_number

client = TestClient(app)
BS = chr(92)
VALUES = ["ana@example.com", "(212) 555-0147", "219-09-9999", "4111 1111 1111 1111", "12 Oak Street, Springfield, IL 62704"]
FILES = {
    "python": 'print("Contact:' + BS + 'n%s")',
    "json": json.dumps({"signature": "Nora Berg\n%s\nBerlin"}),
    "json-in-json": json.dumps({"cell": json.dumps({"text": "Nora Berg\n%s"})}),
    "tab": '"Nora' + BS + 't%s"',
}


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setattr(settings, name, "sk-" + "provider-key", raising=False)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)


def _events(events, name=False):
    return [(f"event: {one['type']}\n" if name else "").encode() + f"data: {json.dumps(one)}\n\n".encode() for one in events]


def _pieces(text):
    return [text[at : at + 7] for at in range(0, len(text), 7)]


def _chat(arguments, stream):
    call = {"id": "c1", "type": "function", "function": {"name": "write", "arguments": json.dumps(arguments)}}
    if not stream:
        return {"choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [call]}, "finish_reason": "tool_calls"}]}
    first = {"index": 0, **call, "function": {"name": "write", "arguments": ""}}
    deltas = [first, *({"index": 0, "function": {"arguments": piece}} for piece in _pieces(json.dumps(arguments)))]
    return _events({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [one]}}]} for one in deltas)


def _claude(arguments, stream):
    block = {"type": "tool_use", "id": "t1", "name": "write", "input": arguments}
    message = {"id": "m1", "type": "message", "role": "assistant", "model": "claude-x", "content": [block], "stop_reason": "tool_use"}
    if not stream:
        return message
    return _events(
        [
            {"type": "message_start", "message": {**message, "content": []}},
            {"type": "content_block_start", "index": 0, "content_block": {**block, "input": {}}},
            *(
                {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": piece}}
                for piece in _pieces(json.dumps(arguments))
            ),
            {"type": "content_block_stop", "index": 0},
            {"type": "message_stop"},
        ],
        name=True,
    )


def _gemini(arguments, stream):
    part = {"functionCall": {"name": "write", "args": arguments}}
    reply = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [part]}, "finishReason": "STOP"}]}
    return _events([reply]) if stream else reply


def _lines(response):
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]


def _chat_got(response, stream):
    if not stream:
        return json.loads(response.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
    deltas = [choice["delta"] for event in _lines(response) for choice in event.get("choices", [])]
    return json.loads("".join(call["function"].get("arguments") or "" for delta in deltas for call in delta.get("tool_calls") or []))


def _claude_got(response, stream):
    if not stream:
        return response.json()["content"][0]["input"]
    return json.loads("".join(event["delta"]["partial_json"] for event in _lines(response) if event["type"] == "content_block_delta"))


def _gemini_got(response, stream):
    reply = _lines(response)[0] if stream else response.json()
    return reply["candidates"][0]["content"]["parts"][0]["functionCall"]["args"]


def _body(route, text, stream):
    messages = [{"role": "user", "content": text}]
    if route == "gemini":
        verb = "streamGenerateContent?alt=sse" if stream else "generateContent"
        return f"/v1beta/models/gemini-x:{verb}", {"contents": [{"role": "user", "parts": [{"text": text}]}]}
    if route == "claude":
        return "/v1/messages", {"model": "claude-x", "max_tokens": 9, "messages": messages, "stream": stream}
    return "/v1/chat/completions", {"model": "gpt-4o", "messages": messages, "stream": stream}


ROUTES = {"chat": (_chat, _chat_got), "claude": (_claude, _claude_got), "gemini": (_gemini, _gemini_got)}


def _call(httpx_mock, route, stream, text, arguments):
    """The arguments the client gets, when the model calls a tool with `arguments`(the text it received)."""
    build, got = ROUTES[route]
    seen = []

    def reply(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body["contents"][0]["parts"][0]["text"] if route == "gemini" else body["messages"][0]["content"])
        answer = build(arguments(seen[0]), stream)
        if stream:
            return httpx.Response(200, stream=IteratorStream(answer), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=answer)

    httpx_mock.add_callback(reply)
    path, body = _body(route, text, stream)
    response = client.post(path, headers={"Authorization": "Bearer dev-key"}, json=body)
    assert response.status_code == 200, response.text
    return seen[0], got(response, stream)


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("file", FILES)
@pytest.mark.parametrize("value", VALUES)
def test_a_file_the_model_writes_holds_the_value_after_a_line_break(httpx_mock, value, file, route, stream):
    sent, arguments = _call(httpx_mock, route, stream, f"Write it for {value}", lambda text: {"content": FILES[file] % text[13:]})

    assert value not in sent
    assert arguments == {"content": FILES[file] % value}


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("file", FILES)
@pytest.mark.parametrize("value", VALUES)
def test_a_file_the_user_sends_comes_back_as_it_was(httpx_mock, value, file, route, stream):
    text = "\n".join(f"{number:6}\t{line}" for number, line in enumerate(["# notes", FILES[file] % value, "end"], 1))

    sent, arguments = _call(httpx_mock, route, stream, text, lambda received: {"content": received})

    assert value not in sent
    assert arguments == {"content": text}


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("route", ROUTES)
def test_a_number_of_the_callers_json_reaches_the_tool(httpx_mock, route, stream):
    def arguments(text):
        number = json.loads(text)["customer_id"]
        return {"customer_id": number, "all": [number, 7, 1200.5, True, None], "where": {"id": number, "limit": 5000}}

    sent, got = _call(httpx_mock, route, stream, '{"table": "customers", "customer_id": 4155550132}', arguments)

    assert re.search(r'"customer_id": [0-9]{10}\}', sent) and "4155550132" not in sent
    assert got == {
        "customer_id": 4155550132, "all": [4155550132, 7, 1200.5, True, None], "where": {"id": 4155550132, "limit": 5000}
    }  # fmt: skip


def test_a_number_outside_a_tool_call_stays(httpx_mock):
    """A count or a time of the provider's own is no stand-in, whatever its digits are."""
    seen = []

    def reply(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(json.loads(request.content)["messages"][0]["content"])["id"])
        choice = {"index": 0, "message": {"role": "assistant", "content": f"id {seen[0]}"}, "finish_reason": "stop"}
        return httpx.Response(200, json={"created": seen[0], "choices": [choice]})

    httpx_mock.add_callback(reply)
    path, body = _body("chat", '{"id": 4155550132}', False)
    answer = client.post(path, headers={"Authorization": "Bearer dev-key"}, json=body).json()

    assert answer["created"] == seen[0] != 4155550132
    assert answer["choices"][0]["message"]["content"] == "id 4155550132"


def test_a_number_whose_value_cannot_be_one_comes_back_as_text():
    class Session:
        token_to_original = {"5551234567": "0612345678", "5557654321": "212-555-0147", "5550001111": "4155550132"}

    assert [restored_number(int(token), Session()) for token in Session.token_to_original] == ["0612345678", "212-555-0147", 4155550132]
    assert restored_number(True, Session()) is True and restored_number(12, Session()) == 12
