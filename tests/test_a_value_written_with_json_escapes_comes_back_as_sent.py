"""A value the client sent inside JSON text, written with JSON escapes, comes back as it was sent.

json.dumps writes every non-ASCII letter as \\uXXXX, Go and .NET write "&" and "<" so, PHP writes
"/" as "\\/", and a private key in a JSON file holds its line breaks as "\\n". Here the model repeats
the JSON text it got, as a tool call's arguments and as its reply text, whole and in a stream cut at
every place. Backslashes are built with chr(92) so no tool or editor can collapse them.
"""

import itertools
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)
BS = chr(92)
KEY_LINES = ["-----BEGIN PRIVATE " + "KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "-----END PRIVATE " + "KEY-----", ""]
SENT = {
    "umlaut": json.dumps({"password": "\u00fcberGeheim-77x"}),
    "cyrillic": json.dumps({"password": "\u043f\u0430\u0440\u043e\u043b\u044c\u0441\u0435\u043a\u0440\u0435\u0442"}),
    "chinese": json.dumps({"password": "\u6211\u7684\u5bc6\u7801\u662f\u79d8\u5bc6"}),
    "signs": '{"password": "' + BS + "u0026" + BS + 'u003cTr0ub4dor3kL"}',
    "slash-inside": '{"password": "Tr0ub4dor' + BS + '/and-3"}',
    "slash-after-a-label": '{"n": "see password: Tr0ub4dor-and-3' + BS + '/line two"}',
    "private-key": json.dumps({"private_key": "\n".join(KEY_LINES)}),
}
_sessions = itertools.count()
pytestmark = pytest.mark.httpx_mock(can_send_already_matched_responses=True)


@pytest.fixture(autouse=True)
def _limits(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)


def _request(route: str, text: str, cut: int | None) -> dict:
    body = {"model": "gpt-4o", "stream": cut is not None}
    if route == "responses":
        call = {"type": "function_call", "call_id": "c1", "name": "f", "arguments": text}
        return {**body, "input": [call, {"type": "function_call_output", "call_id": "c1", "output": text}]}
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": text}}
    asked = {"role": "assistant", "content": None, "tool_calls": [call]}
    return {**body, "messages": [{"role": "user", "content": "hi"}, asked, {"role": "tool", "tool_call_id": "c1", "content": text}]}


def _provider(cut: int | None):
    """Repeats the arguments and the tool result it got, whole or in two pieces."""

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if "input" in body:
            arguments, text = body["input"][0]["arguments"], body["input"][1]["output"]
            message = {"type": "message", "id": "m1", "role": "assistant", "content": [{"type": "output_text", "text": text}]}
            output = [{"type": "function_call", "id": "fc1", "call_id": "c1", "name": "f", "arguments": arguments}, message]
            done = {"id": "resp_1", "object": "response", "output": output}
            if cut is None:
                return httpx.Response(200, json=done)
            ids = ({"item_id": "fc1", "output_index": 0}, {"item_id": "m1", "output_index": 1, "content_index": 0})
            events = [
                *({"type": "response.function_call_arguments.delta", **ids[0], "delta": one} for one in (arguments[:cut], arguments[cut:])),
                {"type": "response.function_call_arguments.done", **ids[0], "arguments": arguments},
                *({"type": "response.output_text.delta", **ids[1], "delta": one} for one in (text[:cut], text[cut:])),
                {"type": "response.output_text.done", **ids[1], "text": text},
                {"type": "response.completed", "response": done},
            ]
        else:
            arguments, text = body["messages"][1]["tool_calls"][0]["function"]["arguments"], body["messages"][2]["content"]
            call = {"index": 0, "id": "c1", "type": "function"}
            if cut is None:
                message = {"role": "assistant", "content": text, "tool_calls": [{**call, "function": {"name": "f", "arguments": arguments}}]}
                return httpx.Response(200, json={"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
            deltas = [{"tool_calls": [{**call, "function": {"arguments": one}}]} for one in (arguments[:cut], arguments[cut:])]
            deltas += [{"content": text[:cut]}, {"content": text[cut:]}]
            events = [{"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": one}]} for one in deltas]
            events.append({**events[0], "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        lines = "".join(f"data: {json.dumps(event)}\n\n" for event in events)
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=lines.encode() + b"data: [DONE]\n\n")

    return answer


def _received(route: str, response: httpx.Response, streamed: bool) -> set[tuple[str, str]]:
    """Every (arguments, text) the client can read in the reply: a Responses stream holds them three times."""
    if not streamed:
        body = response.json()
        if route == "responses":
            return {(body["output"][0]["arguments"], body["output"][1]["content"][0]["text"])}
        message = body["choices"][0]["message"]
        return {(message["tool_calls"][0]["function"]["arguments"], message["content"])}
    events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
    if route == "responses":
        kinds = ("response.function_call_arguments", "response.output_text")
        pieces = tuple("".join(event["delta"] for event in events if event["type"] == f"{kind}.delta") for kind in kinds)
        whole = tuple(next(event[name] for event in events if event["type"] == f"{kind}.done") for kind, name in zip(kinds, ("arguments", "text")))
        output = events[-1]["response"]["output"]
        return {pieces, whole, (output[0]["arguments"], output[1]["content"][0]["text"])}
    deltas = [choice["delta"] for event in events for choice in event.get("choices", [])]
    arguments = "".join(call["function"].get("arguments") or "" for delta in deltas for call in delta.get("tool_calls") or [])
    return {(arguments, "".join(delta.get("content") or "" for delta in deltas))}


@pytest.mark.parametrize("route", ["chat/completions", "responses"])
@pytest.mark.parametrize("name", list(SENT))
@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "SYNTHETIC"])
def test_the_json_text_a_model_repeats(httpx_mock, monkeypatch, mode, name, route):
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", mode)
    text = SENT[name]
    cut: int | None = None
    httpx_mock.add_callback(lambda request: _provider(cut)(request), method="POST")
    wrong: dict[object, set[tuple[str, str]]] = {}
    length = 0
    while cut is None or cut < length:
        # A new session each time: the same request again and again in one session is refused as a loop.
        headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"as-sent-{next(_sessions)}"}
        response = client.post(f"/v1/{route}", headers=headers, json=_request(route, text, cut))
        assert response.status_code == 200, response.text
        sent = json.loads(httpx_mock.get_requests()[-1].content)
        length = len(sent["input"][1]["output"] if route == "responses" else sent["messages"][2]["content"])
        received = _received(route, response, cut is not None)
        if received != {(text, text)}:
            wrong["whole" if cut is None else cut] = received
        cut = 1 if cut is None else cut + 1

    assert not wrong, (len(wrong), next(iter(wrong.items())))
