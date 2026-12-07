"""Gemini and Ollama native replies: compatibility with 1.8.0, ordering, error events and bounds.

Helpers come from test_native_replies_are_restored.py: a request through the proxy, a stub that
answers in each wire format with the stand-ins it received, and parsers for what the client gets.
"""

from __future__ import annotations

import json
from typing import Any, List

import httpx
import pytest
from pytest_httpx import IteratorStream

from llm_shield_proxy.core.config import settings
from tests.test_native_replies_are_restored import (
    EMAIL,
    UPSTREAM,
    call,
    collected,
    gemini_chunk,
    mock,
    ollama_line,
    received_lenient,
    stand_ins,
    wire,
)

INVENTED = "invented.person.77@example.net"
STREAMS = ["gemini-sse", "ollama-chat-stream"]


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


def streamed(route: str, build):
    """A stub streaming `build(email_stand_in)`, one network chunk per event."""

    def reply(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=IteratorStream(wire(route, build(stand_ins(request)[0]))))

    return reply


def openai_reply(email: str) -> dict:
    return {"id": "c1", "object": "chat.completion", "model": "m",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": f"Sent to {email} ok"}}]}


# 1. A reply that is not in the format's own shape is handled as 1.8.0 handled it.


@pytest.mark.parametrize("route", ["gemini", "ollama-chat"])
def test_an_openai_shaped_reply_on_a_native_path_is_restored_as_before(httpx_mock, route):
    mock(httpx_mock, route, lambda request: httpx.Response(200, json=openai_reply(stand_ins(request)[0])))

    reply = call(route).json()

    assert reply["choices"][0]["message"]["content"] == f"Sent to {EMAIL} ok"


@pytest.mark.parametrize("indent", [2, None], ids=["pretty-printed", "one-line"])
def test_one_json_object_without_a_final_newline_on_an_ollama_stream_arrives_whole(httpx_mock, indent):
    """A server on /api/chat that answers one JSON object although Ollama would stream."""

    def reply(request: httpx.Request) -> httpx.Response:
        body = json.dumps(openai_reply(stand_ins(request)[0]), indent=indent).encode()
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=IteratorStream([body]))

    mock(httpx_mock, "ollama-generate-stream", reply)

    response = call("ollama-generate-stream")

    assert response.json()["choices"][0]["message"]["content"] == f"Sent to {EMAIL} ok"
    if indent:  # line by line as sent, only the stand-in replaced
        assert response.text == json.dumps(openai_reply(EMAIL), indent=indent)


@pytest.mark.parametrize("route", STREAMS)
def test_a_line_that_is_not_json_is_scanned_and_its_whole_stand_ins_restored(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    data = "data: " if route == "gemini-sse" else ""

    def reply(request: httpx.Request) -> httpx.Response:
        email = stand_ins(request)[0]
        line = f"{data}not json: to {email}, from {INVENTED}\n".encode()
        return httpx.Response(200, stream=IteratorStream([line, f": comment {INVENTED}\n".encode()]))

    mock(httpx_mock, route, reply)

    text = call(route).text

    assert f"to {EMAIL}," in text and INVENTED not in text


@pytest.mark.parametrize("route", ["gemini-sse", "ollama-generate-stream"])
def test_stream_options_never_reach_a_native_request(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    monkeypatch.setattr(settings, "FINOPS_STREAM_OPTIONS_ALL_ROUTES", True, raising=False)
    mock(httpx_mock, route, streamed(route, lambda e: [ollama_line(route, f"to {e}", done=True)] if "ollama" in route
                                     else [gemini_chunk([{"text": f"to {e}"}], finishReason="STOP")]))

    call(route)

    assert "stream_options" not in json.loads(httpx_mock.get_requests()[0].content)


# 2. Keys of tool arguments, thought order, and error events.


@pytest.mark.parametrize("route", ["gemini", "gemini-sse", "ollama-chat", "ollama-chat-stream"])
def test_keys_of_tool_arguments_are_scanned_and_kept_distinct(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)

    def build(email: str) -> List[dict]:
        args = {"to": email, "contacts": {INVENTED: "A", "other.person.88@example.org": "B"}, email: "own"}
        if route.startswith("gemini"):
            return [gemini_chunk([{"functionCall": {"name": "send", "args": args}}], finishReason="STOP")]
        return [ollama_line(route, done=True) | {"message": {"role": "assistant", "content": "",
                                                            "tool_calls": [{"function": {"name": "send", "arguments": args}}]}}]

    mock(httpx_mock, route, streamed(route, build))

    args = collected(received_lenient(route, call(route)))[2][0]

    assert args["to"] == EMAIL and args[EMAIL] == "own"
    # Two model-written keys that both became "[EMAIL_REDACTED]": both values stay, the later key numbered.
    assert args["contacts"] == {"[EMAIL_REDACTED]": "A", "[EMAIL_REDACTED]#2": "B"}


def test_thought_text_never_follows_the_answer_text(httpx_mock):
    """The last thought part and the first answer part arrive in one event; the thought ends in a stand-in."""
    mock(httpx_mock, "gemini-sse", streamed("gemini-sse", lambda e: [
        gemini_chunk([{"text": "Thinking of ", "thought": True}]),
        gemini_chunk([{"text": e, "thought": True}, {"text": "Answer: ok"}]),
        gemini_chunk([{"text": " done"}], finishReason="STOP"),
    ]))

    events = received_lenient("gemini-sse", call("gemini-sse"))

    order = [bool(p.get("thought")) for e in events for c in e["candidates"] for p in c["content"]["parts"] if p.get("text")]
    assert order == sorted(order, reverse=True), order  # every thought part before every answer part
    assert collected(events)[:2] == (f"Thinking of {EMAIL}", "Answer: ok done")


@pytest.mark.parametrize("route", STREAMS)
def test_held_text_goes_out_before_the_providers_error_event(httpx_mock, route):
    error: Any = "oops" if "ollama" in route else {"code": 500, "message": "internal", "status": "INTERNAL"}
    mock(httpx_mock, route, streamed(route, lambda e: [
        ollama_line(route, f"to {e}") if "ollama" in route else gemini_chunk([{"text": f"to {e}"}]), {"error": error},
    ]))

    events = received_lenient(route, call(route))

    assert "error" in events[-1] and collected(events[:-1])[1] == f"to {EMAIL}"


# 3. Watermarks, media type, a value split across events in a field no window reads, bounds.


@pytest.mark.parametrize("route", STREAMS)
def test_no_chat_shaped_watermark_event_is_added_to_a_native_stream(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", True)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" + "atermark-secret-for-tests")
    mock(httpx_mock, route, streamed(route, lambda e: [
        ollama_line(route, f"to {e}"), ollama_line(route, done=True)] if "ollama" in route else
        [gemini_chunk([{"text": f"to {e}"}], finishReason="STOP")]))

    text = call(route).text

    lines = [line[6:] if route == "gemini-sse" else line for line in text.splitlines()
             if line.strip() and (route != "gemini-sse" or line.startswith("data: "))]
    assert all(isinstance(json.loads(line), dict) for line in lines)
    assert "chatcmpl" not in text and EMAIL in text


def test_an_ollama_stream_is_labelled_ndjson_when_the_provider_sends_no_content_type(httpx_mock):
    mock(httpx_mock, "ollama-chat-stream", streamed("ollama-chat-stream", lambda e: [ollama_line("ollama-chat-stream", done=True)]))

    assert call("ollama-chat-stream").headers["content-type"].startswith("application/x-ndjson")


@pytest.mark.parametrize("route", STREAMS)
def test_a_value_split_across_two_events_in_another_field_is_redacted(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    first, second = INVENTED[:14], INVENTED[14:]
    line = (lambda note: ollama_line(route, "x") | {"note": note}) if "ollama" in route else (
        lambda note: gemini_chunk([{"text": "x"}]) | {"note": note})
    mock(httpx_mock, route, streamed(route, lambda e: [line(f"write to {first}"), line(second)]))

    text = call(route).text

    assert second not in text and INVENTED not in text


@pytest.mark.parametrize("route", STREAMS)
def test_a_long_line_that_is_not_json_is_scanned_off_the_event_loop(httpx_mock, monkeypatch, route):
    import asyncio

    from llm_shield_proxy.streaming import native_formats

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    original, seen = native_formats.NativeRestorer.plain_line, []

    def recording(self, text, redact):
        try:
            on_loop = asyncio.get_running_loop() is not None
        except RuntimeError:
            on_loop = False
        seen.append((len(text) > native_formats.RESPONSES_INLINE_EVENT_CHARS, on_loop))
        return original(self, text, redact)

    monkeypatch.setattr(native_formats.NativeRestorer, "plain_line", recording)
    data = "data: " if route == "gemini-sse" else ""

    def reply(request: httpx.Request) -> httpx.Response:
        email = stand_ins(request)[0]
        long = " ".join([f"write to {email}"] * 4000)
        lines = [f"{data}not json {long}\n", f": {long}\n", f"{data}short {email}\n"]
        return httpx.Response(200, stream=IteratorStream([line.encode() for line in lines]))

    mock(httpx_mock, route, reply)

    text = call(route).text

    assert seen.count((True, False)) == 2 and (True, True) not in seen and (False, True) in seen
    assert text.count(EMAIL) == 4000 * 2 + 1
    assert text.index("not json") < text.index(f"short {EMAIL}")



def test_a_last_json_line_without_a_newline_is_restored_and_the_stream_stays_valid_ndjson(httpx_mock):
    route = "ollama-chat-stream"

    def reply(request: httpx.Request) -> httpx.Response:
        chunks = wire(route, [ollama_line(route, f"to {stand_ins(request)[0]}")])
        return httpx.Response(200, stream=IteratorStream([chunks[0].rstrip(b"\n")]))

    mock(httpx_mock, route, reply)

    lines = call(route).text.splitlines()

    assert all(json.loads(line) for line in lines)  # no blank line between the last line and held text
    assert collected([json.loads(line) for line in lines])[1] == f"to {EMAIL}"
