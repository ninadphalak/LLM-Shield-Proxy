"""Every field of a streamed event is scanned, also the ones beside a text that streams.

A text that streams has a retention window, which scans it and restores the caller's values. The
event's other fields are scanned beside it (ENABLE_RESPONSE_PII_REDACTION). Only the windowed field
itself is set aside, by its place in the event and not by its name.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "neighbour-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
EMAIL = "maria.lindqvist@example.org"
INVENTED = "nuwpcbba@example.com"
ASK = [{"role": "user", "content": f"mail {EMAIL}"}]
CHAT, LEGACY, MESSAGES = "/v1/chat/completions", "/v1/completions", "/v1/messages"
BODIES: Dict[str, Dict[str, Any]] = {
    CHAT: {"messages": ASK}, LEGACY: {"prompt": f"mail {EMAIL}"}, MESSAGES: {"messages": ASK, "max_tokens": 9},
}


def ask(httpx_mock, monkeypatch, path: str, events: Callable[[str], List[Any]], redact: bool = True) -> List[Any]:
    """The events the client gets, when the provider sends `events(stand-in of EMAIL)`."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def answer(request: httpx.Request) -> httpx.Response:
        found = re.search(r"\[EMAIL_[^\]]*\]", request.content.decode())
        assert found and EMAIL not in request.content.decode()
        raw = "".join(f"data: {json.dumps(event)}\n\n" for event in events(found.group(0)))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream([raw.encode()]))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(path, headers=KEY, json={"model": "m", "stream": True, **BODIES[path]})
    assert response.status_code == 200, response.text
    lines = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
    return [json.loads(line) for line in lines if line != "[DONE]"]


def message(kind: str, field: str, text: str, **more: Any) -> Dict[str, Any]:
    return {"type": "content_block_delta", "index": 0, "delta": {"type": kind, field: text, **more}}


def chunk(delta: Dict[str, Any], finish: Any = None, **more: Any) -> Dict[str, Any]:
    return {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish, **more}]}


STOP = {"type": "content_block_stop", "index": 0}
KINDS = [("text_delta", "text"), ("thinking_delta", "thinking"), ("input_json_delta", "partial_json")]


@pytest.mark.parametrize("kind, field", KINDS)
def test_fields_beside_a_messages_delta_are_scanned(httpx_mock, monkeypatch, kind, field):
    def events(stand_in: str) -> List[Any]:
        return [
            {**message(kind, field, f"to {stand_in[:4]}", note=f"mail {INVENTED}", content=[{"text": INVENTED}]), "about": INVENTED},
            message(kind, field, stand_in[4:] + f" and {INVENTED} ok", note="ref 456-78", logprobs=[{"token": "nuwpc"}]),
            message(kind, field, " end", note="-9012 filed"),
            STOP,
        ]

    out = ask(httpx_mock, monkeypatch, MESSAGES, events)
    text = "".join(event["delta"][field] for event in out if "delta" in event)
    assert text == f"to {EMAIL} and [EMAIL_REDACTED] ok end"
    assert INVENTED not in json.dumps(out)
    first, second, third = (event for event in out if "note" in event.get("delta", {}))
    assert first["about"] == "[EMAIL_REDACTED]"
    assert first["delta"]["note"] == "mail [EMAIL_REDACTED]"
    assert first["delta"]["content"] == [{"text": "[EMAIL_REDACTED]"}]
    assert not second["delta"]["logprobs"]
    assert (second["delta"]["note"], third["delta"]["note"]) == ("ref 456-78", "[SSN_REDACTED] filed")


def test_fields_beside_the_text_a_messages_block_starts_with_are_scanned(httpx_mock, monkeypatch):
    def events(stand_in: str) -> List[Any]:
        return [
            {"type": "content_block_start", "index": index, "content_block": {
                "type": "text", "text": f"to {stand_in} ",
                "citations": [{"type": "char_location", "cited_text": f"by {INVENTED}", "document_title": title}]}}
            for index, title in enumerate(["ref 456-78", "-9012 filed"])
        ] + [STOP]

    starts = [event["content_block"] for event in ask(httpx_mock, monkeypatch, MESSAGES, events) if "content_block" in event]
    assert [block["citations"][0]["cited_text"] for block in starts] == ["by [EMAIL_REDACTED]"] * 2
    # Two blocks are two objects: one title is not continued by the next.
    assert [block["citations"][0]["document_title"] for block in starts] == ["ref 456-78", "-9012 filed"]


@pytest.mark.parametrize("beside", [
    {"tool_calls": {"index": 0, "function": {"arguments": INVENTED}}},
    {"tool_calls": [{"index": 0, "function": {"arguments": {"to": INVENTED}}}]},
    {"tool_calls": [{"index": 0, "custom": {"text": INVENTED}}]},
    {"reasoning_details": {"text": INVENTED}},
    {"reasoning_details": [{"type": "reasoning.text", "content": INVENTED}]},
    {"reasoning_content": {"text": INVENTED}},
    {"annotations": [{"url_citation": {"content": INVENTED}}]},
    {"message": {"content": INVENTED}},
])
def test_a_field_named_like_a_windowed_one_is_scanned_on_chat(httpx_mock, monkeypatch, beside):
    def events(stand_in: str) -> List[Any]:
        return [chunk({"content": f"to {stand_in[:4]}", **beside}), chunk({"content": stand_in[4:] + " ok"}), chunk({}, "stop")]

    out = ask(httpx_mock, monkeypatch, CHAT, events)
    assert INVENTED not in json.dumps(out)
    assert "[EMAIL_REDACTED]" in json.dumps(out)
    assert "".join(event["choices"][0]["delta"].get("content", "") for event in out) == f"to {EMAIL} ok"


def test_fields_beside_a_completions_text_are_scanned(httpx_mock, monkeypatch):
    def events(stand_in: str) -> List[Any]:
        return [{"id": "c", "choices": [{"index": 0, "text": f"to {stand_in}", "finish_reason": "stop", "content": INVENTED,
                                         "extra": {"text": INVENTED}}]}]

    choice = ask(httpx_mock, monkeypatch, LEGACY, events)[0]["choices"][0]
    assert (choice["text"], choice["content"], choice["extra"]) == (
        f"to {EMAIL}", "[EMAIL_REDACTED]", {"text": "[EMAIL_REDACTED]"})


@pytest.mark.parametrize("finish_alone", [True, False])
def test_values_restored_into_the_finishing_event_are_not_scanned(httpx_mock, monkeypatch, finish_alone):
    """Content, reasoning, reasoning details and tool arguments leave their windows inside this event."""

    def delta(stand_in: str) -> Dict[str, Any]:
        return {"content": f"a {stand_in}", "reasoning_content": f"b {stand_in}",
                "reasoning_details": [{"type": "reasoning.text", "index": 0, "text": f"c {stand_in}"}],
                "tool_calls": [{"index": 0, "function": {"arguments": f'{{"d": "{stand_in}"}}'}}]}

    def events(stand_in: str) -> List[Any]:
        if finish_alone:
            return [chunk(delta(stand_in)), chunk({"note": INVENTED}, "stop")]
        return [chunk({**delta(stand_in), "note": INVENTED}, "stop")]

    out = ask(httpx_mock, monkeypatch, CHAT, events)
    end = out[-1]["choices"][0]["delta"]
    assert end["content"] == f"a {EMAIL}"
    assert end["reasoning_content"] == f"b {EMAIL}"
    assert "".join(entry["text"] for entry in end["reasoning_details"]) == f"c {EMAIL}"
    assert [json.loads(call["function"]["arguments"]) for call in end["tool_calls"]] == [{"d": EMAIL}]
    assert end["note"] == "[EMAIL_REDACTED]"


@pytest.mark.parametrize("held", [None, {"to": INVENTED}])
def test_held_arguments_are_not_written_onto_another_shape(httpx_mock, monkeypatch, held):
    """A finishing event may hold null or an object where the arguments text goes."""

    def events(stand_in: str) -> List[Any]:
        return [chunk({"tool_calls": [{"index": 0, "function": {"name": "f", "arguments": f'{{"d": "{stand_in}"}}'}}]}),
                chunk({"tool_calls": [{"index": 0, "function": {"arguments": held}}]}, "tool_calls")]

    out = ask(httpx_mock, monkeypatch, CHAT, events)
    calls = [call for event in out for call in event["choices"][0]["delta"].get("tool_calls", [])]
    texts = [call["function"]["arguments"] for call in calls]
    assert json.loads("".join(text for text in texts if isinstance(text, str))) == {"d": EMAIL}
    assert INVENTED not in json.dumps(out)


def test_a_field_in_an_event_without_text_is_not_joined_with_itself(httpx_mock, monkeypatch):
    out = ask(httpx_mock, monkeypatch, CHAT, lambda _: [{**chunk({"role": "assistant"}), "day": "2025-01-01"}, chunk({}, "stop")])
    assert out[0]["day"] == "2025-01-01"


@pytest.mark.parametrize("path", [CHAT, MESSAGES])
def test_with_response_redaction_off_neighbour_fields_stay_as_sent(httpx_mock, monkeypatch, path):
    note = {"note": f"mail {INVENTED}", "content": [{"text": INVENTED}]}
    sent = chunk({"tool_calls": {"arguments": INVENTED}, "note": INVENTED}) if path == CHAT else message("text_delta", "text", "hi ", **note)
    out = ask(httpx_mock, monkeypatch, path, lambda _: [sent], redact=False)
    assert out[0] == sent


NATIVE = {
    "/v1/responses": lambda i, text, more: {"type": "response.output_text.delta", "item_id": "i", "output_index": 0,
                                            "content_index": 0, "delta": text, **more},
    "/v1beta/models/g:streamGenerateContent?alt=sse": lambda i, text, more: {
        "candidates": [{"index": 0, "content": {"parts": [{"text": text, **more}]}}], **more},
    "/api/chat": lambda i, text, more: {"message": {"role": "assistant", "content": text, **more}, "done": False, **more},
}


@pytest.mark.parametrize("path", list(NATIVE))
def test_the_other_stream_formats_scan_neighbour_fields_too(httpx_mock, monkeypatch, path):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    more = [{"note": f"mail {INVENTED}", "arguments": {"text": INVENTED}}, {"note": "ref 456-78"}, {"note": "-9012 filed"}]
    prefix, end = ("", "\n") if path == "/api/chat" else ("data: ", "\n\n")
    raw = "".join(prefix + json.dumps(NATIVE[path](i, "word ", fields)) + end for i, fields in enumerate(more))
    httpx_mock.add_response(headers={"content-type": "text/event-stream"}, stream=IteratorStream([raw.encode()]))
    bodies = {"/v1/responses": {"input": "hi"}, "/api/chat": {"messages": [{"role": "user", "content": "hi"}]}}
    body = bodies.get(path, {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]})
    text = client.post(path, headers=KEY, json={"model": "m", "stream": True, **body}).text
    assert INVENTED not in text and "-9012" not in text
    assert "mail [EMAIL_REDACTED]" in text and "ref 456-78" in text


LONG = " and so on" * 20  # longer than the scan window, so the text before it leaves in the same event


@pytest.mark.parametrize("kind, field", KINDS)
def test_a_value_restored_in_a_messages_delta_is_not_scanned_with_the_fields_beside_it(httpx_mock, monkeypatch, kind, field):
    def sent(stand_in: str) -> List[Any]:
        return [message(kind, field, f"to {stand_in}{LONG}", note=INVENTED, logprobs=[{"token": "to"}])]

    first = ask(httpx_mock, monkeypatch, MESSAGES, sent)[0]["delta"]
    assert first[field].startswith(f"to {EMAIL} and so on")
    assert first["note"] == "[EMAIL_REDACTED]" and not first["logprobs"]


def test_a_value_restored_in_a_chat_delta_is_not_scanned_with_the_fields_beside_it(httpx_mock, monkeypatch):
    def events(stand_in: str) -> List[Any]:
        text = f"to {stand_in}{LONG}"
        call = {"index": 0, "function": {"arguments": text, "text": INVENTED}}
        return [chunk({"content": text, "reasoning_content": text, "tool_calls": [call], "note": INVENTED})]

    delta = ask(httpx_mock, monkeypatch, CHAT, events)[0]["choices"][0]["delta"]
    function = delta["tool_calls"][0]["function"]
    for text in (delta["content"], delta["reasoning_content"], function["arguments"]):
        assert text.startswith(f"to {EMAIL} and so on")
    assert (delta["note"], function["text"]) == ("[EMAIL_REDACTED]", "[EMAIL_REDACTED]")
