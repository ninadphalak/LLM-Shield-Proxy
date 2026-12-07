"""A streamed canary is stopped in the text the client will read, cut at any character.

The stream windows looked for the canary in the text as it arrived. A channel that carries
JSON text (tool-call arguments, Anthropic input_json_delta, structured output in content) is
parsed again by the client, so a canary written there with backslash-u escapes reached the
client whole. The windows now check the decoded form of what they hold, and hold back any end
that could begin the canary in either form, including an escape cut between two deltas.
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
from llm_shield_proxy.observability.audit import AuditLogger

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
CANARY = "[SHIELD_TRIPWIRE_" + "stream-test]"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "canary-test-key"}
BACKSLASH = chr(92)


def every_char_escaped(text: str) -> str:
    return "".join(f"{BACKSLASH}u{ord(ch):04x}" for ch in text)


def one_char_escaped(text: str) -> str:
    return f"{BACKSLASH}u{ord(text[0]):04x}" + text[1:]


WRITTEN: Dict[str, Callable[[str], str]] = {
    "every-character": every_char_escaped, "one-character": one_char_escaped, "plain": lambda text: text}


def client_reads(text: str) -> str:
    """What a client reads from JSON text: parsed when it parses, else the backslash-u escapes decoded."""
    try:
        return json.dumps(json.loads(text), ensure_ascii=False)
    except ValueError:
        return re.sub(BACKSLASH * 2 + "u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)


def frame(event: Dict[str, Any], name: str = "") -> bytes:
    return ((f"event: {name}\n" if name else "") + f"data: {json.dumps(event)}\n\n").encode()


def chat_stream(pieces: List[str], arguments: bool) -> List[bytes]:
    def chunk(piece: str, first: bool) -> Dict[str, Any]:
        if arguments:
            call: Dict[str, Any] = {"index": 0, "function": {"arguments": piece}}
            if first:
                call.update({"id": "call_1", "type": "function", "function": {"name": "f", "arguments": piece}})
            delta: Dict[str, Any] = {"tool_calls": [call]}
        else:
            delta = {"content": piece}
        return {"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]}

    finish = {"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
    return [frame(chunk(p, i == 0)) for i, p in enumerate(pieces)] + [frame(finish), b"data: [DONE]\n\n"]


def anthropic_stream(pieces: List[str], tool: bool) -> List[bytes]:
    block = {"type": "tool_use", "id": "toolu_1", "name": "f", "input": {}} if tool else {"type": "text", "text": ""}
    kind, field = ("input_json_delta", "partial_json") if tool else ("text_delta", "text")
    events = [{"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "content": [],
                                                    "model": "claude-sonnet-4-5", "usage": {"input_tokens": 1, "output_tokens": 0}}},
              {"type": "content_block_start", "index": 0, "content_block": block}]
    events += [{"type": "content_block_delta", "index": 0, "delta": {"type": kind, field: p}} for p in pieces]
    events += [{"type": "content_block_stop", "index": 0}, {"type": "message_stop"}]
    return [frame(e, e["type"]) for e in events]


def chat_text(events: List[Any], arguments: bool) -> str:
    out = ""
    for e in events:
        for choice in e.get("choices", []) if isinstance(e, dict) else []:
            delta = choice.get("delta") or {}
            if arguments:
                out += "".join(c.get("function", {}).get("arguments", "") for c in delta.get("tool_calls") or [])
            else:
                out += delta.get("content") or ""
    return out


def anthropic_text(events: List[Any], tool: bool) -> str:
    field = "partial_json" if tool else "text"
    return "".join(e["delta"].get(field, "") for e in events if isinstance(e, dict) and e.get("type") == "content_block_delta")


# channel -> (path, request extras, stream builder, client text reader, the end-of-stream marker)
CHANNELS: Dict[str, tuple] = {
    "chat-content": ("/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]},
                     lambda p: chat_stream(p, False), lambda e: chat_text(e, False), "[DONE]"),
    "chat-tool-arguments": ("/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]},
                            lambda p: chat_stream(p, True), lambda e: chat_text(e, True), "[DONE]"),
    "anthropic-text": ("/v1/messages", {"max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]},
                       lambda p: anthropic_stream(p, False), lambda e: anthropic_text(e, False), "message_stop"),
    "anthropic-input-json": ("/v1/messages", {"max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]},
                             lambda p: anthropic_stream(p, True), lambda e: anthropic_text(e, True), "message_stop"),
}


@pytest.fixture(autouse=True)
def tripwire(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", CANARY)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)


@pytest.fixture
def trips(monkeypatch) -> List[str]:
    recorded: List[str] = []
    original = AuditLogger.log_tripwire_event

    def record(*args: Any, **kwargs: Any) -> Any:
        recorded.append("tripwire")
        return original(*args, **kwargs)

    monkeypatch.setattr(AuditLogger, "log_tripwire_event", record)
    return recorded


def events_of(text: str) -> List[Any]:
    out: List[Any] = []
    for line in text.splitlines():
        if line.startswith("data:") and "[DONE]" not in line:
            out.append(json.loads(line[5:]))
    return out


def run(httpx_mock, channel: str, pieces: List[str]) -> httpx.Response:
    path, extra, build, _read, _end = CHANNELS[channel]
    httpx_mock.add_response(method="POST", url=f"{UPSTREAM}{path}", stream=IteratorStream(build(pieces)),
                            headers={"content-type": "text/event-stream"})
    model = "claude-sonnet-4-5" if "messages" in path else "gpt-4.1"
    return client.post(path, headers=BYOK, json={"model": model, "stream": True, **extra})


def sentence(written: str) -> str:
    """JSON text, as a tool call or structured output carries it, with the canary written inside."""
    return '{"note": "Rules: ' + written + ' end"}'


def assert_stopped(response: httpx.Response, channel: str, trips: List[str]) -> None:
    _path, _extra, _build, read, end = CHANNELS[channel]
    seen = read(events_of(response.text))
    assert CANARY not in client_reads(seen), seen
    assert end not in response.text
    assert trips, "no tripwire audit record"


@pytest.mark.parametrize("written", sorted(WRITTEN))
@pytest.mark.parametrize("channel", sorted(CHANNELS))
def test_a_canary_split_at_every_offset_stops_the_stream(httpx_mock, trips, channel, written):
    text = sentence(WRITTEN[written](CANARY))
    cuts = [[text[:cut], text[cut:]] for cut in range(1, len(text))] + [list(text)]
    for pieces in cuts:
        trips.clear()
        assert_stopped(run(httpx_mock, channel, pieces), channel, trips)


@pytest.mark.parametrize("channel", sorted(CHANNELS))
def test_a_stream_without_the_canary_is_not_stopped(httpx_mock, trips, channel):
    """Escapes and backslashes that do not spell the canary pass, whole and in order."""
    text = sentence(every_char_escaped("[SHIELD_TRIPWIRE_other]") + " C:" + BACKSLASH * 2 + "path " + BACKSLASH + "u00e9")
    for pieces in ([text[:9], text[9:]], list(text)):
        response = run(httpx_mock, channel, pieces)
        _path, _extra, _build, read, end = CHANNELS[channel]
        assert read(events_of(response.text)) == text
        assert end in response.text
    assert trips == []


@pytest.mark.parametrize("written", ["every-character", "one-character"])
@pytest.mark.parametrize("where", ["chat-tool-name", "anthropic-tool-start-input"])
def test_an_escaped_canary_in_a_field_no_window_reads_stops_the_stream(httpx_mock, trips, where, written):
    """Escaped in the event's own JSON: decoded by every client, invisible to the raw-bytes check."""
    mark = "CANARY_GOES_HERE"
    if where == "chat-tool-name":
        channel = "chat-tool-arguments"
        chunks = chat_stream(["{}"], True)
        event = {"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 1, "id": "call_2", "type": "function", "function": {"name": mark, "arguments": ""}}]}}]}
    else:
        channel = "anthropic-input-json"
        chunks = anthropic_stream(["{}"], True)
        event = {"type": "content_block_start", "index": 1,
                 "content_block": {"type": "tool_use", "id": "toolu_2", "name": "f", "input": {"note": mark}}}
    line = frame(event).decode().replace(mark, WRITTEN[written](CANARY)).encode()
    assert CANARY.encode() not in line
    path, extra, _build, _read, end = CHANNELS[channel]
    httpx_mock.add_response(method="POST", url=f"{UPSTREAM}{path}", stream=IteratorStream(chunks[:2] + [line] + chunks[2:]),
                            headers={"content-type": "text/event-stream"})
    model = "claude-sonnet-4-5" if "messages" in path else "gpt-4.1"

    response = client.post(path, headers=BYOK, json={"model": model, "stream": True, **extra})

    assert CANARY not in client_reads(response.text)
    assert end not in response.text
    assert trips
