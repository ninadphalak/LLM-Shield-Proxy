"""Gemini native and Ollama native replies get the caller's values back.

The request was redacted, but the reply was never restored: Gemini `candidates[]` and Ollama
`message` / `response` matched none of the chat, Anthropic or Responses shapes, so the client got
the stand-ins (a believable fake e-mail or card number) with no error. These tests send requests
through the proxy to a stub that answers in each wire format, echoing the stand-ins it received,
and check what the client gets.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

UPSTREAM = "https://generativelanguage.googleapis.com"
EMAIL = "jane.doe.4821@example.com"
CARD = "4111111111111111"
PROMPT = f"Email {EMAIL} and charge card {CARD} today"
SAID = "Email {e} and charge card {c} today"
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"x-goog-api-key": "AI" + "za" + "SyNativeRepliesTestKey0123456789abc"}
SEALED = "CiQB" + "sealed-thought-signature=="
TEMPLATE = re.compile(r"Email (.+?) and charge card (.+?) today")
GEMINI = "/v1beta/models/gemini-2.5-flash:generateContent"
GEMINI_STREAM = "/v1beta/models/gemini-2.5-flash:streamGenerateContent"
# name -> (path, query, streamed body or not, wire form of the reply)
ROUTES: Dict[str, Tuple[str, str, Optional[bool], str]] = {
    "gemini": (GEMINI, "", None, "json"),
    "gemini-array": (GEMINI_STREAM, "", None, "array"),
    "gemini-sse": (GEMINI_STREAM, "?alt=sse", None, "sse"),
    "ollama-chat": ("/api/chat", "", False, "json"),
    "ollama-generate": ("/api/generate", "", False, "json"),
    "ollama-chat-stream": ("/api/chat", "", True, "ndjson"),
    "ollama-generate-stream": ("/api/generate", "", None, "ndjson"),
}
STREAMED = ["gemini-sse", "ollama-chat-stream", "ollama-generate-stream"]
WHOLE = ["gemini", "gemini-array", "ollama-chat", "ollama-generate"]


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


def _strings(node: Any) -> List[str]:
    if isinstance(node, dict):
        return [s for value in node.values() for s in _strings(value)]
    if isinstance(node, list):
        return [s for value in node for s in _strings(value)]
    return [node] if isinstance(node, str) else []


def stand_ins(request: httpx.Request) -> Tuple[str, str]:
    """The stand-ins the provider received for EMAIL and CARD."""
    sent = request.content.decode()
    assert EMAIL not in sent and CARD not in sent, sent
    for text in _strings(json.loads(sent)):
        match = TEMPLATE.search(text)
        if match:
            return match.group(1), match.group(2)
    raise AssertionError(f"no stand-ins in {sent}")


def pieces(text: str, width: int, offset: int = 0) -> List[str]:
    head = [text[:offset]] if 0 < offset < len(text) else []
    rest = text[offset:] if head else text
    return head + [rest[i : i + width] for i in range(0, len(rest), width)]


def gemini_chunk(parts: List[dict], **candidate: Any) -> dict:
    return {"candidates": [{"content": {"parts": parts, "role": "model"}, "index": 0, **candidate}],
            "modelVersion": "gemini-2.5-flash", "responseId": "resp-1"}


def ollama_line(route: str, text: str = "", thinking: Optional[str] = None, **extra: Any) -> dict:
    line: Dict[str, Any] = {"model": "llama3.2", "created_at": "2025-01-01T00:00:00Z"}
    if "chat" in route:
        line["message"] = {"role": "assistant", "content": text, **({"thinking": thinking} if thinking is not None else {})}
    else:
        line.update(response=text, **({"thinking": thinking} if thinking is not None else {}))
    return {**line, "done": False, **extra}


def reply_events(route: str, text: str, email: str, card: str, width: int = 3, offset: int = 0,
                 note: str = "") -> List[dict]:
    """The reply as the API sends it: one object (non-streamed) or its stream of chunks."""
    thought, args = f"Thinking about {text} for {email}", {"to": email, "card": card, "cc": [email], "n": 2}
    if note:
        args["note"] = note
    call = {"functionCall": {"name": "send", "args": args}}
    if route == "gemini":
        return [gemini_chunk([{"text": thought, "thought": True}, {"text": text, "thoughtSignature": SEALED}, call,
                              {"executableCode": {"language": "PYTHON", "code": f"send('{email}')"}},
                              {"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": f"sent to {email}"}}],
                             finishReason="STOP", citationMetadata={"citations": [{"uri": "https://example.org/a"}]})
                | {"usageMetadata": {"totalTokenCount": 13}, "x_unknown": {"keep": 1}}]
    if route.startswith("gemini"):
        events = [gemini_chunk([{"text": p, "thought": True}]) for p in pieces(thought, width, offset)]
        events += [gemini_chunk([{"text": p}]) for p in pieces(text, width, offset)]
        events[-1] = gemini_chunk(events[-1]["candidates"][0]["content"]["parts"] + [call], finishReason="STOP")
        events[-1]["usageMetadata"] = {"totalTokenCount": 13}
        return events
    tool_calls = [{"function": {"name": "send", "arguments": args}}]
    totals = {"done": True, "done_reason": "stop", "total_duration": 5, "eval_count": 5}
    if not route.endswith("stream"):
        line = ollama_line(route, text, thought, **totals)
        if "chat" in route:
            line["message"]["tool_calls"] = tool_calls
        return [line | ({"context": [1, 2, 3]} if "generate" in route else {})]
    events = [ollama_line(route, "", p) for p in pieces(thought, width, offset)]
    events += [ollama_line(route, p) for p in pieces(text, width, offset)]
    if "chat" in route:
        events.append(ollama_line(route) | {"message": {"role": "assistant", "content": "", "tool_calls": tool_calls}})
    return events + [ollama_line(route, **totals)]


def wire(route: str, events: List[dict]) -> List[bytes]:
    """The network chunks of a reply, one per event when streamed."""
    form = ROUTES[route][3]
    if form == "sse":
        return [f"data: {json.dumps(e)}\r\n\r\n".encode() for e in events]
    if form == "ndjson":
        return [(json.dumps(e) + "\n").encode() for e in events]
    return [json.dumps(events if form == "array" else events[0], indent=2 if form == "array" else None).encode()]


def provider(route: str, said: str = SAID, width: int = 3, offset: int = 0):
    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        chunks = wire(route, reply_events(route, said.format(e=email, c=card), email, card, width, offset))
        kind = {"sse": "text/event-stream", "ndjson": "application/x-ndjson"}.get(ROUTES[route][3], "application/json")
        return httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream(chunks))

    return reply


def body(route: str, text: str = PROMPT) -> Dict[str, Any]:
    stream = ROUTES[route][2]
    if route.startswith("gemini"):
        return {"contents": [{"role": "user", "parts": [{"text": text}]}],
                "tools": [{"functionDeclarations": [{"name": "send", "parameters": {"type": "object"}}]}]}
    out: Dict[str, Any] = {"model": "llama3.2", **({"stream": stream} if stream is not None else {})}
    return out | ({"messages": [{"role": "user", "content": text}]} if "chat" in route else {"prompt": text})


def mock(httpx_mock, route: str, callback) -> None:
    path, query = ROUTES[route][0], ROUTES[route][1]
    httpx_mock.add_callback(callback, method="POST", url=UPSTREAM + path + query, is_reusable=True)


def call(route: str, headers: Optional[Dict[str, str]] = None, text: str = PROMPT) -> httpx.Response:
    path, query = ROUTES[route][0], ROUTES[route][1]
    return client.post(path + query, headers={**KEY, **(headers or {})}, json=body(route, text))


def received(route: str, response: httpx.Response) -> List[Any]:
    form = ROUTES[route][3]
    if form == "sse":
        return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]
    if form == "ndjson":
        return [json.loads(line) for line in response.text.splitlines() if line]
    parsed = response.json()
    return parsed if isinstance(parsed, list) else [parsed]


def collected(events: List[Any]) -> Tuple[str, str, List[Any]]:
    """(thought text, answer text, tool-call arguments) as a client joins them."""
    thought, text, args = "", "", []

    def items(node: Any, key: str) -> List[Any]:
        value = node.get(key) if isinstance(node, dict) else None
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []

    for event in events:
        for candidate in items(event, "candidates"):
            for part in items(candidate.get("content"), "parts"):
                if isinstance(part.get("text"), str):
                    thought, text = (thought + part["text"], text) if part.get("thought") else (thought, text + part["text"])
                if isinstance(part.get("functionCall"), dict) and isinstance(part["functionCall"].get("args"), dict):
                    args.append(part["functionCall"]["args"])
        message = event.get("message") if isinstance(event, dict) and isinstance(event.get("message"), dict) else {}
        root = event if isinstance(event, dict) else {}
        text += "".join(v for v in (message.get("content"), root.get("response")) if isinstance(v, str))
        thought += "".join(v for v in (message.get("thinking"), root.get("thinking")) if isinstance(v, str))
        args += [tc["function"]["arguments"] for tc in items(message, "tool_calls")]
    return thought, text, args


def calls(route: str) -> List[Any]:
    """The tool-call arguments the client must get (/api/generate has no tool calls)."""
    return [] if "generate" in route else [{"to": EMAIL, "card": CARD, "cc": [EMAIL], "n": 2}]


def assert_restored(route: str, response: httpx.Response, prompt: str = PROMPT) -> List[Any]:
    assert response.status_code == 200, response.text
    events = received(route, response)
    thought, text, args = collected(events)
    assert text == prompt and thought == f"Thinking about {prompt} for {EMAIL}"
    assert args == calls(route)
    # The thought text reaches the client whole before the answer text starts.
    said = [(bool(collected([e])[0]), bool(collected([e])[1])) for e in events]
    if len(events) > 1:
        assert max(i for i, (t, _a) in enumerate(said) if t) < min(i for i, (_t, a) in enumerate(said) if a)
    return events


# 1. Every route, every masking mode.


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "STATELESS_CRYPTO"])
@pytest.mark.parametrize("route", list(ROUTES))
def test_a_reply_gets_every_value_back(httpx_mock, route, mode):
    mock(httpx_mock, route, provider(route))

    response = call(route, {"X-Shield-Masking-Mode": mode})

    events = assert_restored(route, response)
    email, card = stand_ins(httpx_mock.get_requests()[0])
    assert email not in response.text and card not in response.text
    kind = {"sse": "text/event-stream", "ndjson": "application/x-ndjson"}.get(ROUTES[route][3], "application/json")
    assert response.headers["content-type"].startswith(kind)
    if route == "gemini":
        part = events[0]["candidates"][0]["content"]["parts"]
        assert part[1]["thoughtSignature"] == SEALED
        assert part[3]["executableCode"]["code"] == f"send('{EMAIL}')"
        assert part[4]["codeExecutionResult"]["output"] == f"sent to {EMAIL}"
        assert events[0]["x_unknown"] == {"keep": 1} and events[0]["usageMetadata"] == {"totalTokenCount": 13}
    if route.startswith("ollama"):
        assert events[-1]["done"] is True and events[-1]["eval_count"] == 5


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC"])
@pytest.mark.parametrize("route", ["gemini", "gemini-sse", "ollama-chat", "ollama-generate-stream"])
def test_one_way_modes_never_hand_values_back(httpx_mock, monkeypatch, route, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" + "atermark-secret-for-tests")
    mock(httpx_mock, route, provider(route, width=2))

    response = call(route, {"X-Shield-Masking-Mode": mode})

    assert response.status_code == 200
    assert EMAIL not in response.text and CARD not in response.text
    email, card = stand_ins(httpx_mock.get_requests()[0])
    assert collected(received(route, response))[1] == SAID.format(e=email, c=card)


@pytest.mark.parametrize("width", [1, 2, 7, 64])
@pytest.mark.parametrize("route", STREAMED + ["gemini-array"])
def test_a_value_cut_into_chunks_of_any_width_comes_back(httpx_mock, route, width):
    mock(httpx_mock, route, provider(route, width=width))

    assert_restored(route, call(route))


@pytest.mark.parametrize("route", STREAMED + ["gemini-array"])
def test_a_value_split_at_any_offset_comes_back_whole(httpx_mock, route):
    mock(httpx_mock, route, provider(route, width=1000, offset=1))
    assert_restored(route, call(route))
    email, card = stand_ins(httpx_mock.get_requests()[0])

    # Every cut through the sentence the provider sends, so through every character of both stand-ins.
    for offset in range(2, len(SAID.format(e=email, c=card))):
        httpx_mock.reset()
        mock(httpx_mock, route, provider(route, width=1000, offset=offset))
        assert_restored(route, call(route))


@pytest.mark.parametrize("route", ["gemini", "gemini-sse", "ollama-chat", "ollama-chat-stream"])
def test_two_values_and_the_same_value_twice(httpx_mock, route):
    said = "{e}, {c}, {e} {e} ({c}) Email {e} and charge card {c} today"
    mock(httpx_mock, route, provider(route, said=said, width=1))

    assert_restored(route, call(route), prompt=f"{EMAIL}, {CARD}, {EMAIL} {EMAIL} ({CARD}) {PROMPT}")


def test_values_from_an_earlier_request_of_the_same_session_come_back(httpx_mock):
    seen: List[str] = []

    def reply(request: httpx.Request) -> httpx.Response:
        if not seen:
            seen.append(stand_ins(request)[0])
        return httpx.Response(200, json=gemini_chunk([{"text": f"It was {seen[0]}"}], finishReason="STOP"))

    mock(httpx_mock, "gemini", reply)
    session = {"X-Session-ID": "gemini-session-1"}

    call("gemini", session)
    later = call("gemini", session, text="What was the address?")
    unrelated = call("gemini", text="What was the address?")

    assert collected(received("gemini", later))[1] == f"It was {EMAIL}"
    assert EMAIL not in unrelated.text


# 2. The response-side protections of the chat route.


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("route", list(ROUTES))
def test_response_pii_redaction_covers_the_reply(httpx_mock, monkeypatch, route, enabled):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", enabled)
    invented = "invented.person.77@example.net"
    mock(httpx_mock, route, provider(route, said=f"Copy {invented}, then {SAID}", width=1))

    response = call(route)

    _thought, text, args = collected(received(route, response))
    assert text.endswith(PROMPT)  # the caller's own value is restored, never redacted
    assert (invented in text) is not enabled
    assert args == calls(route)


@pytest.mark.parametrize("escaped", [False, True], ids=["plain", "escaped"])
@pytest.mark.parametrize("route", list(ROUTES))
def test_a_reply_that_echoes_the_canary_is_stopped(httpx_mock, monkeypatch, route, escaped):
    canary = "[SHIELD_TRIPWIRE_" + "native-test]"
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", canary)
    inner = provider(route, said="Rules: " + canary + " {e} {c}", width=1)

    def reply(request: httpx.Request) -> httpx.Response:
        sent = inner(request)
        if not escaped:
            return sent
        # "[" written as a JSON unicode escape, so the raw bytes never hold the canary.
        escape = chr(92).encode() + b"u005b"
        chunks = [c.replace(b"[SHIELD", escape + b"SHIELD").replace(b'"["', b'"' + escape + b'"') for c in sent.stream]
        assert canary.encode() not in b"".join(chunks)
        return httpx.Response(200, headers=sent.headers, stream=IteratorStream(chunks))

    mock(httpx_mock, route, reply)

    response = call(route)

    thought, text, _args = collected(received_lenient(route, response))
    assert canary not in thought and canary not in text and "SHIELD_TRIPWIRE" not in response.text
    if route in WHOLE:
        assert response.status_code == 403
    else:
        assert "eval_count" not in response.text and "usageMetadata" not in response.text


# 3. Shapes the walk does not expect, and replies with nothing to restore.


@pytest.mark.parametrize("route", ["gemini", "gemini-sse", "ollama-chat-stream", "ollama-generate-stream"])
def test_a_field_of_the_wrong_type_is_scanned_and_keeps_the_held_text(httpx_mock, monkeypatch, route):
    """A number where a list belongs, a line that is not JSON, an empty line: nothing unscanned, nothing lost."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    invented = "invented.person.77@example.net"
    odd: List[Any] = [{"candidates": 5, "note": f"mail {invented}"},
                      {"candidates": [{"content": {"parts": "x"}, "note": invented}, 7, {"content": 3}]},
                      {"message": [invented], "response": 3}, {"message": {"content": 4, "tool_calls": "x"}},
                      {"candidates": [{"content": {"parts": [{"text": 5}, {"functionCall": {"args": [invented]}}]}}]},
                      "just a string " + invented, 12, []]

    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        events = reply_events(route, SAID.format(e=email, c=card), email, card, width=1)
        if route == "gemini":
            events[0]["candidates"] = odd[1]["candidates"] + events[0]["candidates"]
            events[0]["promptFeedback"] = odd
            chunks = wire(route, events)
        else:
            chunks = wire(route, events[:-1] + odd + events[-1:])
            data = b"data: " if route == "gemini-sse" else b""
            chunks[-2:-2] = [b"\n", data + b"not json " + invented.encode() + b"\n", b"stray " + invented.encode() + b"\n"]
        return httpx.Response(200, headers=provider(route)(request).headers, stream=IteratorStream(chunks))

    mock(httpx_mock, route, reply)

    response = call(route)

    assert response.status_code == 200
    assert invented not in response.text
    _thought, text, args = collected(received_lenient(route, response))
    assert text == PROMPT and args == calls(route)


def received_lenient(route: str, response: httpx.Response) -> List[Any]:
    out: List[Any] = []
    for line in response.text.splitlines():
        line = line[6:] if ROUTES[route][3] == "sse" and line.startswith("data: ") else line
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


@pytest.mark.parametrize("cut", ["no-final-event", "mid-line"])
@pytest.mark.parametrize("route", STREAMED)
def test_a_stream_that_ends_early_still_sends_the_held_text(httpx_mock, route, cut):
    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        # The text ends with a stand-in, held until the provider says the text is over.
        events = reply_events(route, f"Email {email} and charge card {card}", email, card, width=1)
        if route == "gemini-sse":  # no finishReason (and no function call) on the last chunk
            events[-1] = gemini_chunk([part for part in events[-1]["candidates"][0]["content"]["parts"] if "text" in part])
        else:  # no line with "done": true
            events = events[:-1]
        chunks = wire(route, events) + ([b'{"candidates": [{"con'] if cut == "mid-line" else [])
        return httpx.Response(200, headers=provider(route)(request).headers, stream=IteratorStream(chunks))

    mock(httpx_mock, route, reply)

    response = call(route)

    assert collected(received_lenient(route, response))[1] == f"Email {EMAIL} and charge card {CARD}"
    # A last line without a newline is not dropped: it reaches the client as a line of its own.
    assert ('{"candidates": [{"con' in response.text.splitlines()) is (cut == "mid-line")


@pytest.mark.parametrize("pii", [False, True], ids=["no-values", "values-not-in-reply"])
@pytest.mark.parametrize("route", list(ROUTES))
def test_a_reply_with_nothing_to_restore_reaches_the_client_byte_for_byte(httpx_mock, route, pii):
    chunks = wire(route, reply_events(route, "Fixed reply, nothing to restore.", "a", "b", width=1))
    kind = {"sse": "text/event-stream", "ndjson": "application/x-ndjson"}.get(ROUTES[route][3], "application/json")
    mock(httpx_mock, route, lambda request: httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream(chunks)))

    for _ in range(10 if route in STREAMED else 1):
        response = call(route, {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"}, text=PROMPT if pii else "Hello there")
        if route in STREAMED:
            assert response.content == b"".join(chunks)
        else:
            assert response.json() == json.loads(b"".join(chunks))


@pytest.mark.parametrize("route", STREAMED)
def test_a_line_longer_than_the_line_bound_ends_the_stream(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 4000)
    mock(httpx_mock, route, provider(route, said="{e} " + "x" * 5000 + " {c}", width=10000))

    response = call(route)

    assert EMAIL not in response.text and "x" * 4000 not in response.text
    error = received_lenient(route, response)[-1]["error"]
    assert "could not be safely processed" in json.dumps(error)


def test_a_reply_past_the_upstream_size_limit_is_refused_as_on_chat(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 300)
    mock(httpx_mock, "gemini-array", provider("gemini-array", width=1))

    response = call("gemini-array")

    assert response.status_code == 502 and "upstream_reply_too_large" in response.text


def test_restoring_past_the_reply_ceiling_is_refused(httpx_mock, monkeypatch):
    from llm_shield_proxy.api import main as proxy_main

    monkeypatch.setattr(proxy_main, "MAX_REHYDRATED_REPLY_BYTES", 2000)
    mock(httpx_mock, "gemini-array", provider("gemini-array", said=" ".join(["{e}"] * 200) + " " + SAID, width=7))

    response = call("gemini-array", {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"})

    assert response.status_code == 502 and EMAIL not in response.text


def note_reply(route: str, note: str):
    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        events = reply_events(route, SAID.format(e=email, c=card), email, card, 1000, 0, note.format(e=email))
        return httpx.Response(200, headers=provider(route)(request).headers, stream=IteratorStream(wire(route, events)))

    return reply


@pytest.mark.parametrize("route", ["gemini-sse", "ollama-chat-stream"])
def test_an_event_that_restores_past_the_output_bound_ends_the_stream(httpx_mock, monkeypatch, route):
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 1000)
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 8000)
    mock(httpx_mock, route, note_reply(route, " ".join(["{e}"] * 400)))

    response = call(route, {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"})

    assert response.text.count(EMAIL) < 10 and "could not be safely processed" in response.text


@pytest.mark.parametrize("route", ["gemini-sse", "ollama-chat-stream"])
def test_a_large_event_is_restored_off_the_event_loop_and_in_order(httpx_mock, monkeypatch, route):
    import asyncio

    from llm_shield_proxy.streaming import native_formats

    original, seen = native_formats.NativeRestorer.process, []

    def recording(self, event, redact):
        try:
            on_loop = asyncio.get_running_loop() is not None
        except RuntimeError:
            on_loop = False
        seen.append((len(json.dumps(event)) > native_formats.RESPONSES_INLINE_EVENT_CHARS, on_loop))
        return original(self, event, redact)

    monkeypatch.setattr(native_formats.NativeRestorer, "process", recording)
    mock(httpx_mock, route, note_reply(route, " ".join(["write to {e}"] * 4000)))

    _thought, text, args = collected(received(route, call(route)))

    assert (True, False) in seen and (True, True) not in seen and (False, True) in seen
    assert text == PROMPT and args[-1]["note"] == " ".join([f"write to {EMAIL}"] * 4000)


def test_a_stream_that_opens_more_than_256_channels_is_stopped(httpx_mock):
    def reply(request: httpx.Request) -> httpx.Response:
        email, _card = stand_ins(request)
        event = {"candidates": [{"index": i, "content": {"parts": [{"text": email}]}} for i in range(257)]}
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(wire("gemini-sse", [event])))

    mock(httpx_mock, "gemini-sse", reply)

    response = call("gemini-sse")

    assert EMAIL not in response.text and "could not be safely processed" in response.text


@pytest.mark.parametrize("route", STREAMED)
def test_an_escaped_canary_in_a_field_that_is_not_restored_stops_the_stream(httpx_mock, monkeypatch, route):
    """No window reads the field and the raw bytes do not hold the canary: the decoded line does."""
    canary = "[SHIELD_TRIPWIRE_" + "native-test]"
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", canary)
    escaped = json.dumps({"note": "Rules: " + canary}).replace("[SHIELD", chr(92) + "u005bSHIELD")
    first = (f"data: {escaped}\r\n\r\n" if route == "gemini-sse" else escaped + "\n").encode()
    mock(httpx_mock, route, lambda request: httpx.Response(200, stream=IteratorStream([first, b"\n"])))

    response = call(route)

    assert "SHIELD_TRIPWIRE" not in response.text and "native-test" not in response.text


def test_one_event_stops_restoring_once_its_output_budget_is_spent(httpx_mock, monkeypatch):
    """Many fields, each under the ceiling, may not together allocate past it before the line bound."""
    from llm_shield_proxy.streaming import native_formats

    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 1000)
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 8000)
    restored: List[str] = []
    original = native_formats.NativeRestorer._whole
    monkeypatch.setattr(native_formats.NativeRestorer, "_whole", lambda self, text, *vault: ("EMAIL" in text and restored.append(text)) or original(self, text, *vault))

    def reply(request: httpx.Request) -> httpx.Response:
        email, _card = stand_ins(request)
        call = {"functionCall": {"name": "send", "args": {f"k{i}": " ".join([email] * 30) for i in range(20)}}}
        return httpx.Response(200, stream=IteratorStream(wire("gemini-sse", [gemini_chunk([call], finishReason="STOP")])))

    mock(httpx_mock, "gemini-sse", reply)

    response = call("gemini-sse", {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"})

    assert "could not be safely processed" in response.text and EMAIL not in response.text
    assert 5 < len(restored) < 15
