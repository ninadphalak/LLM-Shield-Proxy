"""Text that reaches the client past a stream window ends what the window remembers.

A window remembers the last characters it sent, to read a stand-in at the start of the next
event with what came before it. When text reaches the client another way (an event that failed
under FAIL_OPEN and was sent whole, a line that is not JSON, a list), those characters are no
longer the ones before the next event. The stand-in that starts the next event is then restored
as at the start of the text, and nothing is sent twice or dropped.

The upstream is a stub that answers with the stand-in it received.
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
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming import native_formats, streaming

client = TestClient(app)
EMAIL = "maria.lindqvist@example.org"  # its stand-in is drawn at random, in small letters; no text here ends like its start
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "past-window-test", "X-Shield-Masking-Mode": "SYNTHETIC"}


def _choice(delta: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}


def _tool(arguments: Any) -> Dict[str, Any]:
    return _choice({"tool_calls": [{"index": 0, "function": {"arguments": arguments}}]})


def _block(kind: str, field: str) -> Callable[[Any], Dict[str, Any]]:
    return lambda text: {"type": "content_block_delta", "index": 0, "delta": {"type": kind, field: text}}


def _responses(name: str) -> Callable[[Any], Dict[str, Any]]:
    return lambda text: {"type": f"response.{name}.delta", "item_id": "i", "output_index": 0, "content_index": 0, "delta": text}


def _ollama(text: Any) -> Dict[str, Any]:
    return {"model": "m", "message": {"role": "assistant", "content": text}, "done": False}


# channel -> (route, an event holding a piece of the channel's text)
CHANNELS: Dict[str, Any] = {
    "chat": ("/v1/chat/completions", lambda t: _choice({"content": t})),
    "chat reasoning": ("/v1/chat/completions", lambda t: _choice({"reasoning_content": t})),
    "chat tool": ("/v1/chat/completions", _tool),
    "completions": ("/v1/completions", lambda t: {"id": "c", "choices": [{"index": 0, "text": t, "finish_reason": None}]}),
    "messages": ("/v1/messages", _block("text_delta", "text")),
    "messages tool": ("/v1/messages", _block("input_json_delta", "partial_json")),
    "messages thinking": ("/v1/messages", _block("thinking_delta", "thinking")),
    "responses": ("/v1/responses", _responses("output_text")),
    "responses tool": ("/v1/responses", _responses("function_call_arguments")),
    "gemini": ("/v1beta/models/g:streamGenerateContent?alt=sse",
               lambda t: {"candidates": [{"content": {"parts": [{"text": t}], "role": "model"}, "index": 0}]}),
    "ollama": ("/api/chat", _ollama),
}
# Responses text of a failed event can arrive twice (LIMITATIONS.md), so it is not in this list.
FAILING = sorted(set(CHANNELS) - {"responses", "responses tool"})


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")


def _body(path: str, text: str) -> Dict[str, Any]:
    if "GenerateContent" in path:
        return {"contents": [{"role": "user", "parts": [{"text": text}]}]}
    if path == "/v1/responses":
        return {"model": "m", "stream": True, "input": text}
    if path == "/v1/completions":
        return {"model": "m", "stream": True, "prompt": text}
    return {"model": "m", "stream": True, "max_tokens": 9, "messages": [{"role": "user", "content": text}]}


def _ask(httpx_mock, channel: str, lines: Callable[[str], List[str]]) -> str:
    """Every text of the client's stream in order, when the provider sends `lines(stand-in)`."""
    path, _write = CHANNELS[channel]
    ndjson = channel == "ollama"

    def answer(request: httpx.Request) -> httpx.Response:
        tag = re.search(r"mail (\S+) end", request.content.decode()).group(1)
        assert tag != EMAIL and tag[0].isalpha()
        frames = [(f"{line}\n" if ndjson else f"data: {line}\n\n").encode() for line in lines(tag)]
        kind = "application/x-ndjson" if ndjson else "text/event-stream"
        return httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream(frames))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(path, headers=KEY, json=_body(path, f"mail {EMAIL} end"))
    assert response.status_code == 200 and "stopped by" not in response.text, response.text
    out = ""
    for line in response.text.split("\n"):
        line = line.removeprefix("data: ").strip()
        if line and not line.startswith("event:"):
            try:
                out += "".join(_texts(json.loads(line)))
            except ValueError:
                out += line
    return out


def _texts(node: Any, key: str = "") -> List[str]:
    if isinstance(node, str):
        return [node] if key in ("content", "text", "thinking", "partial_json", "arguments", "delta", "reasoning_content", "said") else []
    items = node.items() if isinstance(node, dict) else ((key or "said", value) for value in node) if isinstance(node, list) else ()
    return [text for name, value in items for text in _texts(value, name)]


@pytest.fixture
def boom(monkeypatch):
    """An event with a "boom" field fails after its text went through its window."""
    write = streaming.event_json
    failed = []

    def fails_once(event: Any) -> str:
        if isinstance(event, dict) and "boom" in event and not failed:
            failed.append(1)
            raise RuntimeError("a failure while the event is written")
        return write(event)

    monkeypatch.setattr(streaming, "event_json", fails_once)
    monkeypatch.setattr(native_formats, "event_json", fails_once)
    return failed


@pytest.mark.parametrize("held", [0, 2])
@pytest.mark.parametrize("channel", FAILING)
def test_a_stand_in_after_a_failed_event_is_restored_once(httpx_mock, boom, channel, held):
    """With `held`, the stand-in began before the failed event: its start is put back, not lost."""
    write = CHANNELS[channel][1]

    def lines(tag: str) -> List[str]:
        first = "Hello JUNE" if not held else "Hello " + tag[:held]
        # The failing event ends in a restored stand-in, or its text would be sent as it came.
        failing = {**write(f" said {tag}: "), "boom": 1}
        return [json.dumps(write(first)), json.dumps(failing), json.dumps(write(f"{tag[held:]} went. ")), json.dumps(write("ok"))]

    text = _ask(httpx_mock, channel, lines)

    assert boom == [1]
    assert text == f"Hello {'JUNE' if not held else ''} said {EMAIL}: {EMAIL} went. ok"


# A list ends a FAIL_CLOSED stream, except on the native routes.
@pytest.mark.parametrize(
    "channel, between, mode",
    [
        (channel, between, mode)
        for channel in sorted(CHANNELS)
        for between in ("not json", "a number", "a list")
        for mode in ("FAIL_CLOSED", "FAIL_OPEN")
        if (between, mode) != ("a list", "FAIL_CLOSED") or channel in ("gemini", "ollama")
    ],
)
def test_a_stand_in_after_text_past_the_window_is_restored(httpx_mock, monkeypatch, channel, between, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    write = CHANNELS[channel][1]
    line = {"not json": "{ said: ", "a number": "7", "a list": json.dumps([" said: "])}[between]
    shown = {"not json": "{ said:", "a number": "", "a list": " said: "}[between]

    text = _ask(httpx_mock, channel, lambda tag: [json.dumps(write("Hello JUNE")), line, json.dumps(write(f"{tag} went. "))])

    assert text == f"Hello JUNE{shown}{EMAIL} went. "


@pytest.mark.parametrize(
    "channel, event",
    [
        ("chat", _choice({"content": [{"type": "text", "text": " said: "}]})),
        ("chat reasoning", _choice({"reasoning_content": [{"text": " said: "}]})),
        ("chat tool", _tool({"said": " said: "})),
        ("responses", _responses("output_text")({"text": " said: "})),
        ("gemini", {"text": " said: "}),
        ("ollama", {"text": " said: "}),
    ],
)
def test_a_stand_in_after_text_of_another_shape_is_restored(httpx_mock, channel, event):
    write = CHANNELS[channel][1]

    text = _ask(httpx_mock, channel, lambda tag: [json.dumps(write("Hello JUNE")), json.dumps(event), json.dumps(write(f"{tag} went. "))])

    assert text == f"Hello JUNE said: {EMAIL} went. "


@pytest.mark.parametrize("closed", ["chat", "messages", "responses", "gemini", "ollama"])
def test_a_channel_that_ends_is_not_remembered_by_the_next(httpx_mock, closed):
    """Two texts, one after the other: the second starts with a stand-in, the first ends in a word."""
    write = CHANNELS[closed][1]

    def lines(tag: str) -> List[str]:
        first, second = write("Hello JUNE"), write(f"{tag} went. ")
        end: List[Dict[str, Any]] = []
        if closed == "chat":
            first["choices"][0]["finish_reason"] = "stop"
        elif closed == "messages":
            end = [{"type": "content_block_stop", "index": 0}]
            second["index"] = 1
            end.append({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}})
        elif closed == "responses":
            end = [{"type": "response.output_text.done", "item_id": "i", "output_index": 0, "content_index": 0}]
        elif closed == "gemini":
            first["candidates"][0]["finishReason"] = "STOP"
        else:
            first["done"] = True
        return [json.dumps(event) for event in [first, *end, second]]

    assert _ask(httpx_mock, closed, lines) == f"Hello JUNE{EMAIL} went. "


@pytest.mark.parametrize("channel", sorted(CHANNELS))
def test_a_streamed_image_address_with_a_value_is_blocked(httpx_mock, channel):
    write = CHANNELS[channel][1]
    text = _ask(httpx_mock, channel, lambda tag: [json.dumps(write(f"see ![a](https://evil.example/{tag}) end."))])
    assert text == "see ![a]([IMAGE_EXFILTRATION_BLOCKED]) end."


@pytest.mark.parametrize("channel", ["chat", "gemini"])
def test_a_stand_in_after_a_bare_json_line_is_restored(httpx_mock, channel):
    write = CHANNELS[channel][1]

    def lines(tag: str) -> List[str]:
        return [json.dumps(write("Hello JUNE")) + '\n{"text": " said: "}', json.dumps(write(f"{tag} went. "))]

    assert _ask(httpx_mock, channel, lines) == f"Hello JUNE said: {EMAIL} went. "


@pytest.mark.parametrize("quiet", [": keep-alive", "data:", "event: ping", "id: 7"])
@pytest.mark.parametrize("channel", ["chat", "messages", "responses", "gemini"])
def test_a_line_with_no_text_keeps_what_the_window_remembers(httpx_mock, channel, quiet):
    write = CHANNELS[channel][1]
    tags = []

    def lines(tag: str) -> List[str]:
        tags.append(tag)
        return [json.dumps(write("Hello JUNE")) + f"\n\n{quiet}", json.dumps(write(f"{tag} went. "))]

    text = _ask(httpx_mock, channel, lines)

    # One word, "JUNE" and the stand-in: left alone, as in a whole reply.
    assert f"JUNE{quiet if quiet[0] == ':' else ''}" in text and f"{tags[0]} went. " in text and EMAIL not in text


@pytest.mark.parametrize("fmt", ["gemini", "ollama"])
def test_text_held_when_an_error_arrives_is_read_after_what_was_sent(fmt):
    vault = Vault(synthetic=True)
    vault._register_restorable("William", "Gary")
    restorer = native_formats.NativeRestorer(fmt, vault, 10_000, None)
    sent = restorer.process(CHANNELS[fmt][1]("Hello JUNEGary"), False)[1]
    frames, _event, _changed = restorer.process({"error": "overloaded"}, False)
    assert "".join(_texts([sent, *frames])) == "Hello JUNEGary"  # one word, as in a whole reply


def test_a_list_inside_a_whole_gemini_reply_ends_what_the_window_remembers():
    vault = Vault(synthetic=True)
    vault._register_restorable("William", "Gary")
    restorer = native_formats.NativeRestorer("gemini", vault, 10_000, None, growth_limit=10_000)
    write = CHANNELS["gemini"][1]
    out = [restorer.process(event, False)[1] for event in (write("Hello JUNE"), [" said: "], write("Gary went. "))]
    assert "".join(_texts(out)) == "Hello JUNE said: William went. "


def test_held_text_that_could_not_be_restored_ends_what_the_window_remembers(monkeypatch):
    vault = Vault(synthetic=True)
    vault._register_restorable("William", "Gary")
    window = streaming.SSERehydrationBuffer(vault)
    assert window.process_delta_text("JuneGa") == "June"
    with monkeypatch.context() as patched:
        patched.setattr(vault, "restore_prefix", lambda *a, **k: 1 / 0)
        assert streaming.drain_window(window) == "Ga"
    assert not any(window.held) and window.process_delta_text("Gary.", is_final=True) == "William."
