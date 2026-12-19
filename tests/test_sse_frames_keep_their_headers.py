"""Every `data:` frame leaves the proxy with exactly its own `event:` header.

The rehydrator holds back the end of a text, thinking or tool-argument channel until it
knows no placeholder is split across events, and releases it before the event that
closes the channel (`content_block_stop`). It used to write the upstream `event:` line
as soon as it arrived, so the released frame was written after it and took that header,
and the real `content_block_stop` went out with none. Anthropic SDKs route events by
that header and skip a frame without one, so the block never closed.

Every test runs the same upstream bytes through every split from one byte per read up to
the whole stream in one read: framing must not depend on how the network cuts it. A tail
is held at the stop either because response redaction keeps its scan window back, or
because the channel ends in something that could be the start of a placeholder.
"""

from __future__ import annotations

import asyncio
import json
from typing import List, Optional, Tuple

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

EMAIL = "ines.moreau@example.net"
THINKING_END = " then cc [EMAIL_"  # ends like the start of a placeholder
WIDTHS = [1, 2, 3, 5, 7, 11, 13, 17, 31, None]  # None: the whole stream in one read


@pytest.fixture(params=["response-redaction", "placeholder-prefix"])
def held_tail(request, monkeypatch):
    """Why the window still holds text when the block stops."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", request.param == "response-redaction")
    return request.param


def _vault() -> Tuple[Vault, str]:
    vault = Vault(synthetic=False)
    return vault, vault.get_or_create_token(EMAIL, "EMAIL")


def _event(body: dict, header: str = "event: ") -> str:
    return f"{header}{body['type']}\ndata: {json.dumps(body)}\n\n" if header is not None else f"data: {json.dumps(body)}\n\n"


def _message_start() -> dict:
    return {
        "type": "message_start",
        "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "stub", "content": [], "usage": {}},
    }


def _thinking_stream(token: str) -> List[dict]:
    """Thinking whose last delta ends in a placeholder, so the window holds a tail to the stop."""
    cut = len(token) // 2
    return [
        _message_start(),
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "write to " + token[:cut]}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": token[cut:]}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": THINKING_END}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "c2ln"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}},
        {"type": "message_stop"},
    ]


def _tool_stream(token: str) -> List[dict]:
    """A tool call whose arguments end in a placeholder split across two fragments."""
    cut = len(token) // 2
    return [
        _message_start(),
        {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "send", "input": {}}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"to": "' + token[:cut]}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": token[cut:] + '"}'}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 3}},
        {"type": "message_stop"},
    ]


async def _run(raw: bytes, vault: Vault, width: Optional[int], client_format: str = "anthropic") -> str:
    """The stream as a client reads it: an Anthropic SDK by default, as on v1/messages."""
    async def source():
        step = width or len(raw)
        for start in range(0, len(raw), step):
            yield raw[start : start + step]

    path = "v1/messages" if client_format == "anthropic" else "v1/chat/completions"
    return "".join(
        [c.decode("utf-8") async for c in rehydrate_sse_stream(source(), vault, path=path, client_format=client_format)]
    )


def _frames(output: str) -> List[Tuple[List[str], List[str]]]:
    """(event names, data payloads) of every frame, frames split on blank lines."""
    frames = []
    for block in output.replace("\r\n", "\n").split("\n\n"):
        lines = [line for line in block.split("\n") if line]
        if not lines:
            continue
        events = [line[len("event:") :].strip() for line in lines if line.startswith("event:")]
        data = [line[len("data:") :].strip() for line in lines if line.startswith("data:")]
        frames.append((events, data))
    return frames


def _assert_paired(output: str, with_headers: bool) -> List[dict]:
    """Every frame has one data line and, when the upstream sent headers, its own header."""
    bodies = []
    for events, data in _frames(output):
        assert len(data) == 1, f"a frame must carry exactly one data line: {events} {data}"
        assert len(events) <= 1, f"a frame must carry at most one event header: {events}"
        body = json.loads(data[0])
        bodies.append(body)
        if "choices" in body:
            continue  # an OpenAI-shaped chunk translated for an OpenAI client
        if with_headers:
            assert events == [body["type"]], f"header {events} does not name its body {body['type']}"
        else:
            assert events == [], "a stream without headers must not gain any"
    return bodies


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("header", ["event: ", "event:"], ids=["space", "no-space"])
def test_a_thinking_tail_released_at_the_stop_gets_its_own_header(width, header, held_tail):
    vault, token = _vault()
    raw = "".join(_event(body, header) for body in _thinking_stream(token)).encode()

    bodies = _assert_paired(asyncio.run(_run(raw, vault, width)), with_headers=True)

    types = [body["type"] for body in bodies]
    assert types.count("content_block_stop") == 1
    assert types[-2:] == ["message_delta", "message_stop"]
    thinking = "".join(
        body["delta"].get("thinking", "") for body in bodies if body["type"] == "content_block_delta"
    )
    assert thinking == f"write to {EMAIL}{THINKING_END}"
    last_delta = max(i for i, t in enumerate(types) if t == "content_block_delta")
    assert last_delta < types.index("content_block_stop"), "the tail must precede the stop"


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
def test_a_tool_argument_tail_released_at_the_stop_does_not_take_the_stop_header(width, monkeypatch):
    """An Anthropic client: the released tail is an input_json_delta under its own header."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault, token = _vault()
    raw = "".join(_event(body) for body in _tool_stream(token)).encode()

    output = asyncio.run(_run(raw, vault, width))
    bodies = _assert_paired(output, with_headers=True)

    stop_frames = [events for events, data in _frames(output) if '"content_block_stop"' in data[0]]
    assert stop_frames == [["content_block_stop"]]
    arguments = "".join(
        body["delta"].get("partial_json", "") for body in bodies if body["type"] == "content_block_delta"
    )
    assert json.loads(arguments) == {"to": EMAIL}
    types = [body["type"] for body in bodies]
    last_delta = max(i for i, t in enumerate(types) if t == "content_block_delta")
    assert last_delta < types.index("content_block_stop"), "the tail must precede the stop"


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
def test_an_openai_client_gets_no_anthropic_header_or_event(width, monkeypatch):
    """An OpenAI client routed to Anthropic: OpenAI chunks only, the tail before the finish."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault, token = _vault()
    raw = "".join(_event(body) for body in _tool_stream(token)).encode()

    output = asyncio.run(_run(raw, vault, width, client_format="openai"))

    frames = _frames(output)
    assert all(events == [] for events, _ in frames), "an OpenAI client gets no event header"
    assert [len(data) for _, data in frames] == [1] * len(frames)
    assert frames[-1][1] == ["[DONE]"]
    chunks = [json.loads(data[0]) for _, data in frames[:-1]]
    assert all(chunk["object"] == "chat.completion.chunk" for chunk in chunks)
    arguments = "".join(
        call["function"]["arguments"] for chunk in chunks for call in chunk["choices"][0]["delta"].get("tool_calls", [])
    )
    assert json.loads(arguments) == {"to": EMAIL}
    assert chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
def test_a_stream_without_headers_gains_none(width, held_tail):
    vault, token = _vault()
    raw = "".join(_event(body, header=None) for body in _thinking_stream(token)).encode()

    bodies = _assert_paired(asyncio.run(_run(raw, vault, width)), with_headers=False)

    assert [body["type"] for body in bodies].count("content_block_stop") == 1


def test_other_fields_of_an_event_stay_with_it(held_tail):
    """`id:` and comment lines belong to the frame they were sent in, like the header."""
    vault, token = _vault()
    lines = []
    for number, body in enumerate(_thinking_stream(token)):
        lines.append(f": keep-alive {number}\nid: {number}\nevent: {body['type']}\ndata: {json.dumps(body)}\n\n")

    output = asyncio.run(_run("".join(lines).encode(), vault, None))

    for block in output.split("\n\n"):
        if '"type": "content_block_stop"' in block or '"type":"content_block_stop"' in block:
            assert "id: 6" in block and "event: content_block_stop" in block
        elif '"thinking_delta"' in block and "id: " in block:
            assert "event: content_block_delta" in block
