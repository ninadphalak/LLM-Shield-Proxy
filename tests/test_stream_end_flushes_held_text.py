"""Text held back at the end of a stream always reaches the client, restored.

The rehydrator holds the end of each channel back until it knows no placeholder is cut
in two, and releases it when the channel finishes. Real providers finish a channel with
a `finish_reason` (or `content_block_stop`); some upstreams and gateways end the stream
without one, on `data: [DONE]`, on `data:[DONE]` (the space is optional in SSE), or by
closing the connection. In every case the held text must still leave, restored, and
before the `[DONE]` that tells the client to stop reading.

A synthetic stand-in ends in a word character, so it is held until the stream ends: the
value at the very end of a reply is exactly the case that used to go missing.
"""

from __future__ import annotations

import asyncio
import json
from typing import Callable, List, Optional

import pytest

from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

EMAIL = "sarah.okafor@example.com"
WIDTHS = [1, 2, 3, 5, 7, 11, 13, 17, 31, None]
ENDINGS = {
    "done": "data: [DONE]\n\n",
    "done-no-space": "data:[DONE]\n\n",
    "connection-close": "",
}


def _openai(delta_key: str) -> Callable[[str], dict]:
    def chunk(text: str) -> dict:
        if delta_key == "tool":
            delta = {"tool_calls": [{"index": 0, "function": {"arguments": text}}]}
        else:
            delta = {delta_key: text}
        return {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]}

    return chunk


def _completion(text: str) -> dict:
    return {"id": "c", "object": "text_completion", "choices": [{"index": 0, "text": text}]}


def _reasoning_details(text: str) -> dict:
    return {"choices": [{"index": 0, "delta": {"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": text}]}}]}


SHAPES = {
    "chat content": (_openai("content"), lambda body: body["choices"][0]["delta"].get("content", "")),
    "chat reasoning_content": (_openai("reasoning_content"), lambda b: b["choices"][0]["delta"].get("reasoning_content", "")),
    "chat tool arguments": (
        _openai("tool"),
        lambda b: "".join(c["function"]["arguments"] for c in b["choices"][0]["delta"].get("tool_calls", [])),
    ),
    "completions text": (_completion, lambda b: b["choices"][0].get("text", "")),
    "chat reasoning_details": (
        _reasoning_details,
        lambda b: "".join(d.get("text", "") for d in b["choices"][0]["delta"].get("reasoning_details", [])),
    ),
}


def _vault(synthetic: bool):
    vault = Vault(synthetic=synthetic)
    return vault, vault.get_or_create_token(EMAIL, "EMAIL")


async def _run(raw: bytes, vault: Vault, width: Optional[int]) -> str:
    async def source():
        step = width or max(len(raw), 1)
        for start in range(0, len(raw), step):
            yield raw[start : start + step]

    return "".join([c.decode() async for c in rehydrate_sse_stream(source(), vault)])


def _bodies(output: str) -> List[dict]:
    return [json.loads(line[5:].strip()) for line in output.splitlines() if line.startswith("data:") and "[DONE]" not in line]


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("ending", sorted(ENDINGS))
@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("synthetic", [True, False], ids=["synthetic", "tagged"])
def test_the_last_value_of_a_stream_without_finish_reason_is_restored(shape, ending, width, synthetic):
    vault, token = _vault(synthetic)
    make, read = SHAPES[shape]
    if shape == "chat tool arguments":
        pieces, expected = ['{"note": "card and email ', token[:4], token[4:] + '"}'], json.dumps({"note": f"card and email {EMAIL}"})
    else:
        pieces, expected = ["Card noted and email ", token[:4], token[4:]], f"Card noted and email {EMAIL}"
    raw = ("".join(f"data: {json.dumps(make(p))}\n\n" for p in pieces) + ENDINGS[ending]).encode()

    output = asyncio.run(_run(raw, vault, width))
    got = "".join(read(body) for body in _bodies(output))

    if shape == "chat tool arguments":
        assert json.loads(got) == json.loads(expected)
    else:
        assert got == expected
    if ending != "connection-close":
        assert output.rstrip().endswith("[DONE]"), "held text must leave before [DONE]"
        assert output.count("[DONE]") == 1


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("client_format", ["openai", "anthropic"])
@pytest.mark.parametrize("synthetic", [True, False], ids=["synthetic", "tagged"])
def test_an_anthropic_stream_cut_before_its_stop_events_is_restored(client_format, width, synthetic):
    vault, token = _vault(synthetic)
    events = [
        {"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant", "content": [], "usage": {}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Card noted and email "}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": token[:4]}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": token[4:]}},
    ]
    raw = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()

    async def run() -> str:
        async def source():
            step = width or len(raw)
            for start in range(0, len(raw), step):
                yield raw[start : start + step]

        return "".join(
            [c.decode() async for c in rehydrate_sse_stream(source(), vault, path="v1/messages", client_format=client_format)]
        )

    text = ""
    for body in _bodies(asyncio.run(run())):
        if "choices" in body:
            text += body["choices"][0]["delta"].get("content") or ""
        elif body.get("type") == "content_block_delta":
            text += body["delta"].get("text", "")
    assert text == f"Card noted and email {EMAIL}"
