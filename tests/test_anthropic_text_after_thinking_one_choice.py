"""An OpenAI client routed to Anthropic gets its answer in one choice.

The translated text chunk took its choice index from the Anthropic content-block index. A
text block that follows a thinking or tool_use block is block 1 or later, so its deltas went
out as `choices[1]` while the held tail was flushed under `choices[0]`. openai-python then
built two choices, each with part of the answer.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream


def _drive(events, vault) -> str:
    async def main() -> str:
        async def src():
            for e in events:
                yield f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode()

        return "".join([c.decode() async for c in rehydrate_sse_stream(src(), vault, client_format="openai")])

    return asyncio.run(main())


def _events(token: str, first_block: str):
    if first_block == "thinking":
        start = {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}
        delta = {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Let me think."}}
    else:
        start = {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "noop", "input": {}}}
        delta = {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{}"}}
    return [
        {"type": "message_start", "message": {"id": "msg_1", "model": "claude-x", "content": []}},
        start,
        delta,
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Sure, I will write to "}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": token + " today, and copy the rest of the team so nobody misses it."}},
        {"type": "content_block_stop", "index": 1},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    ]


@pytest.mark.parametrize("first_block", ["thinking", "tool_use"])
@pytest.mark.parametrize("redact", [False, True])
def test_text_block_after_another_block_stays_in_choice_zero(monkeypatch, first_block, redact):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)
    vault = Vault(synthetic=False)
    token = vault.get_or_create_token("alice@corp.example", "EMAIL")
    out = _drive(_events(token, first_block), vault)

    indexes = set()
    text = []
    for line in out.split("\n"):
        if not line.startswith("data: ") or line[6:] == "[DONE]":
            continue
        for choice in json.loads(line[6:]).get("choices", []):
            indexes.add(choice["index"])
            content = choice.get("delta", {}).get("content")
            if isinstance(content, str):
                text.append(content)

    assert indexes == {0}
    assert "".join(text).startswith("Sure, I will write to ")
    assert "".join(text).endswith("so nobody misses it.")
