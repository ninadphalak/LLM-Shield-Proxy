"""With response redaction on, streamed reasoning behaves exactly like streamed content.

Each reasoning channel (`reasoning_content`, `reasoning`, each `reasoning_details` entry) has
its own retention window, which redacts what the model produced and restores the caller's own
values. The per-event sibling sweep then ran over the event again and, because the reasoning
keys are not content keys, scanned the restored text a second time: the caller's own email,
just restored, went out as `[EMAIL_REDACTED]`. Text a window already handled is now set aside
from the sweep, for every reasoning channel.
"""

from __future__ import annotations

import asyncio
import json
from typing import Optional

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

CALLER_EMAIL = "victim@example.com"
MODEL_EMAIL = "stranger.found@example.net"
WIDTHS = [1, 3, 7, 13, 31, None]
# Longer than RESPONSE_PII_SCAN_WINDOW (64), so each event releases text while the stream is
# still running; only text released mid-stream passes the per-event sweep.
FILLER = "and the reasoning keeps going for a while longer here. " * 4


@pytest.fixture(autouse=True)
def response_redaction_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)


def _delta(channel: str, text: str) -> dict:
    if channel == "reasoning_details":
        return {"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": text}]}
    return {channel: text}


def _read(channel: str, delta: dict) -> str:
    if channel == "reasoning_details":
        return "".join(entry.get("text", "") for entry in delta.get("reasoning_details") or [])
    return delta.get(channel) or ""


async def _run(raw: bytes, vault: Vault, width: Optional[int]) -> str:
    async def source():
        step = width or len(raw)
        for start in range(0, len(raw), step):
            yield raw[start : start + step]

    return "".join([c.decode() async for c in rehydrate_sse_stream(source(), vault)])


def _stream(channel: str, pieces) -> bytes:
    chunks = [
        "data: " + json.dumps({"id": "c", "choices": [{"index": 0, "delta": _delta(channel, piece)}]}) + "\n\n"
        for piece in pieces
    ]
    return ("".join(chunks) + "data: [DONE]\n\n").encode()


def _text(channel: str, output: str) -> str:
    text = ""
    for line in output.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices", []):
                text += _read(channel, choice.get("delta") or {})
    return text


CHANNELS = ["reasoning_content", "reasoning", "reasoning_details"]


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("channel", CHANNELS)
def test_the_callers_restored_value_survives_the_sweep(channel, width):
    """The reviewer's reproduction: two deltas, the first carrying the caller's placeholder."""
    vault = Vault(synthetic=False)
    token = vault.get_or_create_token(CALLER_EMAIL, "EMAIL")
    pieces = [f"Email {token} is on file, period. " + FILLER, "more thoughts..." + FILLER]

    text = _text(channel, asyncio.run(_run(_stream(channel, pieces), vault, width)))

    assert text == f"Email {CALLER_EMAIL} is on file, period. " + FILLER + "more thoughts..." + FILLER


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("channel", CHANNELS)
def test_a_model_originated_value_is_still_redacted(channel, width):
    vault = Vault(synthetic=False)
    vault.get_or_create_token(CALLER_EMAIL, "EMAIL")
    cut = len(MODEL_EMAIL) // 2
    pieces = [FILLER + f"I also found {MODEL_EMAIL[:cut]}", f"{MODEL_EMAIL[cut:]} in the logs. " + FILLER, "done"]

    text = _text(channel, asyncio.run(_run(_stream(channel, pieces), vault, width)))

    assert MODEL_EMAIL not in text
    assert MODEL_EMAIL[:cut] not in text
    assert text.startswith(FILLER + "I also found ") and text.endswith(" in the logs. " + FILLER + "done")


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("channel", CHANNELS)
def test_both_in_one_stream(channel, width):
    vault = Vault(synthetic=False)
    token = vault.get_or_create_token(CALLER_EMAIL, "EMAIL")
    pieces = [f"Reply to {token} " + FILLER, f"and not to {MODEL_EMAIL}. " + FILLER, "ok"]

    text = _text(channel, asyncio.run(_run(_stream(channel, pieces), vault, width)))

    assert CALLER_EMAIL in text
    assert MODEL_EMAIL not in text
