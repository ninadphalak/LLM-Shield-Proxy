"""The field lines held for event/data pairing are bounded, and never dropped or reordered.

To keep each `event:` header with its own `data:` line, the rehydrator holds the field lines of
the event being read until its data arrives. SSE allows any number of field lines before the
data, and comment lines (`: keep-alive`) at any time, so an upstream could grow that hold
without limit. Comment lines are now passed straight through: nothing ever needs to pair with
them. Other field lines are held up to a count and a byte limit; past either, the held lines
are written through in order and reading goes on.
"""

from __future__ import annotations

import asyncio
import json
from typing import List, Optional

import pytest

from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming import streaming
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

# An event the rehydrator forwards byte for byte, so output can be compared with input. Not
# an Anthropic event: those are rebuilt as Chat Completions chunks for an OpenAI client.
DATA = 'data: {"note":"keep"}\n\n'


async def _run(chunks: List[bytes], progress: Optional[list] = None) -> str:
    """Runs the stream; `progress` records, for each input chunk, the output length so far."""
    out: List[str] = []

    async def source():
        for chunk in chunks:
            if progress is not None:
                progress.append(sum(len(piece) for piece in out))
            yield chunk

    async for piece in rehydrate_sse_stream(source(), Vault(synthetic=False)):
        out.append(piece.decode())
    return "".join(out)


def _chunks(text: str, size: int = 4096) -> List[bytes]:
    raw = text.encode()
    return [raw[i : i + size] for i in range(0, len(raw), size)]


def test_a_keep_alive_flood_passes_straight_through():
    flood = ": keep-alive\n" * 100_000
    stream = flood + DATA + "data: [DONE]\n\n"
    progress: list = []

    output = asyncio.run(_run(_chunks(stream), progress))

    assert output == stream
    # Written as it arrived, not held: by the last input chunk almost all of it is out.
    assert progress[-1] >= len(flood) - 8192


@pytest.mark.parametrize("field", ["id: 12345", "retry: 1000", "event: ping"])
def test_an_oversized_run_of_field_lines_is_written_through_in_order(field):
    run = f"{field}\n" * 100_000
    stream = run + DATA + "data: [DONE]\n\n"
    progress: list = []

    output = asyncio.run(_run(_chunks(stream), progress))

    assert output == stream
    assert progress[-1] >= len(run) - 2 * streaming.MAX_HELD_FIELD_BYTES - 4096


def test_the_hold_never_exceeds_its_limits(monkeypatch):
    """Observe the hold from inside: its size after every line stays under both limits."""
    peaks = {"lines": 0, "bytes": 0}
    original_append = list.append

    class Watched(list):
        def append(self, item):
            original_append(self, item)
            peaks["lines"] = max(peaks["lines"], len(self))
            peaks["bytes"] = max(peaks["bytes"], sum(len(x) + 1 for x in self))

    monkeypatch.setattr(streaming, "_new_field_hold", Watched)
    stream = "id: 1\n" * 50_000 + "event: x\n" * 50_000 + DATA

    asyncio.run(_run(_chunks(stream)))

    assert peaks["lines"] <= streaming.MAX_HELD_FIELD_LINES
    assert peaks["bytes"] <= streaming.MAX_HELD_FIELD_BYTES


def test_a_normal_event_still_takes_its_header_with_its_data():
    stream = "id: 7\nevent: message\n" + DATA + "data: [DONE]\n\n"

    output = asyncio.run(_run(_chunks(stream, 3)))

    assert output == stream
    block = output.split("\n\n")[0]
    assert json.loads(block.splitlines()[-1][6:]) == {"note": "keep"}
    assert block.startswith("id: 7\nevent: message\ndata: ")
