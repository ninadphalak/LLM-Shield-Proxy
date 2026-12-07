"""Responses API restore: odd shapes, large events, and the guarantees the main tests leave out.

Helpers come from test_responses_replies_are_restored.py: a request through the proxy, a stub
that answers in the Responses wire format with the stand-ins it received, and parsers for what
the client gets.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import httpx
import pytest

from llm_shield_proxy.core.config import settings
from tests.test_responses_replies_are_restored import (
    EMAIL,
    URL,
    joined,
    received,
    sse,
    stand_ins,
    stream,
)

INVENTED = "invented.person.77@example.net"


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


def text_deltas(text: str, output_index: Any = 0, content_index: int = 0, item_id: str = "msg_1", **extra: Any) -> List[dict]:
    """One output_text delta per character."""
    ids: Dict[str, Any] = {"item_id": item_id, "content_index": content_index, **extra}
    if output_index is not None:
        ids["output_index"] = output_index
    return [{"type": "response.output_text.delta", **ids, "delta": ch} for ch in text]


def numbered(events: List[dict]) -> List[dict]:
    return [{**event, "sequence_number": n} for n, event in enumerate(events)]


def answer(build):
    """A stub that streams `build(email_stand_in)` as one network chunk per event."""

    def reply(request: httpx.Request) -> httpx.Response:
        email, _card = stand_ins(request)
        from pytest_httpx import IteratorStream

        chunks = [sse([event]) for event in numbered(build(email))]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(chunks))

    return reply


def extra_events(events: List[dict]) -> List[int]:
    """Positions of the delta events the proxy added (they carry no sequence_number)."""
    return [i for i, event in enumerate(events) if "sequence_number" not in event]


# F1. A field of the wrong type never sends an event out unscanned or loses held text.


MALFORMED = {
    "summary-is-a-number": lambda e: {"type": "response.output_item.done", "output_index": 0, "item": {
        "type": "reasoning", "summary": 5, "content": [{"type": "reasoning_text", "text": f"mail {INVENTED} or {e}"}]}},
    "content-is-a-string": lambda e: {"type": "response.output_item.done", "output_index": 0, "item": {
        "type": "message", "content": f"mail {INVENTED} or {e}"}},
    "message-content-is-a-number": lambda e: {"type": "response.completed", "response": {
        "id": "r", "output": [{"type": "message", "content": 7}], "output_text": f"x {INVENTED} {e}",
        "instructions": f"y {INVENTED}"}},
    "output-is-a-number": lambda e: {"type": "response.completed", "response": {
        "id": "r", "output": 5, "output_text": f"x {INVENTED} {e}"}},
    "part-is-a-list": lambda e: {"type": "response.content_part.done", "item_id": "msg_1", "output_index": 0,
                                 "content_index": 0, "part": [f"mail {INVENTED}"], "note": f"{INVENTED} {e}"},
}


@pytest.mark.parametrize("shape", sorted(MALFORMED))
def test_a_wrong_type_in_an_event_keeps_the_scan_and_the_held_text(httpx_mock, monkeypatch, shape):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    httpx_mock.add_callback(
        answer(lambda e: text_deltas(f"hi {e}") + [MALFORMED[shape](e), {"type": "response.completed", "response": {}}]),
        method="POST", url=URL,
    )

    response = stream()

    assert INVENTED not in response.text
    assert joined(received(response), "response.output_text") == f"hi {EMAIL}"


def test_an_error_inside_the_restore_walk_still_sends_the_scanned_event_and_held_text(httpx_mock, monkeypatch):
    from llm_shield_proxy.streaming import responses_api

    def broken(*_args: Any) -> None:
        raise TypeError("unexpected shape")

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(responses_api, "restore_output_item", broken)
    item = {"type": "message", "content": [{"type": "output_text", "text": f"mail {INVENTED}"}]}
    httpx_mock.add_callback(
        answer(lambda e: text_deltas(f"hi {e}") + [{"type": "response.output_item.done", "output_index": 0, "item": item}]),
        method="POST", url=URL,
    )

    response = stream()

    assert INVENTED not in response.text
    assert joined(received(response), "response.output_text") == f"hi {EMAIL}"


# F2. A large whole-string event is restored off the event loop; small events stay inline.


def test_a_large_event_is_restored_off_the_event_loop_and_in_order(httpx_mock, monkeypatch):
    import asyncio

    from llm_shield_proxy.streaming import responses_api

    original = responses_api.ResponsesStreamRestorer.process
    seen: List[tuple] = []

    def recording(self, event, redact):
        try:
            asyncio.get_running_loop()
            on_loop = True
        except RuntimeError:
            on_loop = False
        seen.append((event["type"], len(json.dumps(event)), on_loop))
        return original(self, event, redact)

    monkeypatch.setattr(responses_api.ResponsesStreamRestorer, "process", recording)

    def build(e: str) -> List[dict]:
        long_text = " ".join([f"write to {e}"] * 4000)  # about 130 KB
        return text_deltas(f"hi {e}") + [
            {"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0, "content_index": 0, "text": long_text},
            {"type": "response.completed", "response": {"id": "r", "output_text": "done"}},
        ]

    httpx_mock.add_callback(answer(build), method="POST", url=URL)

    events = received(stream())

    large = [entry for entry in seen if entry[1] > responses_api.RESPONSES_INLINE_EVENT_CHARS]
    assert [entry[0] for entry in large] == ["response.output_text.done"]
    assert large[0][2] is False, "the large event was restored on the event loop"
    assert all(on_loop for _kind, size, on_loop in seen if size <= responses_api.RESPONSES_INLINE_EVENT_CHARS)
    # Restored, and nothing overtook it.
    kinds = [event["type"] for event in events]
    assert kinds.index("response.output_text.done") < kinds.index("response.completed")
    done_text = next(event["text"] for event in events if event["type"] == "response.output_text.done")
    assert done_text == " ".join([f"write to {EMAIL}"] * 4000)
    assert joined(events, "response.output_text") == f"hi {EMAIL}"
