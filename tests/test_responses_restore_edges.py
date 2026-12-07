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
