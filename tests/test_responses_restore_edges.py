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


WELL_FORMED_ELSEWHERE = {"summary-is-a-number", "message-content-is-a-number", "output-is-a-number"}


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
    if shape in WELL_FORMED_ELSEWHERE:
        # The parts of the event that do have the documented shape are still restored.
        assert stand_ins(httpx_mock.get_requests()[0])[0] not in response.text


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


# F6. Guarantees each covered by one test.


def test_function_call_arguments_are_restored_as_json_text(httpx_mock, monkeypatch):
    """A restored value with a quote and a backslash must still leave valid JSON."""
    from llm_shield_proxy.api import session_vaults

    secret = 'pa"ss' + chr(92) + 'word 9'  # a double quote and a backslash
    vaults: List[Any] = []
    load = session_vaults.load_session_vault

    async def capture(*args: Any) -> Any:
        vaults.append(await load(*args))
        return vaults[-1]

    monkeypatch.setattr(session_vaults, "load_session_vault", capture)

    def build(_e: str) -> List[dict]:
        token = vaults[-1].get_or_create_token(secret, "PASSWORD")
        arguments = json.dumps({"password": token, "note": "ok"})
        cut = arguments.index(token) + 2
        ids = {"item_id": "fc_1", "output_index": 0}
        return [
            {"type": "response.function_call_arguments.delta", **ids, "delta": arguments[:cut]},
            {"type": "response.function_call_arguments.delta", **ids, "delta": arguments[cut:]},
            {"type": "response.function_call_arguments.done", **ids, "arguments": arguments},
        ]

    httpx_mock.add_callback(answer(build), method="POST", url=URL)

    events = received(stream())

    streamed_args = joined(events, "response.function_call_arguments")
    done_args = next(e["arguments"] for e in events if e["type"] == "response.function_call_arguments.done")
    assert json.loads(streamed_args) == json.loads(done_args) == {"password": secret, "note": "ok"}


def test_other_fields_of_a_delta_event_are_scanned_with_redaction_on(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    httpx_mock.add_callback(
        answer(lambda e: text_deltas(f"hi {e}", x_note=f"from {INVENTED}")), method="POST", url=URL
    )

    response = stream()

    assert INVENTED not in response.text
    assert joined(received(response), "response.output_text") == f"hi {EMAIL}"


def test_a_stream_that_opens_more_than_256_channels_is_stopped(httpx_mock):
    def build(_e: str) -> List[dict]:
        return [{"type": "response.output_text.delta", "item_id": f"m{i}", "output_index": i, "content_index": 0,
                 "delta": "x"} for i in range(257)]

    httpx_mock.add_callback(answer(build), method="POST", url=URL)

    response = stream()

    assert "shield_stream_aborted" in response.text


def _held_tail_position(events: List[dict]) -> int:
    added = extra_events(events)
    assert len(added) == 1, events
    return added[0]


@pytest.mark.parametrize("closing", ["response.output_item.done", "response.completed", "response.incomplete"])
def test_held_text_is_sent_before_the_event_that_closes_its_item_or_the_response(httpx_mock, closing):
    """No .done for the channel: the item's or the response's end must still release the text first."""
    final = {"type": closing, "output_index": 0, "item": {"type": "message", "id": "msg_1"}} if "item" in closing else {
        "type": closing, "response": {"id": "r"}}
    httpx_mock.add_callback(answer(lambda e: text_deltas(f"hi {e}") + [final]), method="POST", url=URL)

    events = received(stream())

    position = _held_tail_position(events)
    assert events[position + 1]["type"] == closing
    assert joined(events, "response.output_text") == f"hi {EMAIL}"


def test_the_end_of_one_content_part_does_not_release_another_parts_held_text(httpx_mock):
    def build(e: str) -> List[dict]:
        return text_deltas(f"hi {e}", content_index=0) + [
            {"type": "response.content_part.done", "item_id": "msg_1", "output_index": 0, "content_index": 1,
             "part": {"type": "output_text", "text": ""}},
            {"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0, "content_index": 0,
             "text": f"hi {e}"},
        ]

    httpx_mock.add_callback(answer(build), method="POST", url=URL)

    events = received(stream())

    assert events[_held_tail_position(events) + 1]["type"] == "response.output_text.done"


def test_the_output_budget_is_per_event_not_per_stream(httpx_mock, monkeypatch):
    """Many small events that each restore a little: none is refused, however many there are."""
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 1000)
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 8000)

    def build(e: str) -> List[dict]:
        text = " ".join([e] * 20)
        return [{"type": "response.output_text.done", "item_id": f"m{i}", "output_index": i, "content_index": 0,
                 "text": text} for i in range(30)]

    httpx_mock.add_callback(answer(build), method="POST", url=URL)

    response = stream({"X-Shield-Masking-Mode": "STRUCTURAL_TAG"})

    assert "shield_stream_aborted" not in response.text
    texts = [e["text"] for e in received(response)]
    assert texts == [" ".join([EMAIL] * 20)] * 30


@pytest.mark.parametrize("size, stopped", [(60_000, False), (70_000, True)])
def test_one_delta_over_the_window_ceiling_ends_the_stream_as_on_chat(httpx_mock, size, stopped):
    """Documented: a single delta of more than 65,536 characters ends the stream with an error event."""
    httpx_mock.add_callback(
        answer(lambda e: text_deltas("a", item_id="m") + [
            {"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0, "delta": "b" * size},
            {"type": "response.completed", "response": {}},
        ]),
        method="POST", url=URL,
    )

    response = stream()

    assert ("shield_stream_aborted" in response.text) is stopped
    assert ("response.completed" in response.text) is not stopped
