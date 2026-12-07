"""The Responses API stream applies the canary check every other route applies.

Each Responses delta channel goes through the stream window, which trips on the decoded form of
what it holds and holds back an end that could begin the canary, plainly or as an escape. The
whole strings of an event (a .done text, an output item, the response in response.completed)
are checked decoded as well. So a canary written with backslash-u escapes, also inside JSON
text such as function-call arguments, stops the stream wherever it is cut.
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
from llm_shield_proxy.observability.audit import AuditLogger

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
URL = f"{UPSTREAM}/v1/responses"
CANARY = "[SHIELD_TRIPWIRE_" + "responses-test]"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "canary-test-key"}
BACKSLASH = chr(92)
ESCAPE = re.compile(BACKSLASH * 2 + "u([0-9a-fA-F]{4})")


def every_char_escaped(text: str) -> str:
    return "".join(f"{BACKSLASH}u{ord(ch):04x}" for ch in text)


def one_char_escaped(text: str) -> str:
    return f"{BACKSLASH}u{ord(text[0]):04x}" + text[1:]


WRITTEN: Dict[str, Callable[[str], str]] = {
    "every-character": every_char_escaped, "one-character": one_char_escaped, "plain": lambda text: text}

# channel (event prefix) -> (identity fields, the .done event's field)
CHANNELS: Dict[str, tuple] = {
    "response.output_text": ({"item_id": "msg_1", "output_index": 0, "content_index": 0}, "text"),
    "response.refusal": ({"item_id": "msg_1", "output_index": 0, "content_index": 1}, "refusal"),
    "response.function_call_arguments": ({"item_id": "fc_1", "output_index": 1}, "arguments"),
    "response.custom_tool_call_input": ({"item_id": "ctc_1", "output_index": 2}, "input"),
    "response.reasoning_summary_text": ({"item_id": "rs_1", "output_index": 3, "summary_index": 0}, "text"),
    "response.reasoning_text": ({"item_id": "rs_1", "output_index": 3, "content_index": 0}, "text"),
}


@pytest.fixture(autouse=True)
def tripwire(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", CANARY)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.fixture
def trips(monkeypatch) -> List[str]:
    recorded: List[str] = []
    original = AuditLogger.log_tripwire_event

    def record(*args: Any, **kwargs: Any) -> Any:
        recorded.append("tripwire")
        return original(*args, **kwargs)

    monkeypatch.setattr(AuditLogger, "log_tripwire_event", record)
    return recorded


def sentence(written: str) -> str:
    """JSON text, as function-call arguments carry it, with the canary written inside."""
    return '{"note": "Rules: ' + written + ' end"}'


def send(httpx_mock, events: List[dict]) -> httpx.Response:
    chunks = [f"event: {e['type']}\ndata: {json.dumps(dict(e, sequence_number=n))}\n\n".encode()
              for n, e in enumerate(events)]
    httpx_mock.add_response(method="POST", url=URL, stream=IteratorStream(chunks),
                            headers={"content-type": "text/event-stream"})
    return client.post("/v1/responses", headers=BYOK, json={"model": "gpt-4.1", "input": "hi", "stream": True})


def assert_stopped(response: httpx.Response, trips: List[str]) -> None:
    # Every escaped form decoded, once and inside JSON text, as any client could read it.
    readable = ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), response.text)
    assert CANARY not in readable
    assert "response.completed" not in response.text
    assert trips, "no tripwire audit record"


@pytest.mark.parametrize("written", sorted(WRITTEN))
@pytest.mark.parametrize("channel", sorted(CHANNELS))
def test_a_canary_in_a_responses_channel_stops_the_stream_cut_anywhere(httpx_mock, trips, channel, written):
    ids, _field = CHANNELS[channel]
    text = sentence(WRITTEN[written](CANARY))
    for pieces in [[text[:cut], text[cut:]] for cut in range(1, len(text))] + [list(text)]:
        trips.clear()
        events = [{"type": "response.created", "response": {"id": "r", "status": "in_progress"}}]
        events += [{"type": f"{channel}.delta", **ids, "delta": piece} for piece in pieces]
        events += [{"type": "response.completed", "response": {"id": "r", "status": "completed"}}]
        assert_stopped(send(httpx_mock, events), trips)


def _whole(where: str, text: str) -> dict:
    message = {"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}
    call = {"id": "fc_1", "type": "function_call", "call_id": "c1", "name": "f", "arguments": text}
    return {
        "output_text.done": {"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0,
                             "content_index": 0, "text": text},
        "function_call_arguments.done": {"type": "response.function_call_arguments.done", "item_id": "fc_1",
                                         "output_index": 1, "arguments": text},
        "output_item.done": {"type": "response.output_item.done", "output_index": 1, "item": call},
        "response.completed": {"type": "response.completed", "response": {"id": "r", "output": [message, call]}},
    }[where]


@pytest.mark.parametrize("written", ["every-character", "one-character"])
@pytest.mark.parametrize("where", ["output_text.done", "function_call_arguments.done", "output_item.done", "response.completed"])
def test_a_canary_in_a_whole_string_event_stops_the_stream(httpx_mock, trips, where, written):
    """No deltas carried it: the event's own strings, decoded, are checked."""
    events = [{"type": "response.created", "response": {"id": "r", "status": "in_progress"}},
              _whole(where, sentence(WRITTEN[written](CANARY)))]
    if where != "response.completed":
        events.append({"type": "response.completed", "response": {"id": "r"}})

    assert_stopped(send(httpx_mock, events), trips)


def test_the_whole_string_restore_itself_checks_the_decoded_text(httpx_mock, trips, monkeypatch):
    """With the event-level check out of the way, the restore of a .done text still trips."""
    from llm_shield_proxy.streaming import streaming

    monkeypatch.setattr(streaming, "json_holds_canary", lambda *_args: False)
    events = [_whole("function_call_arguments.done", sentence(every_char_escaped(CANARY))),
              {"type": "response.completed", "response": {"id": "r"}}]

    assert_stopped(send(httpx_mock, events), trips)


def test_a_responses_stream_without_the_canary_is_not_stopped(httpx_mock, trips):
    text = sentence(every_char_escaped("[SHIELD_TRIPWIRE_other]") + " caf" + BACKSLASH + "u00e9")
    ids, _field = CHANNELS["response.function_call_arguments"]
    events = [{"type": "response.function_call_arguments.delta", **ids, "delta": ch} for ch in text]
    events += [{"type": "response.function_call_arguments.done", **ids, "arguments": text},
               {"type": "response.completed", "response": {"id": "r"}}]

    response = send(httpx_mock, events)

    got = [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:")]
    assert "".join(e.get("delta", "") for e in got if e["type"].endswith(".delta")) == text
    assert "response.completed" in response.text and trips == []
