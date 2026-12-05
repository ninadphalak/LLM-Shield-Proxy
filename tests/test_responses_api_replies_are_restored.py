"""OpenAI Responses API replies get the caller's values back, JSON and streamed.

Only Chat Completions and Anthropic shapes were restored. A `/v1/responses` reply kept
`[EMAIL_1]` in its output text, function call arguments, reasoning summaries and refusals,
and every streamed `response.*` event went out with placeholders. Nothing leaked; the reply
was wrong for every Responses API client.

Restoring follows the same rules as for chat replies: only this session's restorable
tokens, split placeholders reassembled across deltas, the held end of a channel released
inside the last delta before its `.done` event, every event under its own `event:` header
with its `sequence_number` unchanged, and sealed `encrypted_content` never touched.
"""

from __future__ import annotations

import copy
import json
from typing import Dict, List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.reply_stubs import encode_named, parse_sse, sse_response, tokens_in

EMAIL = "ines.aldana@example.com"
OTHER = "bruno.keller@example.org"
WIDTHS = [1, 3, 7, 13, 31, None]
UPSTREAM = "https://api.openai.com/v1/responses"
HEADERS = {"Authorization": "Bearer sk-proj-callers-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}

client = TestClient(app)


def _response_object(token: str) -> dict:
    """A completed Responses object as the API returns it, quoting `token` in every text field."""
    return {
        "id": "resp_1",
        "object": "response",
        "created_at": 1764930000,
        "status": "completed",
        "model": "gpt-5",
        "output": [
            {
                "id": "rs_1",
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": f"Mail {token} now"}],
                "content": [{"type": "reasoning_text", "text": f"The user is {token}."}],
                "encrypted_content": f"gAAAAB-sealed-{token}",
            },
            {
                "id": "msg_1",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [
                    {"type": "output_text", "text": f"Sending to {token} [EMAIL_", "annotations": [], "logprobs": []},
                    {"type": "refusal", "refusal": f"I will not share {token}"},
                ],
            },
            {
                "id": "fc_1",
                "type": "function_call",
                "status": "completed",
                "call_id": "call_1",
                "name": "send_email",
                "arguments": json.dumps({"to": token}),
            },
            {"id": "ctc_1", "type": "custom_tool_call", "call_id": "call_2", "name": "shell", "input": f"mail {token}"},
        ],
        "usage": {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30},
    }


def _restored_object() -> dict:
    expected = _response_object(EMAIL)
    # Sealed: goes back exactly as the provider sent it, placeholder and all.
    expected["output"][0]["encrypted_content"] = "SEALED"
    return expected


def _split(token: str):
    cut = len(token) // 2
    return token[:cut], token[cut:]


def _stream_events(token: str) -> List[dict]:
    """A realistic Responses stream: reasoning summary, text, refusal, a function call."""
    head, tail = _split(token)
    final = _response_object(token)
    reasoning, message, call, custom = final["output"]
    seq = iter(range(1000))
    events: List[dict] = []

    def add(event: dict) -> None:
        events.append({**event, "sequence_number": next(seq)})

    in_progress = {**copy.deepcopy(final), "status": "in_progress", "output": []}
    add({"type": "response.created", "response": in_progress})
    add({"type": "response.in_progress", "response": in_progress})
    # 0: reasoning summary, the placeholder split across two deltas.
    add({"type": "response.output_item.added", "output_index": 0, "item": {"id": "rs_1", "type": "reasoning", "summary": []}})
    ids = {"item_id": "rs_1", "output_index": 0, "summary_index": 0}
    add({"type": "response.reasoning_summary_part.added", **ids, "part": {"type": "summary_text", "text": ""}})
    add({"type": "response.reasoning_summary_text.delta", **ids, "delta": "Mail " + head})
    add({"type": "response.reasoning_summary_text.delta", **ids, "delta": tail + " now"})
    add({"type": "response.reasoning_summary_text.done", **ids, "text": f"Mail {token} now"})
    add({"type": "response.reasoning_summary_part.done", **ids, "part": reasoning["summary"][0]})
    add({"type": "response.output_item.done", "output_index": 0, "item": reasoning})
    # 1: a message whose text ends on the start of a placeholder, then a refusal part.
    add({"type": "response.output_item.added", "output_index": 1, "item": {**message, "status": "in_progress", "content": []}})
    ids = {"item_id": "msg_1", "output_index": 1, "content_index": 0}
    add({"type": "response.content_part.added", **ids, "part": {"type": "output_text", "text": "", "annotations": []}})
    add({"type": "response.output_text.delta", **ids, "delta": "Sending to " + head, "logprobs": []})
    add({"type": "response.output_text.delta", **ids, "delta": tail + " [EMAIL_", "logprobs": []})
    add({"type": "response.output_text.done", **ids, "text": f"Sending to {token} [EMAIL_", "logprobs": []})
    add({"type": "response.content_part.done", **ids, "part": message["content"][0]})
    ids = {"item_id": "msg_1", "output_index": 1, "content_index": 1}
    add({"type": "response.content_part.added", **ids, "part": {"type": "refusal", "refusal": ""}})
    add({"type": "response.refusal.delta", **ids, "delta": "I will not share " + head})
    add({"type": "response.refusal.delta", **ids, "delta": tail})
    add({"type": "response.refusal.done", **ids, "refusal": f"I will not share {token}"})
    add({"type": "response.content_part.done", **ids, "part": message["content"][1]})
    add({"type": "response.output_item.done", "output_index": 1, "item": message})
    # 2: function call arguments, split inside the placeholder.
    add({"type": "response.output_item.added", "output_index": 2, "item": {**call, "status": "in_progress", "arguments": ""}})
    ids = {"item_id": "fc_1", "output_index": 2}
    args = call["arguments"]
    cut = args.index(token) + len(head)
    add({"type": "response.function_call_arguments.delta", **ids, "delta": args[:cut]})
    add({"type": "response.function_call_arguments.delta", **ids, "delta": args[cut:]})
    add({"type": "response.function_call_arguments.done", **ids, "arguments": args})
    add({"type": "response.output_item.done", "output_index": 2, "item": call})
    # 3: a custom tool call's free-form input.
    add({"type": "response.output_item.added", "output_index": 3, "item": {**custom, "input": ""}})
    ids = {"item_id": "ctc_1", "output_index": 3}
    add({"type": "response.custom_tool_call_input.delta", **ids, "delta": "mail " + head})
    add({"type": "response.custom_tool_call_input.delta", **ids, "delta": tail})
    add({"type": "response.custom_tool_call_input.done", **ids, "input": f"mail {token}"})
    add({"type": "response.output_item.done", "output_index": 3, "item": custom})
    add({"type": "response.completed", "response": final})
    return events


def _echo(reply_for_token, stream: bool, width: Optional[int] = None):
    """A stub provider: checks the request was redacted, answers quoting the caller's token."""

    def callback(request: httpx.Request) -> httpx.Response:
        forwarded = request.content.decode()
        assert EMAIL not in forwarded
        token = tokens_in(forwarded)[0]
        if stream:
            return sse_response(encode_named(reply_for_token(token)), width)
        return httpx.Response(200, json=reply_for_token(token))

    return callback


def _post(stream: bool, extra_headers: Optional[Dict[str, str]] = None):
    return client.post(
        "/v1/responses",
        headers={**HEADERS, **(extra_headers or {})},
        json={"model": "gpt-5", "input": f"Email {EMAIL} the report", "stream": stream},
    )


def _unseal(body: dict) -> dict:
    body["output"][0]["encrypted_content"] = "SEALED" if "sealed" in body["output"][0]["encrypted_content"] else "TOUCHED"
    return body


@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_a_json_responses_reply_is_restored_in_every_text_field(httpx_mock, monkeypatch, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    httpx_mock.add_callback(_echo(_response_object, stream=False), method="POST", url=UPSTREAM)

    response = _post(stream=False)

    assert response.status_code == 200, response.text
    body = response.json()
    assert "[EMAIL_1]" in body["output"][0]["encrypted_content"], "sealed reasoning was rewritten"
    assert _unseal(body) == _restored_object()


def _restored_events(text: str) -> List[dict]:
    """Every event of a Responses stream, each checked to carry its own header."""
    bodies = []
    for name, data in parse_sse(text):
        body = json.loads(data)
        assert name == body["type"], f"header {name} over a {body['type']} body"
        bodies.append(body)
    return bodies


def _deltas(bodies: List[dict], event_type: str, **ids) -> str:
    return "".join(
        b["delta"] for b in bodies if b["type"] == event_type and all(b.get(k) == v for k, v in ids.items())
    )


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_a_streamed_responses_reply_is_restored_event_by_event(httpx_mock, monkeypatch, width, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    httpx_mock.add_callback(_echo(_stream_events, stream=True, width=width), method="POST", url=UPSTREAM)

    response = _post(stream=True)

    assert response.status_code == 200, response.text
    bodies = _restored_events(response.text)
    upstream = _stream_events("[EMAIL_1]")
    # Same events, same order, same sequence numbers: nothing inserted, nothing dropped.
    assert [(b["type"], b["sequence_number"]) for b in bodies] == [(e["type"], e["sequence_number"]) for e in upstream]
    # Deltas, reassembled, carry the caller's value; the held end of the text leaves too.
    assert _deltas(bodies, "response.reasoning_summary_text.delta") == f"Mail {EMAIL} now"
    assert _deltas(bodies, "response.output_text.delta") == f"Sending to {EMAIL} [EMAIL_"
    assert _deltas(bodies, "response.refusal.delta") == f"I will not share {EMAIL}"
    assert json.loads(_deltas(bodies, "response.function_call_arguments.delta")) == {"to": EMAIL}
    assert _deltas(bodies, "response.custom_tool_call_input.delta") == f"mail {EMAIL}"
    # The .done events and the final response repeat the full, restored text.
    by_type = {b["type"]: b for b in bodies}
    assert by_type["response.output_text.done"]["text"] == f"Sending to {EMAIL} [EMAIL_"
    assert by_type["response.refusal.done"]["refusal"] == f"I will not share {EMAIL}"
    assert json.loads(by_type["response.function_call_arguments.done"]["arguments"]) == {"to": EMAIL}
    assert by_type["response.reasoning_summary_part.done"]["part"]["text"] == f"Mail {EMAIL} now"
    completed = by_type["response.completed"]["response"]
    assert "[EMAIL_1]" in completed["output"][0]["encrypted_content"]
    assert _unseal(completed) == _restored_object()


def test_a_stream_cut_after_the_last_delta_still_delivers_the_held_end(httpx_mock):
    """No .done, no response.completed: the held end leaves inside the last delta."""

    def callback(request: httpx.Request) -> httpx.Response:
        token = tokens_in(request.content.decode())[0]
        events = [e for e in _stream_events(token) if e["sequence_number"] <= 12]
        assert events[-1]["type"] == "response.output_text.delta"
        return sse_response(encode_named(events), 5)

    httpx_mock.add_callback(callback, method="POST", url=UPSTREAM)

    bodies = _restored_events(_post(stream=True).text)

    assert _deltas(bodies, "response.output_text.delta") == f"Sending to {EMAIL} [EMAIL_"
    assert [b["sequence_number"] for b in bodies] == list(range(13))


def test_held_text_still_arrives_when_an_annotation_comes_before_the_done_event(httpx_mock):
    """Another event between the last delta and `.done`: the held end gets a delta of its own."""

    def callback(request: httpx.Request) -> httpx.Response:
        token = tokens_in(request.content.decode())[0]
        events = _stream_events(token)
        done_at = next(i for i, e in enumerate(events) if e["type"] == "response.output_text.done")
        annotation = {
            "type": "response.output_text.annotation.added",
            "item_id": "msg_1",
            "output_index": 1,
            "content_index": 0,
            "annotation_index": 0,
            "annotation": {"type": "url_citation", "url": "https://example.com", "title": "t", "start_index": 0, "end_index": 1},
            "sequence_number": events[done_at]["sequence_number"],
        }
        return sse_response(encode_named(events[:done_at] + [annotation] + events[done_at:]), 7)

    httpx_mock.add_callback(callback, method="POST", url=UPSTREAM)

    bodies = _restored_events(_post(stream=True).text)

    assert _deltas(bodies, "response.output_text.delta") == f"Sending to {EMAIL} [EMAIL_"
    sequence = [b["sequence_number"] for b in bodies]
    assert sequence == sorted(sequence)
    kinds = [b["type"] for b in bodies]
    assert kinds.index("response.output_text.annotation.added") < kinds.index("response.output_text.done")


def test_a_value_the_model_made_up_is_redacted_and_the_callers_is_restored(httpx_mock, monkeypatch):
    """With response redaction on, restored values are never redacted again, in any event."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    invented = "zed.quinn@example.net"

    def events_for(token: str) -> List[dict]:
        events = _stream_events(token)
        for event in events:
            if event["type"] == "response.output_text.delta" and event["delta"].startswith("Sending"):
                event["delta"] = f"Copy {invented}. " + event["delta"]
            if event["type"] == "response.output_text.done":
                event["text"] = f"Copy {invented}. " + event["text"]
        return events

    httpx_mock.add_callback(_echo(events_for, stream=True, width=11), method="POST", url=UPSTREAM)

    response = _post(stream=True)

    assert invented not in response.text
    bodies = _restored_events(response.text)
    text = _deltas(bodies, "response.output_text.delta")
    assert text.startswith("Copy [") and text.endswith(f"Sending to {EMAIL} [EMAIL_")
    done = next(b for b in bodies if b["type"] == "response.output_text.done")
    assert done["text"].startswith("Copy [") and done["text"].endswith(f"Sending to {EMAIL} [EMAIL_")


def test_under_fail_open_a_kept_back_delta_is_written_before_the_raw_remainder(httpx_mock, monkeypatch):
    """A failure after a delta was kept back: the delta goes out, then the rest unrestored, in order."""
    from llm_shield_proxy.streaming import streaming

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    def broken(event, restore, restore_json):
        if event["type"] == "response.output_text.done":
            raise RuntimeError("simulated")
        streaming_restore(event, restore, restore_json)

    streaming_restore = streaming.restore_responses_event
    monkeypatch.setattr(streaming, "restore_responses_event", broken)
    httpx_mock.add_callback(_echo(_stream_events, stream=True, width=None), method="POST", url=UPSTREAM)

    text = _post(stream=True).text

    events = parse_sse(text)
    upstream = _stream_events("[EMAIL_1]")
    assert [json.loads(data)["sequence_number"] for _, data in events] == [e["sequence_number"] for e in upstream]
    bodies = [json.loads(data) for _, data in events]
    assert _deltas(bodies, "response.output_text.delta") == f"Sending to {EMAIL} [EMAIL_"


def test_a_placeholder_from_another_session_is_not_restored(httpx_mock):
    """Restoring is scoped to the caller's own session: another session's token stays text."""
    # Session A sends two addresses, so its vault holds [EMAIL_1] and [EMAIL_2].
    httpx_mock.add_response(method="POST", url=UPSTREAM, json=_response_object("x"))
    first = client.post(
        "/v1/responses",
        headers={**HEADERS, "X-Session-ID": "session-a"},
        json={"model": "gpt-5", "input": f"Email {OTHER} and {EMAIL}"},
    )
    assert first.status_code == 200

    # Session B sends one address; its model invents [EMAIL_2], which only A's vault knows.
    def callback(request: httpx.Request) -> httpx.Response:
        assert tokens_in(request.content.decode()) == ["[EMAIL_1]"]
        return httpx.Response(200, json=_response_object("[EMAIL_2]"))

    httpx_mock.add_callback(callback, method="POST", url=UPSTREAM)
    second = client.post(
        "/v1/responses",
        headers={**HEADERS, "X-Session-ID": "session-b"},
        json={"model": "gpt-5", "input": "Email jo.park@example.net"},
    )

    text = json.dumps(second.json())
    assert EMAIL not in text and OTHER not in text
    assert "[EMAIL_2]" in second.json()["output"][1]["content"][0]["text"]


def test_an_unparseable_event_passes_through_unchanged(httpx_mock):
    def callback(request: httpx.Request) -> httpx.Response:
        token = tokens_in(request.content.decode())[0]
        raw = encode_named(_stream_events(token)[:3]) + f"event: response.output_text.delta\ndata: {{not json {token}\n\n".encode()
        return sse_response(raw)

    httpx_mock.add_callback(callback, method="POST", url=UPSTREAM)

    text = _post(stream=True).text

    assert "data: {not json [EMAIL_1]" in text


def test_a_chat_completions_reply_is_unchanged(httpx_mock):
    """Normal chat traffic takes the same path as before."""

    def callback(request: httpx.Request) -> httpx.Response:
        token = tokens_in(request.content.decode())[0]
        return httpx.Response(
            200,
            json={"id": "c", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": f"Hi {token}"}, "finish_reason": "stop"}]},
        )

    httpx_mock.add_callback(callback, method="POST", url="https://api.openai.com/v1/chat/completions")

    response = client.post(
        "/v1/chat/completions",
        headers=HEADERS,
        json={"model": "gpt-5", "messages": [{"role": "user", "content": f"Email {EMAIL}"}]},
    )

    assert response.json()["choices"][0]["message"]["content"] == f"Hi {EMAIL}"


def test_the_openai_sdk_reads_the_restored_stream(httpx_mock):
    """The restored stream, fed to the official SDK's Responses stream reader."""
    openai = pytest.importorskip("openai", reason="the SDK parse check needs the openai package")
    httpx_mock.add_callback(_echo(_stream_events, stream=True, width=7), method="POST", url=UPSTREAM)
    raw = _post(stream=True).content

    sdk = openai.OpenAI(
        api_key="sk-test",
        base_url="https://proxy.invalid/v1",
        http_client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=raw))),
    )
    with sdk.responses.stream(model="gpt-5", input="x") as stream:
        text = "".join(event.delta for event in stream if event.type == "response.output_text.delta")
        final = stream.get_final_response()

    assert text == f"Sending to {EMAIL} [EMAIL_"
    assert final.output_text == f"Sending to {EMAIL} [EMAIL_"
    assert json.loads(final.output[2].arguments) == {"to": EMAIL}
