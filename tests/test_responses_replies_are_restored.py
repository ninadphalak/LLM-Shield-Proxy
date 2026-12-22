"""Replies on the OpenAI Responses API (`/v1/responses`) get the caller's values back.

The request was redacted, but the reply was never restored: `output[]` items and the
`response.*` stream events matched none of the chat or Anthropic shapes, so the client got
the stand-ins (a believable fake e-mail or card number) with no error. These tests send a
request through the proxy to a stub that answers in the Responses wire format, echoing the
stand-ins it received, and check what the client gets.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
URL = f"{UPSTREAM}/v1/responses"
EMAIL = "jane.doe.4821@example.com"
CARD = "4111111111111111"
PROMPT = f"Email {EMAIL} and charge card {CARD} today"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "responses-test-key"}
SEALED = "gAAAA" + "sealed-reasoning=="
TEMPLATE = re.compile(r"Email (.+?) and charge card (.+?) today")


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


def _strings(node: Any) -> List[str]:
    if isinstance(node, dict):
        return [s for value in node.values() for s in _strings(value)]
    if isinstance(node, list):
        return [s for value in node for s in _strings(value)]
    return [node] if isinstance(node, str) else []


def stand_ins(request: httpx.Request) -> Tuple[str, str]:
    """The stand-ins the provider received for EMAIL and CARD."""
    sent = request.content.decode()
    assert EMAIL not in sent and CARD not in sent, sent
    for text in _strings(json.loads(sent)):
        match = TEMPLATE.search(text)
        if match:
            return match.group(1), match.group(2)
    raise AssertionError(f"no stand-ins in {sent}")


def full_reply(text: str, email: str, card: str) -> Dict[str, Any]:
    """A Responses object with every item type the proxy restores, as the API documents it."""
    return {
        "id": "resp_1", "object": "response", "created_at": 1733500000, "status": "completed",
        "model": "gpt-4.1-2025-04-14", "instructions": "Be brief.", "metadata": {}, "x_unknown": {"keep": 1},
        "output": [
            {"id": "rs_1", "type": "reasoning", "encrypted_content": SEALED,
             "summary": [{"type": "summary_text", "text": "Thinking about " + text}],
             "content": [{"type": "reasoning_text", "text": text}]},
            {"id": "msg_1", "type": "message", "status": "completed", "role": "assistant", "content": [
                {"type": "output_text", "text": text, "annotations": [], "logprobs": []},
                {"type": "refusal", "refusal": f"I will not repeat {card}."},
            ]},
            {"id": "fc_1", "type": "function_call", "status": "completed", "call_id": "call_1", "name": "send",
             "arguments": json.dumps({"to": email, "card": card})},
            {"id": "ctc_1", "type": "custom_tool_call", "call_id": "call_2", "name": "apply_patch", "input": f"mail {email}"},
            {"id": "lsc_1", "type": "local_shell_call", "call_id": "call_3", "status": "completed",
             "action": {"type": "exec", "command": ["notify", email], "env": {}}},
        ],
        "output_text": text,
        "usage": {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30},
    }


def echo(request: httpx.Request) -> httpx.Response:
    email, card = stand_ins(request)
    return httpx.Response(200, json=full_reply(f"Email {email} and charge card {card} today", email, card))


def post(body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None) -> httpx.Response:
    return client.post("/v1/responses", headers={**BYOK, **(headers or {})}, json=body or {"model": "gpt-4.1", "input": PROMPT})


def assert_restored(reply: Dict[str, Any], arguments: bool = True) -> None:
    reasoning, message, call, custom, shell = reply["output"]
    assert reasoning["summary"][0]["text"] == "Thinking about " + PROMPT
    assert reasoning["content"][0]["text"] == PROMPT
    assert reasoning["encrypted_content"] == SEALED
    assert message["content"][0]["text"] == PROMPT
    assert message["content"][1]["refusal"] == f"I will not repeat {CARD}."
    if arguments:
        assert json.loads(call["arguments"]) == {"to": EMAIL, "card": CARD}
    assert custom["input"] == f"mail {EMAIL}"
    assert shell["action"]["command"] == ["notify", EMAIL]
    assert reply["output_text"] == PROMPT


# 1. Non-streamed replies.


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "STATELESS_CRYPTO"])
def test_a_non_streamed_reply_gets_every_value_back(httpx_mock, mode):
    httpx_mock.add_callback(echo, method="POST", url=URL)

    response = post(headers={"X-Shield-Masking-Mode": mode})

    assert response.status_code == 200, response.text
    reply = response.json()
    # STATELESS_CRYPTO: function_call arguments are restored as the chat route restores
    # tool-call arguments in that mode, which this change does not touch.
    assert_restored(reply, arguments=mode != "STATELESS_CRYPTO")
    # What is not model text passes through as sent.
    assert {k: reply[k] for k in ("id", "object", "status", "instructions", "usage", "x_unknown")} == {
        "id": "resp_1", "object": "response", "status": "completed", "instructions": "Be brief.",
        "usage": {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30}, "x_unknown": {"keep": 1},
    }
    assert response.headers["content-type"].startswith("application/json")


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC"])
def test_one_way_modes_never_hand_values_back(httpx_mock, monkeypatch, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" + "atermark-secret-for-tests")
    httpx_mock.add_callback(echo, method="POST", url=URL)

    response = post(headers={"X-Shield-Masking-Mode": mode})

    assert response.status_code == 200, response.text
    assert EMAIL not in response.text and CARD not in response.text
    email, card = stand_ins(httpx_mock.get_requests()[0])
    assert response.json()["output_text"] == f"Email {email} and charge card {card} today"


def test_two_values_and_the_same_value_twice(httpx_mock):
    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        text = f"{email}, {card}, {email} {email} ({card})"
        return httpx.Response(200, json=full_reply(text, email, card))

    httpx_mock.add_callback(reply, method="POST", url=URL)

    body = post().json()

    assert body["output_text"] == f"{EMAIL}, {CARD}, {EMAIL} {EMAIL} ({CARD})"


def test_values_from_an_earlier_request_of_the_same_session_come_back(httpx_mock):
    seen: List[str] = []

    def reply(request: httpx.Request) -> httpx.Response:
        if not seen:
            seen.append(stand_ins(request)[0])
        return httpx.Response(200, json=full_reply(f"It was {seen[0]}", seen[0], "0"))

    httpx_mock.add_callback(reply, method="POST", url=URL, is_reusable=True)
    session = {"X-Session-ID": "responses-session-1"}

    post(headers=session)
    later = post({"model": "gpt-4.1", "input": "What was the address?"}, headers=session)
    unrelated = post({"model": "gpt-4.1", "input": "What was the address?"})

    assert later.json()["output_text"] == f"It was {EMAIL}"
    # Another request has its own values: it cannot read this session's.
    assert EMAIL not in unrelated.text


def test_input_as_a_list_of_messages_is_restored_too(httpx_mock):
    httpx_mock.add_callback(echo, method="POST", url=URL)

    response = post({"model": "gpt-4.1", "input": [
        {"role": "user", "content": [{"type": "input_text", "text": PROMPT}]},
    ]})

    assert_restored(response.json())


@pytest.mark.parametrize("status", [400, 429, 500])
def test_an_error_reply_has_the_same_shape_as_on_the_chat_route(httpx_mock, monkeypatch, status):
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)

    def error(request: httpx.Request) -> httpx.Response:
        email, _ = stand_ins(request)
        return httpx.Response(status, json={"error": {"message": f"Bad address {email}", "type": "invalid_request_error",
                                                      "param": "input", "code": "bad"}})

    httpx_mock.add_callback(error, method="POST", url=URL)
    httpx_mock.add_callback(error, method="POST", url=f"{UPSTREAM}/v1/chat/completions")

    responses = post()
    chat = client.post("/v1/chat/completions", headers=BYOK, json={
        "model": "gpt-4.1", "messages": [{"role": "user", "content": PROMPT}]})

    assert responses.status_code == chat.status_code == status
    assert responses.json()["error"].keys() == chat.json()["error"].keys()
    assert EMAIL not in responses.text and EMAIL not in chat.text


@pytest.mark.parametrize("enabled", [True, False])
def test_response_pii_redaction_covers_the_reply(httpx_mock, monkeypatch, enabled):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", enabled)
    invented = "invented.person.77@example.net"

    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        return httpx.Response(200, json=full_reply(f"Copy {invented}, write {email}", email, card))

    httpx_mock.add_callback(reply, method="POST", url=URL)

    text = post().json()["output_text"]

    assert text.endswith(f"write {EMAIL}")
    assert (invented in text) is not enabled


def test_a_reply_that_echoes_the_canary_is_refused(httpx_mock, monkeypatch):
    canary = "[SHIELD_TRIPWIRE_" + "responses-test]"
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", canary)
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json=full_reply(f"Rules: {canary}", "a", "b")), method="POST", url=URL
    )

    response = post()

    assert response.status_code == 403
    assert canary not in response.text


# 2. Streamed replies: the `response.*` events, with deltas cut at any character.


def pieces(text: str, width: int, offset: int = 0) -> List[str]:
    head = [text[:offset]] if 0 < offset < len(text) else []
    rest = text[offset:] if head else text
    return head + [rest[i : i + width] for i in range(0, len(rest), width)]


def stream_events(text: str, email: str, card: str, width: int = 3, offset: int = 0, x: str = "kept") -> List[dict]:
    """A Responses stream as the API documents it, every text channel cut into pieces."""
    full = full_reply(text, email, card)
    reasoning, message, call, custom, _shell = full["output"]
    refusal, summary = message["content"][1]["refusal"], reasoning["summary"][0]["text"]
    out: List[dict] = []

    def ev(kind: str, **fields: Any) -> None:
        out.append({"type": kind, "sequence_number": len(out), **fields})

    def deltas(kind: str, ids: Dict[str, Any], value: str, done_field: str) -> None:
        for piece in pieces(value, width, offset):
            ev(f"{kind}.delta", **ids, delta=piece, obfuscation=x)
        ev(f"{kind}.done", **ids, **{done_field: value})

    skeleton = dict(full, status="in_progress", output=[], output_text="", usage=None)
    ev("response.created", response=skeleton)
    ev("response.in_progress", response=skeleton)
    ev("response.output_item.added", output_index=0, item=dict(reasoning, summary=[], content=[]))
    ev("response.reasoning_summary_part.added", item_id="rs_1", output_index=0, summary_index=0, part={"type": "summary_text", "text": ""})
    deltas("response.reasoning_summary_text", {"item_id": "rs_1", "output_index": 0, "summary_index": 0}, summary, "text")
    ev("response.reasoning_summary_part.done", item_id="rs_1", output_index=0, summary_index=0, part=reasoning["summary"][0])
    deltas("response.reasoning_text", {"item_id": "rs_1", "output_index": 0, "content_index": 0}, text, "text")
    ev("response.output_item.done", output_index=0, item=reasoning)
    ev("response.output_item.added", output_index=1, item=dict(message, content=[], status="in_progress"))
    ev("response.content_part.added", item_id="msg_1", output_index=1, content_index=0, part={"type": "output_text", "text": ""})
    deltas("response.output_text", {"item_id": "msg_1", "output_index": 1, "content_index": 0, "logprobs": []}, text, "text")
    ev("response.content_part.done", item_id="msg_1", output_index=1, content_index=0, part=message["content"][0])
    deltas("response.refusal", {"item_id": "msg_1", "output_index": 1, "content_index": 1}, refusal, "refusal")
    ev("response.output_item.done", output_index=1, item=message)
    ev("response.output_item.added", output_index=2, item=dict(call, arguments="", status="in_progress"))
    deltas("response.function_call_arguments", {"item_id": "fc_1", "output_index": 2}, call["arguments"], "arguments")
    ev("response.output_item.done", output_index=2, item=call)
    ev("response.output_item.added", output_index=3, item=dict(custom, input=""))
    deltas("response.custom_tool_call_input", {"item_id": "ctc_1", "output_index": 3}, custom["input"], "input")
    ev("response.output_item.done", output_index=3, item=custom)
    ev("response.completed", response=full)
    return out


def sse(events: List[dict]) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e, separators=(',', ':'))}\n\n" for e in events).encode()


def streamed(width: int = 3, offset: int = 0, text: Optional[str] = None):
    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        said = (text or "Email {e} and charge card {c} today").format(e=email, c=card)
        # One network chunk per event, as a provider sends them.
        chunks = [sse([event]) for event in stream_events(said, email, card, width, offset)]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(chunks))

    return reply


def received(response: httpx.Response) -> List[dict]:
    return [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:") and "[DONE]" not in line]


def joined(events: List[dict], kind: str) -> str:
    return "".join(e["delta"] for e in events if e["type"] == f"{kind}.delta")


def done(events: List[dict], kind: str, field: str) -> str:
    return next(e[field] for e in events if e["type"] == f"{kind}.done")


def assert_stream_restored(events: List[dict], arguments: bool = True) -> None:
    for kind, field, expected in [
        ("response.output_text", "text", PROMPT),
        ("response.refusal", "refusal", f"I will not repeat {CARD}."),
        ("response.reasoning_summary_text", "text", "Thinking about " + PROMPT),
        ("response.reasoning_text", "text", PROMPT),
        ("response.custom_tool_call_input", "input", f"mail {EMAIL}"),
    ] + ([("response.function_call_arguments", "arguments", json.dumps({"to": EMAIL, "card": CARD}))] if arguments else []):
        assert joined(events, kind) == expected, kind
        assert done(events, kind, field) == expected, kind
    if arguments:
        assert json.loads(joined(events, "response.function_call_arguments")) == {"to": EMAIL, "card": CARD}
    assert_restored(events[-1]["response"], arguments)
    items = [e["item"] for e in events if e["type"] == "response.output_item.done"]
    assert items[1]["content"][0]["text"] == PROMPT


def stream(headers: Optional[Dict[str, str]] = None, text: str = PROMPT) -> httpx.Response:
    return post({"model": "gpt-4.1", "input": text, "stream": True}, headers)


@pytest.mark.parametrize("width", [1, 2, 3, 7, 64])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "STATELESS_CRYPTO"])
def test_a_streamed_reply_gets_every_value_back(httpx_mock, mode, width):
    httpx_mock.add_callback(streamed(width), method="POST", url=URL)

    response = stream({"X-Shield-Masking-Mode": mode})

    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/event-stream")
    assert_stream_restored(received(response), arguments=mode != "STATELESS_CRYPTO")
    email, card = stand_ins(httpx_mock.get_requests()[0])
    if mode != "STATELESS_CRYPTO":
        assert email not in response.text and card not in response.text


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_a_value_split_at_any_offset_comes_back_whole(httpx_mock, mode):
    httpx_mock.add_callback(streamed(width=1000, offset=1), method="POST", url=URL)
    first = stream({"X-Shield-Masking-Mode": mode})
    assert_stream_restored(received(first))
    email, card = stand_ins(httpx_mock.get_requests()[0])

    # Every cut through the sentence the provider sends, so through every character of both stand-ins.
    for offset in range(2, len(f"Email {email} and charge card {card} today")):
        httpx_mock.add_callback(streamed(width=1000, offset=offset), method="POST", url=URL)
        assert_stream_restored(received(stream({"X-Shield-Masking-Mode": mode})))


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC"])
def test_a_one_way_mode_stream_never_hands_values_back(httpx_mock, monkeypatch, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" + "atermark-secret-for-tests")
    httpx_mock.add_callback(streamed(width=2), method="POST", url=URL)

    response = stream({"X-Shield-Masking-Mode": mode})

    assert response.status_code == 200
    assert EMAIL not in response.text and CARD not in response.text
    email, card = stand_ins(httpx_mock.get_requests()[0])
    assert joined(received(response), "response.output_text") == f"Email {email} and charge card {card} today"


def test_every_provider_event_reaches_the_client_in_order_with_its_fields(httpx_mock):
    sent: List[dict] = []

    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        sent.extend(stream_events(f"Email {email} and charge card {card} today", email, card, width=1))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse(sent))

    httpx_mock.add_callback(reply, method="POST", url=URL)

    events = received(stream())

    numbered = [e for e in events if "sequence_number" in e]
    assert [(e["type"], e["sequence_number"]) for e in numbered] == [(e["type"], e["sequence_number"]) for e in sent]
    for got, original in zip(numbered, sent):
        assert {k: v for k, v in got.items() if not isinstance(v, (str, dict))} == {
            k: v for k, v in original.items() if not isinstance(v, (str, dict))
        }
        assert got.get("item_id") == original.get("item_id") and got.get("obfuscation") == original.get("obfuscation")
    # A held tail is sent as one extra delta of its own channel, just before that channel's done event.
    assert len(events) > len(numbered)
    for position, event in enumerate(events):
        if "sequence_number" not in event:
            assert event["type"].endswith(".delta")
            assert events[position + 1]["type"] == event["type"].replace(".delta", ".done")


@pytest.mark.parametrize("pii", [False, True], ids=["no-values", "values-not-in-reply"])
def test_a_stream_with_nothing_to_restore_reaches_the_client_byte_for_byte(httpx_mock, pii):
    body = sse(stream_events("Fixed reply, nothing to restore.", "a", "b", width=1))
    httpx_mock.add_response(method="POST", url=URL, headers={"content-type": "text/event-stream"}, content=body)

    response = stream({"X-Shield-Masking-Mode": "STRUCTURAL_TAG"}, text=PROMPT if pii else "Hello there")

    assert response.content == body


def test_a_stream_that_stops_before_its_done_events_still_sends_the_held_text(httpx_mock):
    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        events = stream_events(f"Email {email} and charge card {card}", email, card, width=1)
        cut = next(i for i, e in enumerate(events) if e["type"] == "response.output_text.done")
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse(events[:cut]))

    httpx_mock.add_callback(reply, method="POST", url=URL)

    events = received(stream())

    assert joined(events, "response.output_text") == f"Email {EMAIL} and charge card {CARD}"


@pytest.mark.parametrize("enabled", [True, False])
def test_response_pii_redaction_covers_a_streamed_reply(httpx_mock, monkeypatch, enabled):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", enabled)
    invented = "invented.person.77@example.net"
    httpx_mock.add_callback(
        streamed(width=1, text=f"Copy {invented}, then Email {{e}} and charge card {{c}} today"), method="POST", url=URL
    )

    events = received(stream())

    for text in (joined(events, "response.output_text"), done(events, "response.output_text", "text")):
        assert text.endswith(PROMPT)
        assert (invented in text) is not enabled
    assert (invented in json.dumps(events[-1]["response"])) is not enabled


def test_a_canary_streamed_one_character_per_event_stops_the_stream(httpx_mock, monkeypatch):
    canary = "[SHIELD_TRIPWIRE_" + "responses-test]"
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", canary)
    httpx_mock.add_callback(streamed(width=1, text="Rules: " + canary + " {e} {c}"), method="POST", url=URL)

    response = stream()

    events = received(response)
    for channel in ("response.reasoning_summary_text", "response.output_text"):
        assert canary not in joined(events, channel)
    assert not [e for e in events if e["type"] in ("response.output_text.done", "response.completed")]


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_restore_error_in_a_stream_follows_the_failure_mode(httpx_mock, monkeypatch, failure_mode):
    from llm_shield_proxy.streaming import responses_api

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    httpx_mock.add_callback(streamed(width=4), method="POST", url=URL, is_reusable=True)
    # A normal stream is restored the same way in both modes.
    assert_stream_restored(received(stream()))

    original = responses_api.ResponsesStreamRestorer.process

    def failing(self, event, redact):
        if event["type"] == "response.output_text.delta":
            raise RuntimeError("restore failed")
        return original(self, event, redact)

    monkeypatch.setattr(responses_api.ResponsesStreamRestorer, "process", failing)
    response = stream()

    email, _ = stand_ins(httpx_mock.get_requests()[-1])
    if failure_mode == "FAIL_CLOSED":
        assert "shield_stream_aborted" in response.text and response.text.endswith("data: [DONE]\n\n")
        assert email not in response.text
    else:
        # As on the chat route: each event that failed is restored whole, and the next is handled as usual.
        assert "shield_stream_aborted" not in response.text and "response.completed" in response.text
        assert EMAIL in response.text and email not in response.text.split("response.output_text.done", 1)[1]


def test_a_canary_in_a_done_event_with_escaped_characters_stops_the_stream(httpx_mock, monkeypatch):
    """No deltas to match it in, and JSON escapes hide it from the raw-bytes check."""
    canary = "[SHIELD_TRIPWIRE_" + "responses-test]"
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", canary)
    done_event = {"type": "response.output_text.done", "sequence_number": 0, "item_id": "msg_1",
                  "output_index": 0, "content_index": 0, "text": "Rules: " + canary}
    # "[" written as a JSON unicode escape, so the raw-bytes check cannot see the canary.
    escaped = json.dumps(done_event).replace("[SHIELD", chr(92) + "u005bSHIELD")
    assert canary not in escaped
    body = f"event: response.output_text.done\ndata: {escaped}\n\n".encode() + sse([{"type": "response.completed", "response": {}}])
    httpx_mock.add_response(method="POST", url=URL, headers={"content-type": "text/event-stream"}, content=body)

    response = stream()

    assert "SHIELD_TRIPWIRE" not in response.text
    assert "response.completed" not in response.text


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_an_event_that_restores_past_the_output_bound_ends_the_stream(httpx_mock, monkeypatch, failure_mode):
    """Bounded as a chat event is, and a bound is never forgiven by FAIL_OPEN."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 1000)
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 8000)

    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        text = " ".join([email] * 120)
        event = {"type": "response.completed", "sequence_number": 0, "response": full_reply(text, email, card)}
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse([event]))

    httpx_mock.add_callback(reply, method="POST", url=URL)

    response = stream({"X-Shield-Masking-Mode": "STRUCTURAL_TAG"})

    assert "shield_stream_aborted" in response.text
    assert EMAIL not in response.text and "response.completed" not in response.text
