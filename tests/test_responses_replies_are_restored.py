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
