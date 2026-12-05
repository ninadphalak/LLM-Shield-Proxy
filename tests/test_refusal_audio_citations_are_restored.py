"""Refusals, audio transcripts, server and MCP tool input, and citations are restored.

These reply fields kept placeholders such as `[EMAIL_1]`: OpenAI `refusal` and
`audio.transcript` (JSON and streamed), Anthropic `server_tool_use` and `mcp_tool_use`
input, and `citations[].cited_text` (JSON and streamed `citations_delta`). They follow the
rules of the answer text: one-way values stay hidden, sealed data is untouched, split
placeholders are reassembled in streams, and with response redaction on a restored value
is not redacted again.
"""

from __future__ import annotations

import json
import re
from typing import List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.reply_stubs import encode_named, encode_unnamed, parse_sse, sse_response, tokens_in

EMAIL = "lena.vasquez@example.com"
SYSTEM_EMAIL = "ops.desk@example.org"
WIDTHS = [1, 3, 7, 13, None]
CHAT = "https://api.openai.com/v1/chat/completions"
MESSAGES = "https://api.openai.com/v1/messages"
HEADERS = {"Authorization": "Bearer sk-proj-callers-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}

client = TestClient(app)


def _split(token: str):
    cut = len(token) // 2
    return token[:cut], token[cut:]


def _post_chat(stream: bool):
    return client.post(
        "/v1/chat/completions",
        headers=HEADERS,
        json={"model": "gpt-4o-audio", "stream": stream, "messages": [{"role": "user", "content": f"Email {EMAIL}"}]},
    )


def _token_of(request: httpx.Request) -> str:
    forwarded = request.content.decode()
    assert EMAIL not in forwarded
    return tokens_in(forwarded)[0]


@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_openai_refusal_and_audio_transcript_of_a_json_reply_are_restored(httpx_mock, monkeypatch, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)

    def callback(request: httpx.Request) -> httpx.Response:
        token = _token_of(request)
        message = {
            "role": "assistant",
            "content": None,
            "refusal": f"I cannot email {token}.",
            "audio": {"id": "audio_1", "data": "UklGRiQAAABXQVZF", "expires_at": 1, "transcript": f"Mailing {token}"},
        }
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})

    httpx_mock.add_callback(callback, method="POST", url=CHAT)

    message = _post_chat(stream=False).json()["choices"][0]["message"]

    assert message["refusal"] == f"I cannot email {EMAIL}."
    assert message["audio"] == {"id": "audio_1", "data": "UklGRiQAAABXQVZF", "expires_at": 1, "transcript": f"Mailing {EMAIL}"}


def _chat_stream(token: str) -> List[dict]:
    head, tail = _split(token)

    def chunk(delta: dict, finish: Optional[str] = None) -> dict:
        return {"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

    return [
        chunk({"role": "assistant", "content": None}),
        chunk({"refusal": "I cannot email " + head}),
        chunk({"refusal": tail + " [EMAIL_"}),
        chunk({"audio": {"id": "audio_1", "transcript": "Mailing " + head}}),
        chunk({"audio": {"transcript": tail, "data": "UklGRg=="}}),
        chunk({}, finish="stop"),
    ]


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_openai_refusal_and_audio_transcript_of_a_stream_are_restored(httpx_mock, monkeypatch, width, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    httpx_mock.add_callback(
        lambda request: sse_response(encode_unnamed(_chat_stream(_token_of(request)), done=True), width),
        method="POST",
        url=CHAT,
    )

    events = parse_sse(_post_chat(stream=True).text)

    assert events[-1] == (None, "[DONE]")
    chunks = [json.loads(data) for _, data in events[:-1]]
    deltas = [c["choices"][0]["delta"] for c in chunks if c.get("choices")]
    assert "".join(d.get("refusal") or "" for d in deltas) == f"I cannot email {EMAIL} [EMAIL_"
    assert "".join((d.get("audio") or {}).get("transcript", "") for d in deltas) == f"Mailing {EMAIL}"
    assert [d["audio"]["data"] for d in deltas if "data" in d.get("audio", {})] == ["UklGRg=="]


# Anthropic: a client of /v1/messages through a gateway that answers in Anthropic shape.


def _anthropic_body(stream: bool) -> dict:
    return {
        "model": "gateway-model",
        "max_tokens": 64,
        "stream": stream,
        "system": f"Escalations go to {SYSTEM_EMAIL}.",
        "messages": [{"role": "user", "content": f"Email {EMAIL} the report"}],
    }


def _post_messages(stream: bool):
    return client.post(
        "/v1/messages",
        headers={"x-api-key": "sk-ant-api03-callers-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json=_anthropic_body(stream),
    )


def _anthropic_tokens(request: httpx.Request):
    body = json.loads(request.content)
    assert EMAIL not in request.content.decode() and SYSTEM_EMAIL not in request.content.decode()
    caller = re.search(r"\[EMAIL_\d+\]", json.dumps(body["messages"])).group(0)
    one_way = re.search(r"\[EMAIL[^\]]*\]", json.dumps(body["system"])).group(0)
    assert caller != one_way
    return caller, one_way


def _anthropic_message(caller: str, one_way: str) -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "gateway-model",
        "content": [
            {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": f"who is {caller}"}},
            {"type": "mcp_tool_use", "id": "mcptoolu_1", "name": "lookup", "server_name": "crm", "input": {"email": caller, "cc": [caller]}},
            {
                "type": "text",
                "text": f"Found {caller}.",
                "citations": [
                    {"type": "char_location", "cited_text": f"Contact {caller}", "document_index": 0, "document_title": "d", "start_char_index": 0, "end_char_index": 9},
                    {"type": "char_location", "cited_text": f"Escalate to {one_way}", "document_index": 0, "document_title": "d", "start_char_index": 9, "end_char_index": 20},
                ],
            },
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 3, "output_tokens": 5},
    }


@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_anthropic_server_and_mcp_tool_input_and_citations_are_restored(httpx_mock, monkeypatch, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    one_way_seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        caller, one_way = _anthropic_tokens(request)
        one_way_seen.append(one_way)
        return httpx.Response(200, json=_anthropic_message(caller, one_way))

    httpx_mock.add_callback(callback, method="POST", url=MESSAGES)

    response = _post_messages(stream=False)

    assert response.status_code == 200, response.text
    content = response.json()["content"]
    assert content[0]["input"] == {"query": f"who is {EMAIL}"}
    assert content[1]["input"] == {"email": EMAIL, "cc": [EMAIL]}
    assert content[2]["text"] == f"Found {EMAIL}."
    assert content[2]["citations"][0]["cited_text"] == f"Contact {EMAIL}"
    # A value from the system prompt is one-way: it never comes back.
    assert SYSTEM_EMAIL not in response.text
    assert content[2]["citations"][1]["cited_text"] == f"Escalate to {one_way_seen[0]}"


def _anthropic_stream(caller: str, one_way: str) -> List[dict]:
    head, tail = _split(caller)
    citation = {"type": "char_location", "cited_text": f"Contact {caller}", "document_index": 0, "document_title": "d", "start_char_index": 0, "end_char_index": 9}
    hidden = {**citation, "cited_text": f"Escalate to {one_way}"}
    return [
        {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {}}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"query": "who is ' + head}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": tail + '"}'}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": "", "citations": []}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "citations_delta", "citation": citation}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "citations_delta", "citation": hidden}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Found " + head}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": tail + "."}},
        {"type": "content_block_stop", "index": 1},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9}},
        {"type": "message_stop"},
    ]


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_anthropic_streamed_citations_and_server_tool_input_are_restored(httpx_mock, monkeypatch, width, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    one_way_seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        caller, one_way = _anthropic_tokens(request)
        one_way_seen.append(one_way)
        return sse_response(encode_named(_anthropic_stream(caller, one_way)), width)

    httpx_mock.add_callback(callback, method="POST", url=MESSAGES)

    response = _post_messages(stream=True)

    assert SYSTEM_EMAIL not in response.text
    bodies = []
    for name, data in parse_sse(response.text):
        body = json.loads(data)
        assert name == body["type"]
        bodies.append(body)
    citations = [b["delta"]["citation"]["cited_text"] for b in bodies if b["type"] == "content_block_delta" and b["delta"]["type"] == "citations_delta"]
    assert citations == [f"Contact {EMAIL}", f"Escalate to {one_way_seen[0]}"]
    query = "".join(b["delta"].get("partial_json", "") for b in bodies if b.get("index") == 0 and b["type"] == "content_block_delta")
    assert json.loads(query) == {"query": f"who is {EMAIL}"}
    text = "".join(b["delta"].get("text", "") for b in bodies if b.get("index") == 1 and b["type"] == "content_block_delta")
    assert text == f"Found {EMAIL}."
