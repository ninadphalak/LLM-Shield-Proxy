"""An OpenAI client routed to Anthropic gets a well-formed Chat Completions stream.

The translated stream used to keep Anthropic's `event:` headers over OpenAI chunk bodies,
pass `message_start`, `message_delta`, `message_stop` and `ping` through in Anthropic
shape, and never send `data: [DONE]`. It is now a Chat Completions stream by the
documented rules: unnamed events, a first chunk carrying the role, text and reasoning as
deltas, tool calls with dense indexes and their id and name once, a mapped
`finish_reason`, a usage chunk when the client asked for one with `stream_options`, and
`data: [DONE]` last. Values are restored as before.
"""

from __future__ import annotations

import json
from typing import List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.reply_stubs import encode_named, parse_sse, sdk_http_client, sse_response, tokens_in

EMAIL = "piotr.nowak@example.com"
UPSTREAM = "https://api.anthropic.com"
HEADERS = {"Authorization": "Bearer sk-ant-api03-callers-own-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
WIDTHS = [1, 4, 9, 23, None]

client = TestClient(app)


@pytest.fixture(autouse=True)
def anthropic_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)


def _events(token: str, stop_reason: str = "tool_use") -> List[dict]:
    head, tail = token[: len(token) // 2], token[len(token) // 2 :]
    return [
        {"type": "message_start", "message": {"id": "msg_01", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": [], "stop_reason": None, "usage": {"input_tokens": 30, "output_tokens": 1, "cache_read_input_tokens": 10, "cache_creation_input_tokens": 0}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Mail " + head}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": tail}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "c2ln"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "ping"},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {}}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"query": "x"}'}},
        {"type": "content_block_stop", "index": 1},
        {"type": "content_block_start", "index": 2, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "text_delta", "text": "Sending to " + head}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "citations_delta", "citation": {"type": "char_location", "cited_text": "x", "document_index": 0}}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "text_delta", "text": tail + " [EMAIL_"}},
        {"type": "content_block_stop", "index": 2},
        {"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "toolu_01", "name": "send_email", "input": {}}},
        {"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta", "partial_json": '{"to": "' + head}},
        {"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta", "partial_json": tail + '"}'}},
        {"type": "content_block_stop", "index": 3},
        {"type": "message_delta", "delta": {"stop_reason": stop_reason, "stop_sequence": None}, "usage": {"output_tokens": 42}},
        {"type": "message_stop"},
    ]


def _post(stream_options: Optional[dict] = None):
    body = {"model": "claude-sonnet-4-5", "stream": True, "messages": [{"role": "user", "content": f"Email {EMAIL}"}]}
    if stream_options is not None:
        body["stream_options"] = stream_options
    return client.post("/v1/chat/completions", headers=HEADERS, json=body)


def _upstream(width: Optional[int] = None, stop_reason: str = "tool_use", cut: Optional[int] = None):
    def callback(request: httpx.Request) -> httpx.Response:
        forwarded = request.content.decode()
        assert EMAIL not in forwarded
        events = _events(tokens_in(forwarded)[0], stop_reason)
        return sse_response(encode_named(events[:cut]), width)

    return callback


def _chunks(text: str, done: bool = True) -> List[dict]:
    """Parses a Chat Completions stream by the documented rules, strictly."""
    events = parse_sse(text)
    assert all(name is None for name, _ in events), "a named event in a Chat Completions stream"
    if done:
        assert events[-1][1] == "[DONE]", "the stream does not end with data: [DONE]"
        assert [data for _, data in events].count("[DONE]") == 1
        events = events[:-1]
    else:
        assert all(data != "[DONE]" for _, data in events)
    chunks = [json.loads(data) for _, data in events]
    for chunk in chunks:
        assert chunk["object"] == "chat.completion.chunk", chunk
        assert chunk["id"] == "msg_01" and chunk["model"] == "claude-sonnet-4-5" and isinstance(chunk["created"], int)
        assert "type" not in chunk, "an Anthropic body reached an OpenAI client"
    return chunks


def _joined(chunks: List[dict], field: str) -> str:
    return "".join(c["choices"][0]["delta"].get(field) or "" for c in chunks if c["choices"])


def _tool_calls(chunks: List[dict]) -> dict:
    calls: dict = {}
    for chunk in chunks:
        for call in (chunk["choices"][0]["delta"].get("tool_calls") or []) if chunk["choices"] else []:
            entry = calls.setdefault(call["index"], {"id": None, "name": None, "arguments": ""})
            if call.get("id"):
                assert entry["id"] is None, "id sent twice"
                entry["id"], entry["name"] = call["id"], call["function"]["name"]
                assert call["type"] == "function"
            entry["arguments"] += call["function"].get("arguments") or ""
    return calls


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_the_translated_stream_is_a_well_formed_chat_completions_stream(httpx_mock, monkeypatch, width, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    httpx_mock.add_callback(_upstream(width), method="POST", url=f"{UPSTREAM}/v1/messages")

    response = _post(stream_options={"include_usage": True})

    assert response.status_code == 200, response.text
    chunks = _chunks(response.text)
    assert chunks[0]["choices"][0]["delta"]["role"] == "assistant"
    assert _joined(chunks, "content") == f"Sending to {EMAIL} [EMAIL_"
    assert _joined(chunks, "reasoning_content") == f"Mail {EMAIL}"
    calls = _tool_calls(chunks)
    assert list(calls) == [0], "the server tool became a client tool call"
    assert calls[0]["id"] == "toolu_01" and calls[0]["name"] == "send_email"
    assert json.loads(calls[0]["arguments"]) == {"to": EMAIL}
    finishes = [c["choices"][0]["finish_reason"] for c in chunks if c["choices"] and c["choices"][0].get("finish_reason")]
    assert finishes == ["tool_calls"]
    # The usage chunk comes last, with no choices, as the client asked.
    assert chunks[-1]["choices"] == []
    assert chunks[-1]["usage"] == {"prompt_tokens": 40, "completion_tokens": 42, "total_tokens": 82, "prompt_tokens_details": {"cached_tokens": 10}}


@pytest.mark.parametrize(
    "stop_reason, finish_reason",
    [("end_turn", "stop"), ("stop_sequence", "stop"), ("max_tokens", "length"), ("tool_use", "tool_calls"), ("refusal", "content_filter"), ("pause_turn", "stop")],
)
def test_the_stop_reason_is_mapped_and_no_usage_chunk_is_sent_unasked(httpx_mock, stop_reason, finish_reason):
    httpx_mock.add_callback(_upstream(stop_reason=stop_reason), method="POST", url=f"{UPSTREAM}/v1/messages")

    chunks = _chunks(_post().text)

    assert [c["choices"][0]["finish_reason"] for c in chunks if c["choices"][0].get("finish_reason")] == [finish_reason]
    assert all("usage" not in c for c in chunks)


def test_a_stream_cut_before_message_stop_delivers_the_held_text_and_no_done(httpx_mock):
    """Truncated upstream: held text still arrives, and no [DONE] claims a clean end."""
    httpx_mock.add_callback(_upstream(width=6, cut=14), method="POST", url=f"{UPSTREAM}/v1/messages")

    chunks = _chunks(_post().text, done=False)

    assert _joined(chunks, "content") == f"Sending to {EMAIL} [EMAIL_"


def test_an_upstream_error_event_becomes_an_openai_error(httpx_mock):
    def callback(request: httpx.Request) -> httpx.Response:
        events = _events(tokens_in(request.content.decode())[0])[:3]
        events.append({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})
        return sse_response(encode_named(events))

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")

    events = parse_sse(_post().text)

    assert all(name is None for name, _ in events)
    assert json.loads(events[-1][1]) == {"error": {"message": "Overloaded", "type": "overloaded_error"}}


def test_the_openai_sdk_reads_the_translated_stream(httpx_mock):
    openai = pytest.importorskip("openai", reason="the SDK parse check needs the openai package")
    httpx_mock.add_callback(_upstream(width=5), method="POST", url=f"{UPSTREAM}/v1/messages")
    raw = _post(stream_options={"include_usage": True}).content

    import openai._base_client as base_client

    sdk = openai.OpenAI(api_key="sk-test", base_url="https://proxy.invalid/v1", http_client=sdk_http_client(base_client, lambda _: ("text/event-stream", raw)))
    kwargs = {"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "x"}]}

    plain = list(sdk.chat.completions.create(stream=True, **kwargs))
    with sdk.chat.completions.stream(**kwargs) as stream:
        final = stream.get_final_completion()

    assert plain[0].choices[0].delta.role == "assistant"
    assert plain[-1].usage.total_tokens == 82
    message = final.choices[0].message
    assert message.content == f"Sending to {EMAIL} [EMAIL_"
    assert final.choices[0].finish_reason == "tool_calls"
    assert message.tool_calls[0].id == "toolu_01"
    assert json.loads(message.tool_calls[0].function.arguments) == {"to": EMAIL}


def test_an_upstream_inventing_content_blocks_without_limit_is_stopped(httpx_mock):
    """The block-type map is bounded like the tool ordinals: past it the stream aborts, closed."""

    def callback(request: httpx.Request) -> httpx.Response:
        events = _events(tokens_in(request.content.decode())[0])[:1]
        events += [{"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}} for i in range(5000)]
        return sse_response(encode_named(events))

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")

    events = parse_sse(_post().text)

    assert json.loads(events[-2][1])["error"]["type"] == "shield_stream_aborted"
    assert events[-1][1] == "[DONE]"
