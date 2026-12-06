"""A request in a provider's own format reaches that provider intact.

1. With FinOps metering on (the default), every streamed JSON body got
   `stream_options.include_usage`. Only the OpenAI completions APIs define that field.
   The Anthropic Messages API answers an unknown field with 400, and the OpenAI Responses
   API defines `stream_options` with `include_obfuscation` only, so streamed
   `/v1/messages` and `/v1/responses` calls were refused.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

EMAIL = "keanu.akana@example.com"
ANTHROPIC = "https://api.anthropic.com"
GATEWAY = "https://api.openai.com"  # any upstream that is not Anthropic's own host
# Built at run time: a key-shaped literal is not written into the repository.
CALLER_KEY = "sk-" + "ant-" + "api03-" + "callers-test-key"
STRUCTURAL = {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
TOKEN = re.compile(r"\[EMAIL_\d+\]")
PNG_1PX = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="


@pytest.fixture(autouse=True)
def _metering_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)


def _sse(events: List[dict]) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def _openai_sse(chunks: List[dict]) -> bytes:
    return ("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n").encode()


def _sent_json(request: httpx.Request) -> Dict[str, Any]:
    return json.loads(request.content)


def _token_in(request: httpx.Request) -> str:
    forwarded = request.content.decode()
    assert EMAIL not in forwarded
    match = TOKEN.search(forwarded)
    assert match, forwarded
    return match.group(0)


def _rich_native_request(stream: bool = False) -> Dict[str, Any]:
    """Every part of the Messages API a coding agent sends on a normal turn."""
    body: Dict[str, Any] = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": [
            {"type": "text", "text": "You are a careful support agent."},
            {"type": "text", "text": "Answer in English.", "cache_control": {"type": "ephemeral"}},
        ],
        "tools": [
            {
                "name": "send_email",
                "description": "Send an e-mail",
                "input_schema": {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]},
                "cache_control": {"type": "ephemeral"},
            }
        ],
        "tool_choice": {"type": "auto"},
        "thinking": {"type": "enabled", "budget_tokens": 2048},
        "metadata": {"user_id": "tenant-42"},
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": f"Email {EMAIL} the report"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG_1PX}},
                    {
                        "type": "document",
                        "source": {"type": "text", "media_type": "text/plain", "data": "Quarterly numbers are up."},
                        "title": "Report",
                    },
                ],
            },
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "The user wants the report sent.", "signature": "c2lnbmF0dXJl"},
                    {"type": "tool_use", "id": "toolu_01", "name": "send_email", "input": {"to": EMAIL}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_01", "content": [{"type": "text", "text": "queued"}]}
                ],
            },
        ],
    }
    if stream:
        body["stream"] = True
    return body


def _native_reply(token: str) -> Dict[str, Any]:
    return {
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-5",
        "content": [
            {"type": "thinking", "thinking": f"Send it to {token}.", "signature": "c2ln"},
            {"type": "text", "text": f"Sending the report to {token} now."},
            {"type": "tool_use", "id": "toolu_02", "name": "send_email", "input": {"to": token}},
        ],
        "stop_reason": "tool_use",
        "stop_sequence": None,
        "usage": {"input_tokens": 50, "output_tokens": 20},
    }


def _native_stream(token: str) -> List[dict]:
    head, tail = token[: len(token) // 2], token[len(token) // 2 :]
    return [
        {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "content": [], "usage": {"input_tokens": 3, "output_tokens": 0}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Mail " + head}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": tail}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "c2ln"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "send_email", "input": {}}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"to": "' + head}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": tail + '"}'}},
        {"type": "content_block_stop", "index": 1},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}},
        {"type": "message_stop"},
    ]


def _events(text: str) -> List[dict]:
    return [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:")]


def _expected_upstream_body(original: Dict[str, Any], token: str) -> Dict[str, Any]:
    return json.loads(json.dumps(original).replace(EMAIL, token))


# 1. stream_options goes only where the API accepts it.


@pytest.mark.parametrize("upstream", [GATEWAY, ANTHROPIC], ids=["gateway", "anthropic"])
def test_a_streamed_messages_request_gets_no_stream_options(httpx_mock, monkeypatch, upstream):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)

    def reply(request: httpx.Request) -> httpx.Response:
        assert "stream_options" not in _sent_json(request)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(_native_stream(_token_in(request))))

    httpx_mock.add_callback(reply, method="POST", url=f"{upstream}/v1/messages")

    response = client.post(
        "/v1/messages", headers={"x-api-key": CALLER_KEY, **STRUCTURAL}, json=_rich_native_request(stream=True)
    )

    assert response.status_code == 200, response.text
    assert "stream_options" not in _sent_json(httpx_mock.get_requests()[0])


def test_a_streamed_responses_request_gets_no_stream_options(httpx_mock):
    events = [
        {"type": "response.created", "response": {"id": "resp_1", "status": "in_progress"}},
        {"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0, "content_index": 0, "delta": "hi"},
        {"type": "response.completed", "response": {"id": "resp_1", "status": "completed", "usage": {"input_tokens": 3, "output_tokens": 1, "total_tokens": 4}}},
    ]

    def reply(request: httpx.Request) -> httpx.Response:
        if "stream_options" in _sent_json(request):
            return httpx.Response(400, json={"error": {"message": "Unknown parameter: 'stream_options.include_usage'."}})
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(events))

    httpx_mock.add_callback(reply, method="POST", url=f"{GATEWAY}/v1/responses")

    response = client.post(
        "/v1/responses",
        headers={"Authorization": "Bearer sk-proj-test"},
        json={"model": "gpt-4.1", "input": "hello", "stream": True},
    )

    assert response.status_code == 200, response.text
    assert "stream_options" not in _sent_json(httpx_mock.get_requests()[0])
    assert "response.completed" in response.text


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/completions"])
def test_a_streamed_completions_request_still_gets_include_usage(httpx_mock, path):
    """Normal traffic is unchanged: metering still asks the provider for a usage chunk."""
    httpx_mock.add_response(
        method="POST",
        url=f"{GATEWAY}{path}",
        headers={"content-type": "text/event-stream"},
        content=_openai_sse([{"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": "hi"}}]}]),
    )
    body: Dict[str, Any] = {"model": "gpt-4o-mini", "stream": True}
    body.update({"messages": [{"role": "user", "content": "hi"}]} if "chat" in path else {"prompt": "hi"})

    response = client.post(path, headers={"Authorization": "Bearer sk-proj-test"}, json=body)

    assert response.status_code == 200
    assert _sent_json(httpx_mock.get_requests()[0])["stream_options"] == {"include_usage": True}


def test_a_non_streamed_request_gets_no_stream_options(httpx_mock):
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}/v1/chat/completions", json={"choices": []})

    client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-test"},
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
    )

    assert "stream_options" not in _sent_json(httpx_mock.get_requests()[0])


@pytest.mark.parametrize(
    "path, body, sent_options",
    [
        # Responses knows include_obfuscation only: the client's object goes up as it was.
        ("/v1/responses", {"model": "gpt-4.1", "input": "hi"}, {"include_obfuscation": False}),
        # Whatever an Anthropic-format gateway accepts is the client's business.
        ("/v1/messages", {"model": "claude-x", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}, {"x_gateway_option": 1}),
        # On chat completions the client's keys are kept, and metering adds include_usage as before.
        ("/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}, {"include_obfuscation": False}),
    ],
)
def test_a_clients_own_stream_options_are_kept(httpx_mock, path, body, sent_options):
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}{path}", headers={"content-type": "text/event-stream"}, content=b"data: [DONE]\n\n")

    client.post(
        path,
        headers={"Authorization": "Bearer sk-proj-test"},
        json={**body, "stream": True, "stream_options": dict(sent_options)},
    )

    received = _sent_json(httpx_mock.get_requests()[0])["stream_options"]
    if path.endswith("chat/completions"):
        assert received == {**sent_options, "include_usage": True}
    else:
        assert received == sent_options
