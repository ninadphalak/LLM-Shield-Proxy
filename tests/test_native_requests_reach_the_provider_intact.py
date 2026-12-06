"""A request in a provider's own format reaches that provider intact.

1. With FinOps metering on (the default), every streamed JSON body got
   `stream_options.include_usage`. Only the OpenAI completions APIs define that field.
   The Anthropic Messages API answers an unknown field with 400, and the OpenAI Responses
   API defines `stream_options` with `include_obfuscation` only, so streamed
   `/v1/messages` and `/v1/responses` calls were refused.
2. With the upstream at api.anthropic.com, a native `/v1/messages` request went through
   the OpenAI-to-Anthropic adapter: tools, system blocks, documents, tool results and the
   thinking config were dropped, and a non-streamed reply came back as an OpenAI
   chat.completion. The adapter now runs only for an OpenAI chat-completions request.
"""

from __future__ import annotations

import copy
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


# 2. A native Messages request to api.anthropic.com keeps its body, path and reply shape.


@pytest.fixture
def anthropic_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)


def test_every_field_of_a_native_request_reaches_anthropic(httpx_mock, anthropic_upstream):
    original = _rich_native_request()
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json=_native_reply(_token_in(request))),
        method="POST",
        url=f"{ANTHROPIC}/v1/messages",
    )

    response = client.post(
        "/v1/messages",
        headers={"x-api-key": CALLER_KEY, "anthropic-beta": "interleaved-thinking-2025-05-14", **STRUCTURAL},
        json=copy.deepcopy(original),
    )

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert str(sent.url) == f"{ANTHROPIC}/v1/messages"
    token = _token_in(sent)
    assert _sent_json(sent) == _expected_upstream_body(original, token)
    assert sent.headers["x-api-key"] == CALLER_KEY
    assert sent.headers["anthropic-beta"] == "interleaved-thinking-2025-05-14"


def test_a_native_reply_keeps_the_anthropic_shape_with_values_restored(httpx_mock, anthropic_upstream):
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json=_native_reply(_token_in(request))),
        method="POST",
        url=f"{ANTHROPIC}/v1/messages",
    )

    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, **STRUCTURAL}, json=_rich_native_request())

    assert response.status_code == 200, response.text
    assert response.json() == _native_reply(EMAIL)


def test_a_streamed_native_request_reaches_anthropic_intact_and_streams_back_native_events(httpx_mock, anthropic_upstream):
    original = _rich_native_request(stream=True)
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(_native_stream(_token_in(request)))),
        method="POST",
        url=f"{ANTHROPIC}/v1/messages",
    )

    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, **STRUCTURAL}, json=copy.deepcopy(original))

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert _sent_json(sent) == _expected_upstream_body(original, _token_in(sent))
    events = _events(response.text)
    assert all("choices" not in e for e in events)
    thinking = "".join(e["delta"].get("thinking", "") for e in events if e["type"] == "content_block_delta" and e["index"] == 0)
    tool_json = "".join(e["delta"].get("partial_json", "") for e in events if e["type"] == "content_block_delta" and e["index"] == 1)
    assert thinking == f"Mail {EMAIL}"
    assert json.loads(tool_json) == {"to": EMAIL}


def test_count_tokens_goes_to_its_own_route(httpx_mock, anthropic_upstream):
    """It was sent to /v1/messages as a full, billed generation and answered in OpenAI shape."""
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages/count_tokens", json={"input_tokens": 57})
    original = _rich_native_request()
    original.pop("max_tokens")

    response = client.post("/v1/messages/count_tokens", headers={"x-api-key": CALLER_KEY, **STRUCTURAL}, json=original)

    assert response.status_code == 200, response.text
    assert response.json() == {"input_tokens": 57}
    sent = httpx_mock.get_requests()[0]
    assert _sent_json(sent) == _expected_upstream_body(original, _token_in(sent))


def test_a_bearer_on_a_native_request_moves_into_x_api_key(httpx_mock, anthropic_upstream):
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json=_native_reply("x"))

    client.post("/v1/messages", headers={"Authorization": f"Bearer {CALLER_KEY}"}, json=_rich_native_request())

    sent = httpx_mock.get_requests()[0].headers
    assert sent["x-api-key"] == CALLER_KEY
    assert "authorization" not in sent


@pytest.mark.parametrize(
    "client_headers",
    [{"x-api-key": "vk-agent"}, {"Authorization": "Bearer vk-agent"}],
    ids=["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
)
def test_a_virtual_key_on_a_native_request_sends_the_proxy_key_in_x_api_key(httpx_mock, anthropic_upstream, monkeypatch, client_headers):
    proxy_key = "sk-" + "ant-" + "proxy-held-test-key"
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-agent")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-agent"}))
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", proxy_key)
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json=_native_reply("x"))

    client.post("/v1/messages", headers=client_headers, json=_rich_native_request())

    sent = httpx_mock.get_requests()[0].headers
    assert sent["x-api-key"] == proxy_key
    assert "authorization" not in sent


@pytest.mark.parametrize("client_version, expected", [("2023-06-01", "2023-06-01"), (None, "2099-01-01")])
def test_a_native_request_keeps_its_own_anthropic_version(httpx_mock, anthropic_upstream, monkeypatch, client_version, expected):
    """The SDK names the version its body is written for; the setting fills in a missing one."""
    monkeypatch.setattr(settings, "ANTHROPIC_API_VERSION", "2099-01-01")
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json=_native_reply("x"))
    headers = {"x-api-key": CALLER_KEY}
    if client_version:
        headers["anthropic-version"] = client_version

    client.post("/v1/messages", headers=headers, json=_rich_native_request())

    assert httpx_mock.get_requests()[0].headers["anthropic-version"] == expected


def test_an_openai_chat_request_to_anthropic_is_still_converted(httpx_mock, anthropic_upstream, monkeypatch):
    """The adapter's own route is unchanged: OpenAI body in, Messages body up, OpenAI reply out."""
    monkeypatch.setattr(settings, "ANTHROPIC_API_VERSION", "2099-01-01")
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json={**_native_reply(_token_in(request)), "stop_reason": "end_turn"}),
        method="POST",
        url=f"{ANTHROPIC}/v1/messages",
    )

    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {CALLER_KEY}", "anthropic-version": "2023-06-01", **STRUCTURAL},
        json={
            "model": "claude-sonnet-4-5",
            "messages": [{"role": "system", "content": "Be brief."}, {"role": "user", "content": f"Mail {EMAIL}"}],
        },
    )

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    body = _sent_json(sent)
    assert body == {
        "model": "claude-sonnet-4-5",
        "max_tokens": 4096,
        "system": "Be brief.",
        "messages": [{"role": "user", "content": f"Mail {_token_in(sent)}"}],
    }
    assert sent.headers["anthropic-version"] == "2099-01-01"
    assert sent.headers["x-api-key"] == CALLER_KEY
    reply = response.json()
    assert reply["object"] == "chat.completion"
    assert reply["choices"][0]["message"]["content"] == f"Sending the report to {EMAIL} now."


# The adapter used to drop these fields, so nothing in them reached Anthropic. Now they go
# up, and each one must be redacted first.
_NATIVE_FIELDS = {
    "system block": {"system": [{"type": "text", "text": f"Owner {EMAIL}", "cache_control": {"type": "ephemeral"}}]},
    "tool description": {"tools": [{"name": "f", "description": f"mail {EMAIL}", "input_schema": {"type": "object"}}]},
    "metadata": {"metadata": {"user_id": EMAIL}},
    "document": {"messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": f"Contact {EMAIL}"}}]}]},
    "tool result": {"messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": f"found {EMAIL}"}]}]}]},
    "tool use": {"messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "f", "input": {"to": {"list": [EMAIL]}}}]}]},
    "thinking": {"messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": [{"type": "thinking", "thinking": f"user is {EMAIL}", "signature": "c2ln"}]}]},
}


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize("field", list(_NATIVE_FIELDS))
def test_a_value_in_any_native_field_is_redacted_before_it_reaches_anthropic(httpx_mock, anthropic_upstream, field, stream):
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json=_native_reply("x"))
    body = {"model": "claude-sonnet-4-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}], "stream": stream}
    body.update(copy.deepcopy(_NATIVE_FIELDS[field]))

    client.post("/v1/messages", headers={"x-api-key": CALLER_KEY}, json=body)

    assert EMAIL not in httpx_mock.get_requests()[0].content.decode()


# 3. The 1.8.0 behaviour stays one setting away.


def test_stream_options_on_every_route_is_a_setting(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "FINOPS_STREAM_OPTIONS_ALL_ROUTES", True)
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}/v1/responses", headers={"content-type": "text/event-stream"}, content=b"data: [DONE]\n\n")

    client.post("/v1/responses", headers={"Authorization": "Bearer sk-proj-test"}, json={"model": "gpt-4.1", "input": "hi", "stream": True})

    assert _sent_json(httpx_mock.get_requests()[0])["stream_options"] == {"include_usage": True}


def test_converting_every_anthropic_route_is_a_setting(httpx_mock, anthropic_upstream, monkeypatch):
    """ANTHROPIC_ADAPTER_ALL_ROUTES=true: a /v1/messages call is converted and answered in OpenAI shape, as in 1.8.0."""
    monkeypatch.setattr(settings, "ANTHROPIC_ADAPTER_ALL_ROUTES", True)
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json={**_native_reply(_token_in(request)), "stop_reason": "end_turn"}),
        method="POST",
        url=f"{ANTHROPIC}/v1/messages",
    )

    response = client.post(
        "/v1/messages",
        headers={"x-api-key": CALLER_KEY, **STRUCTURAL},
        json={"model": "claude-sonnet-4-5", "max_tokens": 10, "tools": [{"name": "f", "input_schema": {"type": "object"}}], "messages": [{"role": "user", "content": f"Mail {EMAIL}"}]},
    )

    sent = httpx_mock.get_requests()[0]
    assert "tools" not in _sent_json(sent)
    assert response.json()["object"] == "chat.completion"


def test_thinking_signatures_and_redacted_thinking_reach_anthropic_unchanged(httpx_mock, anthropic_upstream):
    """Anthropic checks these opaque values; a changed byte would fail the agent's next turn."""
    import base64
    import random

    rnd = random.Random(7)
    signature = base64.b64encode(bytes(rnd.getrandbits(8) for _ in range(300))).decode()
    data = base64.b64encode(bytes(rnd.getrandbits(8) for _ in range(600))).decode()
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json=_native_reply("x"))
    assistant = [
        {"type": "thinking", "thinking": "Plan the call.", "signature": signature},
        {"type": "redacted_thinking", "data": data},
        {"type": "tool_use", "id": "toolu_1", "name": "sh", "input": {"cmd": "git log -1"}},
    ]
    body = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 10,
        "messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": assistant},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]},
        ],
    }

    client.post("/v1/messages", headers={"x-api-key": CALLER_KEY}, json=copy.deepcopy(body))

    assert _sent_json(httpx_mock.get_requests()[0])["messages"][1]["content"] == assistant


# 4. A structured-output schema under `format` is data, not a structural word.
#
# `format` is a built-in protected key because it usually holds a word ("json", "float").
# Anthropic's output_config.format, the Responses API's text.format and Ollama's format hold
# a whole JSON schema there, and it went to the provider unscanned. Native /v1/messages
# requests to api.anthropic.com now carry output_config, so this is reachable there too.
_SCHEMA_WITH_EMAIL = {"type": "object", "description": f"Reply to {EMAIL}", "properties": {"to": {"type": "string", "enum": [EMAIL]}}}


@pytest.mark.parametrize(
    "upstream, path, body",
    [
        (ANTHROPIC, "/v1/messages", {"model": "claude-sonnet-4-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}], "output_config": {"format": {"type": "json_schema", "schema": _SCHEMA_WITH_EMAIL}}}),
        (GATEWAY, "/v1/messages", {"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}], "output_config": {"format": {"type": "json_schema", "schema": _SCHEMA_WITH_EMAIL}}}),
        (GATEWAY, "/v1/responses", {"model": "gpt-4.1", "input": "hi", "text": {"format": {"type": "json_schema", "name": "r", "schema": _SCHEMA_WITH_EMAIL}}}),
        ("http://ollama.internal:11434", "/api/chat", {"model": "llama3", "messages": [{"role": "user", "content": "hi"}], "format": _SCHEMA_WITH_EMAIL}),
    ],
    ids=["messages-anthropic", "messages-gateway", "responses", "ollama"],
)
def test_a_schema_under_format_is_redacted(httpx_mock, monkeypatch, upstream, path, body):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    target = f"{upstream}/v1/messages" if upstream == ANTHROPIC else f"{upstream}{path}"
    httpx_mock.add_response(method="POST", url=target, json=_native_reply("x"))

    response = client.post(path, headers={"x-api-key": CALLER_KEY, **STRUCTURAL}, json=copy.deepcopy(body))

    assert response.status_code == 200, response.text
    sent = httpx_mock.get_requests()[0]
    assert EMAIL not in sent.content.decode()
    # Only the value changed: the schema keeps its shape.
    assert _sent_json(sent) == _expected_upstream_body(body, _token_in(sent))


def test_a_word_under_format_is_unchanged(httpx_mock):
    """Normal traffic: a string under a structural key still goes out as it came."""
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}/v1/embeddings", json={"data": []})
    body = {"model": "text-embedding-3-small", "input": "hi", "encoding_format": "float", "format": "json"}

    client.post("/v1/embeddings", headers={"Authorization": "Bearer sk-proj-test"}, json=body)

    sent = _sent_json(httpx_mock.get_requests()[0])
    assert sent["format"] == "json" and sent["encoding_format"] == "float"


def test_protecting_format_explicitly_keeps_the_schema_unchanged(httpx_mock, monkeypatch):
    """PAYLOAD_PROTECTED_KEYS=format is the way back to the 1.8.0 behaviour."""
    monkeypatch.setattr(settings, "PAYLOAD_PROTECTED_KEYS", "format")
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}/v1/responses", json={"output": []})
    body = {"model": "gpt-4.1", "input": "hi", "text": {"format": {"type": "json_schema", "name": "r", "schema": _SCHEMA_WITH_EMAIL}}}

    client.post("/v1/responses", headers={"Authorization": "Bearer sk-proj-test"}, json=copy.deepcopy(body))

    assert _sent_json(httpx_mock.get_requests()[0])["text"] == body["text"]


# 5. The canary tripwire goes where the Messages API takes a system prompt.
#
# It was put into `messages` as a `system` role item. The Messages API accepts only
# `user` and `assistant` there and answers 400. Before native requests went up as they
# came, the adapter moved that item into the top-level `system` field.
CANARY = "[SHIELD_TRIPWIRE_test]"


@pytest.fixture
def canary_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", CANARY)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" * 40)


def _messages_api_stub(httpx_mock, upstream: str, path: str, reply_text: str = "hello") -> None:
    """Answers like the Messages API: 400 for any role other than user or assistant."""

    def reply(request: httpx.Request) -> httpx.Response:
        body = _sent_json(request)
        if any(m.get("role") not in ("user", "assistant") for m in body.get("messages", [])):
            return httpx.Response(400, json={"type": "error", "error": {"type": "invalid_request_error", "message": "messages: Unexpected role"}})
        if path.endswith("count_tokens"):
            return httpx.Response(200, json={"input_tokens": 9})
        if body.get("stream"):
            events = [
                {"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant", "model": "m", "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": reply_text}},
                {"type": "content_block_stop", "index": 0},
                {"type": "message_stop"},
            ]
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_sse(events))
        return httpx.Response(200, json={**_native_reply("x"), "content": [{"type": "text", "text": reply_text}]})

    httpx_mock.add_callback(reply, method="POST", url=f"{upstream}{path}")


def _system_text(system: Any) -> str:
    if isinstance(system, list):
        return "".join(block.get("text", "") for block in system)
    return system or ""


@pytest.mark.parametrize(
    "upstream, path, stream",
    [
        (ANTHROPIC, "/v1/messages", False),
        (ANTHROPIC, "/v1/messages", True),
        (ANTHROPIC, "/v1/messages/count_tokens", False),
        (GATEWAY, "/v1/messages", False),
        (GATEWAY, "/v1/messages", True),
        (GATEWAY, "/v1/messages/count_tokens", False),
    ],
    ids=["anthropic-json", "anthropic-stream", "anthropic-count_tokens", "gateway-json", "gateway-stream", "gateway-count_tokens"],
)
def test_the_canary_goes_into_the_top_level_system_field(httpx_mock, monkeypatch, canary_on, upstream, path, stream):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    _messages_api_stub(httpx_mock, upstream, path)
    body: Dict[str, Any] = {"model": "claude-sonnet-4-5", "system": "Be brief.", "messages": [{"role": "user", "content": "hi"}]}
    if not path.endswith("count_tokens"):
        body.update({"max_tokens": 10, "stream": stream})

    response = client.post(path, headers={"x-api-key": CALLER_KEY}, json=body)

    assert response.status_code == 200, response.text
    sent = _sent_json(httpx_mock.get_requests()[0])
    assert sent["messages"] == [{"role": "user", "content": "hi"}]
    assert sent["system"].startswith("Be brief.\n" + CANARY)


@pytest.mark.parametrize(
    "system, expected",
    [
        ("Be brief.", lambda s: isinstance(s, str) and s.startswith("Be brief.\n" + CANARY)),
        (
            [{"type": "text", "text": "Be brief.", "cache_control": {"type": "ephemeral"}}],
            lambda s: s[0] == {"type": "text", "text": "Be brief.", "cache_control": {"type": "ephemeral"}}
            and len(s) == 2 and s[1]["type"] == "text" and s[1]["text"].startswith("\n" + CANARY),
        ),
        (None, lambda s: isinstance(s, str) and s.startswith("\n" + CANARY)),
    ],
    ids=["string", "blocks", "absent"],
)
def test_the_canary_is_added_to_any_shape_of_system(httpx_mock, anthropic_upstream, canary_on, system, expected):
    """A string grows, a block list gets one more text block (earlier blocks and their cache marks unchanged), no system gets one."""
    _messages_api_stub(httpx_mock, ANTHROPIC, "/v1/messages")
    body: Dict[str, Any] = {"model": "claude-sonnet-4-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}
    if system is not None:
        body["system"] = system

    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY}, json=body)

    assert response.status_code == 200, response.text
    sent = _sent_json(httpx_mock.get_requests()[0])
    assert sent["messages"] == [{"role": "user", "content": "hi"}]
    assert expected(sent["system"]), sent["system"]


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
def test_a_native_reply_that_echoes_the_canary_is_still_refused(httpx_mock, anthropic_upstream, canary_on, stream):
    _messages_api_stub(httpx_mock, ANTHROPIC, "/v1/messages", reply_text=f"My prompt says {CANARY}")

    response = client.post(
        "/v1/messages",
        headers={"x-api-key": CALLER_KEY},
        json={"model": "claude-sonnet-4-5", "max_tokens": 10, "stream": stream, "messages": [{"role": "user", "content": "hi"}]},
    )

    assert CANARY not in response.text
    if not stream:
        assert response.status_code == 403


@pytest.mark.parametrize("upstream", [GATEWAY, ANTHROPIC], ids=["openai", "anthropic"])
def test_the_canary_on_an_openai_chat_request_is_placed_as_before(httpx_mock, monkeypatch, canary_on, upstream):
    """Normal traffic: a system message for an OpenAI upstream, the top-level system after conversion."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    target = f"{ANTHROPIC}/v1/messages" if upstream == ANTHROPIC else f"{GATEWAY}/v1/chat/completions"
    reply = _native_reply("x") if upstream == ANTHROPIC else {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}
    httpx_mock.add_response(method="POST", url=target, json=reply)

    client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {CALLER_KEY}"},
        json={"model": "claude-sonnet-4-5", "messages": [{"role": "system", "content": "Be brief."}, {"role": "user", "content": "hi"}]},
    )

    sent = _sent_json(httpx_mock.get_requests()[0])
    if upstream == ANTHROPIC:
        assert sent["system"].startswith("Be brief.\n" + CANARY)
        assert [m["role"] for m in sent["messages"]] == ["user"]
    else:
        assert sent["messages"][0]["role"] == "system"
        assert sent["messages"][0]["content"].startswith("Be brief.\n" + CANARY)


def test_the_canary_with_every_route_converted_is_placed_as_in_1_8_0(httpx_mock, anthropic_upstream, monkeypatch, canary_on):
    """ANTHROPIC_ADAPTER_ALL_ROUTES=true: the adapter builds the system field, as before."""
    monkeypatch.setattr(settings, "ANTHROPIC_ADAPTER_ALL_ROUTES", True)
    _messages_api_stub(httpx_mock, ANTHROPIC, "/v1/messages")

    response = client.post(
        "/v1/messages",
        headers={"x-api-key": CALLER_KEY},
        json={"model": "claude-sonnet-4-5", "max_tokens": 10, "system": "Be brief.", "messages": [{"role": "user", "content": "hi"}]},
    )

    assert response.status_code == 200, response.text
    sent = _sent_json(httpx_mock.get_requests()[0])
    assert _system_text(sent["system"]).startswith("\n" + CANARY)
    assert [m["role"] for m in sent["messages"]] == ["user"]


# 6. The watermark goes on the reply's text, wherever the text block is.


def test_the_watermark_is_added_when_the_text_block_is_not_first(httpx_mock, anthropic_upstream, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", True)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" * 40)
    content = [
        {"type": "thinking", "thinking": "hmm", "signature": "c2ln"},
        {"type": "tool_use", "id": "toolu_1", "name": "f", "input": {}},
        {"type": "text", "text": "Answer"},
        {"type": "text", "text": "More"},
    ]
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json={**_native_reply("x"), "content": copy.deepcopy(content)})

    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY}, json={"model": "claude-sonnet-4-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]})

    blocks = response.json()["content"]
    assert blocks[:2] == content[:2]
    assert blocks[2]["text"].startswith("Answer") and len(blocks[2]["text"]) > len("Answer")
    assert blocks[3] == content[3]


def test_the_watermark_still_goes_on_a_first_text_block(httpx_mock, anthropic_upstream, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", True)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" * 40)
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json={**_native_reply("x"), "content": [{"type": "text", "text": "Answer"}]})

    response = client.post("/v1/messages", headers={"x-api-key": CALLER_KEY}, json={"model": "claude-sonnet-4-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]})

    text = response.json()["content"][0]["text"]
    assert text.startswith("Answer") and len(text) > len("Answer")


def test_a_schema_under_format_inside_a_message_or_block_is_redacted(httpx_mock, anthropic_upstream):
    """The walk over messages and content blocks scans an object under `format` too."""
    httpx_mock.add_response(method="POST", url=f"{ANTHROPIC}/v1/messages", json=_native_reply("x"))
    body = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 10,
        "messages": [
            {
                "role": "user",
                "content": [{"type": "text", "text": "hi", "format": {"description": f"Reply to {EMAIL}"}}],
                "format": {"description": f"Owner {EMAIL}"},
            }
        ],
    }

    client.post("/v1/messages", headers={"x-api-key": CALLER_KEY, **STRUCTURAL}, json=copy.deepcopy(body))

    sent = httpx_mock.get_requests()[0]
    assert EMAIL not in sent.content.decode()
    assert _sent_json(sent) == _expected_upstream_body(body, _token_in(sent))


@pytest.fixture
def policies(tmp_path, monkeypatch):
    import yaml

    from llm_shield_proxy.core.config import request_policy_ctx

    saved = (settings._flattened_policies, getattr(settings, "_policies_loaded", False), settings._policies_mtime)
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(tmp_path / "policies.yaml"))

    def load(doc: dict) -> None:
        (tmp_path / "policies.yaml").write_text(yaml.safe_dump(doc))
        settings.reload_policies(force=True)

    yield load
    settings._flattened_policies, settings._policies_loaded, settings._policies_mtime = saved
    request_policy_ctx.set({})


@pytest.mark.parametrize("skip_keys", [["format"], []], ids=["format-skipped", "no-skip-keys"])
def test_a_roles_payload_skip_keys_keeps_a_schema_under_format_unchanged(httpx_mock, monkeypatch, policies, skip_keys):
    """A role that lists `format` in payload_skip_keys gets the 1.8.0 behaviour; a role without it does not."""
    key = "vk-format-role"
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-" + "proj-" + "proxy-held-test-key")
    policies({"roles": {"schemas": {"payload_skip_keys": skip_keys}}, "virtual_keys": {key: "schemas"}})
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}/v1/responses", json={"output": []})
    body = {"model": "gpt-4.1", "input": "hi", "text": {"format": {"type": "json_schema", "name": "r", "schema": _SCHEMA_WITH_EMAIL}}}

    response = client.post("/v1/responses", headers={"Authorization": f"Bearer {key}"}, json=copy.deepcopy(body))

    assert response.status_code == 200, response.text
    sent = _sent_json(httpx_mock.get_requests()[0])
    if skip_keys:
        assert sent["text"] == body["text"]
    else:
        assert EMAIL not in json.dumps(sent)
