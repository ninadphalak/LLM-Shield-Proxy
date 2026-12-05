"""A client of the Anthropic Messages API, routed to Anthropic, keeps its own request shape.

When the upstream was Anthropic, an Anthropic-format request went through the adapter
that translates OpenAI requests: it kept only text, so `tools`, `tool_use` and
`tool_result` blocks, images and documents were dropped, `anthropic-version` was
overwritten, and the JSON reply was converted to the OpenAI shape. A coding agent using
an Anthropic SDK lost tool use entirely.

Now the request goes through in its own shape, still fully scanned and redacted, and the
reply comes back in Anthropic shape with the caller's values restored. These tests run a
realistic multi-turn tool-use conversation, JSON and streamed, and parse the result with
the Anthropic SDK when it is installed.
"""

from __future__ import annotations

import base64
import json
from typing import List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.reply_stubs import encode_named, parse_sse, sdk_http_client, sse_response, tokens_in

EMAIL = "tariq.haddad@example.com"
SECOND = "yuki.sato@example.org"
SYSTEM_EMAIL = "dispatch@example.net"
DOC_EMAIL = "records.office@example.com"
PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 16).decode()
UPSTREAM = "https://api.anthropic.com"
HEADERS = {
    "x-api-key": "sk-ant-api03-callers-own-key",
    "anthropic-version": "2023-06-01",
    "anthropic-beta": "interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14",
    "X-Shield-Masking-Mode": "STRUCTURAL_TAG",
}
TOOLS = [
    {
        "name": "send_email",
        "description": "Send an email to one recipient.",
        "input_schema": {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]},
    }
]

client = TestClient(app)


@pytest.fixture(autouse=True)
def anthropic_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)


def _conversation(stream: bool, system_as_blocks: bool = False) -> dict:
    """The third turn of a tool-use session: a tool was called and its result comes back."""
    system_text = f"Route escalations to {SYSTEM_EMAIL}."
    return {
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "stream": stream,
        "system": [{"type": "text", "text": system_text, "cache_control": {"type": "ephemeral"}}] if system_as_blocks else system_text,
        "tools": TOOLS,
        "tool_choice": {"type": "auto"},
        "thinking": {"type": "enabled", "budget_tokens": 1024},
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": f"Email {EMAIL} the attached report."},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}},
                    {
                        "type": "document",
                        "source": {"type": "text", "media_type": "text/plain", "data": f"Questions go to {DOC_EMAIL}."},
                        "title": f"Report for {DOC_EMAIL}",
                        "context": f"Owner {DOC_EMAIL}",
                        "citations": {"enabled": True},
                    },
                ],
            },
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "I will send it."},
                    {"type": "tool_use", "id": "toolu_01", "name": "send_email", "input": {"to": EMAIL}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_01", "content": [{"type": "text", "text": f"Delivered to {EMAIL}"}]},
                    {"type": "tool_result", "tool_use_id": "toolu_00", "is_error": True, "content": f"Bounced for {DOC_EMAIL}"},
                    {"type": "text", "text": f"Now send it to {SECOND} too."},
                ],
            },
        ],
    }


RAW_VALUES = (EMAIL, SECOND, SYSTEM_EMAIL, DOC_EMAIL)


def _check_forwarded(request: httpx.Request, stream: bool, system_as_blocks: bool = False) -> dict:
    """Every text-carrying block redacted, everything else exactly as the client sent it."""
    assert str(request.url) == f"{UPSTREAM}/v1/messages"
    assert request.headers["x-api-key"] == "sk-ant-api03-callers-own-key"
    assert request.headers["anthropic-version"] == "2023-06-01"
    assert request.headers["anthropic-beta"] == HEADERS["anthropic-beta"]
    raw = request.content.decode()
    for value in RAW_VALUES:
        assert value not in raw, "a value reached the provider"
    body = json.loads(raw)
    sent = _conversation(stream, system_as_blocks)
    assert set(body) == set(sent), "a top-level field was added or dropped"
    for key in ("model", "max_tokens", "stream", "tools", "tool_choice", "thinking"):
        assert body[key] == sent[key], key
    if system_as_blocks:
        assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
        assert tokens_in(body["system"][0]["text"])
    else:
        assert tokens_in(body["system"])
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    assert [[b["type"] for b in m["content"]] for m in body["messages"]] == [[b["type"] for b in m["content"]] for m in sent["messages"]]
    first, second, third = (m["content"] for m in body["messages"])
    assert first[1] == sent["messages"][0]["content"][1], "the image changed"
    document = first[2]
    assert tokens_in(document["source"]["data"]) and tokens_in(document["title"]) and tokens_in(document["context"])
    assert document["citations"] == {"enabled": True}
    assert second[1]["id"] == "toolu_01" and second[1]["name"] == "send_email"
    assert tokens_in(second[1]["input"]["to"])
    assert third[0]["tool_use_id"] == "toolu_01" and tokens_in(third[0]["content"][0]["text"])
    assert third[1]["is_error"] is True and tokens_in(third[1]["content"])
    return body


def _reply_message(token: str, second: str) -> dict:
    return {
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-5",
        "content": [
            {"type": "thinking", "thinking": f"Send to {second} as well.", "signature": "EqQBCkYIBxgCKkA="},
            {"type": "text", "text": f"Sending to {second} now; {token} already has it."},
            {"type": "tool_use", "id": "toolu_02", "name": "send_email", "input": {"to": second}},
        ],
        "stop_reason": "tool_use",
        "stop_sequence": None,
        "usage": {"input_tokens": 120, "output_tokens": 40},
    }


def _tokens(body: dict):
    messages = json.dumps(body["messages"])
    first = tokens_in(json.dumps(body["messages"][0]["content"][0]))[0]
    second = tokens_in(json.dumps(body["messages"][2]["content"][2]))[0]
    assert first in messages and second != first
    return first, second


def test_a_json_tool_use_turn_passes_through_and_comes_back_in_anthropic_shape(httpx_mock):
    def callback(request: httpx.Request) -> httpx.Response:
        body = _check_forwarded(request, stream=False)
        return httpx.Response(200, json=_reply_message(*_tokens(body)))

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")

    response = client.post("/v1/messages", headers=HEADERS, json=_conversation(stream=False))

    assert response.status_code == 200, response.text
    reply = response.json()
    assert reply["type"] == "message" and "choices" not in reply
    assert reply["stop_reason"] == "tool_use"
    assert reply["content"][0] == {"type": "thinking", "thinking": f"Send to {SECOND} as well.", "signature": "EqQBCkYIBxgCKkA="}
    assert reply["content"][1]["text"] == f"Sending to {SECOND} now; {EMAIL} already has it."
    assert reply["content"][2] == {"type": "tool_use", "id": "toolu_02", "name": "send_email", "input": {"to": SECOND}}


def test_a_system_prompt_sent_as_blocks_is_redacted_and_kept_as_blocks(httpx_mock):
    def callback(request: httpx.Request) -> httpx.Response:
        body = _check_forwarded(request, stream=False, system_as_blocks=True)
        return httpx.Response(200, json=_reply_message(*_tokens(body)))

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")

    response = client.post("/v1/messages", headers=HEADERS, json=_conversation(stream=False, system_as_blocks=True))

    assert response.status_code == 200, response.text


def _reply_events(token: str, second: str) -> List[dict]:
    head, tail = second[: len(second) // 2], second[len(second) // 2 :]
    return [
        {"type": "message_start", "message": {"id": "msg_01", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": [], "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 120, "output_tokens": 1}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Send to " + head}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": tail + " as well."}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "EqQBCkYIBxgCKkA="}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Sending to " + head}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": f"{tail} now; {token} already has it."}},
        {"type": "content_block_stop", "index": 1},
        {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_02", "name": "send_email", "input": {}}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": '{"to": "' + head}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": tail + '"}'}},
        {"type": "content_block_stop", "index": 2},
        {"type": "ping"},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}, "usage": {"output_tokens": 40}},
        {"type": "message_stop"},
    ]


def _stream_body(width: Optional[int]):
    def callback(request: httpx.Request) -> httpx.Response:
        body = _check_forwarded(request, stream=True)
        return sse_response(encode_named(_reply_events(*_tokens(body))), width)

    return callback


@pytest.mark.parametrize("width", [1, 5, 17, None], ids=lambda w: f"width-{w or 'whole'}")
def test_a_streamed_tool_use_turn_passes_through_and_streams_anthropic_events(httpx_mock, width):
    httpx_mock.add_callback(_stream_body(width), method="POST", url=f"{UPSTREAM}/v1/messages")

    response = client.post("/v1/messages", headers=HEADERS, json=_conversation(stream=True))

    assert response.status_code == 200, response.text
    bodies = []
    for name, data in parse_sse(response.text):
        body = json.loads(data)
        assert name == body["type"] and "choices" not in body
        bodies.append(body)
    assert [b["type"] for b in bodies] == [e["type"] for e in _reply_events("[EMAIL_1]", "[EMAIL_2]")]

    def block(index: int, field: str) -> str:
        return "".join(b["delta"].get(field, "") for b in bodies if b["type"] == "content_block_delta" and b["index"] == index)

    assert block(0, "thinking") == f"Send to {SECOND} as well."
    assert block(0, "signature") == "EqQBCkYIBxgCKkA="
    assert block(1, "text") == f"Sending to {SECOND} now; {EMAIL} already has it."
    assert json.loads(block(2, "partial_json")) == {"to": SECOND}


def test_count_tokens_goes_to_count_tokens_in_its_own_shape(httpx_mock):
    """It used to be rewritten to /v1/messages, a full generation, through the OpenAI adapter."""
    seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"input_tokens": 321})

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages/count_tokens")
    conversation = _conversation(stream=False)
    conversation.pop("stream")
    conversation.pop("max_tokens")

    response = client.post("/v1/messages/count_tokens", headers=HEADERS, json=conversation)

    assert response.status_code == 200, response.text
    assert response.json() == {"input_tokens": 321}
    assert seen[0]["tools"] == TOOLS and EMAIL not in json.dumps(seen[0])


def test_the_canary_goes_into_the_system_prompt_not_into_messages(httpx_mock, monkeypatch):
    """Anthropic has no system role in `messages`; a system message there is refused."""
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", "CANARY-7f3a91")
    seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=_reply_message("[EMAIL_1]", "[EMAIL_2]"))

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")
    conversation = _conversation(stream=False)
    conversation.pop("system")

    client.post("/v1/messages", headers=HEADERS, json=conversation)

    assert [m["role"] for m in seen[0]["messages"]] == ["user", "assistant", "user"]
    assert "CANARY-7f3a91" in seen[0]["system"]


def test_no_stream_options_are_added_with_finops_metering(httpx_mock, monkeypatch):
    """The Messages API rejects fields it does not know."""
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    httpx_mock.add_callback(_stream_body(None), method="POST", url=f"{UPSTREAM}/v1/messages")

    response = client.post("/v1/messages", headers=HEADERS, json=_conversation(stream=True))

    assert response.status_code == 200


def test_the_proxy_api_version_is_used_when_the_client_sends_none(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ANTHROPIC_API_VERSION", "2023-06-01")
    seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("anthropic-version"))
        return httpx.Response(200, json=_reply_message("[EMAIL_1]", "[EMAIL_2]"))

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")
    headers = {k: v for k, v in HEADERS.items() if k != "anthropic-version"}

    client.post("/v1/messages", headers=headers, json=_conversation(stream=False))

    assert seen == ["2023-06-01"]


def test_an_openai_client_routed_to_anthropic_still_goes_through_the_adapter(httpx_mock):
    """Unchanged: a Chat Completions request to an Anthropic upstream is translated both ways."""
    seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        token = tokens_in(request.content.decode())[0]
        return httpx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": f"Hi {token}"}], "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 2}})

    httpx_mock.add_callback(callback, method="POST", url=f"{UPSTREAM}/v1/messages")

    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-ant-api03-callers-own-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json={"model": "claude-sonnet-4-5", "messages": [{"role": "system", "content": "Be brief."}, {"role": "user", "content": f"Hi, I am {EMAIL}"}]},
    )

    assert seen[0]["system"] == "Be brief." and seen[0]["messages"][0]["role"] == "user"
    assert response.json()["choices"][0]["message"]["content"] == f"Hi {EMAIL}"


def test_the_anthropic_sdk_reads_the_json_reply_and_the_stream(httpx_mock):
    anthropic = pytest.importorskip("anthropic", reason="the SDK parse check needs the anthropic package")

    def json_callback(request: httpx.Request) -> httpx.Response:
        body = _check_forwarded(request, stream=False)
        return httpx.Response(200, json=_reply_message(*_tokens(body)))

    httpx_mock.add_callback(json_callback, method="POST", url=f"{UPSTREAM}/v1/messages")
    json_raw = client.post("/v1/messages", headers=HEADERS, json=_conversation(stream=False)).content
    httpx_mock.add_callback(_stream_body(7), method="POST", url=f"{UPSTREAM}/v1/messages")
    stream_raw = client.post("/v1/messages", headers=HEADERS, json=_conversation(stream=True)).content

    def replay(content: bytes):
        if json.loads(content).get("stream"):
            return "text/event-stream", stream_raw
        return "application/json", json_raw

    import anthropic._base_client as base_client

    sdk = anthropic.Anthropic(api_key="sk-ant-test", base_url="https://proxy.invalid", http_client=sdk_http_client(base_client, replay))
    kwargs = {"model": "claude-sonnet-4-5", "max_tokens": 1024, "messages": [{"role": "user", "content": "x"}]}

    message = sdk.messages.create(**kwargs)
    with sdk.messages.stream(**kwargs) as stream:
        streamed = stream.get_final_message()

    for final in (message, streamed):
        assert [block.type for block in final.content] == ["thinking", "text", "tool_use"]
        assert final.content[1].text == f"Sending to {SECOND} now; {EMAIL} already has it."
        assert final.content[2].input == {"to": SECOND}
        assert final.stop_reason == "tool_use"


def test_a_thinking_block_sent_back_in_the_same_session_reaches_anthropic_as_the_model_wrote_it(httpx_mock):
    """Anthropic checks a thinking block against its signature. Within one session the caller's
    restored value is redacted back to the same placeholder, so the block arrives unchanged."""
    headers = {**HEADERS, "X-Session-ID": "agent-session-1"}
    written = []

    def first_turn(request: httpx.Request) -> httpx.Response:
        token = tokens_in(request.content.decode())[0]
        written.append(f"Mail {token} first.")
        reply = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1},
                 "content": [{"type": "thinking", "thinking": written[0], "signature": "c2lnLTE="}, {"type": "text", "text": "OK"}]}
        return httpx.Response(200, json=reply)

    httpx_mock.add_callback(first_turn, method="POST", url=f"{UPSTREAM}/v1/messages")
    user_turn = {"role": "user", "content": f"Email {EMAIL}"}
    first = client.post("/v1/messages", headers=headers, json={"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": [user_turn]}).json()
    assert first["content"][0]["thinking"] == f"Mail {EMAIL} first."

    sent_back = []

    def second_turn(request: httpx.Request) -> httpx.Response:
        sent_back.append(json.loads(request.content)["messages"][1]["content"][0])
        return httpx.Response(200, json=_reply_message("[EMAIL_1]", "[EMAIL_1]"))

    httpx_mock.add_callback(second_turn, method="POST", url=f"{UPSTREAM}/v1/messages")
    client.post(
        "/v1/messages",
        headers=headers,
        json={"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": [user_turn, {"role": "assistant", "content": first["content"]}, {"role": "user", "content": "Go on."}]},
    )

    assert sent_back == [{"type": "thinking", "thinking": written[0], "signature": "c2lnLTE="}]


def test_the_canary_goes_into_system_through_a_gateway_upstream_too(httpx_mock, monkeypatch):
    """A Messages API client of a non-Anthropic gateway: no adapter runs, so the proxy itself
    must put the canary where the Messages API accepts it."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", "CANARY-7f3a91")
    seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=_reply_message("[EMAIL_1]", "[EMAIL_2]"))

    httpx_mock.add_callback(callback, method="POST", url="https://api.openai.com/v1/messages")
    conversation = _conversation(stream=False, system_as_blocks=True)
    conversation["model"] = "gateway-model"

    client.post("/v1/messages", headers=HEADERS, json=conversation)

    assert [m["role"] for m in seen[0]["messages"]] == ["user", "assistant", "user"]
    assert seen[0]["system"][-1] == {"type": "text", "text": "\nCANARY-7f3a91"}
