"""OpenRouter's dialect of the OpenAI API, through the proxy, with the real `openai` SDK.

OpenRouter is a hosted API and needs a key, so it is not called. The stub here answers the way
its public docs describe (openrouter.ai/docs, read on 2026-12-23): comment lines in a stream,
a usage chunk with a repeated finish reason, reasoning fields, and errors inside a 200 reply.
"""

from __future__ import annotations

import json
import os
import urllib.request

import pytest

from tests.recipe_harness import (
    CLIENT_KEY,
    EMAIL,
    PROMPT,
    StubHandler,
    _cut,
    running_proxy,
    running_stub,
)

if os.environ.get("RUN_TOOL_RECIPES") != "true":
    pytest.skip("needs the openai SDK: set RUN_TOOL_RECIPES=true", allow_module_level=True)

MODEL = "anthropic/claude-sonnet-4.5"
HEADERS = {
    "HTTP-Referer": "https://app.example.com",
    "X-Title": "Example App",
    "X-OpenRouter-Title": "Example App",
    "X-OpenRouter-Categories": "cli-agent,legal",
}
# The request fields that only OpenRouter has.
EXTRAS = {
    "models": ["anthropic/claude-sonnet-4.5", "openai/gpt-4o", "meta-llama/llama-3.3-70b-instruct:free"],
    "route": "fallback",
    "provider": {
        "order": ["anthropic", "openai"],
        "allow_fallbacks": True,
        "require_parameters": True,
        "data_collection": "deny",
        "zdr": True,
        "ignore": ["deepinfra"],
        "quantizations": ["fp8"],
        "sort": "price",
        "max_price": {"prompt": 1, "completion": 2},
    },
    "transforms": ["middle-out"],
    "plugins": [{"id": "web", "max_results": 3}, {"id": "context-compression", "enabled": False}],
    "reasoning": {"effort": "high", "exclude": False},
    "usage": {"include": True},
    "debug": {"echo_upstream_body": False},
    "top_k": 40,
    "min_p": 0.05,
    "top_a": 0.1,
    "repetition_penalty": 1.1,
}
MID_STREAM_ERROR = {
    "code": 502,
    "message": "Provider disconnected unexpectedly",
    "metadata": {"error_type": "provider_unavailable"},
}
RATE_LIMIT_METADATA = {
    "error_type": "rate_limit_exceeded",
    "provider_name": "Google AI Studio",
    "raw": '{"error": {"code": 429, "message": "Resource exhausted"}}',
    "headers": {"X-RateLimit-Limit": "20", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1741305600000"},
}
# Made up. It has the length of a real one, which the proxy's scan takes for a key.
USER_ID = "user_2kXv9QmT4bLwZ7RfYcN8sHdJ3pA"


class OpenRouterStub(StubHandler):
    comment = b": OPENROUTER PROCESSING\n\n"

    def send_response(self, code: int, message: str | None = None) -> None:
        super().send_response(code, message)
        self.send_header("X-Generation-Id", "gen-stub")

    def _chat(self, text, pieces, stream, call) -> None:
        body = self.server.requests[-1][1]
        base = {"id": "gen-stub", "created": 1, "model": MODEL, "provider": "Anthropic"}
        usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2, "cost": 0.00014}
        if "limit this" in body:
            error = {"code": 429, "message": "Provider returned error", "metadata": RATE_LIMIT_METADATA}
            self._json({"error": error, "user_id": USER_ID}, 429)
            return
        if "refuse this" in body:
            # A moderation refusal quotes the request.
            metadata = {"reasons": ["harassment"], "flagged_input": text, "provider_name": "OpenAI", "model_slug": MODEL}
            self._json({"error": {"code": 403, "message": "Input was flagged", "metadata": metadata}}, 403)
            return
        if not stream:
            if "fail this" in body:
                self._json({"id": "gen-stub", "error": MID_STREAM_ERROR})
                return
            message = {
                "role": "assistant",
                "content": text,
                "reasoning": f"I read {text}",
                "reasoning_details": [{"type": "reasoning.text", "text": f"I read {text}", "index": 0}],
            }
            choice = {"index": 0, "message": message, "finish_reason": "stop", "native_finish_reason": "end_turn"}
            self._json({**base, "object": "chat.completion", "choices": [choice], "usage": usage})
            return
        base["object"] = "chat.completion.chunk"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        def send(delta: dict, reason: str | None = None, **more: object) -> None:
            choice = {"index": 0, "delta": delta, "finish_reason": reason, "native_finish_reason": reason}
            self.wfile.write(f"data: {json.dumps({**base, 'choices': [choice], **more})}\n\n".encode())
            self.wfile.flush()

        for _ in range(3):
            self.wfile.write(self.comment)
        for piece in _cut(f"I read {text}"):
            details = [{"type": "reasoning.text", "text": piece, "index": 0}]
            send({"role": "assistant", "content": "", "reasoning": piece, "reasoning_details": details})
        for piece in pieces:
            send({"role": "assistant", "content": piece})
            self.wfile.write(self.comment)
        if "fail this" in body:
            send({"content": ""}, "error", error=MID_STREAM_ERROR)
            return
        send({"role": "assistant", "content": ""}, "stop")
        send({"role": "assistant", "content": ""}, "stop", usage=usage)
        self.wfile.write(b"data: [DONE]\n\n")


@pytest.fixture(scope="module")
def stub_and_url(tmp_path_factory):
    with running_stub(OpenRouterStub) as stub:
        # The path of OpenRouter's own base URL, https://openrouter.ai/api/v1.
        with running_proxy(f"{stub.url}/api/v1", tmp_path_factory.mktemp("openrouter")) as proxy:
            yield stub, f"{proxy}/v1"


@pytest.fixture
def stub(stub_and_url):
    stub_and_url[0].requests.clear()
    stub_and_url[0].headers.clear()
    return stub_and_url[0]


@pytest.fixture
def client(stub_and_url):
    from openai import OpenAI

    return OpenAI(base_url=stub_and_url[1], api_key=CLIENT_KEY, default_headers=HEADERS, max_retries=0)


def ask(client, text=PROMPT, **more):
    return client.chat.completions.create(model=MODEL, messages=[{"role": "user", "content": text}], **more)


@pytest.mark.parametrize("stream", [False, True])
def test_the_extra_fields_and_headers_reach_openrouter(stub, client, stream):
    reply = ask(client, stream=stream, extra_body=EXTRAS)
    if stream:
        list(reply)
    path, body = stub.requests[0]
    sent = json.loads(body)
    assert path == "/api/v1/chat/completions"
    assert sent["model"] == MODEL
    assert {name: sent.get(name) for name in EXTRAS} == EXTRAS
    assert {name: stub.headers[0].get(name.lower()) for name in HEADERS} == HEADERS
    assert stub.headers[0]["authorization"] == "Bearer unused"
    stub.assert_only_stand_ins()


def test_a_whole_reply_is_restored(stub, client):
    reply = ask(client)
    message = reply.choices[0].message
    assert EMAIL in message.content
    assert EMAIL in message.reasoning
    assert EMAIL in message.reasoning_details[0]["text"]
    assert reply.usage.cost == 0.00014
    assert reply.provider == "Anthropic"
    stub.assert_only_stand_ins()


def test_a_stream_with_comment_lines_is_restored(stub, client):
    chunks = list(ask(client, stream=True))
    deltas = [chunk.choices[0].delta for chunk in chunks]
    assert "".join(delta.content or "" for delta in deltas) == f"Send it to {EMAIL} and wait."
    assert EMAIL in "".join(getattr(delta, "reasoning", None) or "" for delta in deltas)
    details = [d for delta in deltas for d in getattr(delta, "reasoning_details", None) or []]
    assert EMAIL in "".join(d["text"] for d in details)
    assert chunks[-1].choices[0].finish_reason == "stop"
    assert chunks[-1].usage.cost == 0.00014
    stub.assert_only_stand_ins()


def test_an_error_in_the_middle_of_a_stream_reaches_the_sdk_after_the_text(stub, client):
    from openai import APIError

    text = ""
    with pytest.raises(APIError) as failure:
        for chunk in ask(client, PROMPT + " fail this", stream=True):
            text += chunk.choices[0].delta.content or ""
    assert text == f"Send it to {EMAIL} and wait."
    assert failure.value.body["code"] == 502
    assert failure.value.body["metadata"] == {"error_type": "provider_unavailable"}


def test_an_error_body_with_status_200_is_passed_on(stub, client):
    reply = ask(client, PROMPT + " fail this")
    assert reply.error == MID_STREAM_ERROR


@pytest.mark.parametrize("stream", [False, True])
def test_an_error_before_the_reply_keeps_its_metadata(stub, client, stream):
    from openai import RateLimitError

    with pytest.raises(RateLimitError) as failure:
        ask(client, PROMPT + " limit this", stream=stream)
    assert failure.value.status_code == 429
    assert "Provider returned error" in str(failure.value)
    assert failure.value.body["code"] == 429
    assert failure.value.body["metadata"] == RATE_LIMIT_METADATA
    # The added members are scanned, and a long id looks like a key.
    assert failure.value.response.json()["user_id"] == "[SECRET_KEY_REDACTED]"


@pytest.mark.parametrize("stream", [False, True])
def test_a_request_quoted_in_an_error_does_not_come_back_with_real_values(stub, client, stream):
    from openai import PermissionDeniedError

    with pytest.raises(PermissionDeniedError) as failure:
        ask(client, PROMPT + " refuse this", stream=stream)
    metadata = failure.value.body["metadata"]
    assert metadata["reasons"] == ["harassment"]
    assert metadata["provider_name"] == "OpenAI"
    assert metadata["model_slug"] == MODEL
    assert metadata["flagged_input"] == "Send it to [EMAIL_REDACTED] and wait."
    assert EMAIL not in failure.value.response.text
    stub.assert_only_stand_ins()


def test_the_generation_id_header_comes_back(stub, stub_and_url):
    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": PROMPT}]}).encode()
    headers = {"Authorization": f"Bearer {CLIENT_KEY}", "Content-Type": "application/json"}
    request = urllib.request.Request(f"{stub_and_url[1]}/chat/completions", data=body, headers=headers)
    with urllib.request.urlopen(request) as response:
        assert response.headers["X-Generation-Id"] == "gen-stub"
