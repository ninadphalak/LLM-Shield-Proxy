"""A client of the Anthropic Messages API gets Anthropic events back, whatever the upstream.

The rehydrator translated every Anthropic text and tool event into an OpenAI chunk, which
is right for an OpenAI client the proxy routed to Anthropic. An Anthropic SDK client
(a coding agent pointed at the proxy) that reached an Anthropic-speaking gateway got
`event: content_block_delta` headers over `chat.completion.chunk` bodies, and its tool
calls broke. The shape now follows the API the client called: on `v1/messages` the
events keep their shape and values are restored inside them.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app, client_api_format
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

EMAIL = "keanu.akana@example.com"
WIDTHS = [1, 2, 3, 5, 7, 11, 13, 17, 31, None]


def _split(token: str):
    cut = len(token) // 2
    return token[:cut], token[cut:]


def _native_stream(token: str, stop: bool = True) -> List[dict]:
    head, tail = _split(token)
    events = [
        {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "stub", "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Mail " + head}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": tail + " then"}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "c2ln"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Sending to " + head}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": tail + " [EMAIL_"}},
        {"type": "content_block_stop", "index": 1},
        {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "send", "input": {}}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": '{"to": "' + head}},
        {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": tail + '"}'}},
        {"type": "content_block_stop", "index": 2},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}},
        {"type": "message_stop"},
    ]
    if not stop:
        # An upstream that ends after the last text delta.
        events = events[:9]
    return events


def _encode(events: List[dict]) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


async def _run(raw: bytes, vault, width: Optional[int], **kwargs) -> str:
    async def source():
        step = width or len(raw)
        for start in range(0, len(raw), step):
            yield raw[start : start + step]

    return "".join(
        [c.decode() async for c in rehydrate_sse_stream(source(), vault, path="v1/messages", client_format="anthropic", **kwargs)]
    )


def _events(output: str) -> List[dict]:
    """Every frame's body, checking that each carries exactly its own header."""
    bodies = []
    for block in output.split("\n\n"):
        lines = [line for line in block.split("\n") if line]
        if not lines:
            continue
        names = [line[6:].strip() for line in lines if line.startswith("event:")]
        data = [line[5:].strip() for line in lines if line.startswith("data:")]
        assert len(data) == 1, block
        body = json.loads(data[0])
        assert "choices" not in body, f"an OpenAI chunk reached an Anthropic client: {body}"
        assert names == [body["type"]], f"header {names} for a {body['type']} body"
        bodies.append(body)
    return bodies


def _block_text(bodies: List[dict], index: int, field: str) -> str:
    return "".join(
        b["delta"].get(field, "") for b in bodies if b["type"] == "content_block_delta" and b["index"] == index
    )


@pytest.fixture
def vault_and_token():
    vault = Vault(synthetic=False)
    return vault, vault.get_or_create_token(EMAIL, "EMAIL")


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_an_anthropic_client_gets_anthropic_events_with_values_restored(vault_and_token, width, response_redaction, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    vault, token = vault_and_token

    bodies = _events(asyncio.run(_run(_encode(_native_stream(token)), vault, width)))

    assert _block_text(bodies, 0, "thinking") == f"Mail {EMAIL} then"
    assert _block_text(bodies, 1, "text") == f"Sending to {EMAIL} [EMAIL_"
    assert json.loads(_block_text(bodies, 2, "partial_json")) == {"to": EMAIL}
    # Every block's deltas come after its start and before its stop, in the upstream order.
    for index in (0, 1, 2):
        kinds = [b["type"] for b in bodies if b.get("index") == index]
        assert kinds[0] == "content_block_start" and kinds[-1] == "content_block_stop"
        assert set(kinds[1:-1]) == {"content_block_delta"}
    tool_start = next(b for b in bodies if b["type"] == "content_block_start" and b["index"] == 2)
    assert tool_start["content_block"] == {"type": "tool_use", "id": "toolu_1", "name": "send", "input": {}}
    assert [b["type"] for b in bodies][-2:] == ["message_delta", "message_stop"]


@pytest.mark.parametrize("width", [1, 7, None], ids=lambda w: f"width-{w or 'whole'}")
def test_held_text_of_a_stream_that_never_stops_still_leaves_as_anthropic_events(vault_and_token, width):
    vault, token = vault_and_token

    bodies = _events(asyncio.run(_run(_encode(_native_stream(token, stop=False)), vault, width)))

    assert _block_text(bodies, 1, "text") == f"Sending to {EMAIL} [EMAIL_"


def test_the_watermark_is_a_text_block_of_its_own_before_the_message_ends(vault_and_token):
    vault, token = vault_and_token

    bodies = _events(asyncio.run(_run(_encode(_native_stream(token)), vault, None, watermark_text="[wm]")))

    types = [b["type"] for b in bodies]
    assert types[-5:] == ["content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop"]
    assert bodies[-5]["index"] == 3 and bodies[-5]["content_block"] == {"type": "text", "text": ""}
    assert bodies[-4]["delta"] == {"type": "text_delta", "text": "[wm]"}


def test_an_openai_client_still_gets_translated_chunks(vault_and_token):
    """The routed-to-Anthropic case is unchanged: an OpenAI client reads OpenAI chunks."""
    vault, token = vault_and_token

    async def run() -> str:
        async def source():
            yield _encode(_native_stream(token))

        return "".join([c.decode() async for c in rehydrate_sse_stream(source(), vault, path="v1/chat/completions")])

    output = asyncio.run(run())
    assert '"chat.completion.chunk"' in output
    assert EMAIL in output


@pytest.mark.parametrize(
    "path, expected",
    [
        ("v1/messages", "anthropic"),
        ("/v1/messages/", "anthropic"),
        ("anthropic/v1/messages", "anthropic"),
        ("v1/chat/completions", "openai"),
        ("v1/responses", "openai"),
        ("v1/messages/count_tokens", "openai"),
    ],
)
def test_the_client_format_comes_from_the_path_the_client_called(path, expected):
    assert client_api_format(path) == expected


# Through the proxy: an Anthropic client, a non-Anthropic upstream that speaks Messages.


client = TestClient(app)


def _anthropic_stream_echoing_the_token(request):
    forwarded = request.content.decode()
    assert EMAIL not in forwarded
    token = re.search(r"\[EMAIL_\d+\]", forwarded).group(0)
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=_encode(_native_stream(token)))


def test_an_anthropic_client_through_a_gateway_upstream_gets_native_events(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    httpx_mock.add_callback(_anthropic_stream_echoing_the_token, method="POST", url="https://api.openai.com/v1/messages")

    response = client.post(
        "/v1/messages",
        headers={"x-api-key": "sk-ant-api03-callers-key", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json={
            "model": "some-gateway-model",
            "max_tokens": 64,
            "stream": True,
            "messages": [{"role": "user", "content": f"Email {EMAIL} the report"}],
        },
    )

    assert response.status_code == 200, response.text
    bodies = _events(response.text)
    assert _block_text(bodies, 1, "text") == f"Sending to {EMAIL} [EMAIL_"
    assert json.loads(_block_text(bodies, 2, "partial_json")) == {"to": EMAIL}
