"""The caller's values are restored in a model's reasoning, like in its answer.

Placeholders were restored in `content`, tool arguments and Anthropic `text` blocks, but
not in `reasoning_content`, `reasoning`, `reasoning_details[].text` / `.summary` or
Anthropic `thinking` blocks of a JSON reply, nor in streamed `reasoning_details`. The
caller saw `[EMAIL_1]` where the model had written their own address. Nothing leaked,
but the reply was wrong.

Restoration there carries the same guarantees as for content: only this session's
restorable tokens are restored (a one-way token stays a token), every field draws on the
same output budget, streamed fragments are reassembled before a token is matched, and
sealed reasoning (`reasoning.encrypted`, `redacted_thinking`, signatures) is never
touched, because the provider verifies it byte for byte.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import List, Optional

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import RehydratedOutputTooLarge, _rehydrate_json_response, _RehydrateBudget, app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

EMAIL = "tomas.lindqvist@example.com"
OTHER_EMAIL = "noor.haddad@example.org"
WIDTHS = [1, 2, 3, 5, 7, 11, 13, 17, 31, None]


@pytest.fixture
def vault_and_token():
    vault = Vault(synthetic=False)
    return vault, vault.get_or_create_token(EMAIL, "EMAIL")


def test_openai_reasoning_fields_of_a_json_reply_are_restored(vault_and_token):
    vault, token = vault_and_token
    reply = {
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": f"Done, {token}.",
                    "reasoning_content": f"The user is {token}.",
                    "reasoning": f"Mail {token}.",
                    "reasoning_details": [
                        {"type": "reasoning.text", "index": 0, "text": f"Writing to {token}.", "format": "unknown"},
                        {"type": "reasoning.summary", "index": 1, "summary": f"Sent to {token}."},
                    ],
                },
            }
        ]
    }

    message = _rehydrate_json_response(reply, vault)["choices"][0]["message"]

    assert message["content"] == f"Done, {EMAIL}."
    assert message["reasoning_content"] == f"The user is {EMAIL}."
    assert message["reasoning"] == f"Mail {EMAIL}."
    assert message["reasoning_details"][0]["text"] == f"Writing to {EMAIL}."
    assert message["reasoning_details"][1]["summary"] == f"Sent to {EMAIL}."
    assert message["reasoning_details"][0]["format"] == "unknown"


def test_anthropic_thinking_of_a_json_reply_is_restored_and_its_signature_kept(vault_and_token):
    vault, token = vault_and_token
    reply = {
        "type": "message",
        "content": [
            {"type": "thinking", "thinking": f"Reply to {token}.", "signature": f"sig-{token}"},
            {"type": "redacted_thinking", "data": f"opaque-{token}"},
            {"type": "text", "text": f"Hi {token}"},
        ],
    }

    content = _rehydrate_json_response(reply, vault)["content"]

    assert content[0] == {"type": "thinking", "thinking": f"Reply to {EMAIL}.", "signature": f"sig-{token}"}
    assert content[1] == {"type": "redacted_thinking", "data": f"opaque-{token}"}
    assert content[2]["text"] == f"Hi {EMAIL}"


def test_sealed_reasoning_is_never_touched(vault_and_token):
    vault, token = vault_and_token
    sealed = {"type": "reasoning.encrypted", "index": 0, "data": f"enc-{token}", "text": f"enc-{token}"}
    reply = {"choices": [{"index": 0, "message": {"role": "assistant", "reasoning_details": [dict(sealed)]}}]}

    restored = _rehydrate_json_response(reply, vault)

    assert restored["choices"][0]["message"]["reasoning_details"] == [sealed]


def test_a_one_way_token_in_reasoning_stays_a_token():
    """System-prompt and tool-description values are one-way: no reply gets them back."""
    vault = Vault(synthetic=False)
    one_way = vault.get_or_create_one_way_token(EMAIL, "EMAIL")
    reply = {
        "choices": [{"index": 0, "message": {"role": "assistant", "reasoning_content": f"Policy says {one_way}"}}],
        "content": [{"type": "thinking", "thinking": f"Policy says {one_way}", "signature": "s"}],
    }

    restored = _rehydrate_json_response(reply, vault)

    assert EMAIL not in json.dumps(restored)
    assert one_way in restored["choices"][0]["message"]["reasoning_content"]


def test_reasoning_draws_on_the_same_output_budget_as_content(vault_and_token):
    vault, token = vault_and_token
    reply = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "x", "reasoning_content": token * 4}}]}

    with pytest.raises(RehydratedOutputTooLarge):
        _rehydrate_json_response(reply, vault, _RehydrateBudget(limit=len(EMAIL) * 2))


# Streaming: reasoning_details on its own ordered channel.


def _chunk(delta: dict, finish: Optional[str] = None) -> str:
    body = {"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return f"data: {json.dumps(body)}\n\n"


async def _run(raw: bytes, vault: Vault, width: Optional[int]) -> str:
    async def source():
        step = width or len(raw)
        for start in range(0, len(raw), step):
            yield raw[start : start + step]

    return "".join([c.decode("utf-8") async for c in rehydrate_sse_stream(source(), vault)])


def _details(output: str) -> List[dict]:
    items = []
    for line in output.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices", []):
                items.extend((choice.get("delta") or {}).get("reasoning_details") or [])
    return items


def _joined(items: List[dict], field: str, index: int) -> str:
    return "".join(item.get(field, "") for item in items if item.get("index") == index)


def _detail_stream(token: str, end: str = "") -> bytes:
    cut = len(token) // 2
    pieces = [
        _chunk({"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": "Writing to " + token[:cut]}]}),
        _chunk({"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": token[cut:] + " now" + end}]}),
        _chunk({"reasoning_details": [{"type": "reasoning.summary", "index": 1, "summary": "Sent to " + token[:cut]}]}),
        _chunk({"reasoning_details": [{"type": "reasoning.summary", "index": 1, "summary": token[cut:]}]}),
        _chunk({"reasoning_details": [{"type": "reasoning.encrypted", "index": 2, "data": "enc-" + token}]}),
        _chunk({"content": "ok"}, finish="stop"),
        "data: [DONE]\n\n",
    ]
    return "".join(pieces).encode()


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_streamed_reasoning_details_are_restored_across_fragments(vault_and_token, width, response_redaction, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    vault, token = vault_and_token

    output = asyncio.run(_run(_detail_stream(token, end=" [EMAIL_"), vault, width))
    items = _details(output)

    assert _joined(items, "text", 0) == f"Writing to {EMAIL} now [EMAIL_"
    assert _joined(items, "summary", 1) == f"Sent to {EMAIL}"
    assert {item.get("type") for item in items if item.get("index") == 0} == {"reasoning.text"}
    assert {item.get("type") for item in items if item.get("index") == 1} == {"reasoning.summary"}
    assert [item for item in items if item.get("index") == 2] == [
        {"type": "reasoning.encrypted", "index": 2, "data": "enc-" + token}
    ]
    assert output.rstrip().endswith("data: [DONE]"), "held text must leave before [DONE]"


def test_model_originated_pii_in_streamed_reasoning_details_is_redacted(monkeypatch):
    """With response redaction on, reasoning_details text is scanned like content, across fragments."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault = Vault(synthetic=False)
    cut = len(OTHER_EMAIL) // 2
    raw = (
        _chunk({"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": "Found " + OTHER_EMAIL[:cut]}]})
        + _chunk({"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": OTHER_EMAIL[cut:] + " here"}]})
        + "data: [DONE]\n\n"
    ).encode()

    for width in WIDTHS:
        text = _joined(_details(asyncio.run(_run(raw, vault, width))), "text", 0)
        assert OTHER_EMAIL not in text
        assert OTHER_EMAIL[:cut] not in text
        assert text.endswith(" here")


# Through the proxy: the provider sees a token, the caller gets their value back.


client = TestClient(app)


def _echo_token_in_reasoning(request):
    import httpx

    forwarded = request.content.decode()
    token = re.search(r"\[EMAIL_\d+\]", forwarded).group(0)
    assert EMAIL not in forwarded
    return httpx.Response(
        200,
        json={
            "id": "c",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": f"Sent to {token}.",
                        "reasoning_content": f"The address is {token}.",
                        "reasoning_details": [{"type": "reasoning.text", "index": 0, "text": f"Use {token}"}],
                    },
                    "finish_reason": "stop",
                }
            ],
        },
    )


def test_the_caller_gets_their_value_back_in_reasoning(httpx_mock):
    httpx_mock.add_callback(_echo_token_in_reasoning, method="POST", url="https://api.openai.com/v1/chat/completions")

    response = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json={"model": "m", "messages": [{"role": "user", "content": f"Email {EMAIL} the report"}]},
    )

    assert response.status_code == 200, response.text
    message = response.json()["choices"][0]["message"]
    assert message["content"] == f"Sent to {EMAIL}."
    assert message["reasoning_content"] == f"The address is {EMAIL}."
    assert message["reasoning_details"][0]["text"] == f"Use {EMAIL}"
