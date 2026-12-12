"""Message text of every provider shape is scanned whatever ENABLE_DEEP_PAYLOAD_REDACTION says.

The request walk knew `messages`, `prompt`, `system`, `input`, `instructions` and the tool
definitions by name. Gemini's `contents` and `systemInstruction`, Cohere's `message`,
`chat_history`, `preamble` and `documents`, and Bedrock's native `inputText` reached the
provider only through the deep walk, so `ENABLE_DEEP_PAYLOAD_REDACTION=false` sent them
unscanned. The setting is documented as covering unrecognised fields; a Gemini user does not
read their messages as that.

Gemini `systemInstruction` and Cohere `preamble` were also redacted restorably, unlike
`system` and `instructions`: a model that echoed a placeholder from the application's system
text got the application's value restored into the reply. They are one-way now.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Tuple

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

USER_EMAIL = "marta.kowalczyk@example.org"
APP_EMAIL = "escalations@clinic-example.org"
CARD = "4111 1111 1111 1111"
GEMINI = "https://generativelanguage.googleapis.com"
COHERE = "https://api.cohere.com"
BEDROCK = "https://bedrock-runtime.us-east-1.amazonaws.com"
OPENAI = "https://api.openai.com"

client = TestClient(app)

# name: (upstream base, path, body). Every body carries USER_EMAIL in its message text.
SHAPES: Dict[str, Tuple[str, str, Dict[str, Any]]] = {
    "gemini_generate": (
        GEMINI,
        "/v1beta/models/gemini-2.0-flash:generateContent",
        {
            "contents": [
                {"role": "user", "parts": [{"text": f"Email {USER_EMAIL} about the refund."}]},
                {"role": "model", "parts": [{"text": "Which card?"}]},
                {"role": "user", "parts": [{"text": f"The card is {CARD}."}]},
            ],
            "systemInstruction": {"parts": [{"text": f"Escalate to {APP_EMAIL}."}]},
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 256},
        },
    ),
    "gemini_snake_case": (
        GEMINI,
        "/v1beta/models/gemini-2.0-flash:generateContent",
        {
            "contents": [{"parts": [{"text": f"Reply to {USER_EMAIL}."}]}],
            "system_instruction": {"parts": [{"text": f"Escalate to {APP_EMAIL}."}]},
        },
    ),
    "gemini_embed": (
        GEMINI,
        "/v1beta/models/text-embedding-004:embedContent",
        {"content": {"parts": [{"text": f"Contact {USER_EMAIL}"}]}, "taskType": "RETRIEVAL_DOCUMENT"},
    ),
    "gemini_batch_embed": (
        GEMINI,
        "/v1beta/models/text-embedding-004:batchEmbedContents",
        {"requests": [{"model": "models/text-embedding-004", "content": {"parts": [{"text": USER_EMAIL}]}}]},
    ),
    "cohere_chat_v1": (
        COHERE,
        "/v1/chat",
        {
            "model": "command-r-plus",
            "message": f"Write to {USER_EMAIL}.",
            "chat_history": [
                {"role": "USER", "message": f"My card is {CARD}."},
                {"role": "CHATBOT", "message": "Noted."},
            ],
            "preamble": f"Escalate to {APP_EMAIL}.",
            "documents": [{"title": "ticket", "snippet": f"Opened by {USER_EMAIL}"}],
        },
    ),
    "cohere_chat_v1_streamed": (
        COHERE,
        "/v1/chat",
        {"model": "command-r", "message": f"Write to {USER_EMAIL}.", "stream": True},
    ),
    "cohere_embed": (COHERE, "/v1/embed", {"model": "embed-english-v3.0", "texts": [f"Owner {USER_EMAIL}"]}),
    "cohere_rerank": (
        COHERE,
        "/v1/rerank",
        {"model": "rerank-english-v3.0", "query": f"tickets from {USER_EMAIL}", "documents": [f"from {USER_EMAIL}"]},
    ),
    "bedrock_titan": (
        BEDROCK,
        "/model/amazon.titan-text-express-v1/invoke",
        {"inputText": f"Summarise the case of {USER_EMAIL}.", "textGenerationConfig": {"maxTokenCount": 256}},
    ),
}


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-shapes-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    for name in ("OPENAI_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", False)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    return {"Authorization": f"Bearer {key}"}


def _forwarded(httpx_mock, vk, name: str) -> Any:
    """What the stub provider receives for SHAPES[name]."""
    base, path, body = SHAPES[name]
    settings.UPSTREAM_BASE_URL = base
    httpx_mock.add_response(method="POST", url=f"{base}{path}", json={"ok": True})
    try:
        response = client.post(path, headers=vk, json=body)
    finally:
        settings.UPSTREAM_BASE_URL = OPENAI
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


@pytest.mark.parametrize("name", list(SHAPES))
def test_message_text_is_scanned_with_the_deep_walk_off(httpx_mock, vk, monkeypatch, name):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)

    sent = json.dumps(_forwarded(httpx_mock, vk, name))

    assert USER_EMAIL not in sent
    assert APP_EMAIL not in sent
    assert CARD not in sent


@pytest.mark.parametrize("name", list(SHAPES))
def test_message_text_is_scanned_under_failopen(httpx_mock, vk, monkeypatch, name):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    sent = json.dumps(_forwarded(httpx_mock, vk, name))

    assert USER_EMAIL not in sent and APP_EMAIL not in sent and CARD not in sent


def test_unknown_fields_still_follow_the_setting(httpx_mock, vk, monkeypatch):
    """The setting keeps governing what it says it governs: fields no shape claims."""
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "vendor_extension": {"note": USER_EMAIL}}
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    settings.UPSTREAM_BASE_URL = OPENAI

    client.post("/v1/chat/completions", headers=vk, json=body)

    assert json.loads(httpx_mock.get_requests()[0].content)["vendor_extension"] == {"note": USER_EMAIL}


# With the deep walk on (the default) the forwarded bytes are what 1.7.3 forwarded. Captured
# from 1.7.3 with STRUCTURAL_TAG masking; one-way tokens look like restorable ones on the wire.
GOLDEN: Dict[str, str] = {
    "gemini_generate": (
        "{\"contents\": [{\"parts\": [{\"text\": \"Email [EMAIL_1] about the refund.\"}], \"role\": \"user\"}, {\"parts\": [{\"text\": \"Which card?\"}], \"role\": \"model\"}, {\"parts\": [{\"text\": \"The card is [CREDIT_CARD_1].\"}], \"role\": \"user\"}], \"generationConfig\": {\"maxOutputTokens\": 256, \"temperature\": 0.2}, \"systemInstruction\": {\"parts\": [{\"text\": \"Escalate to [EMAIL_2].\"}]}}"
    ),
    "gemini_snake_case": (
        "{\"contents\": [{\"parts\": [{\"text\": \"Reply to [EMAIL_1].\"}]}], \"system_instruction\": {\"parts\": [{\"text\": \"Escalate to [EMAIL_2].\"}]}}"
    ),
    "gemini_embed": (
        "{\"content\": {\"parts\": [{\"text\": \"Contact [EMAIL_1]\"}]}, \"taskType\": \"RETRIEVAL_DOCUMENT\"}"
    ),
    "gemini_batch_embed": (
        "{\"requests\": [{\"content\": {\"parts\": [{\"text\": \"[EMAIL_1]\"}]}, \"model\": \"models/text-embedding-004\"}]}"
    ),
    "cohere_chat_v1": (
        "{\"chat_history\": [{\"message\": \"My card is [CREDIT_CARD_1].\", \"role\": \"USER\"}, {\"message\": \"Noted.\", \"role\": \"CHATBOT\"}], \"documents\": [{\"snippet\": \"Opened by [EMAIL_1]\", \"title\": \"ticket\"}], \"message\": \"Write to [EMAIL_1].\", \"model\": \"command-r-plus\", \"preamble\": \"Escalate to [EMAIL_2].\"}"
    ),
    "cohere_chat_v1_streamed": (
        "{\"message\": \"Write to [EMAIL_1].\", \"model\": \"command-r\", \"stream\": true}"
    ),
    "cohere_embed": (
        "{\"model\": \"embed-english-v3.0\", \"texts\": [\"Owner [EMAIL_1]\"]}"
    ),
    "cohere_rerank": (
        "{\"documents\": [\"from [EMAIL_1]\"], \"model\": \"rerank-english-v3.0\", \"query\": \"tickets from [EMAIL_1]\"}"
    ),
    "bedrock_titan": (
        "{\"inputText\": \"Summarise the case of [EMAIL_1].\", \"textGenerationConfig\": {\"maxTokenCount\": 256}}"
    ),
}


@pytest.mark.parametrize("name", list(SHAPES))
def test_the_deep_walk_on_forwards_what_it_did_before(httpx_mock, vk, name):
    assert json.dumps(_forwarded(httpx_mock, vk, name), sort_keys=True) == GOLDEN[name]


# One-way: the application's system text is never restored into the reply.


def _echo_tokens(request: httpx.Request, native: bool = False) -> httpx.Response:
    """A model that repeats every placeholder it was sent, in an OpenAI-shaped reply, or in the
    Gemini shape with `native` on a :generateContent call."""
    tokens = " ".join(sorted(set(re.findall(r"\[[A-Z_]+_\d+\]|<[A-Z_]+_\d+>", request.content.decode()))))
    if native and request.url.path.endswith(":generateContent"):
        return httpx.Response(200, json={"candidates": [{"content": {"role": "model", "parts": [{"text": tokens}]}}]})
    return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": tokens}}]})


@pytest.mark.parametrize("native", [False, True], ids=["openai-shaped-reply", "native-reply"])
@pytest.mark.parametrize(
    ("name", "field_path"),
    [("gemini_generate", "systemInstruction"), ("gemini_snake_case", "system_instruction"), ("cohere_chat_v1", "preamble")],
)
def test_system_text_is_not_restored_into_the_reply(httpx_mock, vk, name, field_path, native):
    base, path, body = SHAPES[name]
    settings.UPSTREAM_BASE_URL = base
    httpx_mock.add_callback(lambda request: _echo_tokens(request, native), url=f"{base}{path}")
    try:
        response = client.post(path, headers=vk, json=body)
    finally:
        settings.UPSTREAM_BASE_URL = OPENAI

    answer = response.json()
    reply = answer["candidates"][0]["content"]["parts"][0]["text"] if "candidates" in answer else answer["choices"][0]["message"]["content"]
    assert APP_EMAIL not in reply  # one-way: the placeholder stays a placeholder
    assert USER_EMAIL in reply  # the caller's own value is still restored
    sent = json.loads(httpx_mock.get_requests()[0].content)
    assert APP_EMAIL not in json.dumps(sent[field_path])


def test_the_failopen_fallback_scans_provider_text(httpx_mock, vk, monkeypatch):
    """A walk failure under FAIL_OPEN falls back to one text pass, never the raw body."""
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    def broken(*_args, **_kwargs):
        raise RuntimeError("walk failure")

    monkeypatch.setattr("llm_shield_proxy.engines.pii_engine.pii_engine.redact_payload", broken)

    sent = json.dumps(_forwarded(httpx_mock, vk, "gemini_generate"))

    assert USER_EMAIL not in sent and APP_EMAIL not in sent


def test_ext_proc_scans_provider_text_with_the_deep_walk_off(monkeypatch):
    import asyncio

    from llm_shield_proxy.api.ext_proc_pb import HttpBody, ProcessingRequest
    from llm_shield_proxy.api.grpc_service import ExtProcService

    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)

    class _Stream:
        def __init__(self, requests):
            self.requests, self.responses = requests, []

        async def recv_message(self):
            return self.requests.pop(0) if self.requests else None

        async def send_message(self, response):
            self.responses.append(response)

    body = json.dumps(SHAPES["cohere_chat_v1"][2]).encode()
    stream = _Stream([ProcessingRequest(request_body=HttpBody(body=body, end_of_stream=True))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]

    sent = stream.responses[0].request_body.response.body_mutation.body.decode()
    assert USER_EMAIL not in sent and APP_EMAIL not in sent


# Gemini's inline media is media: forwarded byte for byte, with the deep walk on or off.

PNG_B64 = __import__("base64").b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 64).decode()


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize("policy", ["warn", "block"])
def test_gemini_inline_media_is_forwarded_unchanged(httpx_mock, vk, monkeypatch, deep, policy):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    base, path, _ = SHAPES["gemini_generate"]
    body = {
        "contents": [
            {"role": "user", "parts": [{"text": f"Describe this for {USER_EMAIL}"}, {"inlineData": {"mimeType": "image/png", "data": PNG_B64}}]}
        ]
    }
    settings.UPSTREAM_BASE_URL = base
    httpx_mock.add_response(method="POST", url=f"{base}{path}", json={"ok": True})
    try:
        response = client.post(path, headers=vk, json=body)
    finally:
        settings.UPSTREAM_BASE_URL = OPENAI

    assert response.status_code == 200
    sent = json.loads(httpx_mock.get_requests()[0].content)
    assert sent["contents"][0]["parts"][1]["inlineData"]["data"] == PNG_B64
    assert USER_EMAIL not in json.dumps(sent)
