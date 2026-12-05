"""Gemini replies get the caller's values back: generateContent and both stream forms.

A Gemini reply kept `[EMAIL_1]` in `candidates[].content.parts[].text` and in function
call arguments. The streamed forms had two more problems. `streamGenerateContent?alt=sse`
reached the provider without its query, so Gemini answered with its JSON-array stream
form, which an SSE client cannot read. And in the JSON-array form, a placeholder split
across two array elements could not be restored element by element.

Now `alt=sse` (and only that query parameter) is forwarded, the SSE reply is streamed and
restored event by event, and the JSON-array form is restored with the same retention
windows a stream uses. `thoughtSignature` is sealed and never touched.
"""

from __future__ import annotations

import json
from typing import List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.reply_stubs import encode_unnamed, parse_sse, sse_response, tokens_in

EMAIL = "mara.oduya@example.com"
BASE = "https://generativelanguage.googleapis.com"
MODEL_PATH = "v1beta/models/gemini-2.5-flash"
HEADERS = {"x-goog-api-key": "AIzaSyCallersOwnKey0000000000000000000", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
WIDTHS = [1, 3, 7, 13, None]

client = TestClient(app)


@pytest.fixture(autouse=True)
def gemini_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BASE)


def _body() -> dict:
    return {"contents": [{"role": "user", "parts": [{"text": f"Email {EMAIL} the report"}]}]}


def _split(token: str):
    cut = len(token) // 2
    return token[:cut], token[cut:]


def _chunks(token: str) -> List[dict]:
    """A streamed Gemini answer: thought summary, text split inside the placeholder, a call."""
    head, tail = _split(token)

    def chunk(parts, finish: Optional[str] = None) -> dict:
        candidate = {"content": {"role": "model", "parts": parts}, "index": 0}
        if finish:
            candidate["finishReason"] = finish
        return {"candidates": [candidate], "modelVersion": "gemini-2.5-flash", "responseId": "r1"}

    return [
        chunk([{"text": "Thinking about " + head, "thought": True}]),
        chunk([{"text": tail, "thought": True}]),
        chunk([{"text": "Sending to " + head}]),
        chunk([{"text": tail + " now [EMAIL_"}]),
        chunk(
            [{"functionCall": {"name": "send_email", "args": {"to": token}}, "thoughtSignature": f"c2ln-{token}"}],
            finish="STOP",
        ),
    ]


def _single(token: str) -> dict:
    return {
        "candidates": [
            {
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": f"Thought: mail {token}", "thought": True},
                        {"text": f"Sending to {token}"},
                        {"functionCall": {"name": "send_email", "args": {"to": token, "cc": [token]}}, "thoughtSignature": f"sig-{token}"},
                        {"executableCode": {"language": "PYTHON", "code": f"send('{token}')"}},
                        {"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": f"sent {token}"}},
                    ],
                },
                "finishReason": "STOP",
                "index": 0,
            }
        ],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 9, "totalTokenCount": 14},
    }


def _texts(chunks: List[dict], thought: bool) -> str:
    return "".join(
        part.get("text", "")
        for chunk in chunks
        for candidate in chunk.get("candidates", [])
        for part in candidate.get("content", {}).get("parts", [])
        if bool(part.get("thought")) == thought
    )


def _calls(chunks: List[dict]) -> List[dict]:
    return [
        part["functionCall"]
        for chunk in chunks
        for candidate in chunk.get("candidates", [])
        for part in candidate.get("content", {}).get("parts", [])
        if "functionCall" in part
    ]


def _echo(make, form: str, width: Optional[int] = None):
    def callback(request: httpx.Request) -> httpx.Response:
        forwarded = request.content.decode()
        assert EMAIL not in forwarded
        token = tokens_in(forwarded)[0]
        if form == "sse":
            assert request.url.params.get("alt") == "sse"
            return sse_response(encode_unnamed(make(token)), width)
        return httpx.Response(200, json=make(token))

    return callback


@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_a_generate_content_reply_is_restored(httpx_mock, monkeypatch, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    httpx_mock.add_callback(_echo(_single, "json"), method="POST", url=f"{BASE}/{MODEL_PATH}:generateContent")

    response = client.post(f"/{MODEL_PATH}:generateContent", headers=HEADERS, json=_body())

    assert response.status_code == 200, response.text
    parts = response.json()["candidates"][0]["content"]["parts"]
    assert parts[0]["text"] == f"Thought: mail {EMAIL}"
    assert parts[1]["text"] == f"Sending to {EMAIL}"
    assert parts[2]["functionCall"]["args"] == {"to": EMAIL, "cc": [EMAIL]}
    assert parts[2]["thoughtSignature"] == "sig-[EMAIL_1]"
    assert parts[3]["executableCode"]["code"] == f"send('{EMAIL}')"
    assert parts[4]["codeExecutionResult"]["output"] == f"sent {EMAIL}"


def test_the_json_array_stream_form_is_restored_across_elements(httpx_mock):
    """streamGenerateContent without alt=sse: one JSON array, a placeholder split across elements."""
    httpx_mock.add_callback(_echo(_chunks, "json"), method="POST", url=f"{BASE}/{MODEL_PATH}:streamGenerateContent")

    response = client.post(f"/{MODEL_PATH}:streamGenerateContent", headers=HEADERS, json=_body())

    assert response.status_code == 200, response.text
    chunks = response.json()
    assert len(chunks) == 5
    assert _texts(chunks, thought=True) == f"Thinking about {EMAIL}"
    assert _texts(chunks, thought=False) == f"Sending to {EMAIL} now [EMAIL_"
    assert _calls(chunks) == [{"name": "send_email", "args": {"to": EMAIL}}]


@pytest.mark.parametrize("width", WIDTHS, ids=lambda w: f"width-{w or 'whole'}")
@pytest.mark.parametrize("response_redaction", [False, True], ids=["restore-only", "with-response-redaction"])
def test_an_sse_stream_is_forwarded_as_sse_and_restored(httpx_mock, monkeypatch, width, response_redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    httpx_mock.add_callback(
        _echo(_chunks, "sse", width), method="POST", url=f"{BASE}/{MODEL_PATH}:streamGenerateContent?alt=sse"
    )

    response = client.post(f"/{MODEL_PATH}:streamGenerateContent?alt=sse", headers=HEADERS, json=_body())

    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/event-stream")
    events = parse_sse(response.text)
    assert all(name is None for name, _ in events)
    chunks = [json.loads(data) for _, data in events]
    assert _texts(chunks, thought=True) == f"Thinking about {EMAIL}"
    assert _texts(chunks, thought=False) == f"Sending to {EMAIL} now [EMAIL_"
    assert _calls(chunks) == [{"name": "send_email", "args": {"to": EMAIL}}]
    # The held end leaves in the chunk that finishes the candidate, not after it.
    assert chunks[-1]["candidates"][0]["finishReason"] == "STOP"
    signature = next(
        part["thoughtSignature"] for part in chunks[-1]["candidates"][0]["content"]["parts"] if "thoughtSignature" in part
    )
    assert signature == "c2ln-[EMAIL_1]"


def test_a_stream_that_ends_without_a_finish_reason_still_delivers_the_held_end(httpx_mock):
    def callback(request: httpx.Request) -> httpx.Response:
        token = tokens_in(request.content.decode())[0]
        return sse_response(encode_unnamed(_chunks(token)[:4]), 5)

    httpx_mock.add_callback(callback, method="POST", url=f"{BASE}/{MODEL_PATH}:streamGenerateContent?alt=sse")

    response = client.post(f"/{MODEL_PATH}:streamGenerateContent?alt=sse", headers=HEADERS, json=_body())

    chunks = [json.loads(data) for _, data in parse_sse(response.text)]
    assert _texts(chunks, thought=False) == f"Sending to {EMAIL} now [EMAIL_"


def test_no_other_query_parameter_is_forwarded(httpx_mock):
    """`alt=sse` is the only query parameter that reaches the provider; `key` never does."""
    seen = []

    def callback(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return sse_response(encode_unnamed(_chunks(tokens_in(request.content.decode())[0])))

    httpx_mock.add_callback(callback, method="POST", url=f"{BASE}/{MODEL_PATH}:streamGenerateContent?alt=sse")

    client.post(
        f"/{MODEL_PATH}:streamGenerateContent?alt=sse&key=AIzaSyQueryKey000000000000000000000&user={EMAIL}",
        headers=HEADERS,
        json=_body(),
    )

    assert seen == [f"{BASE}/{MODEL_PATH}:streamGenerateContent?alt=sse"]


def test_no_stream_options_are_added_to_a_gemini_stream_request(httpx_mock, monkeypatch):
    """FinOps adds `stream_options` to OpenAI stream requests; Gemini rejects unknown fields."""
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    bodies = []

    def callback(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return sse_response(encode_unnamed(_chunks(tokens_in(request.content.decode())[0])))

    httpx_mock.add_callback(callback, method="POST", url=f"{BASE}/{MODEL_PATH}:streamGenerateContent?alt=sse")

    client.post(f"/{MODEL_PATH}:streamGenerateContent?alt=sse", headers=HEADERS, json=_body())

    assert "stream_options" not in bodies[0]

