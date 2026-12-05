"""Long conversation text is scanned in full, in every request shape.

`PAYLOAD_MAX_REDACT_STRING_LENGTH` (8192 by default) exists so the walk does not spend
time running text detectors over base64 attachments, which can never match. It was
applied by length alone, so text the model reads (a tool call's arguments, a tool
result, a Gemini or Bedrock message part) that happened to be longer than the ceiling
had only its first and last 256 characters inspected, and a value in the middle reached
the provider.

A string past the ceiling now takes the blob path only when it looks like a blob: a
base64 `data:` URI, or a run of base64 characters with nothing else in it. Everything
else is text and is scanned whole. The total work per request is bounded by
`PAYLOAD_MAX_SCAN_CHARS`; past it the request is refused with 413, never forwarded with
text left unscanned.
"""

from __future__ import annotations

import base64
import json
import random
import time

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import PIIEngine, ScanBudgetExceeded, UnmappedBlobError
from llm_shield_proxy.engines.vault import Vault

EMAIL = "marta.kowalczyk@example.org"
SSN = "219-09-9999"
OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}


def _long_text(value: str = EMAIL, size: int = 12_000) -> str:
    """Prose longer than the ceiling with `value` in the middle, far from both edges."""
    half = "the build log continues with more ordinary lines of output " * (size // 120)
    text = f"{half} contact {value} about it. {half}"
    assert len(text) > settings.PAYLOAD_MAX_REDACT_STRING_LENGTH
    assert text.index(value) > 1000 and len(text) - text.index(value) > 1000
    return text


@pytest.fixture
def engine():
    return PIIEngine(enable_tier2=False, enable_tier3=False)


@pytest.fixture(autouse=True)
def default_blob_policy(monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)


def _sent(engine, payload) -> str:
    return json.dumps(engine.redact_payload(payload, Vault(synthetic=False)))


ANTHROPIC_TOOL_USE = {
    "messages": [
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "write_file", "input": {"content": "TEXT"}}],
        }
    ]
}

SHAPES = {
    # Anthropic: tool call arguments, nested deeper, and every tool block that carries `input`.
    "anthropic tool_use.input": ANTHROPIC_TOOL_USE,
    "anthropic tool_use.input nested": {
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t", "name": "edit", "input": {"edits": [{"new": {"body": "TEXT"}}]}}
                ],
            }
        ]
    },
    "anthropic server_tool_use.input": {
        "messages": [
            {"role": "assistant", "content": [{"type": "server_tool_use", "id": "s", "name": "web_search", "input": {"query": "TEXT"}}]}
        ]
    },
    "anthropic tool_result text": {
        "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "TEXT"}]}]
    },
    "anthropic tool_result block of another type": {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "json", "json": {"rows": ["TEXT"]}}]}
                ],
            }
        ]
    },
    # OpenAI Chat Completions: arguments as JSON text, as an object, and the tool reply.
    "openai function.arguments text": {
        "messages": [
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "c", "type": "function", "function": {"name": "f", "arguments": "TEXT"}}],
            }
        ]
    },
    "openai function.arguments object": {
        "messages": [
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "c", "type": "function", "function": {"name": "f", "arguments": {"body": "TEXT"}}}],
            }
        ]
    },
    "openai tool message": {"messages": [{"role": "tool", "tool_call_id": "c", "content": "TEXT"}]},
    "openai tool message parts": {
        "messages": [{"role": "tool", "tool_call_id": "c", "content": [{"type": "text", "text": "TEXT"}]}]
    },
    # OpenAI Responses: function calls and their outputs.
    "responses function_call.arguments": {
        "input": [{"type": "function_call", "call_id": "c", "name": "f", "arguments": "TEXT"}]
    },
    "responses function_call_output.output": {
        "input": [{"type": "function_call_output", "call_id": "c", "output": "TEXT"}]
    },
    "responses function_call_output.output object": {
        "input": [{"type": "function_call_output", "call_id": "c", "output": {"result": {"body": "TEXT"}}}]
    },
    # Gemini generateContent: every part is text the model reads.
    "gemini contents.parts.text": {"contents": [{"role": "user", "parts": [{"text": "TEXT"}]}]},
    "gemini functionCall.args": {
        "contents": [{"role": "model", "parts": [{"functionCall": {"name": "f", "args": {"body": "TEXT"}}}]}]
    },
    "gemini functionResponse.response": {
        "contents": [{"role": "user", "parts": [{"functionResponse": {"name": "f", "response": {"output": "TEXT"}}}]}]
    },
    # Bedrock Converse: tool use and tool results live under their own keys.
    "bedrock toolUse.input": {
        "messages": [
            {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t", "name": "f", "input": {"body": "TEXT"}}}]}
        ]
    },
    "bedrock toolResult.content.json": {
        "messages": [
            {"role": "user", "content": [{"toolResult": {"toolUseId": "t", "content": [{"json": {"out": "TEXT"}}]}}]}
        ]
    },
    # A field nobody claims, at the top level.
    "unclaimed top-level field": {"model": "m", "vendor_context": {"notes": "TEXT"}},
}


def _with_text(shape: dict, text: str) -> dict:
    return json.loads(json.dumps(shape).replace('"TEXT"', json.dumps(text)))


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_value_in_the_middle_of_long_text_never_reaches_the_provider(engine, shape):
    sent = _sent(engine, _with_text(SHAPES[shape], _long_text()))

    assert EMAIL not in sent
    assert "the build log continues" in sent, "the text around the value must still be forwarded"


def test_long_tool_arguments_need_no_audit_record(engine, monkeypatch):
    """Text is inspected, so it is not reported as an uninspected blob."""
    records = []
    monkeypatch.setattr(
        "llm_shield_proxy.engines.pii_engine.AuditLogger.log_unmapped_blob", lambda **kw: records.append(kw)
    )

    _sent(engine, _with_text(ANTHROPIC_TOOL_USE, _long_text()))

    assert records == []


def test_long_tool_arguments_pass_under_the_block_policy(engine, monkeypatch):
    """`block` refuses what cannot be inspected. Text can, so it is scanned, not refused."""
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")

    assert EMAIL not in _sent(engine, _with_text(ANTHROPIC_TOOL_USE, _long_text()))


def test_short_text_that_starts_like_a_data_uri_is_scanned(engine):
    """Only a base64 `data:` URI is media. `data:,` followed by prose is text."""
    sent = _sent(engine, _with_text(ANTHROPIC_TOOL_USE, f"data:,SSN {SSN} mail {EMAIL}"))

    assert SSN not in sent
    assert EMAIL not in sent


@pytest.mark.parametrize("size", [64, 20_000], ids=["short", "long"])
def test_a_base64_data_uri_in_a_tool_argument_is_forwarded_unchanged(engine, size):
    # Random bytes, as an encoded image is: a byte ramp spells "0123456789", which the edge
    # probe now applied to data: URIs rightly reads as a digit run.
    uri = "data:image/png;base64," + base64.b64encode(random.Random(size).randbytes(size)).decode()

    assert uri in _sent(engine, _with_text(ANTHROPIC_TOOL_USE, uri))


def test_a_long_base64_blob_keeps_the_edge_scan_and_its_audit_record(engine, monkeypatch):
    """Binary data keeps the existing treatment: edges probed, interior not decoded, recorded."""
    records = []
    monkeypatch.setattr(
        "llm_shield_proxy.engines.pii_engine.AuditLogger.log_unmapped_blob", lambda **kw: records.append(kw)
    )
    blob = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x80\x81\x82" * 4000).decode()

    assert blob in _sent(engine, _with_text(ANTHROPIC_TOOL_USE, blob))
    assert [r["json_path"] for r in records] == ["tool_use.input.content"]
    assert records[0]["edge_scan"] == "clean"


def test_a_long_base64_blob_is_still_refused_under_the_block_policy(engine, monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    blob = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x80\x81\x82" * 4000).decode()

    with pytest.raises(UnmappedBlobError) as raised:
        _sent(engine, _with_text(ANTHROPIC_TOOL_USE, blob))
    assert raised.value.json_path == "tool_use.input.content"


def test_text_past_the_scan_budget_is_refused_not_forwarded(engine, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 20_000)
    payload = {"messages": [{"role": "user", "content": _long_text()}, {"role": "user", "content": _long_text()}]}

    with pytest.raises(ScanBudgetExceeded) as raised:
        engine.redact_payload(payload, Vault(synthetic=False))
    assert raised.value.limit == 20_000


def test_the_scan_budget_is_per_request(engine, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 20_000)
    payload = {"messages": [{"role": "user", "content": _long_text()}]}

    for _ in range(3):
        assert EMAIL not in json.dumps(engine.redact_payload(payload, Vault(synthetic=False)))


def test_the_default_scan_budget_admits_any_body_the_size_limit_admits():
    """Raising the bound must not reject a request that passes today."""
    assert settings.PAYLOAD_MAX_SCAN_CHARS >= settings.MAX_PAYLOAD_SIZE_BYTES


def test_dense_matches_in_one_long_string_are_replaced_in_linear_time(engine):
    """Replacing spans one by one in a list was quadratic: 1 MB of dense matches took 30 to
    40 seconds, which a single request could ask for."""
    text = "10.0.0.1 " * 110_000  # about 1 MB, one match every nine characters
    started = time.perf_counter()
    out = engine.redact_text(text, Vault(synthetic=False))
    elapsed = time.perf_counter() - started

    assert "10.0.0.1" not in out
    assert elapsed < 15, f"took {elapsed:.1f} s"


# Through the proxy: what the provider receives, and the 413.


client = TestClient(app)


def _tool_use_request(text: str) -> dict:
    return {
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "save it"},
            {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "toolu_1", "name": "write_file", "input": {"content": text}}],
            },
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "saved"}]},
        ],
    }


def test_the_provider_never_receives_a_value_from_a_long_tool_argument(httpx_mock):
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})

    response = client.post("/v1/chat/completions", headers=BYOK, json=_tool_use_request(_long_text()))

    assert response.status_code == 200
    forwarded = httpx_mock.get_requests()[0].content.decode()
    assert EMAIL not in forwarded
    assert "the build log continues" in forwarded


def test_a_request_past_the_scan_budget_gets_413_and_never_reaches_the_provider(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 10_000)

    response = client.post("/v1/chat/completions", headers=BYOK, json=_tool_use_request(_long_text()))

    assert response.status_code == 413
    error = response.json()["error"]
    assert error["type"] == "scan_budget_exceeded"
    assert "PAYLOAD_MAX_SCAN_CHARS" in error["message"]
    assert EMAIL not in response.text
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_fail_open_does_not_forward_a_request_past_the_scan_budget(httpx_mock, monkeypatch, failure_mode):
    """The budget is a deliberate limit, not an engine failure, so FAIL_OPEN does not apply."""
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 10_000)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)

    response = client.post("/v1/chat/completions", headers=BYOK, json=_tool_use_request(_long_text()))

    assert response.status_code == 413
    assert httpx_mock.get_requests() == []
