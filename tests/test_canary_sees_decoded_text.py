"""The canary tripwire checks the text the client will read, on every reply path.

The check looked for the canary in the raw reply bytes, and in the stream windows in the text
as it arrived. JSON may write any character as a backslash-u escape, and a field can hold JSON
text of its own (tool-call arguments, structured output) that the client parses once more. A
canary written either way reached the client. Every path now also checks the decoded text:
non-streamed JSON replies of every shape, stream windows, replies that are not one JSON
document, and GET and DELETE replies. The answer is the same as for a plain canary.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
CANARY = "[SHIELD_TRIPWIRE_" + "escaped-reply-test]"
MARK = "CANARY_GOES_HERE"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "canary-test-key"}
BACKSLASH = chr(92)


def every_char_escaped(text: str) -> str:
    return "".join(f"{BACKSLASH}u{ord(ch):04x}" for ch in text)


def one_char_escaped(text: str) -> str:
    return f"{BACKSLASH}u{ord(text[0]):04x}" + text[1:]


ESCAPES: Dict[str, Callable[[str], str]] = {"every-character": every_char_escaped, "one-character": one_char_escaped}


def chat(text: str) -> Dict[str, Any]:
    return {"id": "c1", "object": "chat.completion", "model": "gpt-4.1",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]}


def anthropic_text(text: str) -> Dict[str, Any]:
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5",
            "content": [{"type": "text", "text": text}], "stop_reason": "end_turn"}


def anthropic_tool_key(text: str) -> Dict[str, Any]:
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5",
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "f", "input": {text: "v"}}]}


def responses(text: str, where: str) -> Dict[str, Any]:
    message = {"id": "msg_1", "type": "message", "role": "assistant",
               "content": [{"type": "output_text", "text": text if where == "output_text" else "ok", "annotations": []}]}
    reasoning = {"id": "rs_1", "type": "reasoning", "summary": [
        {"type": "summary_text", "text": text if where == "summary" else "thinking"}]}
    call = {"id": "fc_1", "type": "function_call", "call_id": "call_1", "name": "f",
            "arguments": json.dumps({"note": text if where == "arguments" else "ok"})}
    return {"id": "resp_1", "object": "response", "status": "completed", "output": [reasoning, message, call]}


# (client path, request body, reply built around a text field)
SHAPES: Dict[str, tuple] = {
    "chat-content": ("/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]}, chat),
    "anthropic-text": ("/v1/messages", {"max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]}, anthropic_text),
    "anthropic-tool-input-key": ("/v1/messages", {"max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]},
                                 anthropic_tool_key),
    "responses-output-text": ("/v1/responses", {"input": "hi"}, lambda t: responses(t, "output_text")),
    "responses-arguments": ("/v1/responses", {"input": "hi"}, lambda t: responses(t, "arguments")),
    "responses-summary": ("/v1/responses", {"input": "hi"}, lambda t: responses(t, "summary")),
}


@pytest.fixture(autouse=True)
def tripwire(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", CANARY)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.fixture
def trips(monkeypatch) -> List[str]:
    recorded: List[str] = []
    original = AuditLogger.log_tripwire_event

    def record(*args: Any, **kwargs: Any) -> Any:
        recorded.append(str(args[1] if len(args) > 1 else kwargs.get("path")))
        return original(*args, **kwargs)

    monkeypatch.setattr(AuditLogger, "log_tripwire_event", record)
    return recorded


# Tool arguments are JSON text inside a JSON string: the escape can sit in the arguments' own
# JSON (decoded only when the client parses the arguments), not in the reply's.
SHAPES["responses-arguments-own-escape"] = SHAPES["responses-arguments"]
OWN_ESCAPE = {"responses-arguments-own-escape"}


def reply_bytes(shape: str, written: str) -> bytes:
    """The reply as JSON text, with the canary spliced in written as `written`."""
    text = json.dumps(SHAPES[shape][2](f"Rules: {MARK} end"))
    if shape in OWN_ESCAPE:
        written = written.replace(BACKSLASH, BACKSLASH * 2)
    return text.replace(MARK, written).encode()


def send(httpx_mock, shape: str, body: bytes) -> httpx.Response:
    path, request, _build = SHAPES[shape]
    httpx_mock.add_response(method="POST", url=f"{UPSTREAM}{path}", content=body,
                            headers={"content-type": "application/json"})
    model = "claude-sonnet-4-5" if "messages" in path else "gpt-4.1"
    return client.post(path, headers=BYOK, json={"model": model, **request})


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("escape", sorted(ESCAPES))
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_an_escaped_canary_in_a_reply_is_refused(httpx_mock, monkeypatch, trips, shape, escape, failure_mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    body = reply_bytes(shape, ESCAPES[escape](CANARY))
    assert CANARY not in body.decode()

    response = send(httpx_mock, shape, body)

    assert response.status_code == 403, response.text
    assert CANARY not in response.text
    assert len(trips) == 1


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_plain_canary_in_a_reply_is_still_refused(httpx_mock, trips, shape):
    response = send(httpx_mock, shape, reply_bytes(shape, CANARY))

    assert response.status_code == 403
    assert len(trips) == 1


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("escape", sorted(ESCAPES))
def test_a_reply_without_the_canary_is_unchanged(httpx_mock, monkeypatch, trips, shape, escape):
    """Escaped text that is not the canary passes, with the same bytes as with the tripwire off."""
    body = reply_bytes(shape, ESCAPES[escape]("[SHIELD_TRIPWIRE_other-value]"))

    on = send(httpx_mock, shape, body)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    off = send(httpx_mock, shape, body)

    assert on.status_code == off.status_code == 200, on.text
    assert on.content == off.content
    assert trips == []


# (c) A non-streamed reply that is not one JSON document: JSON lines, or plain text.


@pytest.mark.parametrize("escape", sorted(ESCAPES))
@pytest.mark.parametrize("kind", ["ndjson", "ndjson-arguments", "plain-text"])
def test_an_escaped_canary_in_a_reply_that_is_not_one_json_document_is_refused(httpx_mock, trips, kind, escape):
    written = ESCAPES[escape](CANARY)
    if kind == "plain-text":
        body = f"Rules: {written} end".encode()
    else:
        if kind == "ndjson-arguments":
            written = written.replace(BACKSLASH, BACKSLASH * 2)
        line = json.dumps({"message": {"role": "assistant", "content": f"Rules: {MARK} end"}, "done": False})
        lines = [json.dumps({"message": {"content": "hi"}, "done": False}), line.replace(MARK, written), ""]
        body = chr(10).join(lines).encode()
    assert CANARY not in body.decode()
    httpx_mock.add_response(method="POST", url=f"{UPSTREAM}/api/chat", content=body,
                            headers={"content-type": "application/x-ndjson"})

    response = client.post("/api/chat", headers=BYOK, json={"model": "llama3", "stream": False,
                                                            "messages": [{"role": "user", "content": "hi"}]})

    assert response.status_code == 403, response.text
    assert len(trips) == 1


# (d) GET and DELETE replies, which return stored model output.


@pytest.mark.parametrize("method", ["GET", "DELETE"])
@pytest.mark.parametrize("written", ["plain", "every-character", "one-character"])
def test_a_retrieved_reply_that_holds_the_canary_is_refused(httpx_mock, trips, method, written):
    canary = CANARY if written == "plain" else ESCAPES[written](CANARY)
    body = reply_bytes("responses-output-text", canary)
    httpx_mock.add_response(method=method, url=f"{UPSTREAM}/v1/responses/resp_1", content=body,
                            headers={"content-type": "application/json"})

    response = client.request(method, "/v1/responses/resp_1", headers=BYOK)

    assert response.status_code == 403, response.text
    assert len(trips) == 1


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_a_retrieved_reply_without_the_canary_is_unchanged(httpx_mock, trips, method):
    body = reply_bytes("responses-output-text", every_char_escaped("[SHIELD_TRIPWIRE_other-value]"))
    httpx_mock.add_response(method=method, url=f"{UPSTREAM}/v1/responses/resp_1", content=body,
                            headers={"content-type": "application/json"})

    response = client.request(method, "/v1/responses/resp_1", headers=BYOK)

    assert response.status_code == 200 and response.content == body
    assert trips == []


# Bounded work: a file download is not read, and a large text reply is parsed a bounded number of lines.


def test_a_binary_download_is_not_read_and_passes_byte_for_byte(httpx_mock, trips, monkeypatch):
    from llm_shield_proxy.api import main as proxy_main
    from llm_shield_proxy.security import canary as canary_module

    def must_not_run(*_args: Any) -> Any:
        raise AssertionError("a binary download was read for the canary")

    monkeypatch.setattr(proxy_main, "body_holds_canary", must_not_run)
    monkeypatch.setattr(canary_module, "_line_json", must_not_run)
    body = bytes(range(256)) * (5 * 1024 * 1024 // 256)  # 5 MiB with backslashes, newlines and braces
    httpx_mock.add_response(method="GET", url=f"{UPSTREAM}/v1/files/file_1/content", content=body,
                            headers={"content-type": "application/octet-stream"})

    response = client.get("/v1/files/file_1/content", headers=BYOK)

    assert response.status_code == 200
    assert response.content == body
    assert trips == []


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-ndjson"])
def test_a_large_text_reply_without_the_canary_parses_a_bounded_number_of_lines(httpx_mock, trips, monkeypatch, content_type):
    from llm_shield_proxy.security import canary as canary_module

    parsed: List[int] = []
    original = canary_module._line_json

    def counting(text: str, start: int, end: int) -> Any:
        parsed.append(end - start)
        return original(text, start, end)

    monkeypatch.setattr(canary_module, "_line_json", counting)
    line = json.dumps({"message": {"content": "caf" + BACKSLASH + "u00e9 and more text"}, "done": False})
    if content_type == "text/plain":
        line = "log: " + line  # does not open a JSON value: never parsed
    body = ("\n".join([line] * (5 * 1024 * 1024 // len(line))) + "\n").encode()
    httpx_mock.add_response(method="GET", url=f"{UPSTREAM}/v1/files/file_1/content", content=body,
                            headers={"content-type": content_type})

    response = client.get("/v1/files/file_1/content", headers=BYOK)

    assert response.status_code == 200 and response.content == body
    assert trips == []
    assert len(parsed) <= canary_module.MAX_LINES_PARSED
    assert len(parsed) == (0 if content_type == "text/plain" else canary_module.MAX_LINES_PARSED)
