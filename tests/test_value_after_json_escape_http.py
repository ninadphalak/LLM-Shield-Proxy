"""At the HTTP boundary: a value right after a JSON escape is redacted whole, and the escape and
the JSON around it are kept; a value after a Windows path or UNC backslash is redacted whole.

Tool-call `arguments` are JSON text, so a newline in a value is a backslash and "n" in the
string the proxy scans. Before, an SSN, AWS key or IP address there reached the provider in
clear, and an email took the "n" with it, so `arguments` was no longer valid JSON. The same
held for the FAIL_OPEN pass over the serialized body and for streamed tool arguments in a
reply with ENABLE_RESPONSE_PII_REDACTION. Engine-level cases: test_value_after_json_escape.py.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pe

client = TestClient(app)

BS = chr(92)
CHAT = "https://api.openai.com/v1/chat/completions"
RESPONSES = "https://api.openai.com/v1/responses"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "escape-test-key"}
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"

# (note as the client meant it, the part of it the placeholder replaces, its tag). The value
# must not reach the provider. The value is replaced alone and the escape is kept, also before an
# email, which the detector finds from the backslash (in decoded text the same characters can be a
# path, as in test_value_after_json_escape.py).
AFTER_AN_ESCAPE = {
    "newline-ssn": ("SSN:\n123-45-6789", "123-45-6789", "SSN"),
    "tab-ssn": ("SSN:\t123-45-6789", "123-45-6789", "SSN"),
    "newline-aws-key": ("key\n" + AWS_KEY, AWS_KEY, "AWS_API_KEY"),
    "newline-ip": ("host\n10.0.0.5", "10.0.0.5", "IP_ADDRESS"),
    "tab-ip": ("host\t10.0.0.5", "10.0.0.5", "IP_ADDRESS"),
    # The escape belongs to the JSON text, not to the value, so it stays (five cases use these two).
    "newline-email": ("Hi,\njohn@example.com", "john@example.com", "EMAIL"),
    "tab-email": ("Hi,\tjohn@example.com", "john@example.com", "EMAIL"),
}

# Plain backslashes, redacted whole before the escape-aware boundary and still.
AFTER_A_PATH_BACKSLASH = {
    "windows-path-ssn": ("C:" + BS + "export" + BS + "123-45-6789.pdf", "123-45-6789", "SSN"),
    "unc-share-ip": (BS + BS + "192.168.1.20" + BS + "share", "192.168.1.20", "IP_ADDRESS"),
    # In arguments these backslashes are themselves escaped, so they are no escape.
    "domain-u-hex-email": ("login CORP" + BS + "u1234@corp.example.com", "u1234@corp.example.com", "EMAIL"),
    "path-n-email": ("C:" + BS + "temp" + BS + "nancy@example.com", "nancy@example.com", "EMAIL"),
}


def _tag_mode(monkeypatch) -> None:
    # Tags make "no character of the value is left" an exact comparison.
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")


def _expected(note: str, value: str, tag: str) -> str:
    return note.replace(value, f"[{tag}_1]")


def _sent(httpx_mock) -> Dict[str, Any]:
    return json.loads(httpx_mock.get_requests()[0].content.decode("utf-8"))


def _chat_with_tool_call(note: str) -> Dict[str, Any]:
    call = {"id": "c1", "type": "function", "function": {"name": "send", "arguments": json.dumps({"note": note})}}
    return {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": None, "tool_calls": [call]}],
    }


def _post_chat_tool_call(httpx_mock, note: str) -> str:
    httpx_mock.add_response(method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]})
    response = client.post("/v1/chat/completions", headers=BYOK, json=_chat_with_tool_call(note))
    assert response.status_code == 200
    return _sent(httpx_mock)["messages"][1]["tool_calls"][0]["function"]["arguments"]


def _post_responses_function_call(httpx_mock, note: str) -> str:
    httpx_mock.add_response(method="POST", url=RESPONSES, json={"id": "resp_1", "output": []})
    body = {
        "model": "gpt-4.1",
        "input": [
            {"type": "function_call", "call_id": "c1", "name": "send", "arguments": json.dumps({"note": note})},
            {"type": "function_call_output", "call_id": "c1", "output": "done"},
        ],
    }
    response = client.post("/v1/responses", headers=BYOK, json=body)
    assert response.status_code == 200
    return _sent(httpx_mock)["input"][0]["arguments"]


POSTERS = {"chat-function-arguments": _post_chat_tool_call, "responses-function-call-arguments": _post_responses_function_call}


@pytest.mark.parametrize("route", list(POSTERS))
@pytest.mark.parametrize("case", list(AFTER_AN_ESCAPE))
def test_a_value_after_an_escape_in_tool_call_arguments_is_redacted_and_stays_valid_json(
    httpx_mock, monkeypatch, route, case
):
    _tag_mode(monkeypatch)
    note, value, tag = AFTER_AN_ESCAPE[case]

    arguments = POSTERS[route](httpx_mock, note)

    assert value.strip() not in arguments
    assert json.loads(arguments) == {"note": _expected(note, value, tag)}


@pytest.mark.parametrize("route", list(POSTERS))
@pytest.mark.parametrize("case", ["newline-email", "tab-email", "newline-ssn"])
def test_tool_call_arguments_stay_valid_json_with_synthetic_values(httpx_mock, monkeypatch, route, case):
    """SYNTHETIC, the default: the stand-in keeps the JSON valid."""
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "SYNTHETIC")
    note, value, _tag = AFTER_AN_ESCAPE[case]
    prefix = note[: note.index(value)]

    arguments = POSTERS[route](httpx_mock, note)

    sent_note = json.loads(arguments)["note"]
    assert value.strip() not in arguments
    assert sent_note.startswith(prefix)
    assert sent_note != note


@pytest.mark.parametrize("route", list(POSTERS))
@pytest.mark.parametrize("case", list(AFTER_A_PATH_BACKSLASH))
def test_a_value_after_a_path_backslash_in_tool_call_arguments_is_redacted_whole(
    httpx_mock, monkeypatch, route, case
):
    _tag_mode(monkeypatch)
    note, value, tag = AFTER_A_PATH_BACKSLASH[case]

    arguments = POSTERS[route](httpx_mock, note)

    assert json.loads(arguments) == {"note": _expected(note, value, tag)}


CONTENT = {
    "windows-path-ssn": ("see C:" + BS + "export" + BS + "123-45-6789.pdf", "123-45-6789", "SSN"),
    "unc-share-ip": ("share " + BS + BS + "192.168.1.20" + BS + "docs", "192.168.1.20", "IP_ADDRESS"),
    "backslash-email": ("addr " + BS + "john@example.com", "john@example.com", "EMAIL"),
    "windows-path-card": ("C:" + BS + "x" + BS + "4111111111111111.csv", "4111111111111111", "CREDIT_CARD"),
    # Decoded text that reads like an escape: replaced whole, with the backslash.
    "domain-u-hex-email": ("login CORP" + BS + "u1234@corp.example.com", BS + "u1234@corp.example.com", "EMAIL"),
    "path-u-hex-email": (
        "C:" + BS + "Users" + BS + "uface@example.com" + BS + "AppData", BS + "uface@example.com", "EMAIL"
    ),
    "path-u-hex-longer-email": ("H:" + BS + "u1234567@anu.edu.au", BS + "u1234567@anu.edu.au", "EMAIL"),
    "path-n-email": ("C:" + BS + "temp" + BS + "nancy@example.com", BS + "nancy@example.com", "EMAIL"),
    # Normal traffic: a real newline, no backslash.
    "real-newline-email": ("Hi,\njohn@example.com", "john@example.com", "EMAIL"),
    "plain-ssn": ("my SSN is 123-45-6789 thanks", "123-45-6789", "SSN"),
}


@pytest.mark.parametrize("case", list(CONTENT))
def test_message_content_with_a_plain_backslash_is_redacted_as_before(httpx_mock, monkeypatch, case):
    _tag_mode(monkeypatch)
    text, value, tag = CONTENT[case]
    httpx_mock.add_response(method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]})

    response = client.post(
        "/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    )

    assert response.status_code == 200
    assert _sent(httpx_mock)["messages"][0]["content"] == _expected(text, value, tag)
    assert value.lstrip(BS) not in _sent(httpx_mock)["messages"][0]["content"]


FAIL_OPEN = {
    "newline-ssn": AFTER_AN_ESCAPE["newline-ssn"],
    "newline-aws-key": AFTER_AN_ESCAPE["newline-aws-key"],
    "newline-ip": AFTER_AN_ESCAPE["newline-ip"],
    "newline-email": AFTER_AN_ESCAPE["newline-email"],
    "windows-path-ssn": AFTER_A_PATH_BACKSLASH["windows-path-ssn"],
}


@pytest.mark.parametrize("case", list(FAIL_OPEN))
def test_the_fail_open_pass_over_the_serialized_body_redacts_a_value_after_an_escape(httpx_mock, monkeypatch, case):
    """FAIL_OPEN and a walk that raises: one pass over the serialized body, escapes and all."""
    _tag_mode(monkeypatch)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    def walk_fails(*_args, **_kwargs):
        raise RuntimeError("walk failure")

    monkeypatch.setattr(pe.pii_engine, "redact_payload", walk_fails)
    note, value, tag = FAIL_OPEN[case]
    # Optional: before the fix, the pass broke the email's escape and the request was refused.
    httpx_mock.add_response(
        method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]}, is_optional=True
    )

    response = client.post(
        "/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": [{"role": "user", "content": note}]}
    )

    assert response.status_code == 200
    assert _sent(httpx_mock)["messages"][0]["content"] == _expected(note, value, tag)


def _frame(event: Dict[str, Any]) -> bytes:
    return f"data: {json.dumps(event)}\n\n".encode()


def _streamed_tool_arguments(arguments: str) -> List[bytes]:
    call = {"index": 0, "id": "call_1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    return [
        _frame({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [call]}}]}),
        _frame({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
        b"data: [DONE]\n\n",
    ]


def _arguments_the_client_got(text: str) -> str:
    arguments = ""
    for line in text.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices", []):
                for call in (choice.get("delta") or {}).get("tool_calls") or []:
                    arguments += (call.get("function") or {}).get("arguments") or ""
    return arguments


REPLY = {
    "newline-ssn": AFTER_AN_ESCAPE["newline-ssn"],
    # The scan of a reply reads pieces of JSON: there the escape is still replaced with the email.
    "newline-email": ("Hi,\njohn@example.com", "\njohn@example.com", "EMAIL"),
    "windows-path-ssn": AFTER_A_PATH_BACKSLASH["windows-path-ssn"],
}


@pytest.mark.parametrize("case", list(REPLY))
def test_streamed_reply_tool_arguments_are_redacted_after_an_escape(httpx_mock, monkeypatch, case):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    note, value, _tag = REPLY[case]
    httpx_mock.add_response(
        method="POST",
        url=CHAT,
        stream=IteratorStream(_streamed_tool_arguments(json.dumps({"note": note}))),
        headers={"content-type": "text/event-stream"},
    )

    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
    )

    arguments = _arguments_the_client_got(response.text)
    assert value.strip() not in arguments
    sent_note = json.loads(arguments)["note"]
    assert sent_note.startswith(note[: note.index(value)])
    assert sent_note.endswith(note[note.index(value) + len(value):])


def test_reply_content_with_a_path_backslash_is_redacted_whole(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    text = "saved to C:" + BS + "export" + BS + "123-45-6789.pdf"
    httpx_mock.add_response(
        method="POST", url=CHAT, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}
    )

    response = client.post(
        "/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    )

    content = response.json()["choices"][0]["message"]["content"]
    assert "123-45-6789" not in content
    assert content.startswith("saved to C:" + BS + "export" + BS + "[")
    assert content.endswith("].pdf")


def _streamed_in_pieces(pieces: List[str]) -> List[bytes]:
    frames = []
    for index, piece in enumerate(pieces):
        call: Dict[str, Any] = {"index": 0, "function": {"arguments": piece}}
        if index == 0:
            call = {"index": 0, "id": "call_1", "type": "function", "function": {"name": "f", "arguments": piece}}
        frames.append(
            _frame({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [call]}}]})
        )
    frames.append(b"data: [DONE]\n\n")
    return frames


@pytest.mark.parametrize("cut", ["before-backslash", "between-backslash-and-n"])
def test_streamed_reply_tool_arguments_split_at_the_escape_are_redacted(httpx_mock, monkeypatch, cut):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    arguments = json.dumps({"note": "SSN:\n123-45-6789"})
    at = arguments.index(BS) + (1 if cut == "between-backslash-and-n" else 0)
    httpx_mock.add_response(
        method="POST",
        url=CHAT,
        stream=IteratorStream(_streamed_in_pieces([arguments[:at], arguments[at:]])),
        headers={"content-type": "text/event-stream"},
    )

    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
    )

    got = _arguments_the_client_got(response.text)
    assert "123-45-6789" not in got
    assert json.loads(got)["note"].startswith("SSN:\n")


def test_the_reply_restores_values_replaced_with_their_escape(httpx_mock, monkeypatch):
    """The provider echoes what it received; the client gets the text it sent back."""
    _tag_mode(monkeypatch)
    content = "see C:" + BS + "temp" + BS + "nancy@example.com and login CORP" + BS + "u1234@corp.example.com"
    note = "Hi," + chr(10) + "john@example.com"
    sent: Dict[str, Any] = {}

    def echo(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sent["body"] = body
        arguments = body["messages"][1]["tool_calls"][0]["function"]["arguments"]
        echoed = body["messages"][0]["content"] + " | " + arguments
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": echoed}}]})

    httpx_mock.add_callback(echo, method="POST", url=CHAT)
    request = _chat_with_tool_call(note)
    request["messages"][0]["content"] = content

    response = client.post("/v1/chat/completions", headers=BYOK, json=request)

    provider_text = json.dumps(sent["body"])
    for value in ("nancy@example.com", "u1234@corp.example.com", "john@example.com"):
        assert value not in provider_text
    # The line break belongs to the JSON text, not to the value, so the provider gets it.
    assert json.loads(sent["body"]["messages"][1]["tool_calls"][0]["function"]["arguments"]) == {"note": "Hi,\n[EMAIL_3]"}
    assert response.json()["choices"][0]["message"]["content"] == content + " | " + json.dumps({"note": note})


@pytest.fixture
def virtual_key(monkeypatch) -> Dict[str, str]:
    """A proxy key, so the request headers and URL are scanned as on a deployed proxy."""
    key = "vk-escape-identifiers"
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "REQUEST_HEADER_PII_POLICY", "redact")
    monkeypatch.setattr(settings, "REQUEST_HEADER_SCAN_EXEMPT", "")
    for name in ("ENABLE_FINOPS_METERING", "ENABLE_RETRY_FAILOVER", "ENABLE_CANARY_TRIPWIRE", "ENABLE_BLAST_RADIUS_LIMITS"):
        monkeypatch.setattr(settings, name, False)
    return {"Authorization": f"Bearer {key}"}


def test_a_header_value_with_an_escape_before_a_value_is_redacted_like_the_body(httpx_mock, virtual_key):
    """A header that carries JSON text: the SSN after the newline escape is found, the escape kept."""
    httpx_mock.add_response(method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]})
    header = '{"note":"SSN:' + BS + 'n123-45-6789"}'

    response = client.post(
        "/v1/chat/completions",
        headers={**virtual_key, "X-Request-Note": header},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
    )

    assert response.status_code == 200
    assert httpx_mock.get_requests()[0].headers["x-request-note"] == '{"note":"SSN:' + BS + 'n[REDACTED_SSN]"}'


def test_a_query_value_with_an_escape_before_a_value_is_found(httpx_mock, virtual_key, monkeypatch):
    """REQUEST_PATH_PII_POLICY=block refuses a query value with personal data: the SSN after the
    newline escape is found, so the request is refused and nothing is forwarded."""
    monkeypatch.setattr(settings, "REQUEST_PATH_PII_POLICY", "block")
    httpx_mock.add_response(method="GET", json={"ok": True}, is_optional=True)

    response = client.get("/v1/files?limit=5&note=" + quote("SSN:" + BS + "n123-45-6789"), headers=virtual_key)

    assert response.status_code == 400
    assert response.json()["error"]["type"] == "request_path_pii"
    assert httpx_mock.get_requests() == []
