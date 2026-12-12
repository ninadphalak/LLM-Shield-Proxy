"""At the HTTP boundary: a placeholder right after a JSON escape is restored.

JSON text writes a newline as a backslash and "n". The detector reads that escape as no word
character before a value, so the SSN in `{"note": "Applicant:\\n219-09-9999"}` is replaced and
its placeholder sits right after the "n". Restoring read the "n" as a word character before the
placeholder and left it in place: /v1/guard/rehydrate and a tool call that was not streamed gave
the client the made-up value, with no error. Plain text keeps its word boundary: a placeholder
glued to a letter, or after an escaped backslash and an "n", is still not restored.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

BS = chr(92)
CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "restore-escape-test"}
SSN = "219-09-9999"
EMAIL = "john@example.com"

# The characters written before the placeholder in JSON text, and whether it is restored there.
LEFT = {
    "newline": (BS + "n", True),
    "tab": (BS + "t", True),
    "carriage-return": (BS + "r", True),
    "u00a0": (BS + "u00a0", True),
    "u00A0-upper": (BS + "u00A0", True),
    "three-backslashes-n": (BS * 3 + "n", True),
    # An escaped backslash, then an "n": the "n" is a letter, as in plain text.
    "escaped-backslash-then-n": (BS * 2 + "n", False),
    "escaped-backslash-then-u00a0": (BS * 2 + "u00a0", False),
    "letter": ("x", False),
    "digit": ("7", False),
    "space": (" ", True),
}


@pytest.fixture
def guard(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)


def _headers(session: str, mode: str | None = None) -> Dict[str, str]:
    headers = {"Authorization": "Bearer dev-key", "X-Session-ID": session}
    if mode:
        headers["X-Shield-Masking-Mode"] = mode
    return headers


def _redact(text: str, headers: Dict[str, str]) -> str:
    response = client.post("/v1/guard/redact", headers=headers, json={"texts": [text]})
    assert response.status_code == 200, response.text
    return response.json()["texts"][0]


def _rehydrate(text: str, headers: Dict[str, str]) -> str:
    response = client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [text]})
    assert response.status_code == 200, response.text
    return response.json()["texts"][0]


def _placeholder(value: str, headers: Dict[str, str]) -> str:
    redacted = _redact(f"value: {value}", headers)
    assert value not in redacted
    return redacted[len("value: ") :]


def test_guard_round_trip_of_tool_arguments_with_an_ssn_after_a_newline(guard):
    """The case from the LiteLLM check: redact, then restore the same text."""
    headers = _headers("escape-round-trip")
    arguments = json.dumps({"note": "Applicant:\n" + SSN})

    redacted = _redact(arguments, headers)

    assert SSN not in redacted
    assert _rehydrate(redacted, headers) == arguments


@pytest.mark.parametrize("value", [SSN, EMAIL])
@pytest.mark.parametrize("case", list(LEFT))
def test_guard_rehydrate_after_an_escape(guard, case, value):
    headers = _headers(f"escape-left-{case}-{value}")
    placeholder = _placeholder(value, headers)
    before, restored = LEFT[case]
    reply = '{"note": "Hi,' + before + placeholder + '"}'

    out = _rehydrate(reply, headers)

    expected = '{"note": "Hi,' + before + (value if restored else placeholder) + '"}'
    assert out == expected


@pytest.mark.parametrize("after", [BS + "n", BS + "u00a0", BS * 2])
def test_guard_rehydrate_before_an_escape(guard, after):
    """The right side: a placeholder followed by an escape, after an escape."""
    headers = _headers("escape-right")
    placeholder = _placeholder(SSN, headers)
    reply = "a" + BS + "n" + placeholder + after + "b"

    assert _rehydrate(reply, headers) == "a" + BS + "n" + SSN + after + "b"


def test_guard_rehydrate_after_an_escape_still_needs_a_right_boundary(guard):
    headers = _headers("escape-right-word")
    placeholder = _placeholder(SSN, headers)
    reply = BS + "n" + placeholder + "7"

    assert _rehydrate(reply, headers) == reply


def test_guard_rehydrate_two_placeholders_after_escapes(guard):
    headers = _headers("escape-two")
    ssn = _placeholder(SSN, headers)
    email = _placeholder(EMAIL, headers)
    reply = json.dumps({"a": "\n" + ssn + "\t" + email, "b": ssn + "\n" + ssn})

    assert _rehydrate(reply, headers) == json.dumps({"a": "\n" + SSN + "\t" + EMAIL, "b": SSN + "\n" + SSN})


@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "STATELESS_CRYPTO"])
@pytest.mark.parametrize("before", [BS + "n", BS + "u00a0", "x"])
def test_guard_rehydrate_after_an_escape_in_other_masking_modes(guard, mode, before):
    """Bracketed tokens were restored here already; they still are, on both sides."""
    headers = _headers(f"escape-mode-{mode}", mode)
    placeholder = _placeholder(SSN, headers)
    assert placeholder.startswith("[")
    reply = "Hi," + before + placeholder + BS + "n"

    assert _rehydrate(reply, headers) == "Hi," + before + SSN + BS + "n"


def test_guard_plain_text_restore_is_unchanged(guard):
    headers = _headers("escape-plain")
    placeholder = _placeholder(EMAIL, headers)

    assert _rehydrate(f"Write to {placeholder}.", headers) == f"Write to {EMAIL}."
    assert _rehydrate(f"Write to x{placeholder}.", headers) == f"Write to x{placeholder}."
    assert _rehydrate(f"Write to {placeholder}x.", headers) == f"Write to {placeholder}x."


def _drive_stream(chunks: List[str], headers: Dict[str, str]) -> List[str]:
    carry = ""
    emissions = []
    for index, chunk in enumerate(chunks):
        response = client.post(
            "/v1/guard/rehydrate/stream",
            headers=headers,
            json={"text": chunk, "carry": carry, "final": index == len(chunks) - 1},
        )
        assert response.status_code == 200, response.text
        emissions.append(response.json()["text"])
        carry = response.json()["carry"]
    return emissions


@pytest.mark.parametrize("cut", ["one-piece", "before-backslash", "between-backslash-and-n", "inside-u-escape"])
def test_guard_stream_restores_after_an_escape_wherever_the_chunk_ends(guard, cut):
    headers = _headers(f"escape-stream-{cut}")
    placeholder = _placeholder(SSN, headers)
    escape = BS + "u00a0" if cut == "inside-u-escape" else BS + "n"
    reply = '{"note": "Applicant:' + escape + placeholder + '"}'
    at = {"one-piece": len(reply), "before-backslash": reply.index(BS)}.get(cut, reply.index(BS) + 3)
    if cut == "between-backslash-and-n":
        at = reply.index(BS) + 1

    emissions = _drive_stream([reply[:at], reply[at:]] if at < len(reply) else [reply], headers)

    assert "".join(emissions) == reply.replace(placeholder, SSN)
    assert all(placeholder not in emission for emission in emissions)


# --- Provider routes: a stub provider echoes the placeholder it received. ---


def _placeholder_sent(request: httpx.Request) -> str:
    body = json.loads(request.content.decode("utf-8"))
    return body["messages"][0]["content"].split()[-1]


def _ask(value: str, stream: bool = False) -> httpx.Response:
    body: Dict[str, Any] = {"model": "gpt-4o", "messages": [{"role": "user", "content": f"Store {value}"}]}
    if stream:
        body["stream"] = True
    return client.post("/v1/chat/completions", headers=BYOK, json=body)


@pytest.mark.parametrize("value", [SSN, EMAIL])
@pytest.mark.parametrize("before", ["\n", "\t", " "])
def test_tool_call_that_is_not_streamed_gets_the_original_after_an_escape(httpx_mock, value, before):
    def reply(request: httpx.Request) -> httpx.Response:
        arguments = json.dumps({"note": "Applicant:" + before + _placeholder_sent(request)})
        call = {"id": "c1", "type": "function", "function": {"name": "save", "arguments": arguments}}
        message = {"role": "assistant", "content": None, "tool_calls": [call]}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}]})

    httpx_mock.add_callback(reply, method="POST", url=CHAT)

    response = _ask(value)

    assert response.status_code == 200
    sent = httpx_mock.get_requests()[0].content.decode("utf-8")
    assert value not in sent
    arguments = response.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(arguments) == {"note": "Applicant:" + before + value}


def test_reply_content_that_is_not_streamed_gets_the_original_after_an_escape(httpx_mock):
    """A model that writes JSON as text in its answer: the same rule applies to content."""

    def reply(request: httpx.Request) -> httpx.Response:
        content = 'Saved: {"note": "Applicant:' + BS + "n" + _placeholder_sent(request) + '"}'
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]})

    httpx_mock.add_callback(reply, method="POST", url=CHAT)

    response = _ask(SSN)

    assert response.json()["choices"][0]["message"]["content"] == 'Saved: {"note": "Applicant:' + BS + "n" + SSN + '"}'


def _frame(event: Dict[str, Any]) -> bytes:
    return f"data: {json.dumps(event)}\n\n".encode()


def _tool_frames(pieces: List[str]) -> List[bytes]:
    frames = []
    for index, piece in enumerate(pieces):
        call: Dict[str, Any] = {"index": 0, "function": {"arguments": piece}}
        if index == 0:
            call.update({"id": "c1", "type": "function", "function": {"name": "save", "arguments": piece}})
        frames.append(_frame({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [call]}}]}))
    frames.append(b"data: [DONE]\n\n")
    return frames


def _arguments_the_client_got(text: str) -> str:
    arguments = ""
    for line in text.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices", []):
                for call in (choice.get("delta") or {}).get("tool_calls") or []:
                    arguments += (call.get("function") or {}).get("arguments") or ""
    return arguments


@pytest.mark.parametrize("cut", ["one-piece", "after-the-escape", "between-backslash-and-n"])
def test_streamed_tool_call_gets_the_original_after_an_escape(httpx_mock, cut):
    def reply(request: httpx.Request) -> httpx.Response:
        arguments = json.dumps({"note": "Applicant:\n" + _placeholder_sent(request)})
        at = {"one-piece": len(arguments), "after-the-escape": arguments.index(BS) + 2}.get(cut, arguments.index(BS) + 1)
        pieces = [arguments[:at], arguments[at:]] if at < len(arguments) else [arguments]
        return httpx.Response(
            200, stream=IteratorStream(_tool_frames(pieces)), headers={"content-type": "text/event-stream"}
        )

    httpx_mock.add_callback(reply, method="POST", url=CHAT)

    response = _ask(SSN, stream=True)

    assert response.status_code == 200
    assert json.loads(_arguments_the_client_got(response.text)) == {"note": "Applicant:\n" + SSN}


# --- A long backslash run at the end of a chunk. ---
# The stream holds at most 64 backslashes. A longer run used to be emitted whole, and the "n"
# in the next chunk then arrived with no backslash before it, so the placeholder stayed even
# when the run was odd and the escape real. Only odd or even decides it: the hold keeps a tail
# that is odd or even as the whole run is.


@pytest.mark.parametrize("run", [63, 64, 65, 66, 129, 130])
def test_guard_stream_restores_after_a_long_backslash_run_split_before_the_letter(guard, monkeypatch, run):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    headers = _headers(f"escape-long-run-{run}")
    placeholder = _placeholder(SSN, headers)
    first, second = "Applicant:" + BS * run, "n" + placeholder + " done"
    reply = first + second

    emissions = _drive_stream([first, second], headers)

    # An odd run ends with a real "\n"; an even one with an escaped backslash and a letter.
    assert "".join(emissions) == (reply.replace(placeholder, SSN) if run % 2 else reply)
    # The hold stays bounded: at most 64 backslashes wait for the next chunk.
    assert len(first) - len(emissions[0]) <= 64


@pytest.mark.parametrize("pieces", [(65, 65, 65), (70, 69, 2), (65, 65, 66), (100, 1, 99), (1, 64, 64)])
def test_guard_stream_restores_after_a_backslash_run_spread_over_three_chunks(guard, monkeypatch, pieces):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    headers = _headers("escape-long-run-" + "-".join(map(str, pieces)))
    placeholder = _placeholder(SSN, headers)
    chunks = ["Applicant:" + BS * pieces[0], BS * pieces[1], BS * pieces[2], "n" + placeholder + " done"]
    reply = "".join(chunks)

    emissions = _drive_stream(chunks, headers)

    # Byte for byte the reply, no backslash lost or repeated, with the placeholder restored
    # only when the whole run is odd.
    assert "".join(emissions) == (reply.replace(placeholder, SSN) if sum(pieces) % 2 else reply)


@pytest.mark.parametrize("run", [65, 66, 129, 130])
@pytest.mark.parametrize("cut", ["after-the-run", "inside-the-hex"])
def test_guard_stream_restores_after_a_long_run_before_a_u_escape(guard, run, cut):
    headers = _headers(f"escape-long-u-{run}-{cut}")
    placeholder = _placeholder(SSN, headers)
    reply = "Applicant:" + BS * run + "u00a0" + placeholder + " done"
    at = len("Applicant:") + run + (0 if cut == "after-the-run" else 3)

    emissions = _drive_stream([reply[:at], reply[at:]], headers)

    assert "".join(emissions) == (reply.replace(placeholder, SSN) if run % 2 else reply)


@pytest.mark.parametrize("run", [65, 66, 129])
def test_streamed_tool_call_gets_the_original_after_a_long_backslash_run(httpx_mock, run):
    def reply(request: httpx.Request) -> httpx.Response:
        arguments = '{"note": "Applicant:' + BS * run + "n" + _placeholder_sent(request) + '"}'
        at = arguments.index(BS) + run
        return httpx.Response(
            200,
            stream=IteratorStream(_tool_frames([arguments[:at], arguments[at:]])),
            headers={"content-type": "text/event-stream"},
        )

    httpx_mock.add_callback(reply, method="POST", url=CHAT)

    response = _ask(SSN, stream=True)

    assert response.status_code == 200
    placeholder = _placeholder_sent(httpx_mock.get_requests()[0])
    arguments = '{"note": "Applicant:' + BS * run + "n" + placeholder + '"}'
    expected = arguments.replace(placeholder, SSN) if run % 2 else arguments
    assert _arguments_the_client_got(response.text) == expected
