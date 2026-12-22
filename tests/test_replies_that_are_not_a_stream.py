"""A provider's answer to a stream request is restored and scanned whatever form it has.

- One JSON body (a provider that ignores `"stream": true`, or an error with status 200) is handled as
  the reply of a request that asked for no stream.
- A line of a stream that is no `data:` line (a comment, an unknown field, a line of JSON) is handled
  as text.
- A byte order mark before the first line is dropped.
- With response redaction on, an event that holds a key twice is written again from what was scanned.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import _read_one_reply, app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "not-a-stream-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
EMAIL = "maria.lindqvist@example.org"
INVENTED = "nuwpcbba@example.com"
CANARY = "CANARY-0123456789"
STAND_IN = re.compile(r"\[EMAIL_(?!REDACTED)[^\]]*\]")
GEMINI = "/v1beta/models/g:streamGenerateContent?alt=sse"
MESSAGES = {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
BODIES: Dict[str, Dict[str, Any]] = {
    "/v1/chat/completions": MESSAGES,
    "/v1/completions": {"prompt": f"mail {EMAIL}"},
    "/v1/responses": {"input": f"mail {EMAIL}"},
    "/v1/messages": {"max_tokens": 9, **MESSAGES},
    GEMINI: {"contents": [{"role": "user", "parts": [{"text": f"mail {EMAIL}"}]}]},
    "/api/chat": MESSAGES,
}
PATHS = sorted(BODIES)
SSE_PATHS = [path for path in PATHS if path != "/api/chat"]
JSON_TYPES = ["application/json", "application/json; charset=utf-8", "text/event-stream"]


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.fixture
def redaction(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)


def whole(path: str, text: str) -> Dict[str, Any]:
    if path == "/v1/chat/completions":
        return {"id": "c", "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
    if path == "/v1/completions":
        return {"id": "c", "choices": [{"index": 0, "text": text, "finish_reason": "stop"}]}
    if path == "/v1/responses":
        return {"id": "r", "output": [{"type": "message", "id": "m", "content": [{"type": "output_text", "text": text}]}]}
    if path == "/v1/messages":
        return {"id": "m", "type": "message", "role": "assistant", "content": [{"type": "text", "text": text}]}
    if path == GEMINI:
        return {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": text}]}}]}
    return {"model": "m", "message": {"role": "assistant", "content": text}, "done": True}


def ask(httpx_mock, path: str, raw: Callable[[str], str], content_type: str = "text/event-stream", width: int = 0) -> httpx.Response:
    """The client's reply when the provider answers a stream request with `raw(stand-in)`."""

    def answer(request: httpx.Request) -> httpx.Response:
        found = STAND_IN.search(request.content.decode())
        assert found
        data = raw(found.group(0)).encode()
        parts = [data[i : i + width] for i in range(0, len(data), width)] if width else [data]
        return httpx.Response(200, headers={"content-type": content_type, "x-note": "kept"}, stream=IteratorStream(parts))

    httpx_mock.add_callback(answer, method="POST")
    return client.post(path, headers=KEY, json={"model": "m", "stream": True, **BODIES[path]})


# --- One JSON body ------------------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("content_type", JSON_TYPES)
@pytest.mark.parametrize("end", ["", "\n"])
@pytest.mark.parametrize("width", [0, 5])
def test_a_json_body_is_restored_and_scanned(httpx_mock, redaction, path, content_type, end, width):
    response = ask(httpx_mock, path, lambda t: json.dumps(whole(path, f"to {t} from {INVENTED}")) + end, content_type, width)

    assert response.status_code == 200
    assert response.json() == whole(path, f"to {EMAIL} from [EMAIL_REDACTED]")
    assert response.headers["content-type"].startswith(content_type.partition(";")[0]) and response.headers["x-note"] == "kept"


@pytest.mark.parametrize("path", SSE_PATHS)
@pytest.mark.parametrize("start", ["", "\ufeff", "\n  "])
def test_a_json_body_over_several_lines_is_restored(httpx_mock, path, start):
    response = ask(httpx_mock, path, lambda t: start + json.dumps(whole(path, f"to {t}"), indent=2), "application/json", 7)
    assert response.json() == whole(path, f"to {EMAIL}")


def test_an_error_body_with_status_200_is_restored(httpx_mock, redaction):
    response = ask(httpx_mock, "/v1/chat/completions", lambda t: json.dumps({"error": {"message": f"no mail to {t} or {INVENTED}"}}), "application/json")
    assert response.json() == {"error": {"message": f"no mail to {EMAIL} or [EMAIL_REDACTED]"}}


@pytest.mark.parametrize("content_type", JSON_TYPES)
@pytest.mark.parametrize("escaped", [False, True])
def test_the_canary_in_a_json_body_is_refused(httpx_mock, monkeypatch, content_type, escaped):
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", CANARY)
    written = CANARY.replace("-", "\\u002d") if escaped else CANARY
    response = ask(httpx_mock, "/v1/chat/completions", lambda t: '{"error": "%s"}' % written, content_type)
    assert "0123456789" not in response.text
    assert (response.status_code == 403) is (content_type != "text/event-stream")


def test_a_json_body_past_the_reply_limit_is_refused(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1000)
    response = ask(httpx_mock, "/v1/chat/completions", lambda t: json.dumps({"x": "y" * 5000}), "application/json", 100)
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "upstream_reply_too_large"


@pytest.mark.parametrize("path", ["/v1/chat/completions", GEMINI])
def test_a_stream_with_the_json_type_is_still_a_stream(httpx_mock, path):
    def raw(tag: str) -> str:
        event = whole(path, f"to {tag} ok")
        if path != GEMINI:
            event["choices"][0]["delta"] = event["choices"][0].pop("message")
        return f"data: {json.dumps(event)}\n\n"

    response = ask(httpx_mock, path, raw, "application/json", 3)
    assert response.text.startswith("data: ") and f"to {EMAIL} ok" in response.text


# --- Lines that are not data lines --------------------------------------------------------------


@pytest.mark.parametrize("path", SSE_PATHS)
@pytest.mark.parametrize("line", [": note {t} {i}", "note: {t} {i}", "{t} {i}", " : {t} {i}"])
@pytest.mark.parametrize("width", [0, 1])
def test_a_line_that_is_no_data_line_is_restored_and_scanned(httpx_mock, redaction, path, line, width):
    response = ask(httpx_mock, path, lambda t: line.format(t=t, i=INVENTED) + "\n\n" + 'data: {"x": 1}\n\n', width=width)
    assert response.text.splitlines()[0] == line.format(t=EMAIL, i="[EMAIL_REDACTED]")
    assert 'data: {"x": 1}' in response.text


@pytest.mark.parametrize("path", SSE_PATHS)
def test_field_and_comment_lines_with_nothing_to_change_are_sent_as_received(httpx_mock, redaction, path):
    raw = ": ping - 2026-12-21 10:00:00.123456+00:00\n\n: OPENROUTER PROCESSING\n\n:\n\nid: 7\nretry: 10\nnote\nnote: x\ndata: {\"x\": 1}\n\n"
    assert ask(httpx_mock, path, lambda _: raw).text == raw


def test_the_second_part_of_a_value_cut_across_two_lines_of_json_is_replaced(httpx_mock, redaction):
    lines = "".join(json.dumps({"text": part}) + "\n" for part in ("mail nuwpcbba@exam", "ple.com now"))
    text = ask(httpx_mock, "/v1/chat/completions", lambda _: lines, "application/x-ndjson").text
    assert "ple.com" not in text and "[EMAIL_REDACTED]" in text


@pytest.mark.parametrize("path", SSE_PATHS)
def test_a_byte_order_mark_is_not_part_of_the_first_event(httpx_mock, redaction, path):
    def raw(tag: str) -> str:
        event = whole(path, f"to {tag} from {INVENTED}")
        if path == "/v1/chat/completions":
            event["choices"][0]["delta"] = event["choices"][0].pop("message")
        if path == "/v1/responses":
            event = {"type": "response.completed", "response": event}
        if path == "/v1/messages":
            event = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": f"to {tag} from {INVENTED}"}}
        return f"\ufeffdata: {json.dumps(event)}\n\n"

    text = ask(httpx_mock, path, raw, width=1).text
    assert text.startswith("data: ") and "\ufeff" not in text
    assert EMAIL in text and INVENTED not in text and STAND_IN.search(text) is None


# --- A key written twice ------------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("nested", [False, True])
def test_an_event_that_repeats_a_key_is_written_from_what_was_scanned(httpx_mock, redaction, path, nested):
    prefix = "" if path == "/api/chat" else "data: "
    twice = '{"note": "ask %s", "note": "ok"}' % INVENTED
    kind = "response.custom" if path == "/v1/responses" else "x"
    events: List[str] = ['{"type": "%s", "a": [%s]}' % (kind, twice) if nested else twice, '{"type": "%s", "note": "kept"}' % kind]
    text = ask(httpx_mock, path, lambda _: "".join(f"{prefix}{event}\n\n" for event in events)).text

    assert INVENTED not in text
    assert events[1] in text  # sent as received


def test_an_event_that_repeats_a_key_is_sent_as_received_with_no_scan(httpx_mock):
    raw = 'data: {"note": "a", "note": "b"}\n\n'
    assert ask(httpx_mock, "/v1/chat/completions", lambda _: raw).text == raw


def test_the_form_of_a_reply_is_read_from_each_piece_once():
    """20,000 pieces of white space before a JSON body are each looked at once, and joined once."""
    seen = {"joins": 0, "bytes": 0}

    async def source():
        for _ in range(20_000):
            yield b" "
        yield b'{"a": 1}'

    class Connected:
        async def is_disconnected(self) -> bool:
            return False

    def count(_frame: Any, event: str, called: Any) -> None:
        owner = getattr(called, "__self__", None)
        if event == "c_call" and isinstance(owner, bytes):
            seen["joins"] += called.__name__ == "join"
            seen["bytes"] += len(owner)

    earlier = sys.getprofile()
    reader = _read_one_reply(source(), Connected())  # type: ignore[arg-type]
    sys.setprofile(count)
    try:
        reader.send(None)
    except StopIteration as done:
        result = done.value
    finally:
        sys.setprofile(earlier)

    assert result == (True, b" " * 20_000 + b'{"a": 1}')
    assert seen["joins"] == 1 and 20_008 <= seen["bytes"] <= 2 * 20_008
