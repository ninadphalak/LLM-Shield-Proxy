"""A streamed event the proxy cannot read is still restored and scanned.

Every event of a stream gets the reply rules, whatever its form:

- every `data:` line is read on its own and sent on at once;
- NaN and Infinity, which some servers write for a log probability, are read, and sent as null;
- a line that is not JSON has its stand-ins restored and, with response redaction on, its text
  scanned, and stays one line;
- an event nested several hundred levels deep is an ordinary event;
- JSON that is not an object, or a failure while an event is handled, ends the stream under FAIL_CLOSED, and concerns that event only
  under FAIL_OPEN.

The upstream is a stub that answers with the stand-ins it received.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.streaming import native_formats, responses_api, streaming

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "stream-event-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
EMAIL = "maria.lindqvist@example.org"
INVENTED = "nuwpcbba@example.com"  # the model's own; response redaction replaces it
STAND_IN = re.compile(r"\[EMAIL_[^\]]*\]")

ROUTES: Dict[str, Dict[str, Any]] = {
    "/v1/chat/completions": {"messages": [{"role": "user", "content": f"mail {EMAIL}"}], "stream_options": {"include_usage": True}},
    "/v1/completions": {"prompt": f"mail {EMAIL}"},
    "/v1/responses": {"input": f"mail {EMAIL}"},
    "/v1/messages": {"max_tokens": 9, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
}
OLLAMA_BODY = {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]}


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.fixture
def redaction(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)


def ask(httpx_mock, frames: Callable[[str], List[str]], path: str = "/v1/chat/completions", width: int = 0) -> str:
    """The client's stream when the provider sends `frames(stand-in)`, one read per frame or `width` bytes."""

    def answer(request: httpx.Request) -> httpx.Response:
        found = STAND_IN.search(request.content.decode())
        assert found, "the request reached the provider without a stand-in"
        parts = [frame.encode() for frame in frames(found.group(0))]
        if width:
            whole = b"".join(parts)
            parts = [whole[i : i + width] for i in range(0, len(whole), width)]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))

    httpx_mock.add_callback(answer, method="POST")
    body = {"model": "gpt-4o-mini", "stream": True, **ROUTES.get(path, OLLAMA_BODY)}
    if "GenerateContent" in path:
        body = {"contents": [{"role": "user", "parts": [{"text": f"mail {EMAIL}"}]}]}
    response = client.post(path, headers=KEY, json=body)
    assert response.status_code == 200, response.text
    return response.text


def chunk(text: str, **extra: Any) -> str:
    choice = {"index": 0, "delta": {"content": text, **extra}, "finish_reason": None}
    return json.dumps({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m", "choices": [choice]})


def frame(payload: str) -> str:
    return f"data: {payload}\n\n"


def sse_events(text: str) -> List[str]:
    """The data of every event, read as an SSE client reads it."""
    out = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data = [line[5:].removeprefix(" ") for line in block.split("\n") if line.startswith("data:")]
        if data:
            out.append("\n".join(data))
    return out


def said(text: str) -> str:
    out = ""
    for data in sse_events(text):
        event = json.loads(data) if data != "[DONE]" else None
        for choice in event.get("choices", []) if isinstance(event, dict) else []:
            out += choice["delta"].get("content") or ""
    return out


DONE = "data: [DONE]\n\n"


# --- Every data line is read on its own ---------------------------------------------------------


@pytest.mark.parametrize("width", [0, 1, 7])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_an_event_over_several_data_lines_is_restored_and_scanned_line_by_line(httpx_mock, redaction, width, end):
    def frames(tag: str) -> List[str]:
        first, last = chunk(f"to {tag} from {INVENTED} ").split(', "choices"')
        return [f'id: 7{end}data: {first},{end}data: "choices"{last}{end}{end}', frame(chunk("bye")), DONE]

    text = ask(httpx_mock, frames, width=width)

    assert said(text) == f"to {EMAIL} from [EMAIL_REDACTED] bye"
    assert "id: 7" in text and sse_events(text)[-1] == "[DONE]"


SPLIT = {
    "/v1/completions": lambda t: {"id": "c", "choices": [{"index": 0, "text": f"to {t} from {INVENTED} ", "finish_reason": "stop"}]},
    "/v1/responses": lambda t: {"type": "response.output_text.done", "item_id": "m", "output_index": 0,
                                "content_index": 0, "text": f"to {t} from {INVENTED} "},
    "/v1/messages": lambda t: {"type": "content_block_start", "index": 0,
                               "content_block": {"type": "text", "text": f"to {t} from {INVENTED} "}},
}


@pytest.mark.parametrize("path", sorted(SPLIT))
def test_the_other_routes_restore_and_scan_every_line_too(httpx_mock, redaction, path):
    def frames(tag: str) -> List[str]:
        lines = json.dumps(SPLIT[path](tag), indent=1).split("\n")
        return ["".join(f"data: {line}\n" for line in lines) + "\n", DONE]

    text = ask(httpx_mock, frames, path=path)

    joined = "".join(sse_events(text))
    assert text.count("\ndata:") > 5  # still one line for each line the provider sent
    assert EMAIL in joined and INVENTED not in joined and "[EMAIL_REDACTED]" in joined
    for data in sse_events(text)[:-1]:
        json.loads(data)


def anthropic_text(text: str) -> str:
    return json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}})


@pytest.mark.parametrize("stray", ["ping", '{"p": NaN}'])
@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages"])
@pytest.mark.parametrize("redact", [True, False])
@pytest.mark.parametrize("cut", ["value", "stand-in"])
@pytest.mark.parametrize("beside", [0, 1])
def test_a_chunk_beside_a_stray_line_is_an_ordinary_event(httpx_mock, monkeypatch, beside, cut, redact, path, stray):
    """The chunk shares its event with a line that is not strict JSON; its text still goes through the window."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)
    write = chunk if path == "/v1/chat/completions" else anthropic_text

    def frames(tag: str) -> List[str]:
        whole, at = (INVENTED, 13) if cut == "value" else (tag, 5)
        parts = [frame(write(text)) for text in (f"mail {whole[:at]}", f"{whole[at:]} ok ", "tail")]
        parts[beside] = f"data: {stray}\n" + parts[beside]
        return parts

    text = ask(httpx_mock, frames, path=path)

    events = [json.loads(line[6:]) for line in text.split("\n") if line.startswith('data: {"') and '"p"' not in line]
    heard = "".join(e["choices"][0]["delta"]["content"] if "choices" in e else e["delta"]["text"] for e in events)
    expected = EMAIL if cut == "stand-in" else "[EMAIL_REDACTED]" if redact else INVENTED
    assert heard == f"mail {expected} ok tail"


async def test_a_line_that_is_not_json_holds_nothing_back():
    """A server that ends every event with one newline: each read is answered before the next."""
    lines = [chunk("a "), "ping", chunk("n ", p=0.5).replace("0.5", "NaN"), chunk("b "), "[1,", chunk("c ")]
    read, written = 0, []

    async def upstream() -> Any:
        nonlocal read
        for line in lines:
            read += 1
            yield f"data: {line}\n".encode()

    async for _piece in streaming.rehydrate_sse_stream(upstream(), streaming.Vault(synthetic=False)):
        written.append(read)

    assert written == [1, 2, 3, 4, 5, 6]


# --- JSON the strict parser refuses -----------------------------------------------------------


@pytest.mark.parametrize("number", ["NaN", "-Infinity", "1e999"])
def test_an_event_with_a_number_json_has_no_word_for_is_read(httpx_mock, redaction, number):
    """Values cut across such events are restored and scanned like any streamed text."""

    def frames(tag: str) -> List[str]:
        whole = f"to {tag} from {INVENTED} bye"
        return [frame(chunk(whole[i : i + 5], score=0.5).replace("0.5", number)) for i in range(0, len(whole), 5)] + [DONE]

    text = ask(httpx_mock, frames)

    assert said(text) == f"to {EMAIL} from [EMAIL_REDACTED] bye"
    assert number not in text


def test_an_event_with_half_a_surrogate_pair_is_read(httpx_mock, redaction):
    half = chr(92) + "ud83d"

    text = ask(httpx_mock, lambda tag: [frame(chunk(f"to {tag} HALF from {INVENTED}").replace("HALF", half)), DONE])

    assert said(text) == f"to {EMAIL} \ufffd from [EMAIL_REDACTED]"


# --- An event that is not JSON ------------------------------------------------------------------


@pytest.mark.parametrize("path", sorted(ROUTES))
def test_an_event_that_is_not_json_is_restored_and_scanned(httpx_mock, redaction, path):
    text = ask(httpx_mock, lambda tag: [f"data:  to {tag},\ndata: from {INVENTED}\n\n", DONE], path=path)

    assert sse_events(text)[0] == f" to {EMAIL},\nfrom [EMAIL_REDACTED]"


def test_the_second_part_of_a_value_cut_across_two_lines_of_text_is_replaced(httpx_mock, redaction):
    text = ask(httpx_mock, lambda tag: [f"data: mail {INVENTED[:13]}\ndata: {INVENTED[13:]} ok\n\n", DONE])

    assert sse_events(text)[0] == f"mail {INVENTED[:13]}\n[EMAIL_REDACTED] ok"


def test_a_cut_json_event_is_restored_with_the_value_escaped(httpx_mock):
    text = ask(httpx_mock, lambda tag: [frame(chunk(f"to {tag}")[:-3]), DONE])

    assert f"to {EMAIL}" in text and "[EMAIL_1" not in text


def test_a_plain_text_event_with_nothing_to_change_is_sent_as_received(httpx_mock, redaction):
    sent = ["data:  plain  text \r\ndata:\r\ndata:more\r\n\r\n", "data: 5\n\n", "data: null\n\n", DONE]

    assert ask(httpx_mock, lambda tag: sent) == "".join(sent)


@pytest.mark.parametrize("fmt", ["chat", "gemini", "ollama"])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
async def test_a_restored_value_with_line_breaks_stays_on_its_line(fmt, end):
    vault = streaming.Vault(synthetic=False)
    vault.token_to_original["[NOTE_1]"] = "one\r\ntwo\nthree"
    vault.original_to_token["one\r\ntwo\nthree"] = "[NOTE_1]"
    prefix = "" if fmt == "ollama" else "data: "

    async def upstream() -> Any:
        yield f"{prefix}data: [NOTE_1] now{end}{end}".encode()

    if fmt == "chat":
        stream = streaming.rehydrate_sse_stream(upstream(), vault)
    else:
        stream = native_formats.rehydrate_native_stream(upstream(), vault, fmt)
    text = b"".join([piece async for piece in stream]).decode()

    assert text == f"{prefix}data: one two three now{end}{end}"


def test_the_last_event_is_kept_when_the_stream_ends_without_a_blank_line(httpx_mock, redaction):
    text = ask(httpx_mock, lambda tag: [f"data: to {tag} from {INVENTED}\n"])

    assert sse_events(text) == [f"to {EMAIL} from [EMAIL_REDACTED]"]


# --- An event of an unexpected shape --------------------------------------------------------------


NEST = "[" * 300 + "1" + "]" * 300


def deep(event: str) -> str:
    """An object event with a field nested several hundred levels deep."""
    return event[:-1] + ', "x": ' + NEST + "}"


ODD: Dict[str, Callable[[str], str]] = {
    "tool_calls is a number": lambda t: chunk(f"to {t} from {INVENTED} ", tool_calls=5),
    "token counts are text": lambda t: chunk(f"to {t} from {INVENTED} ")[:-1] + ', "usage": {"total_tokens": "9"}}',
    "nested very deep": lambda t: deep(chunk(f"to {t} from {INVENTED} ")),
}
NOT_OBJECTS: Dict[str, Callable[[str], str]] = {
    "a list": lambda t: json.dumps([{"note": f"to {t} from {INVENTED} "}]),
    "a string": lambda t: json.dumps(f"to {t} from {INVENTED} "),
    "a list nested very deep": lambda t: f'[{NEST}, "to {t} from {INVENTED} "]',
}


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("shape", sorted(NOT_OBJECTS))
def test_json_that_is_not_an_object_ends_a_fail_closed_stream(httpx_mock, monkeypatch, redaction, shape, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)

    text = ask(httpx_mock, lambda t: [frame(chunk("before ")), frame(NOT_OBJECTS[shape](t)), frame(chunk(f"then {t}")), DONE])

    assert INVENTED not in text and text.endswith(DONE)
    if mode == "FAIL_CLOSED":
        assert "shield_stream_aborted" in text and EMAIL not in text and "then" not in text
    else:
        assert f"to {EMAIL} from [EMAIL_REDACTED]" in text and f"then {EMAIL}" in said(text)


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("shape", sorted(ODD))
def test_an_event_of_an_unexpected_shape_is_restored_and_scanned(httpx_mock, monkeypatch, redaction, shape, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    before = "words before the event " * 12  # more than the stream window holds

    def frames(tag: str) -> List[str]:
        return [frame(chunk(before)), frame(ODD[shape](tag)), frame(chunk(f"then {tag} and {INVENTED} ")), DONE]

    text = ask(httpx_mock, frames)

    assert "shield_stream_aborted" not in text and text.endswith(DONE)
    assert said(text).count(f"to {EMAIL} from [EMAIL_REDACTED]") == 1
    assert f"then {EMAIL} and [EMAIL_REDACTED]" in said(text)
    assert INVENTED not in text and not STAND_IN.search(text.replace("[EMAIL_REDACTED]", ""))


def fail_writing(monkeypatch, error: type) -> None:
    """The first write of the event marked "breaks" fails, after a window took its text."""
    write, failed = streaming.event_json, []

    def failing(event: Any) -> str:
        if not failed and "breaks" in str(event):
            failed.append(1)
            raise error("private text")
        return write(event)

    monkeypatch.setattr(streaming, "event_json", failing)


@pytest.mark.parametrize("error", [TypeError, KeyError, AttributeError, IndexError, ValueError, RecursionError, RuntimeError])
def test_an_object_that_fails_ends_a_fail_closed_stream(httpx_mock, monkeypatch, caplog, redaction, error):
    fail_writing(monkeypatch, error)

    halves = [chunk(f"start {INVENTED[:9]}"), chunk(f"{INVENTED[9:]} middle ", note="breaks"), chunk("end")]

    text = ask(httpx_mock, lambda tag: [frame(half) for half in halves] + [DONE])

    assert "shield_stream_aborted" in text and text.endswith(DONE)
    for piece in ("middle", "end", INVENTED[:9], INVENTED[9:]):
        assert piece not in said(text[: text.index('data: {"error"')])
    assert "private text" not in caplog.text and error.__name__ in caplog.text


@pytest.mark.parametrize("error", [TypeError, KeyError, RuntimeError])
def test_an_object_that_fails_is_sent_once_under_fail_open(httpx_mock, monkeypatch, caplog, error):
    """The event's own text comes out once, and the text held before it is still there."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    fail_writing(monkeypatch, error)

    text = ask(httpx_mock, lambda t: [frame(chunk("start [EMAIL")), frame(chunk(f" middle {t} ", note="breaks")), frame(chunk("end")), DONE])

    spoken = said(text)
    assert spoken.count("start ") == spoken.count("[EMAIL") == spoken.count(f"middle {EMAIL}") == spoken.count("end") == 1
    assert "private text" not in caplog.text and error.__name__ in caplog.text


def test_a_list_event_is_written_again_from_what_was_read(httpx_mock, monkeypatch, redaction):
    """A client reads the last of two equal keys, a person the first; an escape hides an address."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    escaped = INVENTED.replace("@", chr(92) + "u0040")

    def frames(tag: str) -> List[str]:
        return [frame(f'[{{"a": "{INVENTED}", "a": "x"}}]'), frame(f'["{escaped}"]'), frame(f'[{NEST}, "{escaped} {tag}"]'), DONE]

    text = ask(httpx_mock, frames)

    assert INVENTED not in text and escaped not in text
    assert [json.loads(data)[-1] for data in sse_events(text)[:-1]] == [
        {"a": "x"}, "[EMAIL_REDACTED]", f"[EMAIL_REDACTED] {EMAIL}"]


def test_the_second_part_of_a_value_cut_across_two_text_events_is_replaced(httpx_mock, redaction):
    text = ask(httpx_mock, lambda tag: [frame(f"mail {INVENTED[:13]}"), frame(f"{INVENTED[13:]} ok"), DONE])

    assert sse_events(text) == [f"mail {INVENTED[:13]}", "[EMAIL_REDACTED] ok", "[DONE]"]


@pytest.mark.parametrize("event", ['["CANARY"]', "text CANARY"])
def test_the_canary_in_an_event_that_is_not_an_object_ends_the_stream(httpx_mock, monkeypatch, event):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")  # FAIL_CLOSED ends it at a list anyway
    canary = "[SHIELD_TRIPWIRE_" + "event-test]"
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", canary)
    # "[" as a JSON escape, so the check on the raw bytes cannot see it.
    hidden = event.replace("CANARY", canary.replace("[", chr(92) + "u005b"))

    text = ask(httpx_mock, lambda tag: [frame(chunk("before ")), frame(hidden), frame(chunk("after")), DONE])

    assert "TRIPWIRE" not in text and "after" not in text


@pytest.mark.parametrize("event", ["TAGS", '["TAGS"]'])
def test_an_event_that_restores_past_the_output_limit_ends_the_stream(httpx_mock, monkeypatch, event):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", 1000)
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 8000)

    text = ask(httpx_mock, lambda tag: [frame(event.replace("TAGS", f"{tag} " * 400)), frame(chunk("after")), DONE])

    assert "shield_stream_aborted" in text and EMAIL not in text and "after" not in text


@pytest.mark.parametrize("total", [12, 12.0])
def test_token_counts_are_metered_whole_or_as_floats(httpx_mock, monkeypatch, total):
    metered: List[Any] = []
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)
    monkeypatch.setattr("llm_shield_proxy.observability.audit.AuditLogger.log_finops_metered",
                        lambda *args, **kwargs: metered.append(args[-1]))
    usage = json.dumps({"id": "c1", "choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 7, "total_tokens": total}})

    ask(httpx_mock, lambda tag: [frame(usage), DONE])
    for _ in range(100):
        if metered:
            break
        time.sleep(0.02)

    assert metered == [total]


async def test_a_type_that_is_not_text_does_not_end_the_stream():
    async def upstream() -> Any:
        yield frame(json.dumps({"type": "message_start", "message": {"id": "m"}})).encode()
        yield frame(json.dumps({"type": ["x"], "delta": {"text": "one "}})).encode()
        yield frame(json.dumps({"type": "content_block_delta", "delta": {"text": "two"}})).encode()

    for client_format in ("openai", "anthropic"):
        stream = streaming.rehydrate_sse_stream(upstream(), streaming.Vault(synthetic=False), client_format=client_format)
        text = b"".join([piece async for piece in stream]).decode()
        assert "one " in text and "two" in text and "shield_stream_aborted" not in text


# --- A failure concerns one event -----------------------------------------------------------------


def fail_once(monkeypatch, owner: Any, name: str, marker: str) -> None:
    original = getattr(owner, name)

    def failing(*args: Any, **kwargs: Any) -> Any:
        if marker in str(args):
            raise RuntimeError("engine failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(owner, name, failing)


def test_fail_open_covers_the_event_that_failed_and_no_other(httpx_mock, monkeypatch, redaction):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    fail_once(monkeypatch, streaming.SSERehydrationBuffer, "process_delta_text", "trouble")

    def frames(tag: str) -> List[str]:
        return [
            frame(chunk(f"trouble {tag} {INVENTED} ")) + frame(chunk(f"same read {tag} {INVENTED} ")),
            frame(chunk(f"next read {tag} {INVENTED} ")),
            DONE,
        ]

    text = ask(httpx_mock, frames)

    for start in ("trouble", "same read", "next read"):
        assert f"{start} {EMAIL} [EMAIL_REDACTED]" in said(text)
    assert INVENTED not in text and text.endswith(DONE)


def test_fail_closed_still_ends_the_stream_on_an_engine_failure(httpx_mock, monkeypatch):
    fail_once(monkeypatch, streaming.SSERehydrationBuffer, "process_delta_text", "trouble")

    text = ask(httpx_mock, lambda tag: [frame(chunk(f"trouble {tag}")), frame(chunk("after")), DONE])

    assert "shield_stream_aborted" in text and "trouble" not in text and "after" not in text


def test_fail_open_sends_scanned_text_when_restoring_itself_fails(httpx_mock, monkeypatch, redaction):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    fail_once(monkeypatch, streaming.Vault, "rehydrate", "trouble")

    text = ask(httpx_mock, lambda tag: [frame(f"trouble {tag} {INVENTED}"), frame(f"fine {tag}"), DONE])

    assert "trouble [EMAIL_" in text and INVENTED not in text and f"fine {EMAIL}" in text


def test_fail_open_sends_held_text_when_restoring_it_fails(httpx_mock, monkeypatch, redaction):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    original = streaming.Vault.restore_prefix

    def failing(self: Any, text: str, retention_length: int = 0, *args: Any, **kwargs: Any) -> Any:
        if text and not retention_length:
            raise RuntimeError("engine failure")
        return original(self, text, retention_length, *args, **kwargs)

    monkeypatch.setattr(streaming.Vault, "restore_prefix", failing)

    text = ask(httpx_mock, lambda tag: [frame(chunk(f"held {tag} {INVENTED}")), DONE])

    assert "held [EMAIL_" in said(text) and INVENTED not in text and text.endswith(DONE)


def test_lines_already_read_after_a_failure_are_handled(httpx_mock, monkeypatch, redaction):
    """A failure outside the event's own handling gives up that event; the same read goes on."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    fail_once(monkeypatch, streaming._BoundedOutputCoalescer, "push", "trouble")

    text = ask(httpx_mock, lambda tag: ["".join([frame(f"trouble {tag}"), frame(f"next {tag} {INVENTED}"), DONE])])

    assert sse_events(text) == [f"next {EMAIL} [EMAIL_REDACTED]", "[DONE]"]


# --- The native streams ---------------------------------------------------------------------------

GEMINI_PATH = "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"


def gemini(text: str) -> str:
    return json.dumps({"candidates": [{"content": {"parts": [{"text": text}], "role": "model"}, "index": 0}], "avg": 0.5})


def test_a_gemini_event_with_nan_is_read(httpx_mock, redaction):
    def frames(tag: str) -> List[str]:
        whole = f"to {tag} from {INVENTED} bye"
        return [frame(gemini(whole[i : i + 5]).replace("0.5", "NaN")) for i in range(0, len(whole), 5)]

    text = ask(httpx_mock, frames, path=GEMINI_PATH)

    heard = "".join(json.loads(d)["candidates"][0]["content"]["parts"][0]["text"] for d in sse_events(text))
    assert heard == f"to {EMAIL} from [EMAIL_REDACTED] bye"


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_native_event_that_cannot_be_handled_concerns_that_event_only(httpx_mock, monkeypatch, redaction, mode):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    fail_once(monkeypatch, native_formats.NativeRestorer, "process", "trouble")

    def frames(tag: str) -> List[str]:
        return [frame(gemini(f"{start} {tag} {INVENTED} ")) for start in ("trouble", "next")]

    text = ask(httpx_mock, frames, path=GEMINI_PATH)

    assert INVENTED not in text
    if mode == "FAIL_CLOSED":
        assert "shield_stream_aborted" in text and "trouble" not in text and "next" not in text
    else:
        assert f"trouble {EMAIL} [EMAIL_REDACTED]" in text and f"next {EMAIL} [EMAIL_REDACTED]" in text


def test_a_native_event_nested_very_deep_is_restored_and_scanned(httpx_mock, redaction):
    text = ask(httpx_mock, lambda t: [frame(deep(gemini(f"to {t} from {INVENTED} "))), frame(gemini("bye"))], path=GEMINI_PATH)

    assert text.count(f"to {EMAIL} from [EMAIL_REDACTED] bye") == 1 and INVENTED not in text


def test_a_native_list_event_is_restored_and_scanned(httpx_mock, redaction):
    text = ask(httpx_mock, lambda t: [frame(f'[{{"a": "{INVENTED}", "a": "{t}"}}]')], path=GEMINI_PATH)

    assert json.loads(sse_events(text)[0]) == [{"a": EMAIL}]


# --- A value cut between an event nested very deep and its neighbour ------------------------------

ANTHROPIC = {"type": "content_block_delta", "index": 0}
RESPONSES = {"type": "response.output_text.delta", "item_id": "i", "output_index": 0, "content_index": 0}
EVENTS: Dict[str, Callable[[str], str]] = {
    "/v1/chat/completions": chunk,
    "/v1/messages": lambda t: json.dumps({**ANTHROPIC, "delta": {"type": "text_delta", "text": t}}),
    "/v1/responses": lambda t: json.dumps({**RESPONSES, "delta": t}),
    GEMINI_PATH: gemini,
    "/api/chat": lambda t: json.dumps({"message": {"role": "assistant", "content": t}, "done": False}),
}


def text_of(event: Any) -> str:
    """The reply text of one event of any of the formats above."""
    if "choices" in event:
        return event["choices"][0]["delta"].get("content") or ""
    if "candidates" in event:
        return event["candidates"][0]["content"]["parts"][0]["text"]
    if "message" in event:
        return event["message"]["content"]
    return event["delta"]["text"] if isinstance(event["delta"], dict) else event["delta"]


@pytest.mark.parametrize("which", [(0,), (1,), (0, 1)], ids=["first", "second", "both"])
@pytest.mark.parametrize("cut", ["value", "stand-in"])
@pytest.mark.parametrize("redact", [True, False])
@pytest.mark.parametrize("path", sorted(EVENTS))
def test_a_value_cut_at_the_edge_of_a_deep_event_is_caught(httpx_mock, monkeypatch, path, redact, cut, which):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def frames(tag: str) -> List[str]:
        whole, at = (INVENTED, 13) if cut == "value" else (tag, 5)
        parts = [EVENTS[path](text) for text in (f"mail {whole[:at]}", f"{whole[at:]} ok ", "tail")]
        parts = [deep(part) if n in which else part for n, part in enumerate(parts)]
        return [part + "\n" if path == "/api/chat" else frame(part) for part in parts]

    text = ask(httpx_mock, frames, path=path)

    heard = "".join(text_of(json.loads(line.removeprefix("data: "))) for line in text.split("\n") if "{" in line)
    expected = EMAIL if cut == "stand-in" else "[EMAIL_REDACTED]" if redact else INVENTED
    assert heard == f"mail {expected} ok tail"


@pytest.mark.parametrize("line", ["process fails", "nested very deep", "not JSON"])
def test_an_ollama_line_that_cannot_be_handled_concerns_that_line_only(httpx_mock, monkeypatch, redaction, line):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    if line == "process fails":
        fail_once(monkeypatch, native_formats.NativeRestorer, "process", "trouble")

    def lines(tag: str) -> List[str]:
        odd = {"message": {"role": "assistant", "content": f"trouble {tag} {INVENTED} "}, "done": False}
        first = json.dumps(odd)
        if line == "nested very deep":
            first = deep(first)
        elif line == "not JSON":
            first = first[:-2]
        last = {"message": {"role": "assistant", "content": f"next {tag} {INVENTED}"}, "done": True}
        return [first + "\n" + json.dumps(last) + "\n"]

    text = ask(httpx_mock, lines, path="/api/chat")

    assert INVENTED not in text and text.count(f"trouble {EMAIL} [EMAIL_REDACTED]") == 1
    assert text.count(f"next {EMAIL} [EMAIL_REDACTED]") == 1


async def test_anthropic_events_read_by_an_openai_client_get_the_same_rules(redaction):
    vault = streaming.Vault(synthetic=False)
    tag = vault.get_or_create_token(EMAIL, "EMAIL")

    def delta(text: str, extra: str = "") -> str:
        event = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}
        return "event: content_block_delta\n" + frame(json.dumps(event)[:-1] + extra + "}")

    async def upstream() -> Any:
        yield frame(json.dumps({"type": "message_start", "message": {"id": "m", "model": "x"}})).encode()
        for piece in (f"to {tag[:4]}", f"{tag[4:]} from nuwpc", "bba@example.com "):
            yield delta(piece, ', "x": NaN').encode()
        yield f"data: plain {tag}\ndata: {INVENTED}\n\n".encode()
        yield delta("bye").encode() + frame(json.dumps({"type": "message_stop"})).encode()

    text = b"".join([piece async for piece in streaming.rehydrate_sse_stream(upstream(), vault)]).decode()

    plain = f"plain {EMAIL}\n[EMAIL_REDACTED]"
    assert plain in sse_events(text)
    assert "".join(json.loads(d)["choices"][0]["delta"].get("content", "")
                   for d in sse_events(text) if d not in (plain, "[DONE]")) == f"to {EMAIL} from [EMAIL_REDACTED] bye"


# --- Ordinary streams ---------------------------------------------------------------------------


def ordinary() -> List[str]:
    def compact(**event: Any) -> str:
        head = {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m", "system_fingerprint": None}
        return frame(json.dumps({**head, **event}, separators=(",", ":"), ensure_ascii=False))

    def choice(delta: Dict[str, Any], finish: Any = None) -> List[Dict[str, Any]]:
        return [{"index": 0, "delta": delta, "logprobs": None, "finish_reason": finish}]

    return [
        ": OPENROUTER PROCESSING\n\n",
        compact(choices=choice({"role": "assistant", "content": "", "refusal": None})),
        *[compact(choices=choice({"content": word})) for word in ("Sure", ", ", "here is caf\u00e9 \U0001f600", "\n\n```py\n", "x = {'a': 1}")],
        ": keep-alive\n\n",
        "event: message\nid: 4\nretry: 100\n" + compact(choices=choice({"content": " done"})),
        compact(choices=choice({}, "stop")),
        compact(choices=[], usage={"prompt_tokens": 3, "completion_tokens": 9, "total_tokens": 12}),
        DONE,
    ]


@pytest.mark.parametrize("width", [0, 1, 3, 64, 100_000])
def test_an_ordinary_stream_is_byte_for_byte_what_the_provider_sent(httpx_mock, width):
    assert ask(httpx_mock, lambda tag: ordinary(), width=width) == "".join(ordinary())


def test_an_ordinary_stream_never_reaches_the_fallback(httpx_mock, monkeypatch, redaction):
    def unexpected(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("an ordinary event took the fallback")

    monkeypatch.setattr(streaming, "restore_unread_event", unexpected)
    monkeypatch.setattr(streaming, "parse_lenient", unexpected)

    # A comment is text and has no event to be read as.
    text = ask(httpx_mock, lambda tag: [frame for frame in ordinary() if not frame.startswith(":")])

    assert said(text) == "Sure, here is caf\u00e9 \U0001f600\n\n```py\nx = {'a': 1} done"


def test_held_responses_text_is_sent_when_the_event_that_released_it_fails(httpx_mock, monkeypatch, redaction):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    fail_writing(monkeypatch, RuntimeError)
    delta = {"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0}

    def frames(tag: str) -> List[str]:
        done = {**SPLIT["/v1/responses"](tag), "note": "breaks"}
        return [frame(json.dumps({**delta, "delta": f"held {tag}"})), frame(json.dumps(done))]

    text = ask(httpx_mock, frames, path="/v1/responses")

    events = [json.loads(data) for data in sse_events(text)]
    assert "".join(e["delta"] for e in events if "delta" in e) == f"held {EMAIL}"
    assert events[-1]["text"] == f"to {EMAIL} from [EMAIL_REDACTED] "


def test_the_responses_stream_failure_is_scoped_to_its_event(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    fail_once(monkeypatch, responses_api.ResponsesStreamRestorer, "process", "trouble")

    def frames(tag: str) -> List[str]:
        return [frame(json.dumps(SPLIT["/v1/responses"](f"{word} {tag}"))) for word in ("trouble", "next")]

    text = ask(httpx_mock, frames, path="/v1/responses")

    assert f"trouble {EMAIL}" in text and f"next {EMAIL}" in text
