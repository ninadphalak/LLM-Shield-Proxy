"""A streamed event the proxy cannot read is still restored and scanned.

Every event of a stream gets the reply rules, whatever its form:

- the `data:` lines of one event are one event, joined with a newline as the SSE standard says;
- NaN and Infinity, which some servers write for a log probability, are read, and sent as null;
- an event that is not JSON has its stand-ins restored and,
  with response redaction on, its text scanned;

The upstream is a stub that answers with the stand-ins it received.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.streaming import streaming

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
    body = {"model": "gpt-4o-mini", "stream": True, **ROUTES.get(path, {})}
    if path not in ROUTES:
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


# --- An event over several data lines ---------------------------------------------------------


@pytest.mark.parametrize("width", [0, 1, 7])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_an_event_over_several_data_lines_is_one_event(httpx_mock, redaction, width, end):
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
def test_the_other_routes_join_the_data_lines_too(httpx_mock, redaction, path):
    def frames(tag: str) -> List[str]:
        lines = json.dumps(SPLIT[path](tag), indent=1).split("\n")
        return ["".join(f"data: {line}\n" for line in lines) + "\n", DONE]

    text = ask(httpx_mock, frames, path=path)

    joined = "".join(sse_events(text))
    assert EMAIL in joined and INVENTED not in joined and "[EMAIL_REDACTED]" in joined
    for data in sse_events(text)[:-1]:
        json.loads(data)


def test_an_event_past_the_line_limit_ends_the_stream(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 4096)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")

    text = ask(httpx_mock, lambda tag: [f"data: part {tag}\n"] * 400 + [frame(chunk("after"))])

    assert "shield_stream_aborted" in text and text.endswith(DONE) and "after" not in text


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


def test_a_cut_json_event_is_restored_with_the_value_escaped(httpx_mock):
    text = ask(httpx_mock, lambda tag: [frame(chunk(f"to {tag}")[:-3]), DONE])

    assert f"to {EMAIL}" in text and "[EMAIL_1" not in text


def test_a_plain_text_event_with_nothing_to_change_is_sent_as_received(httpx_mock, redaction):
    sent = ["data:  plain  text \r\ndata:\r\ndata:more\r\n\r\n", "data: 5\n\n", "data: null\n\n", DONE]

    assert ask(httpx_mock, lambda tag: sent) == "".join(sent)


def test_a_restored_value_with_line_breaks_stays_inside_its_event():
    vault = streaming.Vault(synthetic=False)
    vault.token_to_original["[NOTE_1]"] = "one\r\ntwo"
    vault.original_to_token["one\r\ntwo"] = "[NOTE_1]"

    out = streaming.restore_unread_event("see [NOTE_1] now", vault, streaming._SiblingPathTails(), 1000, None, False)

    assert out == "see one\ntwo now"


def test_the_last_event_is_kept_when_the_stream_ends_without_a_blank_line(httpx_mock, redaction):
    text = ask(httpx_mock, lambda tag: [f"data: to {tag} from {INVENTED}\n"])

    assert sse_events(text) == [f"to {EMAIL} from [EMAIL_REDACTED]"]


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

    text = ask(httpx_mock, lambda tag: ordinary())

    assert said(text) == "Sure, here is caf\u00e9 \U0001f600\n\n```py\nx = {'a': 1} done"
