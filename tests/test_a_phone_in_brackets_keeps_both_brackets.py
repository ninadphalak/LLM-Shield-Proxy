"""A phone finding in text holds no bracket whose pair is outside the number.

"(+49 30 445137)" used to go out as "([PHONE_1]", and "(415-555-0132)" as "[PHONE_1])". The
provider got a text with one bracket, a reply that repeated only the number was restored with the
bracket, and the same number without brackets had a second stand-in. Headers, URLs, identifiers
and object keys keep the finding as it was.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

client = TestClient(app, raise_server_exceptions=False)
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "phone-bracket-test"}
# Each with no bracket, or with both of its own.
PHONES = [
    "+49 30 445137",
    "+1 415 555 0132",
    "+1 415-555-0132",
    "+44 (0)20 7946 0958",
    "+49 (30) 445137",
    "415-555-0132",
    "(415) 555-0132",
    "+1 (415) 555-0132",
    "415-555-0132 ext. 204",
]


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _ask(httpx_mock, text: str, mode: str, stream: bool = False, reply=lambda sent: sent) -> tuple:
    """What the provider got, and what the client gets when the provider answers `reply` of it."""
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)["messages"][0]["content"]
        seen.append(sent)
        said = reply(sent)
        if not stream:
            message = {"role": "assistant", "content": said}
            return httpx.Response(200, json={"id": "c", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
        parts = [said[at : at + 3] for at in range(0, len(said), 3)]
        events = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": p}}]} for p in parts]
        frames = [f"data: {json.dumps(e)}\n\n".encode() for e in events] + [b"data: [DONE]\n\n"]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(frames))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Shield-Masking-Mode": mode},
        json={"model": "m", "stream": stream, "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    if not stream:
        return seen[0], response.json()["choices"][0]["message"]["content"]
    events = [json.loads(line[6:]) for line in response.text.split("\n") if line.startswith("data: {")]
    return seen[0], "".join(e["choices"][0]["delta"].get("content") or "" for e in events)


@pytest.mark.parametrize("phone", PHONES)
def test_the_provider_gets_both_brackets(httpx_mock, phone):
    text = f"Call us ({phone}) today."
    assert _ask(httpx_mock, text, "STRUCTURAL_TAG") == ("Call us ([PHONE_1]) today.", text)


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
@pytest.mark.parametrize("phone", PHONES)
def test_a_reply_with_only_the_number_gets_only_the_number(httpx_mock, phone, mode, stream):
    def reply(sent: str) -> str:
        return "Her number is " + re.fullmatch(r"Call us \((.*)\) today\.", sent)[1] + ", call it."

    sent, got = _ask(httpx_mock, f"Call us ({phone}) today.", mode, stream, reply)
    assert phone not in sent
    assert got == f"Her number is {phone}, call it."


@pytest.mark.parametrize("phone", PHONES)
def test_a_number_has_one_stand_in_with_and_without_brackets(httpx_mock, phone):
    text = f"Call ({phone}) or {phone}, not ({phone}, home)."
    sent, got = _ask(httpx_mock, text, "STRUCTURAL_TAG")
    assert sent == "Call ([PHONE_1]) or [PHONE_1], not ([PHONE_1], home)."
    assert got == text


@pytest.mark.parametrize("phone", PHONES)
def test_brackets_of_the_number_stay_in_the_finding(phone):
    for before, after in (("", ""), ("(", ")"), ("(", ""), ("", ")"), ("(home ", ")"), ("(", " home)"), ("[", "]")):
        text = f"call {before}{phone}{after} now"
        assert [(span[2], span[3]) for span in pii_engine.detect_spans(text)] == [("PHONE", phone)], text
        for start, end, _type, matched in pii_engine.detect_spans(text):
            assert text[start:end] == matched


@pytest.mark.parametrize("phone", PHONES)
def test_an_allowed_phone_in_brackets_is_left_alone(httpx_mock, monkeypatch, phone):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", phone)
    text = f"Call us ({phone}) today, not (212-555-0187)."
    assert _ask(httpx_mock, text, "STRUCTURAL_TAG")[0] == f"Call us ({phone}) today, not ([PHONE_1])."


def test_a_phone_in_brackets_in_tool_arguments(httpx_mock):
    httpx_mock.add_response(method="POST", json={"id": "c", "choices": []})
    arguments = json.dumps({"note": "Office:\n(+49 30 445137)\n(415-555-0132)"})
    call = {"id": "a", "type": "function", "function": {"name": "save", "arguments": arguments}}
    body = {"model": "m", "messages": [{"role": "assistant", "content": None, "tool_calls": [call]}]}
    response = client.post("/v1/chat/completions", headers={**KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["tool_calls"][0]["function"]["arguments"]
    assert re.sub(r"_\d\]", "]", json.loads(sent)["note"]) == "Office:\n([PHONE])\n([PHONE])"


def test_the_reply_scan_keeps_both_brackets(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    said = "Try (+49 30 445137) or (212-555-0187) now."
    for stream in (False, True):
        got = _ask(httpx_mock, "Who can help?", "STRUCTURAL_TAG", stream, lambda _sent: said)[1]
        assert got == "Try ([PHONE_REDACTED]) or ([PHONE_REDACTED]) now."


def test_outside_text_the_finding_is_as_before(httpx_mock):
    httpx_mock.add_response(method="POST", json={"id": "c", "choices": []})
    value = "(415-555-0132)"
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Contact": value},
        json={"model": "m", "metadata": {value: "v"}, "messages": [{"role": "user", "content": "hello"}]},
    )
    assert response.status_code == 200, response.text
    assert httpx_mock.get_requests()[-1].headers["X-Contact"] == "[REDACTED_PHONE])"
    spans = pii_engine.detect_spans(value, tier1_only=True, formats_of_1_8=True)
    assert [span[3] for span in spans] == ["(415-555-0132"]
