"""A stream field beside the text is read by the scan of the text, with nothing held (ENABLE_RESPONSE_PII_REDACTION).

Such a field (a refusal, a note, a tool call's decoded arguments) leaves with its event. The model's
part of it was decided by a rule of its own, which did not see a value that starts with the event: a
password after "password: " in the event before was shown.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from pytest_httpx import IteratorStream

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.reply_scan import ReplyScan
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, _redact_sibling_strings, _SiblingPathTails
from tests.test_a_streamed_reply_is_scanned_like_a_whole_one import AUTH, PHONE
from tests.test_text_sent_past_a_stream_window import CHANNELS, _body, client
from tests.test_the_reply_scan_leaves_stand_ins import _splits

# text: (what the model wrote itself, its marker)
VALUES = {
    "password: Tr0ub4dor3x\n": ("Tr0ub4dor3x", "[PASSWORD_REDACTED]"),
    "mail kim4821@northwind.io now": ("kim4821@northwind.io", "[EMAIL_REDACTED]"),
    "card 5500 0055 5555 5559 ok": ("5500 0055 5555 5559", "[CREDIT_CARD_REDACTED]"),
}


@pytest.fixture(autouse=True)
def _scan_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")


def _sent(chunks, vault=None) -> list:
    tails, buffer = _SiblingPathTails(), SSERehydrationBuffer(vault or Vault(session_id="7"))
    return [_redact_sibling_strings({"note": chunk}, buffer, tails=tails)["note"] for chunk in chunks]


@pytest.mark.parametrize("text", VALUES)
def test_no_split_shows_the_whole_value(text):
    """Nothing is held, so its first characters can be sent before it is recognised, and its last ones
    after the marker of a part that looked whole: a card number up to a space is a phone number."""
    value, _marker = VALUES[text]
    before, after = text.split(value)
    for chunks in _splits(text, 5):
        sent = "".join(_sent(chunks))
        assert sent.startswith(before) and sent.endswith(after) and value not in sent and "_REDACTED]" in sent, (chunks, sent)


def test_a_value_after_its_label_in_the_event_before_is_hidden_to_its_end():
    """Of the values cut inside, only the end of what follows a marker can be shown."""
    value = "Tr0ub4dor3x"
    for at in range(len(value)):
        first, second = _sent(["password: " + value[:at], value[at:] + "\n"])
        assert second == "[PASSWORD_REDACTED]\n" or first == "password: [PASSWORD_REDACTED]", (first, second)


@pytest.mark.parametrize("label", ["password:", "your new password:", "the API key:", "date of birth:"])
@pytest.mark.parametrize("words", ["contact your admin for it.", "ask the owner of the account.", "it was changed last week."])
def test_an_ordinary_word_after_a_label_stays(httpx_mock, label, words):
    """A refusal comes word by word: the word after the label ends its event."""
    text = f"I'm sorry, about {label} {words}"
    pieces = re.findall(r"\s?[\w']+|\W", text)
    path, write = FIELDS["chat refusal"]
    assert _strings(_ask(httpx_mock, path, lambda _own: [write(piece) for piece in pieces]), "refusal") == text


def test_a_value_after_a_label_is_still_replaced():
    """One with a digit, or of letters only that does not end its event. Letters only that end it stay."""
    assert _sent(["password:", " Tr0ub4dor3x"]) == ["password:", " [PASSWORD_REDACTED]"]
    assert _sent(["password: ", "sunshine\n"]) == ["password: ", "[PASSWORD_REDACTED]\n"]
    assert _sent(["password: ", "sunshine"]) == ["password: ", "sunshine"]


# The next text is not the rest of a value that ended the event before it.
@pytest.mark.parametrize("following", ["Waiting for the reply.", "https://b.example/report", "42 results found", "Bob", "2026-12-26"])
@pytest.mark.parametrize("ending", ["Mail kim4821@northwind.io", "DB_PASSWORD=hunter2pass", "Call +47 41 282913", "card 5500 0055 5555 5559",
                                    "https://a.example/unsub?to=kim4821@northwind.io"])
def test_no_word_of_a_new_text_is_lost(httpx_mock, ending, following):
    write = lambda text: {"candidates": [{"index": 0, "content": {"role": "model", "parts": [  # noqa: E731
        {"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": text}}]}}]}
    events = _ask(httpx_mock, CHANNELS["gemini"][0], lambda _own: [write(ending), write(following), write(ending)])
    first, second, third = (_strings(event, "output") for event in events)
    assert second == following and "_REDACTED]" in first and third == first


def test_every_split_leaves_the_callers_stand_in_beside_a_number():
    vault = Vault(session_id="7")
    own = vault.get_or_create_token(PHONE, "PHONE")
    text = f"Call {own} 24 hours before."
    for at in range(1, len(text)):
        first, second = _sent([text[:at], text[at:]], vault)
        assert second == text[at:], at
        # The first half of a stand-in can look like a number of the model's, as before.
        assert first == text[:at] or len("Call ") < at < len("Call " + own), at


def test_a_value_that_is_sent_anew_in_each_event_keeps_its_marker():
    assert _sent(["kim4821@northwind.io"] * 4) == ["[EMAIL_REDACTED]"] * 4
    assert _sent(["Call +47 41 282913."] * 4) == ["Call [PHONE_REDACTED]."] * 4


def _note(field: str, write):
    """An event of the channel with an empty text, and the piece in a field beside it."""
    def event(text: str) -> dict:
        body = write("")
        holder = body
        for key in ("choices", "candidates"):
            holder = holder[key][0] if key in holder else holder
        holder[field] = text
        return body
    return event


FIELDS = {
    **{f"{channel} note": (CHANNELS[channel][0], _note("note", CHANNELS[channel][1]))
       for channel in ("chat", "completions", "messages", "responses", "gemini", "ollama")},
    "chat refusal": ("/v1/chat/completions", lambda t: {"choices": [{"index": 0, "delta": {"refusal": t}}]}),
    "responses, an event of another type": ("/v1/responses", lambda t: {"type": "response.audio_transcript.delta", "delta": t}),
}


def _ask(httpx_mock, path: str, events) -> list:
    """The client's events, when the provider sends `events(stand-in)`."""
    ndjson = path.startswith("/api")

    def answer(request: httpx.Request) -> httpx.Response:
        own = re.search("mail (.+?) end", request.content.decode())[1]
        lines = [("" if ndjson else "data: ") + json.dumps(event) + ("\n" if ndjson else "\n\n") for event in events(own)]
        kind = "application/x-ndjson" if ndjson else "text/event-stream"
        return httpx.Response(200, headers={"content-type": kind}, stream=IteratorStream([line.encode() for line in lines]))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(path, headers=AUTH, json=_body(path, f"mail {PHONE} end"))
    assert response.status_code == 200 and "was stopped by" not in response.text, response.text
    lines = (line.removeprefix("data: ") for line in response.text.split("\n"))
    return [json.loads(line) for line in lines if line.startswith("{")]


def _strings(node, *keys: str) -> str:
    items = node.items() if isinstance(node, dict) else ((None, value) for value in node) if isinstance(node, list) else ()
    return "".join(value if key in keys and isinstance(value, str) else _strings(value, *keys) for key, value in items)


@pytest.mark.parametrize("field", FIELDS)
def test_every_route_never_shows_a_cut_value_whole_and_leaves_the_stand_in(httpx_mock, field):
    """The end of a value can be shown (see above): each route does what `_sent` does."""
    path, write = FIELDS[field]
    for text, (value, marker) in VALUES.items():
        for at in range(1, len(text)):
            said = _strings(_ask(httpx_mock, path, lambda _own: [write(text[:at]), write(text[at:])]), "note", "refusal", "delta")
            assert value not in said and marker[-9:] in said and said == "".join(_sent([text[:at], text[at:]])), (at, said)
            assert said.endswith(marker + text.split(value)[1]) or at > text.index(value), said
    said = _strings(_ask(httpx_mock, path, lambda own: [write(f"Call {own}"), write(" 24 hours")]), "note", "refusal", "delta")
    assert said.endswith(" 24 hours") and "REDACTED" not in said


def _gemini_call(arguments: dict) -> dict:
    return {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"functionCall": {"name": "send", "args": arguments}}]}}]}


def _ollama_call(arguments: dict) -> dict:
    return {"model": "m", "message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "send", "arguments": arguments}}]}, "done": False}


@pytest.mark.parametrize("channel, write, key", [("gemini", _gemini_call, "args"), ("ollama", _ollama_call, "arguments")])
def test_two_tool_calls_are_not_read_as_one_text(httpx_mock, channel, write, key):
    """"Bob" is not the rest of the address in the call before it."""
    calls = [{"to": "kim4821@northwind.io", "n": 5}, {"to": "Bob", "n": 5}, {"to": "password: ", "n": 1}, {"to": "Tr0ub4dor3x", "n": 1}]
    events = _ask(httpx_mock, CHANNELS[channel][0], lambda own: [write(call) for call in [*calls, {"to": own, "n": 24}]])
    got = re.findall(r'"%s": (\{.*?\})' % key, json.dumps(events))
    assert [json.loads(arguments)["to"] for arguments in got] == ["[EMAIL_REDACTED]", "Bob", "password: ", "Tr0ub4dor3x", PHONE]


def test_two_citations_are_not_read_as_one_text(httpx_mock):
    urls = ["https://a.example/?to=kim4821@northwind.io", "https://b.example/bob"]
    write = lambda url: {"choices": [{"index": 0, "delta": {"annotations": [{"type": "url_citation", "url_citation": {"url": url}}]}}]}  # noqa: E731
    events = _ask(httpx_mock, "/v1/chat/completions", lambda _own: [write(url) for url in urls])
    assert [_strings(event, "url") for event in events] == ["https://a.example/?to=[EMAIL_REDACTED]", urls[1]]


def test_the_arguments_of_a_finished_call_stay_json(httpx_mock):
    """`arguments` is JSON text there: a marker in the place of a number is a string."""
    texts = ['{"to":"kim4821@northwind.io","card":5500005555555559}', '{"card":5500005555555559,"to":"Bob"}']
    done = [{"type": "response.function_call_arguments.done", "item_id": f"i{n}", "output_index": n, "arguments": text} for n, text in enumerate(texts)]
    events = _ask(httpx_mock, "/v1/responses", lambda _own: done)
    assert [json.loads(event["arguments"]) for event in events] == [
        {"to": "[EMAIL_REDACTED]", "card": "[CREDIT_CARD_REDACTED]"}, {"card": "[CREDIT_CARD_REDACTED]", "to": "Bob"}]


def test_the_text_of_one_finished_part_does_not_go_on_in_the_next(httpx_mock):
    parts = ["Write to kim4821@northwind.io", "Also call Bob."]
    done = [{"type": "response.output_text.done", "output_index": 0, "content_index": n, "text": text} for n, text in enumerate(parts)]
    events = _ask(httpx_mock, "/v1/responses", lambda _own: done)
    assert [event["text"] for event in events] == ["Write to [EMAIL_REDACTED]", "Also call Bob."]


@pytest.mark.parametrize("channel", ["chat", "gemini"])
def test_an_event_that_failed_does_not_go_on_from_itself(httpx_mock, monkeypatch, channel):
    """Under FAIL_OPEN it is scanned again: "Bob" is not the password after the label at its end."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    from llm_shield_proxy.streaming import native_formats, streaming

    write, failed = streaming.event_json, []

    def fails_once(event) -> str:
        if not failed:
            failed.append(1)
            raise RuntimeError("a failure while the event is written")
        return write(event)

    monkeypatch.setattr(native_formats, "event_json", fails_once)
    monkeypatch.setattr(streaming, "event_json", fails_once)
    path, event = FIELDS[f"{channel} note"]
    said = _strings(_ask(httpx_mock, path, lambda _own: [event("Bob, or kim4821@northwind.io, needs a new password:")]), "note")
    assert failed and said == "Bob, or [EMAIL_REDACTED], needs a new password:"


def test_a_long_value_after_its_label_is_hidden_to_its_end():
    """Longer than the 128 characters that are read after the label at first."""
    assert _sent(["password: ", "correct-horse-" * 14 + "staple\nok"]) == ["password: ", "[PASSWORD_REDACTED]\nok"]


def test_a_line_that_is_not_json_keeps_its_first_word():
    tails, vault = _SiblingPathTails(), Vault(session_id="7")
    assert tails.scan("", "Mail kim4821@northwind.io", vault) == "Mail [EMAIL_REDACTED]"
    assert tails.scan("", "today. password:", vault) == "today. password:"
    assert tails.scan("", "Tr0ub4dor3x", vault) == "[PASSWORD_REDACTED]"


def test_with_the_scan_off_no_field_is_scanned(httpx_mock, monkeypatch):
    def reached(*_args, **_kwargs):
        raise AssertionError("the reply scan was made")

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(ReplyScan, "__init__", reached)
    text = "password: Tr0ub4dor3x\n"
    for path, write in FIELDS.values():
        assert _strings(_ask(httpx_mock, path, lambda _own: [write(text[:12]), write(text[12:])]), "note", "refusal", "delta") == text  # noqa: B023
