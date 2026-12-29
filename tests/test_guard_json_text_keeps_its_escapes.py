"""A text that is JSON keeps the escape before a value, on the guard API and the provider routes.

A tool call's arguments and many tool results are JSON as text, where a line break is a backslash
and "n". The detector reads an email or a key there from the backslash on, because in plain text
the same characters can be a path ("C:\\temp\\nancy@example.com"). So the stand-in took the place
of the line break too, stood against the word before it, and was not restored.
Backslashes are built with chr(92) so no tool or editor can collapse them.
"""

import itertools
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.json_text import keep_escapes
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer

client = TestClient(app)
BS = chr(92)
EMAIL = "jane.doe@example.com"
PATH = "C:" + BS + "temp" + BS + "nancy@example.com"
ESCAPES = [BS + one for one in ('"', BS, "/", "b", "f", "n", "r", "t", "u000a", "u00e9", "u003c")]
# Built at run time: a key-shaped literal is not written into the repository.
VALUES = {
    "email": EMAIL,
    "email-capital": "Jane.Doe@example.com",
    "phone": "+1 415 555 0134",
    "phone-us": "415-555-2671",
    "card": "4111 1111 1111 1111",
    "ssn": "123-45-6789",
    "openai-key": "sk-" + "proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1w",
    "github-key": "ghp_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7C",
    "aws-key": "AKIA" + "IOSFODNN7EXAMPLE",
    "labelled": "password: Tr0ub4dor-and-3",
    "url": "postgres://bob:" + "Tr0ub4dor3@db.example.com/x",
    "ip": "203.0.113.77",
}
FOUND = {"labelled": "Tr0ub4dor-and-3", "url": "Tr0ub4dor3"}  # the part that is replaced
_sessions = itertools.count()


def _text(name: str, escape: str, side: str) -> str:
    inside = "line one" + escape + VALUES[name] if side == "before" else "see " + VALUES[name] + escape + "line two"
    return '{"n":"' + inside + '"}'


CASES = [
    pytest.param(name, escape, side, id=f"{name}-{side}-{escape[1:]}")
    for name in VALUES
    for side in ("before", "after")
    for escape in ESCAPES
]


@pytest.fixture
def guard(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    headers = {"Authorization": "Bearer dev-key", "X-Session-ID": f"guard-json-{next(_sessions)}"}

    def call(route: str, body: dict) -> dict:
        response = client.post(f"/v1/guard/{route}", headers=headers, json=body)
        assert response.status_code == 200, response.text
        return response.json()

    return call


def _both(guard, *texts: str) -> tuple[list[str], list[str]]:
    """The redacted texts, and what restoring them gives."""
    redacted = guard("redact", {"texts": list(texts)})["texts"]
    return redacted, guard("rehydrate", {"texts": redacted})["texts"]


@pytest.mark.parametrize("name,escape,side", CASES)
def test_every_escape_beside_every_kind_of_value(guard, name, escape, side):
    text = _text(name, escape, side)

    [redacted], [restored] = _both(guard, text)

    assert FOUND.get(name, VALUES[name]) not in redacted
    note = json.loads(redacted)["n"]
    if side == "before":
        assert note.startswith(json.loads(f'"line one{escape}"'))
    elif (name, escape) != ("labelled", BS + "/"):  # there "/line" is read as part of the password
        assert note.endswith(json.loads(f'"{escape}line two"'))
    if name != "url":  # a stand-in inside a URL has its own rules
        assert restored == text


@pytest.mark.parametrize("name,escape,side", CASES)
def test_the_same_values_are_found_and_a_span_is_shorter_only_by_an_escape(name, escape, side):
    text = _text(name, escape, side)
    found = pii_engine.detect_spans(text, metered=False)
    assert found

    kept = keep_escapes(text, found)

    assert [(end, kind) for _, end, kind, _ in kept] == [(end, kind) for _, end, kind, _ in found]
    for (start, *_), (later, end, _, value) in zip(found, kept):
        assert text[start:later] in ("", escape)
        assert value == text[later:end]


@pytest.mark.parametrize("value", [EMAIL, VALUES["openai-key"]], ids=["email", "key"])
@pytest.mark.parametrize("escape", [BS + "n", BS + "t", BS + "u000a"])
def test_a_streamed_restore_cut_at_every_place(guard, value, escape):
    text = '{"n":"line one' + escape + value + '"}'
    redacted = guard("redact", {"texts": [text]})["texts"][0]
    for cut in range(1, len(redacted)):
        first = guard("rehydrate/stream", {"text": redacted[:cut], "carry": ""})
        last = guard("rehydrate/stream", {"text": redacted[cut:], "carry": first["carry"], "final": True})
        assert first["text"] + last["text"] == text, cut


@pytest.mark.parametrize("escape", [BS + "t", BS + "u000a", BS * 3 + "n"])
def test_a_stream_step_that_ends_in_the_escape_before_the_stand_in(escape):
    """The end of the escape can be the first letter of a made-up address, and is then held back."""
    vault = Vault()
    last = escape[-1]
    vault.token_to_original[last + "sample@example.org"] = EMAIL
    reply = "one" + escape + last + "sample@example.org now"
    for cut in range(1, len(reply)):
        out = carry = ""
        for step, final in ((reply[:cut], False), (reply[cut:], True)):
            buffer = SSERehydrationBuffer(vault, one_step=True)
            buffer.unsent = carry
            out += buffer.process_delta_text(step, final)
            carry = buffer.unsent
        assert out == "one" + escape + EMAIL + " now", cut


def test_the_texts_litellm_sends_for_a_tool_call(guard):
    """Its guardrail posts the texts of all messages in one list, a tool call's arguments as they are."""
    note = f"Dear team,\nplease write to\n{EMAIL}\tor\r\nbob@example.com\nThanks"
    arguments = json.dumps({"to": EMAIL, "body": note})
    texts = [f"Mail {EMAIL}", arguments, json.dumps({"rows": [{"note": note}]}, indent=2)]

    redacted, restored = _both(guard, *texts)

    stand_in = redacted[0].removeprefix("Mail ")
    other = json.loads(redacted[1])["body"].split("\r\n")[1].split("\n")[0]
    sent = note.replace(EMAIL, stand_in).replace("bob@example.com", other)
    assert json.loads(redacted[1]) == {"to": stand_in, "body": sent}
    assert json.loads(redacted[2]) == {"rows": [{"note": sent}]}
    assert not [value for value in (EMAIL, "bob@example.com") if value in "".join(redacted)]
    assert restored == texts


@pytest.mark.parametrize(
    "text,before",
    [
        pytest.param("see " + PATH, "see C:" + BS + "temp", id="path"),
        pytest.param('"' + PATH + '"', '"C:' + BS + "temp", id="path-in-quotes"),
        pytest.param("Hi," + BS + "n" + EMAIL, "Hi,", id="plain-text"),
        pytest.param('{"n":"Hi,' + BS + "n" + EMAIL, '{"n":"Hi,', id="json-cut-short"),
    ],
)
def test_text_that_is_not_json_is_redacted_from_the_backslash_as_before(guard, text, before):
    [redacted], _ = _both(guard, text)

    assert redacted.startswith(before)
    assert BS not in redacted[len(before) :] and "nancy" not in redacted and EMAIL not in redacted


def test_a_path_in_json_is_replaced_whole(guard):
    text = json.dumps({"file": PATH})

    [redacted], [restored] = _both(guard, text)

    start = "C:" + BS + "temp" + BS
    assert json.loads(redacted)["file"].startswith(start)
    assert "ancy@" not in redacted and "@example." in redacted
    assert restored == text


def test_an_escape_that_spells_a_character_of_the_value_is_replaced_with_it(guard):
    text = '{"n":"to ' + BS + 'u006aane.doe@example.com"}'

    [redacted], [restored] = _both(guard, text)

    assert BS not in redacted
    assert restored == text


def test_a_line_break_in_json_inside_json_is_replaced_with_the_value_as_before(guard):
    """Only the outer JSON is read: there the "n" follows an escaped backslash."""
    text = json.dumps({"inner": json.dumps({"n": "one\n" + EMAIL})})

    [redacted], _ = _both(guard, text)

    assert EMAIL not in redacted
    assert json.loads(redacted)["inner"].startswith('{"n": "one' + BS)
    assert not json.loads(redacted)["inner"].startswith('{"n": "one' + BS + "n")


def _chat(text: str) -> dict:
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": text}}
    asked = {"role": "assistant", "content": None, "tool_calls": [call]}
    return {"messages": [{"role": "user", "content": "hi"}, asked, {"role": "tool", "tool_call_id": "c1", "content": text}]}


def _responses(text: str) -> dict:
    call = {"type": "function_call", "call_id": "c1", "name": "f", "arguments": text}
    return {"input": [call, {"type": "function_call_output", "call_id": "c1", "output": text}]}


def _echo(request: httpx.Request) -> httpx.Response:
    """A provider that sends the arguments and the tool result it got back, as arguments and as text."""
    body = json.loads(request.content)
    if "input" in body:
        call, result = body["input"]
        message = {"type": "message", "id": "m1", "role": "assistant", "content": [{"type": "output_text", "text": result["output"]}]}
        return httpx.Response(200, json={"id": "resp_1", "object": "response", "output": [{**call, "id": "fc1"}, message]})
    _, asked, result = body["messages"]
    message = {"role": "assistant", "content": result["content"], "tool_calls": asked["tool_calls"]}
    return httpx.Response(200, json={"choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}]})


def _parts(route: str, body: dict) -> list[str]:
    """The arguments and the tool result of a request, or the arguments and the text of a reply."""
    if route == "responses":
        first, second = body.get("input") or body["output"]
        return [first["arguments"], second["output"] if "output" in second else second["content"][0]["text"]]
    if "choices" in body:
        message = body["choices"][0]["message"]
        return [message["tool_calls"][0]["function"]["arguments"], message["content"]]
    return [body["messages"][1]["tool_calls"][0]["function"]["arguments"], body["messages"][2]["content"]]


@pytest.mark.parametrize("route,build", [("chat/completions", _chat), ("responses", _responses)], ids=["chat", "responses"])
@pytest.mark.parametrize("name", ["email", "openai-key", "github-key", "ssn"])
@pytest.mark.parametrize("escape", [BS + "n", BS + "t", BS + "u00e9"])
def test_tool_arguments_and_a_tool_result_on_the_provider_routes(httpx_mock, route, build, name, escape):
    httpx_mock.add_callback(_echo, method="POST")
    text = _text(name, escape, "before")

    headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"routes-{next(_sessions)}"}
    response = client.post(f"/v1/{route}", headers=headers, json={"model": "gpt-4o", **build(text)})

    assert response.status_code == 200, response.text
    for sent in _parts(route, json.loads(httpx_mock.get_requests()[0].content)):
        assert VALUES[name] not in sent
        assert json.loads(sent)["n"].startswith(json.loads(f'"line one{escape}"'))
    assert _parts(route, response.json()) == [text, text]
