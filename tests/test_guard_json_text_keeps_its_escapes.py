"""A text that is JSON keeps the line break or tab before a value, on the guard API and the provider routes.

A tool call's arguments and many tool results are JSON as text, where a line break is a backslash
and "n". The detector reads an email or a key there from the backslash on, because in plain text
the same characters can be a path ("C:\\temp\\nancy@example.com"). So the stand-in took the place
of the line break too, stood against the word before it, and was not restored.

Source code, a log or a part of a JSON file is no JSON as a whole, and "\\n" is a line break there too. So it is
one everywhere but after a drive, a network share or a domain name in capitals.

An escape that spells a letter or a sign can be the start of the value: json.dumps writes every
letter of a Cyrillic password so. It is replaced with the value.
Backslashes are built with chr(92) so no tool or editor can collapse them.
"""

import itertools
import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as engine_module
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
# Found from the backslash on, so an escape that spells a letter or a sign goes with the value.
FROM_THE_BACKSLASH = {"email", "email-capital", "openai-key", "github-key"}
SPELLS_A_CHARACTER = {BS + "u00e9", BS + "u003c"}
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
    if name.startswith("email") and escape == BS + "u00e9":
        # The letter is part of the address: "one\u00e9nancy@example.com", "nancy@example.com\u00e9line".
        kept = ("line ", "") if side == "before" else ("see ", " two")
        assert note.startswith(kept[0]) and note.endswith(kept[1]) and note.count(" ") == (1 if side == "before" else 2)
        assert BS not in redacted and "\u00e9" not in redacted
        assert json.loads(restored) == json.loads(text)
        return
    if side == "before" and name in FROM_THE_BACKSLASH and escape in SPELLS_A_CHARACTER:
        assert note.startswith("line one") and BS not in redacted
        return  # the stand-in stands against "one", so it is not restored, as before
    if side == "before":
        assert note.startswith(json.loads(f'"line one{escape}"'))
    elif name != "labelled" or escape not in (BS + "/", BS + "u00e9"):  # there "/line" is read as part of the password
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
        assert start == later or escape not in SPELLS_A_CHARACTER
        assert value == text[later:end]


@pytest.mark.parametrize("name,escape,side", CASES)
def test_nothing_more_is_sent_than_without_the_rule_but_the_line_break(guard, monkeypatch, name, escape, side):
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    text = _text(name, escape, side)
    tag = re.compile(r"_\d+\]")  # the number grows when the session gets a new value
    sent = tag.sub("]", guard("redact", {"texts": [text]})["texts"][0])
    monkeypatch.setattr(engine_module, "keep_escapes", lambda _text, spans: spans)
    without_the_rule = tag.sub("]", guard("redact", {"texts": [text]})["texts"][0])

    if sent != without_the_rule:
        assert side == "before" and escape not in SPELLS_A_CHARACTER
        assert sent == without_the_rule.replace("[", escape + "[", 1)


# A field whose value starts with characters that json.dumps, or Go's encoder, writes as escapes.
SECRETS = {
    "cyrillic": json.dumps({"password": "\u043f\u0430\u0440\u043e\u043b\u044c\u0441\u0435\u043a\u0440\u0435\u0442"}),
    "chinese": json.dumps({"password": "\u6211\u7684\u5bc6\u7801\u662f\u79d8\u5bc6"}),
    "umlaut": json.dumps({"password": "\u00fcberGeheim-77x"}),
    "signs": '{"password": "' + BS + "u0026" + BS + 'u003cTr0ub4dor3kL"}',
    "an-address-in-it": json.dumps({"password": "\u043f" + EMAIL}),
    "client-secret": json.dumps({"client_secret": "\u00fcx9Tr0ub4dor3kLq8ZpW2v"}),
    "access-token": json.dumps({"access_token": "\u043f\u0430x9Tr0ub4dor3kLq8ZpW2v"}),
    "client-secret-like-a-key": json.dumps({"client_secret": "\u00fc" + VALUES["openai-key"]}),
}


@pytest.mark.parametrize("text", list(SECRETS.values()), ids=list(SECRETS))
def test_no_character_of_a_secret_is_sent(httpx_mock, guard, monkeypatch, text):
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    httpx_mock.add_callback(_echo, method="POST", is_reusable=True)
    whole = re.compile(r'\{"[a-z_]+": "\[[A-Z_]+_\d+\]"\}')

    [redacted], [restored] = _both(guard, text)
    assert whole.fullmatch(redacted), redacted
    assert restored == text

    messages = [{"role": "user", "content": text}, *_chat(text)["messages"][1:]]
    for route, body in (("chat/completions", {"messages": messages}), ("responses", _responses(text))):
        response = client.post(f"/v1/{route}", headers=_provider_headers(), json={"model": "gpt-4o", **body})
        assert response.status_code == 200, response.text
        sent = json.loads(httpx_mock.get_requests()[-1].content)
        texts = [*_parts(route, sent), *([sent["messages"][0]["content"]] if "messages" in sent else [])]
        assert all(whole.fullmatch(one) for one in texts), texts


@pytest.mark.parametrize("value", [EMAIL, VALUES["openai-key"]], ids=["email", "key"])
def test_chinese_text_directly_before_a_value(httpx_mock, guard, monkeypatch, value):
    """The last character before the value goes into the stand-in, and comes back with it."""
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    httpx_mock.add_callback(_echo, method="POST")
    text = json.dumps({"n": "\u6211\u7684\u5bc6\u94a5" + value})
    expected = re.compile(re.escape(json.dumps({"n": "\u6211\u7684\u5bc6"})[:-2]) + r'\[[A-Z_]+_\d+\]"\}')

    [redacted], [restored] = _both(guard, text)
    assert expected.fullmatch(redacted), redacted
    assert restored == text

    messages = [{"role": "user", "content": text}, *_chat(text)["messages"][1:]]
    response = client.post("/v1/chat/completions", headers=_provider_headers(), json={"model": "gpt-4o", "messages": messages})
    sent = json.loads(httpx_mock.get_requests()[0].content)
    for one in (sent["messages"][0]["content"], *_parts("chat/completions", sent)):
        assert expected.fullmatch(one), one
    assert all(value in one for one in _parts("chat/completions", response.json()))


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
        pytest.param(BS * 2 + "files" + BS + "it" + BS + "nancy@example.com", BS * 2 + "files" + BS + "it", id="share"),
        pytest.param("login CORP" + BS + "nancy@example.com", "login CORP", id="domain"),
    ],
)
def test_a_path_in_plain_text_is_redacted_from_the_backslash_as_before(guard, text, before):
    [redacted], [restored] = _both(guard, text)

    assert redacted.startswith(before)
    assert BS not in redacted[len(before) :] and "ancy@" not in redacted
    assert restored == text


@pytest.mark.parametrize("breaks", [BS + "n", BS + "t", BS + "r" + BS + "n", BS + "n" + BS + "n", BS * 2 + "n"])
@pytest.mark.parametrize(
    "before", ["Hi,", "Nora Berg", '{"n":"Hi,', 'print("Contact:', "    12" + chr(9) + '"signature": "Nora Berg', "a=b", ""]
)
def test_a_line_break_in_text_that_is_not_json_stays_and_the_value_comes_back(guard, before, breaks):
    text = before + breaks + EMAIL + BS + 'nBerlin"'

    [redacted], [restored] = _both(guard, text)

    assert redacted.startswith(before + breaks) and redacted.endswith(BS + 'nBerlin"')
    stand_in = redacted[len(before + breaks) : -len(BS + 'nBerlin"')]
    assert re.fullmatch(r"[^\\]+@example\.\w+", stand_in) and EMAIL not in redacted
    assert guard("rehydrate", {"texts": [stand_in]})["texts"] == [EMAIL]
    assert restored == text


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


def test_a_line_break_in_json_inside_json_stays(guard):
    """There the "n" follows an escaped backslash. The value is the address alone, so the model can write it elsewhere."""
    text = json.dumps({"inner": json.dumps({"n": "one\n" + EMAIL})})

    [redacted], [restored] = _both(guard, text)

    inner = json.loads(redacted)["inner"]
    head, tail = '{"n": "one' + BS + "n", '"}'
    assert inner.startswith(head) and inner.endswith(tail)
    stand_in = inner[len(head) : -len(tail)]
    assert EMAIL not in redacted
    assert guard("rehydrate", {"texts": [stand_in]})["texts"] == [EMAIL]
    assert restored == text


def _provider_headers() -> dict:
    return {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"routes-{next(_sessions)}"}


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
@pytest.mark.parametrize("escape", [BS + "n", BS + "t", BS + "u000a"])
def test_tool_arguments_and_a_tool_result_on_the_provider_routes(httpx_mock, route, build, name, escape):
    httpx_mock.add_callback(_echo, method="POST")
    text = _text(name, escape, "before")

    response = client.post(f"/v1/{route}", headers=_provider_headers(), json={"model": "gpt-4o", **build(text)})

    assert response.status_code == 200, response.text
    for sent in _parts(route, json.loads(httpx_mock.get_requests()[0].content)):
        assert VALUES[name] not in sent
        assert json.loads(sent)["n"].startswith(json.loads(f'"line one{escape}"'))
    assert _parts(route, response.json()) == [text, text]


# Values that are read decoded: percent signs and HTML entities.
ENCODED = {
    "percent": "jane.doe%40example.com",
    "percent-in-a-name": "arn:aws:bedrock:us-east-1:123456789012:inference-profile%2Fus.anthropic.claude-x",
    "entity": "jane.doe&#64;example.com",
    "plain": EMAIL,
}


@pytest.mark.parametrize("ending", ['" now', '"\ny', "\\ now", "\\", "\ny", "\ty", '",\n "b": "', " now"])
@pytest.mark.parametrize("name", list(ENCODED))
def test_the_escape_after_an_encoded_value_stays(guard, name, ending):
    text = json.dumps({"s": f'see "{ENCODED[name]}{ending}'})

    [redacted], [restored] = _both(guard, text)

    note = json.loads(redacted)["s"]
    assert ENCODED[name] not in note
    assert note.startswith('see "') and note.endswith(ending)
    assert restored == text


@pytest.mark.parametrize("escape", ESCAPES)
@pytest.mark.parametrize("name", [*VALUES, *ENCODED])
def test_json_stays_json(guard, name, escape):
    value = {**VALUES, **ENCODED}[name]
    text = '{"s":"see ' + BS + '"' + value + escape + BS + '" now' + escape + value + escape + '"}'

    [redacted], [restored] = _both(guard, text)

    assert json.loads(redacted)
    if name not in ("url", *FROM_THE_BACKSLASH, *ENCODED) or escape not in SPELLS_A_CHARACTER:
        assert name == "url" or restored == text


def test_every_encoded_value_between_escapes_is_replaced(guard):
    text = json.dumps({"s": f"{ENCODED['percent']}\n{ENCODED['percent'].replace('jane', 'nancy')}\n{ENCODED['entity']}\tx"})
    [redacted], [restored] = _both(guard, text)
    assert "%40" not in redacted and "&#64;" not in redacted
    assert re.fullmatch(r"\S+\n\S+\n\S+\tx", json.loads(redacted)["s"])
    assert restored == text


def test_json_that_is_cut_off_keeps_the_escaped_quote(guard):
    text = '{"s": "see ' + BS + '"' + ENCODED["percent"] + BS + '" now'
    [redacted], [restored] = _both(guard, text)
    assert ENCODED["percent"] not in redacted and redacted.endswith(BS + '" now')
    assert restored == text


@pytest.mark.parametrize("name", list(ENCODED))
def test_the_escape_after_an_encoded_value_stays_in_the_arguments_of_a_call(httpx_mock, monkeypatch, name):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    httpx_mock.add_response(json={"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]})
    arguments = json.dumps({"s": f'see "{ENCODED[name]}" now\ny'})
    response = client.post("/v1/chat/completions", headers=_provider_headers(), json=_chat(arguments))
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)
    [call] = [one for message in sent["messages"] for one in message.get("tool_calls") or ()]
    note = json.loads(call["function"]["arguments"])["s"]
    assert ENCODED[name] not in note and note.startswith('see "') and note.endswith('" now\ny')
