"""json.dumps writes every non-ASCII letter as \\uXXXX. A value that holds one is replaced whole when it stands
inside a text of the JSON, as the same value with the plain letter is.

Checked on what the provider receives. Backslashes are built with chr(92) so no tool or editor can
collapse them.
"""

import itertools
import json
import re
import subprocess
import sys
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.json_text import JsonPlace, decoded_copy, joined
from llm_shield_proxy.engines.pii_engine import ScanBudgetExceeded, allowed_counts, pii_engine, request_scan_budget
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.reply_restore import restore_reply
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault

client = TestClient(app)
BS = chr(92)
VALUES = {
    "german-start": "\u00fcberGeheim-77x",
    "german-middle": "Geheim\u00fcber-77x",
    "german-end": "Geheim-77x\u00fc",
    "cyrillic": "\u043f\u0430\u0440\u043e\u043b\u044c-77x",
    "chinese": "\u5bc6\u7801\u662f-77x",
    "two-escapes-for-one-character": "Geheim\U0001f511-77x",
}
# (the text of a file or a log, with the value at "<>")
SHAPES = {
    "assignment": "DB_PASS=<>\nDB_HOST=db1",
    "after-a-colon": "user: app\npassword: <>\nhost: db1",
    "url": "DSN is postgres://app:<>@db1/shop for now",
}
ROUTES = ["chat/completions", "responses", "messages"]
_sessions = itertools.count()


@pytest.fixture(autouse=True)
def _limits(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")


def _json(text: str, upper: bool = False) -> str:
    written = json.dumps({"content": text})
    return re.sub(r"\\u([0-9a-f]{4})", lambda one: BS + "u" + one[1].upper(), written) if upper else written


def _check(sent: str, shape: str) -> None:
    """The JSON is whole, and one stand-in is all that is left of the value."""
    before, after = SHAPES[shape].split("<>")
    content = json.loads(sent)["content"]
    assert content.startswith(before) and content.endswith(after), content
    stand_in = content[len(before) : len(content) - len(after)]
    assert re.fullmatch(r"\[[A-Z_]+_1\]", stand_in), content


def _ask(httpx_mock, route: str, text: str, stream: bool) -> str:
    """The tool result that the provider receives for `text`."""
    if route == "messages":
        answer = {"id": "m1", "type": "message", "role": "assistant", "model": "m", "content": [], "stop_reason": "end_turn"}
    elif route == "responses":
        answer = {"id": "r1", "object": "response", "output": []}
    else:
        answer = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
    if stream:
        httpx_mock.add_response(headers={"Content-Type": "text/event-stream"}, content=b"data: [DONE]\n\n")
    else:
        httpx_mock.add_response(json=answer)
    body: dict = {"model": "gpt-4o", "stream": stream}
    if route == "responses":
        call = {"type": "function_call", "call_id": "c1", "name": "f", "arguments": "{}"}
        body["input"] = [call, {"type": "function_call_output", "call_id": "c1", "output": text}]
    elif route == "messages":
        asked = {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]}
        result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": text}]}
        body.update(model="claude-sonnet-4-5", max_tokens=100, messages=[{"role": "user", "content": "hi"}, asked, result])
    else:
        call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
        asked = {"role": "assistant", "content": None, "tool_calls": [call]}
        body["messages"] = [{"role": "user", "content": "hi"}, asked, {"role": "tool", "tool_call_id": "c1", "content": text}]
    headers = {"X-Session-ID": f"escaped-{next(_sessions)}"}
    key = "sk-" + "proj-escape-test"
    headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"} if route == "messages" else {"Authorization": f"Bearer {key}"})
    response = client.post(f"/v1/{route}", headers=headers, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)
    if route == "responses":
        return sent["input"][1]["output"]
    last = sent["messages"][-1]["content"]
    if route == "messages":
        last = last[0]["content"]
        return last if isinstance(last, str) else last[0]["text"]
    return last


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_the_provider_gets_a_stand_in(httpx_mock, name, shape, route):
    _check(_ask(httpx_mock, route, _json(SHAPES[shape].replace("<>", VALUES[name])), stream=False), shape)


@pytest.mark.parametrize("route", ROUTES)
def test_the_provider_gets_a_stand_in_when_the_reply_is_streamed(httpx_mock, route):
    text = _json(SHAPES["assignment"].replace("<>", VALUES["german-start"]))
    _check(_ask(httpx_mock, route, text, stream=True), "assignment")


@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("upper", [False, True])
@pytest.mark.parametrize("name", list(VALUES))
def test_the_guard_api_answers_with_a_stand_in(monkeypatch, name, upper, shape):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    text = _json(SHAPES[shape].replace("<>", VALUES[name]), upper)
    headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"escaped-{next(_sessions)}"}
    response = client.post("/v1/guard/redact", headers=headers, json={"texts": [text]})
    assert response.status_code == 200, response.text
    _check(response.json()["texts"][0], shape)


@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_a_value_is_kept_as_it_was_written(name, shape):
    vault = Vault(synthetic=False)
    text = _json(SHAPES[shape].replace("<>", VALUES[name]))
    sent = pii_engine.redact_text(text, vault)
    _check(sent, shape)
    assert vault.rehydrate(sent) == text
    assert list(vault.token_to_original.values()) == [json.dumps(VALUES[name])[1:-1]]


# Values that other detectors read: each is found with the plain letter.
OTHERS = {
    "phone-with-other-hyphens": "call 415\u2011555\u20112671 now",
    "phone-with-other-spaces": "call +1\u00a0415\u00a0555\u00a02671 now",
    "ssn-with-other-hyphens": "SSN 123\u201145\u20116789",
    "card-in-wide-digits": "card \uff14\uff11111 1111 1111 1111 now",
    "french-phone": "Tel. +33\u00a06\u00a012\u00a034\u00a056\u00a078",
    "phone-with-a-sign-without-width": "call 415\u200b-555-2671 now",
    "quoted": "password = '\u00fcberGeheim-77x' # new",
    "flag": "mysql --password \u00fcberGeheim-77x -h db1",
    "email-after-a-letter": "\u043f\u043e\u0447\u0442\u0430:nancy@example.com",
}


@pytest.mark.parametrize("name", list(OTHERS))
def test_every_detector_reads_the_letters(name):
    """The same is found, at the same place, whether the text spells its letters as escapes or not."""
    plain, escaped = (json.dumps({"content": OTHERS[name]}, ensure_ascii=ascii) for ascii in (False, True))
    sent = [pii_engine.redact_text(text, Vault(synthetic=False)) for text in (plain, escaped)]
    assert sent[0] != plain
    assert json.loads(sent[1]) == json.loads(sent[0])


def test_the_python_call_answers_with_a_stand_in():
    """In a new process: Shield refuses one that runs the server."""
    code = "import sys; from llm_shield_proxy import Shield; print(ascii(Shield().redact(sys.argv[1])))"
    text = _json(SHAPES["assignment"].replace("<>", VALUES["german-start"]))
    done = subprocess.run([sys.executable, "-c", code, text], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-500:]
    assert "77x" not in done.stdout and "Geheim" not in done.stdout, done.stdout


W = json.dumps(VALUES["german-start"])[1:-1]  # as json.dumps writes it
# JSON that is not the whole text, and text that is no JSON.
ANY_TEXT = {
    "after-a-sentence": 'Here is the config:\n{"c": "DB_PASS=<>"}',
    "cut-off": '{"c": "DB_PASS=<>' + BS + "nDB_HOST",
    "lines": '{"content": "DB_PASS=<>"}\n{"content": "x"}',
    "log-line": "12:01 INFO sent password: <> to db1",
    "source-code": 'x = "password: <>"; y = 1',
}


@pytest.mark.parametrize("name", list(ANY_TEXT))
def test_a_text_that_only_holds_json(name):
    vault = Vault(synthetic=False)
    text = ANY_TEXT[name].replace("<>", W)
    sent = pii_engine.redact_text(text, vault)
    assert sent == ANY_TEXT[name].replace("<>", "[PASSWORD_1]")
    assert vault.rehydrate(sent) == text
    # A model repeats the value in a tool call: JSON says it as the client's JSON did.
    in_json = name not in ("log-line", "source-code")
    argument = json_escaped_vault(vault).rehydrate('{"v": "[PASSWORD_1]"}')
    assert json.loads(argument) == {"v": VALUES["german-start"] if in_json else W}


@pytest.mark.parametrize(
    "written",
    [
        '{"c": "postgres://app:Velvet' + BS + 'u0026Tr0ub@db1/x"}',  # "&" as Go and .NET write it
        '{"c": "password: Tr0ub' + BS + 'u002bdor-and-3"}',
        "{" + "{0}password{0}: {0}Velvet181x{0}".format(BS + "u0022") + "}",  # quotes as .NET writes them
    ],
)
def test_signs_written_as_escapes(written):
    sent = pii_engine.redact_text(written, Vault(synthetic=False))
    assert sent.count("[PASSWORD_1]") == 1
    assert not re.search("Velvet|Tr0ub|dor-and-3", sent)


def test_a_date_with_escaped_slashes_in_json():
    written = '{"n": "date of birth: 04' + BS + "/12" + BS + '/1984"}'
    assert pii_engine.redact_text(written, Vault(synthetic=False)) == '{"n": "date of birth: [DATE_OF_BIRTH_1]"}'


NO_ESCAPES = [
    "C:" + BS + "users" + BS + "new DB_PASS=C:" + BS + "users" + BS + "new" + BS + "app",
    "match " + BS + "d+" + BS + "u" + BS + "w{2} password: Tr0ub4dor-and-3",
    BS + "usepackage{x} " + BS + "upsilon password: Tr0ub4dor-and-3",
    '{"n": "one' + BS + "nDB_PASS=Tr0ub4dor-and-3" + BS + 'u000a' + BS + 'u0009two"}',
    "C:" + BS * 2 + "users" + BS * 2 + "new " + BS * 2 + "u" + BS * 2 + "w{2} password: Tr0ub4dor-and-3",
    '{"n": "C:' + BS * 2 + "users" + BS * 2 + 'new DB_PASS=Tr0ub4dor-and-3"}',
    "password: Tr0ub4dor-and-3 with \u00fc as it is",
]


@pytest.mark.parametrize("text", NO_ESCAPES)
def test_a_text_without_such_an_escape_is_read_once(monkeypatch, text):
    results = []
    scan = pii_engine.detect_spans

    def counted(*args, **kwargs):
        results.append(scan(*args, **kwargs))
        return results[-1]

    monkeypatch.setattr(pii_engine, "detect_spans", counted)
    assert pii_engine._request_text_spans(text, None) is results[0]
    assert len(results) == 1


def test_the_scan_budget_counts_a_text_once():
    text = _json("DB_PASS=\u00fcberGeheim-77x")
    with request_scan_budget(limit=len(text)):
        assert "77x" not in pii_engine.redact_text(text, Vault(synthetic=False))
    with request_scan_budget(limit=len(text) - 1), pytest.raises(ScanBudgetExceeded):
        pii_engine.redact_text(text, Vault(synthetic=False))


def test_an_allowed_value_is_counted_once(monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", ["info@example.com"])
    text = _json("\u00fcber info@example.com")
    with request_scan_budget():
        assert pii_engine.redact_text(text, Vault(synthetic=False)) == text
        assert allowed_counts() == {"EMAIL": 1}


@pytest.mark.parametrize("labelled_first", [True, False])
@pytest.mark.parametrize("labelled_in_json", [True, False])
def test_a_known_value_is_found_in_either_spelling(labelled_first, labelled_in_json):
    value = VALUES["german-start"]
    labelled, bare = f"DB_PASS={value}", f"I typed {value} there"
    texts = [_json(labelled), bare] if labelled_in_json else [labelled, _json(bare)]
    texts = texts if labelled_first else texts[::-1]
    vault = Vault(synthetic=False)
    with request_scan_budget():
        body = pii_engine.redact_payload({"messages": [{"role": "user", "content": one} for one in texts]}, vault)
        body = pii_engine.replace_values_found_later(body, vault)
    sent = [message["content"] for message in body["messages"]]
    assert not [one for one in sent if "Geheim" in one]
    assert [vault.rehydrate(one) for one in sent] == texts


def test_an_ordinary_word_is_not_kept_for_its_escape():
    texts = [_json("password: \u00e4ndern"), _json("bitte \u00e4ndern")]
    vault = Vault(synthetic=False)
    assert pii_engine.redact_text(texts[0], vault) != texts[0]
    assert pii_engine.redact_text(texts[1], vault) == texts[1]


@pytest.mark.parametrize("synthetic", [False, True])
@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_the_client_gets_the_spelling_it_sent_at_every_cut(name, shape, synthetic):
    """The model repeats the JSON text, or puts the value in a field of its own, in the arguments of a call."""
    vault = Vault(synthetic=synthetic)
    text, value = _json(SHAPES[shape].replace("<>", VALUES[name])), json.dumps(VALUES[name])
    sent = pii_engine.redact_text(text, vault)
    [stand_in] = vault.token_to_original
    for reply, expected in ((sent, text), ('{"v": "' + stand_in + '"}', '{"v": ' + value + "}")):
        assert json_escaped_vault(vault).rehydrate(reply) == expected
        for cut in range(1, len(reply)):
            window = SSERehydrationBuffer(json_escaped_vault(vault))
            assert window.process_delta_text(reply[:cut]) + window.process_delta_text(reply[cut:], is_final=True) == expected


@pytest.mark.parametrize("one,two,expected", [
    ([(0, 4, "A", "abcd")], [(2, 8, "B", "cdefgh")], [(0, 8, "B", "abcdefgh")]),
    ([(0, 4, "A", "abcd")], [(0, 4, "B", "abcd")], [(0, 4, "A", "abcd")]),
    ([(4, 6, "A", "ef")], [(0, 2, "B", "ab")], [(0, 2, "B", "ab"), (4, 6, "A", "ef")]),
])
def test_both_readings_joined(one, two, expected):
    assert joined("abcdefgh", one, two) == expected


def _mcp(text: str) -> str:
    return json.dumps({"content": [{"type": "text", "text": text}]})


# JSON text as a string of other JSON, as the result of a tool carries it.
NESTED = {
    "in-an-object": lambda text: json.dumps({"o": text}),
    "in-an-mcp-result": _mcp,
    "three-levels": lambda text: json.dumps({"o": _mcp(text)}),
}


def _nested(wrap: str, shape: str, name: str) -> tuple[str, str]:
    """The text, and what the provider is to get for it: one stand-in for the whole value."""
    value = VALUES[name]
    for _ in range(3 if wrap == "three-levels" else 2):
        value = json.dumps(value)[1:-1]
    written = NESTED[wrap](_json(SHAPES[shape].replace("<>", VALUES[name])))
    assert written.count(value) == 1
    return written, written.replace(value, "[PASSWORD_1]")


@pytest.mark.parametrize("wrap", list(NESTED))
@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_json_inside_json_on_the_guard_api(monkeypatch, name, shape, wrap):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    written, expected = _nested(wrap, shape, name)
    headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"escaped-{next(_sessions)}"}
    response = client.post("/v1/guard/redact", headers=headers, json={"texts": [written]})
    [sent] = response.json()["texts"]
    assert sent == expected
    restored = client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [sent, "It says " + sent]})
    assert restored.json()["texts"] == [written, "It says " + written]


@pytest.mark.parametrize("wrap", ["in-an-object", "in-an-mcp-result"])
@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("route", ROUTES)
def test_json_inside_json_as_a_tool_result(httpx_mock, route, shape, wrap):
    written, expected = _nested(wrap, shape, "german-start")
    assert _ask(httpx_mock, route, written, stream=False) == expected


@pytest.mark.parametrize("wrap", list(NESTED))
@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_json_inside_json_comes_back_as_it_was_sent(name, shape, wrap):
    """Repeated in the arguments of a call at the same place, in prose, and in a field of its own."""
    vault, (written, _) = Vault(synthetic=False), _nested(wrap, shape, name)
    sent = pii_engine.redact_text(written, vault)
    field = '{"v": "[PASSWORD_1]"}'
    assert vault.rehydrate("It says " + sent) == "It says " + written
    assert json_escaped_vault(vault).rehydrate(sent) == written
    assert json.loads(json_escaped_vault(vault).rehydrate(field)) == {"v": VALUES[name]}
    for cut in range(1, len(sent)) if name == "german-middle" else ():
        for view, prefix in ((json_escaped_vault(vault), ""), (vault, "It says ")):
            window = SSERehydrationBuffer(view)
            whole = prefix + sent
            at = cut + len(prefix)
            got = window.process_delta_text(whole[:at]) + window.process_delta_text(whole[at:], is_final=True)
            assert got == prefix + written


def test_an_edit_of_a_file_with_json_inside_json_keeps_the_text_of_the_file():
    vault, (written, _) = Vault(synthetic=False), _nested("in-an-object", "assignment", "german-start")
    pii_engine.redact_text(written, vault)
    argument = json.loads(json_escaped_vault(vault).rehydrate('{"old_string": "DB_PASS=[PASSWORD_1]"}'))["old_string"]
    assert argument == "DB_PASS=" + BS + W and argument in written


def test_the_scan_of_many_backslashes_is_linear():
    began = time.perf_counter()
    assert decoded_copy(BS * 1_000_000 + "x" + BS + "u00fc", str) is not None
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize(
    "text,inside",
    [
        ('{"a": "V=' + BS + '"', False),
        ('{"a": "<x y=' + BS + '"', False),
        ('{"a": "run --password ' + BS + '"', False),
        ('{"a": "V=' + BS + '"x' + BS + '" ' + BS + '"b' + BS + '": ' + BS + '"', True),
        ('{"a": "{' + BS + '"b' + BS + '": ' + BS + '"', True),
        ('{"a": "[' + BS + "n  " + BS + '"', True),  # JSON written over several lines
        ('{"a": "[' + BS + '"x' + BS + '",' + BS + "n" + BS + "t" + BS + '"', True),
        ('{"a": "' + BS + '"', True),
    ],
)
def test_a_quotation_is_json_by_the_sign_before_it(text, inside):
    for cut in range(len(text) + 1):
        place = JsonPlace()
        place.read(text[:cut])
        place.read(text[cut:])
        assert place.is_in_a_quotation is inside, cut


def _claude(httpx_mock, text: str, make_input, stream: bool, kind: str = "tool_use") -> object:
    """The input of the tool call that the client gets, when the model makes it from the tool result it got."""

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        result = body["messages"][-1]["content"][0]["content"]
        got = make_input(json.loads(result if isinstance(result, str) else result[0]["text"])["content"])
        block = {"type": kind, "id": "toolu_1", "name": "write", "input": got, **({"server_name": "s"} if kind == "mcp_tool_use" else {})}
        message = {"id": "m1", "type": "message", "role": "assistant", "model": "m", "content": [block], "stop_reason": "tool_use"}
        if not stream:
            return httpx.Response(200, json=message)
        pieces = json.dumps(got)
        events = [
            {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
            {"type": "content_block_start", "index": 0, "content_block": {**block, "input": {}}},
            *({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": one}} for one in pieces),
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 1}},
            {"type": "message_stop"},
        ]
        lines = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=lines.encode())

    httpx_mock.add_callback(answer, method="POST")
    asked = {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]}
    result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": text}]}
    body = {"model": "claude-sonnet-4-5", "max_tokens": 100, "stream": stream, "messages": [{"role": "user", "content": "hi"}, asked, result]}
    headers = {"x-api-key": "sk-" + "proj-escape-test", "anthropic-version": "2023-06-01", "X-Session-ID": f"escaped-{next(_sessions)}"}
    response = client.post("/v1/messages", headers=headers, json=body)
    assert response.status_code == 200, response.text
    if not stream:
        return response.json()["content"][0]["input"]
    events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]
    return json.loads("".join(event["delta"].get("partial_json", "") for event in events if event["type"] == "content_block_delta"))


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("kind", ["tool_use", "server_tool_use", "mcp_tool_use"])
@pytest.mark.parametrize("shape", list(SHAPES))
def test_claude_writes_the_file_it_read(httpx_mock, shape, kind, stream):
    file = SHAPES[shape].replace("<>", VALUES["german-middle"])

    def write(text: str) -> dict:
        assert "77x" not in text
        return {"path": "a.txt", "content": text, "more": [{"note": text}, text], "json": json.dumps({"c": text})}

    got = _claude(httpx_mock, _json(file), write, stream, kind)
    assert isinstance(got, dict)
    assert json.loads(got.pop("json")) == {"c": file}
    assert got == {"path": "a.txt", "content": file, "more": [{"note": file}, file]}


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
def test_claude_edits_the_json_file_it_read(httpx_mock, stream):
    """The old text is looked for in the file, so it keeps the escapes of the file. A name of a field stays as it is."""
    file = SHAPES["assignment"].replace("<>", VALUES["german-start"])

    def edit(text: str) -> dict:
        stand_in = text.removeprefix("DB_PASS=").split("\n")[0]
        return {"old_string": f"DB_PASS={stand_in}", "vars": {"name " + stand_in[1:-1]: stand_in}}

    got = _claude(httpx_mock, _json(file), edit, stream)
    assert isinstance(got, dict)
    assert got["old_string"] == f"DB_PASS={W}"
    assert list(got["vars"].values()) == [VALUES["german-start"]]


@pytest.mark.xfail(strict=True, reason="a prose reply has the value in the spelling it was sent in")
def test_a_prose_reply_shows_the_letters(httpx_mock):
    def answer(request: httpx.Request) -> httpx.Response:
        text = json.loads(json.loads(request.content)["messages"][-1]["content"])["content"]
        stand_in = text.removeprefix("DB_PASS=").split("\n")[0]
        message = {"role": "assistant", "content": f"The password is {stand_in} now."}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})

    httpx_mock.add_callback(answer, method="POST")
    text = _json(SHAPES["assignment"].replace("<>", VALUES["german-start"]))
    headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"escaped-{next(_sessions)}"}
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    response = client.post("/v1/chat/completions", headers=headers, json=body)
    assert response.json()["choices"][0]["message"]["content"] == f"The password is {VALUES['german-start']} now."


def test_a_field_named_like_a_stand_in_keeps_its_name():
    vault = Vault(synthetic=False)
    pii_engine.redact_text(_json(SHAPES["assignment"].replace("<>", VALUES["german-start"])), vault)
    reply = {"type": "tool_use", "input": {"[PASSWORD_1]": "[PASSWORD_1]", "n": 1}}

    class Budget:
        def rehydrate(self, vault, text):
            return vault.rehydrate(text)

    assert restore_reply(reply, vault, Budget())["input"] == {"[PASSWORD_1]": VALUES["german-start"], "n": 1}
