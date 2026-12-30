"""A value the client sent inside JSON text, written with JSON escapes, comes back as it was sent.

json.dumps writes every non-ASCII letter as \\uXXXX, Go and .NET write "&" and "<" so, PHP writes
"/" as "\\/", and a private key in a JSON file holds its line breaks as "\\n". Here the model repeats
the JSON text it got, as a tool call's arguments and as its reply text, whole and in a stream cut at
every place. Backslashes are built with chr(92) so no tool or editor can collapse them.
"""

import itertools
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as engine_module
from llm_shield_proxy.engines.json_text import JsonPlace
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault
from tests.fake_redis import FakeRedisServer

client = TestClient(app)
BS = chr(92)
KEY_LINES = ["-----BEGIN PRIVATE " + "KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "-----END PRIVATE " + "KEY-----", ""]
SENT = {
    "umlaut": json.dumps({"password": "\u00fcberGeheim-77x"}),
    "cyrillic": json.dumps({"password": "\u043f\u0430\u0440\u043e\u043b\u044c\u0441\u0435\u043a\u0440\u0435\u0442"}),
    "chinese": json.dumps({"password": "\u6211\u7684\u5bc6\u7801\u662f\u79d8\u5bc6"}),
    "signs": '{"password": "' + BS + "u0026" + BS + 'u003cTr0ub4dor3kL"}',
    "slash-inside": '{"password": "Tr0ub4dor' + BS + '/and-3"}',
    "slash-after-a-label": '{"n": "see password: Tr0ub4dor-and-3' + BS + '/line two"}',
    "private-key": json.dumps({"private_key": "\n".join(KEY_LINES)}),
    # A value in quotes in a file that is no JSON.
    "url-in-quotes": json.dumps({"c": 'URL="postgresql://app:\u00fcberGeheim-77x@localhost:5432/shop"\nPORT=3000\n'}),
    "setting-in-quotes": json.dumps({"c": 'A=1\nDB_PASS="\u00fcberGeheim-77x"\nPORT=3000\n'}),
}
_sessions = itertools.count()
pytestmark = pytest.mark.httpx_mock(can_send_already_matched_responses=True)


@pytest.fixture(autouse=True)
def _limits(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)


def _request(route: str, text: str, cut: int | None, arguments: str | None = None) -> dict:
    """`text` as a tool result, and as the arguments of the call unless those are given."""
    arguments = text if arguments is None else arguments
    body = {"model": "gpt-4o", "stream": cut is not None}
    if route == "responses":
        call = {"type": "function_call", "call_id": "c1", "name": "f", "arguments": arguments}
        return {**body, "input": [call, {"type": "function_call_output", "call_id": "c1", "output": text}]}
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    asked = {"role": "assistant", "content": None, "tool_calls": [call]}
    return {**body, "messages": [{"role": "user", "content": "hi"}, asked, {"role": "tool", "tool_call_id": "c1", "content": text}]}


def _provider(cut: int | None):
    """Repeats the arguments and the tool result it got, whole or in two pieces."""

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if "input" in body:
            arguments, text = body["input"][0]["arguments"], body["input"][1]["output"]
            message = {"type": "message", "id": "m1", "role": "assistant", "content": [{"type": "output_text", "text": text}]}
            output = [{"type": "function_call", "id": "fc1", "call_id": "c1", "name": "f", "arguments": arguments}, message]
            done = {"id": "resp_1", "object": "response", "output": output}
            if cut is None:
                return httpx.Response(200, json=done)
            ids = ({"item_id": "fc1", "output_index": 0}, {"item_id": "m1", "output_index": 1, "content_index": 0})
            events = [
                *({"type": "response.function_call_arguments.delta", **ids[0], "delta": one} for one in (arguments[:cut], arguments[cut:])),
                {"type": "response.function_call_arguments.done", **ids[0], "arguments": arguments},
                *({"type": "response.output_text.delta", **ids[1], "delta": one} for one in (text[:cut], text[cut:])),
                {"type": "response.output_text.done", **ids[1], "text": text},
                {"type": "response.completed", "response": done},
            ]
        else:
            arguments, text = body["messages"][1]["tool_calls"][0]["function"]["arguments"], body["messages"][2]["content"]
            call = {"index": 0, "id": "c1", "type": "function"}
            if cut is None:
                message = {"role": "assistant", "content": text, "tool_calls": [{**call, "function": {"name": "f", "arguments": arguments}}]}
                return httpx.Response(200, json={"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
            deltas = [{"tool_calls": [{**call, "function": {"arguments": one}}]} for one in (arguments[:cut], arguments[cut:])]
            deltas += [{"content": text[:cut]}, {"content": text[cut:]}]
            events = [{"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": one}]} for one in deltas]
            events.append({**events[0], "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        lines = "".join(f"data: {json.dumps(event)}\n\n" for event in events)
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=lines.encode() + b"data: [DONE]\n\n")

    return answer


def _received(route: str, response: httpx.Response, streamed: bool) -> set[tuple[str, str]]:
    """Every (arguments, text) the client can read in the reply: a Responses stream holds them three times."""
    if not streamed:
        body = response.json()
        if route == "responses":
            return {(body["output"][0]["arguments"], body["output"][1]["content"][0]["text"])}
        message = body["choices"][0]["message"]
        return {(message["tool_calls"][0]["function"]["arguments"], message["content"])}
    events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
    if route == "responses":
        kinds = ("response.function_call_arguments", "response.output_text")
        pieces = tuple("".join(event["delta"] for event in events if event["type"] == f"{kind}.delta") for kind in kinds)
        whole = tuple(next(event[name] for event in events if event["type"] == f"{kind}.done") for kind, name in zip(kinds, ("arguments", "text")))
        output = events[-1]["response"]["output"]
        return {pieces, whole, (output[0]["arguments"], output[1]["content"][0]["text"])}
    deltas = [choice["delta"] for event in events for choice in event.get("choices", [])]
    arguments = "".join(call["function"].get("arguments") or "" for delta in deltas for call in delta.get("tool_calls") or [])
    return {(arguments, "".join(delta.get("content") or "" for delta in deltas))}


def _check_every_cut(httpx_mock, route: str, text: str, arguments: str, expected: str) -> None:
    """The model repeats the arguments and the tool result, whole and cut at every place."""
    cut: int | None = None
    httpx_mock.add_callback(lambda request: _provider(cut)(request), method="POST")
    wrong: dict[object, set[tuple[str, str]]] = {}
    length = 0
    while cut is None or cut < length:
        # A new session each time: the same request again and again in one session is refused as a loop.
        headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"as-sent-{next(_sessions)}"}
        response = client.post(f"/v1/{route}", headers=headers, json=_request(route, text, cut, arguments))
        assert response.status_code == 200, response.text
        sent = json.loads(httpx_mock.get_requests()[-1].content)
        held = [sent["input"][0]["arguments"], sent["input"][1]["output"]] if route == "responses" else [
            sent["messages"][1]["tool_calls"][0]["function"]["arguments"], sent["messages"][2]["content"]
        ]
        assert not [one for one in held if BS + "u00" in one or "Tr0ub4dor" in one or "MIIEv" in one]
        length = max(map(len, held))
        received = _received(route, response, cut is not None)
        if received != {(expected, text)}:
            wrong["whole" if cut is None else cut] = received
        cut = 1 if cut is None else cut + 1

    assert not wrong, (len(wrong), next(iter(wrong.items())))


both_routes = pytest.mark.parametrize("route", ["chat/completions", "responses"])


@both_routes
@pytest.mark.parametrize("name", list(SENT))
@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "SYNTHETIC"])
def test_the_json_text_a_model_repeats(httpx_mock, monkeypatch, mode, name, route):
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", mode)
    _check_every_cut(httpx_mock, route, SENT[name], SENT[name], SENT[name])


@both_routes
@pytest.mark.parametrize("key", ["old_string", "old_str", "old_text", "oldText", "new_string", "new_str", "new_text", "newText"])
@pytest.mark.parametrize("name", ["umlaut", "slash-inside", "private-key"])
def test_an_edit_of_a_json_file_names_the_text_of_the_file(httpx_mock, monkeypatch, name, key, route):
    """The tool looks for the string in the file, or writes it there: it needs the escapes of the file."""
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    [written] = [one for one in WRITTEN.values() if f': "{one}"}}' in SENT[name]]
    arguments, expected = ('{"path": "a.json", "' + key + '": "' + one + '"}' for one in (written, written.replace(BS, BS * 2)))
    assert json.loads(expected)[key] in SENT[name]

    _check_every_cut(httpx_mock, route, SENT[name], arguments, expected)


# The text between the quotes of a JSON string, for one value each.
WRITTEN = {
    "umlaut": BS + "u00fcberGeheim-77x",
    "cyrillic": SENT["cyrillic"][14:-2],
    "chinese": SENT["chinese"][14:-2],
    "signs": BS + "u0026" + BS + "u003cTr0ub4dor3kL",
    "slash": "Tr0ub4dor" + BS + "/and-3",
    "backslash": "Tr0ub4dor" + BS * 2 + "and-3",
    "quote": "Tr0ub4dor" + BS + '"and-3',
    "private-key": SENT["private-key"][17:-2],
}


def _file(text: str) -> str:
    """The arguments of a tool call that writes a file."""
    return json.dumps({"c": text})


# Where a model can put the value: (the arguments or the text of the reply, whether it goes to arguments).
FIXED = {
    "field": (lambda one: '{"v": "' + one + '"}', True),
    "sentence": (lambda one: _file(f"The value is {one} as asked."), True),
    "after-a-quotation": (lambda one: _file(f'For "bob" the value is {one} now.'), True),
    "json-reply": (lambda one: '{"v": "' + one + '"}', False),
}
AS_BEFORE = {
    "prose": (lambda one: f"The value is {one} as asked.", False),
    "fenced-json": (lambda one: 'Here:\n```json\n{"v": "' + one + '"}\n```\n', False),
    "json-file": (lambda one: _file('{"v": "' + one + '", "w": 1}'), True),
    "json-file-inside-a-string": (lambda one: _file('{"a": "it\\"s", "v": "see ' + one + ' there"}'), True),
    "json-file-in-a-json-file": (lambda one: _file(_file('{"v": "x ' + one + '"}')), True),
    "env-file": (lambda one: _file(f'A=1\nV="{one}"\n'), True),
    "env-file-plain": (lambda one: _file(f"A=1\nV={one}\n"), True),
    "edit-from": (lambda one: '{"old_string": "' + one + '", "new_string": "x"}', True),
    "edit-to": (lambda one: '{"edits": [{"old_str": "x", "new_str" : "' + one + '"}]}', True),
    "edit-text-from": (lambda one: '{"old_text": "' + one + '", "new_text": "x"}', True),
    "edit-text-to": (lambda one: '{"old_text": "x", "new_text": "' + one + '"}', True),
    "edits-from": (lambda one: '{"edits": [{"oldText": "' + one + '", "newText": "x"}]}', True),
    "edits-to": (lambda one: '{"edits": [{"oldText": "x", "newText": "' + one + '"}]}', True),
    "edit-from-the-middle": (lambda one: '{"old_string": "Bearer ' + one + ' now", "new_string": "x"}', True),
    "edits-to-the-middle": (lambda one: '{"edits": [{"oldText": "x", "newText": "a, ' + one + ', b"}]}', True),
    "shell-file": (lambda one: _file(f"export V='{one}'\n"), True),
}


def _ask(httpx_mock, name: str, place: str, cut: int | None) -> tuple[str, str]:
    """(what the provider got, what the client gets) for a value in a tool result of JSON. `cut`: None is
    a whole reply, 0 a stream of single characters, another number a stream of two pieces."""
    put, in_arguments = {**FIXED, **AS_BEFORE}[place]
    field = "private_key" if name == "private-key" else "password"
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content)["messages"][2]["content"])
        text = put(json.loads(seen[0])[field])
        assert BS + "u00" not in seen[0]
        pieces = [text] if cut is None else list(text) if cut == 0 else [text[:cut], text[cut:]]
        call = {"index": 0, "id": "c1", "type": "function"}
        parts = [{"tool_calls": [{**call, "function": {"name": "f", "arguments": one}}]} if in_arguments else {"content": one} for one in pieces]
        if cut is None:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", **parts[0]}, "finish_reason": "stop"}]})
        base = {"id": "x", "object": "chat.completion.chunk"}
        events = [{**base, "choices": [{"index": 0, "delta": one}]} for one in parts]
        events.append({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        lines = "".join(f"data: {json.dumps(event)}\n\n" for event in events)
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=lines.encode() + b"data: [DONE]\n\n")

    httpx_mock.add_callback(answer, method="POST")
    headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"as-sent-{next(_sessions)}"}
    body = _request("chat/completions", '{"' + field + '": "' + WRITTEN[name] + '"}', cut)
    response = client.post("/v1/chat/completions", headers=headers, json=body)
    assert response.status_code == 200, response.text
    if cut is None:
        message = response.json()["choices"][0]["message"]
        return seen[0], message["tool_calls"][0]["function"]["arguments"] if in_arguments else message["content"]
    [(arguments, text)] = _received("chat/completions", response, True)
    return seen[0], arguments if in_arguments else text


@pytest.mark.parametrize("place", [*FIXED, *AS_BEFORE])
@pytest.mark.parametrize("name", list(WRITTEN))
def test_every_place_is_right_or_as_it_was(httpx_mock, monkeypatch, name, place):
    """Without the note that a value is held as JSON writes it, every value is restored as in 1.16.0."""
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    put, in_arguments = {**FIXED, **AS_BEFORE}[place]
    at = put("\x00").replace(BS + "u0000", "\x00").index("\x00")
    cuts = [None, 0, *range(max(1, at - 6), at + 4)]
    with monkeypatch.context() as patch:
        patch.setattr(engine_module, "_note_json_written", lambda *_: None)
        before = {cut: _ask(httpx_mock, name, place, cut) for cut in cuts}

    now = {cut: _ask(httpx_mock, name, place, cut) for cut in cuts}

    assert {cut: sent for cut, (sent, _) in now.items()} == {cut: sent for cut, (sent, _) in before.items()}
    received = {cut: got for cut, (_, got) in now.items()}
    if place in ("env-file", "env-file-plain", "shell-file") and name in ("umlaut", "cyrillic", "chinese", "signs"):
        # No reader of a .env file and no shell knows \\uXXXX, with quotes or without: the file gets the characters.
        assert set(received.values()) == {put("<>").replace("<>", WRITTEN[name])}
    elif place in AS_BEFORE:
        assert received == {cut: got for cut, (_, got) in before.items()}
        # And as 1.16.0 wrote it: escaped once more in arguments, as it was found in a text.
        written = json.dumps(WRITTEN[name])[1:-1] if in_arguments else WRITTEN[name]
        assert set(received.values()) == {put("<>").replace("<>", written)}
    else:
        assert set(received.values()) == {put("<>").replace("<>", WRITTEN[name])}


def test_a_backslash_in_plain_text_is_a_character_of_the_value():
    value = "Tr0ub4dor" + BS + "/and-3"
    vault = Vault(synthetic=False)

    stand_in = engine_module.pii_engine.redact_text(f"password: {value}", vault).removeprefix("password: ")

    assert vault.token_to_original == {stand_in: value} and not vault.json_written
    assert json.loads(json_escaped_vault(vault).rehydrate('{"v": "' + stand_in + '"}')) == {"v": value}


def test_a_value_that_a_later_text_gives_away_is_noted_too():
    value, vault = WRITTEN["slash"], Vault(synthetic=False)
    texts = ['{"n": "' + value + '"}', f"password: {value}"]  # only the first one is JSON

    sent = engine_module.pii_engine.redact_payload({"messages": [{"role": "user", "content": one} for one in texts]}, vault)

    assert value not in json.dumps(sent).replace(BS * 2, BS)
    assert vault.json_written == {value}


def test_a_value_the_reply_never_gets_is_not_noted():
    vault = Vault(synthetic=False)
    engine_module.pii_engine.redact_text(SENT["umlaut"], vault, restorable=False)
    assert vault.one_way_original_to_token and not vault.json_written


def test_after_text_that_went_past_the_window_a_value_is_restored_as_before():
    value = WRITTEN["umlaut"]
    vault, stand_in = _vault_with(value)
    vault.note_json_written([value])
    window = SSERehydrationBuffer(json_escaped_vault(vault))
    window.process_delta_text('{"v": "')
    window.forget_sent()
    assert window.process_delta_text(stand_in + '"}', is_final=True) == BS + value + '"}'


def _vault_with(value: str) -> tuple[Vault, str]:
    vault = Vault(synthetic=False)
    return vault, vault.get_or_create_token(value, "LABELED_SECRET")


def test_a_stored_session_keeps_how_a_value_was_written():
    vault, stand_in = _vault_with(WRITTEN["umlaut"])
    vault.note_json_written([WRITTEN["umlaut"]])
    state = json.loads(json.dumps(vault.dump_state()))
    text = '{"v": "' + stand_in + '"}'
    later, of_1_16 = Vault(synthetic=False), Vault(synthetic=False)
    later.load_state(state)
    of_1_16.load_state({key: held for key, held in state.items() if key != "json_written"})

    assert json_escaped_vault(later).rehydrate(text) == '{"v": "' + WRITTEN["umlaut"] + '"}'
    assert json_escaped_vault(of_1_16).rehydrate(text) == '{"v": "' + BS + WRITTEN["umlaut"] + '"}'  # as 1.16.0 did


def test_replicas_that_share_redis_know_how_a_value_was_written():
    server = FakeRedisServer()

    def session() -> Vault:
        """The session as a replica that never saw it loads it."""
        store = RedisVaultStore("redis://fake")
        store._sync_client = server.sync_client()  # type: ignore[assignment]
        return store.get_vault("s1", "tenant")

    first, value = session(), WRITTEN["umlaut"]
    text = '{"v": "' + first.get_or_create_token(value, "LABELED_SECRET") + '"}'
    assert json_escaped_vault(session()).rehydrate(text) == '{"v": "' + BS + value + '"}'  # stored by 1.16.0

    first.note_json_written([value])

    assert json_escaped_vault(session()).rehydrate(text) == '{"v": "' + value + '"}'


@pytest.mark.parametrize(
    "text,quoted",
    [
        ('{"a": "', False),
        ('{"a": "{' + BS + '"b' + BS + '": ' + BS + '"x ', True),
        ('{"a": "{' + BS + '"b' + BS + '": ' + BS + '"x' + BS + '", "c": "', False),
        ('{"a": "' + BS + '"it' + BS * 3 + '"s ', True),  # a quote inside the inner string
        ('{"a": "' + BS + '"x' + BS * 5 + '" ', False),  # an inner string that ends in a backslash
        ('{"a": "x' + BS * 2 + '", "b": "', False),  # the outer one ends in a backslash
        ("{\"a\": \"V='", True),
        ('{"a": "V=', True),
        ('{"a": "V=' + BS + '"', True),
        ('{"old_string": "', True),
        ('{"new_str" : "', True),
        ('{"old_string": "x ', True),
        ('{"oldText": "a ' + BS + '"b' + BS + '" ', True),
        ('{"search": "', False),
        ('{"the_old_string": "', False),
        ('{"old_string": "x", "b": "', False),
    ],
)
def test_the_place_is_the_same_however_the_text_is_cut(text, quoted):
    for cut in range(len(text) + 1):
        place = JsonPlace()
        place.read(text[:cut])
        place.read(text[cut:])
        assert place.is_quoted is quoted, cut
