"""A value found by what stands beside it (a label, a heading, the name of a JSON field) is
replaced wherever it appears in the request and its session, at the HTTP boundary."""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.known_values import KnownValues, with_known
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.request_scan import scan_request_sync
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault, VaultEntryLimitExceeded, VaultStore
from tests.fake_redis import FakeRedisServer

CHAT = "https://api.openai.com/v1/chat/completions"
CLAUDE = "https://api.openai.com/v1/messages"  # the default provider host of the tests
client = TestClient(app)

# (the value, the text that gives it away, whether that text is a tool result)
CASES = {
    "a password by its label": ("hunter2", "My password: hunter2\nIs it strong?", False),
    "an SSN under a heading": ("536228147", "name,ssn\nAna,536228147\n", False),
    "a JSON field in a message": ("5550132", '{"customer_phone": "5550132", "city": "Oslo"}', False),
    "a JSON field in a tool result": ("5550132", '{"customer_phone": "5550132", "city": "Oslo"}', True),
    "seven digits after 'phone'": ("5550132", "Ana has the phone 5550132.", False),
}


def _reply(claude: bool, stream: bool, text: str) -> dict:
    if not stream:
        if claude:
            return {"json": {"id": "m", "type": "message", "role": "assistant", "model": "x",
                             "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
                             "usage": {"input_tokens": 1, "output_tokens": 1}}}
        return {"json": {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}}
    parts = [text[i : i + 5] for i in range(0, len(text), 5)]
    if claude:
        events = [{"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}]
        events += [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}} for p in parts]
        events += [{"type": "content_block_stop", "index": 0}, {"type": "message_stop"}]
        content = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    else:
        chunks = [{"choices": [{"index": 0, "delta": {"content": p}}]} for p in parts]
        content = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
    return {"content": content.encode(), "headers": {"content-type": "text/event-stream"}}


def _text_of(claude: bool, stream: bool, response) -> str:
    if not stream:
        body = response.json()
        return body["content"][0]["text"] if claude else body["choices"][0]["message"]["content"]
    data = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
    if claude:
        return "".join(event.get("delta", {}).get("text", "") for event in data)
    return "".join(choice["delta"].get("content") or "" for event in data for choice in event["choices"])


def _first_turn(claude: bool, text: str, tool: bool) -> list:
    if not tool:
        return [{"role": "user", "content": text}]
    if claude:
        return [
            {"role": "user", "content": "Look Ana up."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "find", "input": {"q": "Ana"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text}]},
        ]
    call = {"id": "t1", "type": "function", "function": {"name": "find", "arguments": '{"q": "Ana"}'}}
    return [
        {"role": "user", "content": "Look Ana up."},
        {"role": "assistant", "content": None, "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "t1", "content": text},
    ]


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
@pytest.mark.parametrize("session", [None, "known-values"])
@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("claude", [False, True], ids=["chat", "messages"])
@pytest.mark.parametrize("name", sorted(CASES))
def test_a_later_turn_carries_the_stand_in_and_the_reply_the_value(name, claude, stream, session, mode, httpx_mock):
    value, first, tool = CASES[name]
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode}
    if claude:
        headers = {"x-api-key": "sk-ant-abc123", "anthropic-version": "2023-06-01", "X-Shield-Masking-Mode": mode}
    if session:
        headers["X-Session-ID"] = f"{session}-{abs(hash((name, claude, stream, mode)))}"
    before, after = first.split(value)
    messages = _first_turn(claude, first, tool)
    sent: list = []

    def provider(request):
        import httpx

        body = request.content.decode()
        sent.append(body)
        texts = json.dumps(json.loads(body), ensure_ascii=False)
        pattern = "(.+?)".join(re.escape(json.dumps(part, ensure_ascii=False)[1:-1]) for part in (before, after))
        found = re.search(pattern, texts)
        assert found, texts
        return httpx.Response(200, **_reply(claude, stream, f"The entry {found[1]} looks fine."))

    httpx_mock.add_callback(provider, url=CLAUDE if claude else CHAT, is_reusable=True)
    for question in (f"Is {value} fine then?", f"Write {value} down."):
        body = {"model": "x", "max_tokens": 50, "stream": stream, "messages": messages}
        response = client.post("/v1/messages" if claude else "/v1/chat/completions", headers=headers, json=body)
        assert response.status_code == 200, response.text
        reply = _text_of(claude, stream, response)
        assert reply == f"The entry {value} looks fine."
        messages = [*messages, {"role": "assistant", "content": reply}, {"role": "user", "content": question}]
    assert len(sent) == 2
    assert not [body for body in sent if value in body]


def _sent(*texts: str, vault: Vault | None = None) -> list[str]:
    body = {"messages": [{"role": "user", "content": text} for text in texts]}
    redacted = pii_engine.redact_payload(body, vault or Vault(synthetic=False))
    assert [message["content"] for message in body["messages"]] == list(texts)  # the caller's body is not changed
    return [message["content"] for message in redacted["messages"]]


def test_a_value_is_replaced_in_a_text_before_the_one_that_gives_it_away():
    sent = _sent("Mail a@example.com about hunter2.", "password: hunter2", "bye hunter2")
    assert sent == ["Mail [EMAIL_1] about [PASSWORD_1].", "password: [PASSWORD_1]", "bye [PASSWORD_1]"]


def test_a_value_is_replaced_in_the_text_that_gives_it_away():
    assert _sent("I typed hunter2. My password: hunter2") == ["I typed [PASSWORD_1]. My password: [PASSWORD_1]"]


@pytest.mark.parametrize(
    "text",
    ["9482913", "4829135", "a482913", "482913b", "x_482913", "482913_x", "482913.50", "0.482913", "\u00e9482913"],
)
def test_a_value_inside_a_longer_word_or_number_stays(text):
    assert _sent("password: 482913", f"see {text} here")[1] == f"see {text} here"


@pytest.mark.parametrize("text", ["(482913)", "482913.", '"482913"', "482913, ok", "pin=482913", "a\\n482913", "482913"])
def test_a_value_that_stands_alone_is_replaced(text):
    assert _sent("password: 482913", text)[1] == text.replace("482913", "[PASSWORD_1]")


@pytest.mark.parametrize(
    "value, text",
    [
        ("summer", "We travel this summer."),
        ("blue-river-app", "Restart blue-river-app now."),
        ("2026", "The plan for 2026 is ready."),
        ("1234", "Room 1234 is free."),
        ("48291", "The file has 48291 rows."),
        ("ab1", "Row ab1 is empty."),
    ],
)
def test_a_value_that_is_an_ordinary_word_or_year_is_replaced_at_its_label_only(value, text):
    assert _sent(f"password: {value}", text) == ["password: [PASSWORD_1]", text]


def test_a_day_without_a_year_is_replaced_at_its_label_only():
    assert _sent("Ana was born on March 12.", "We meet on March 12.")[1] == "We meet on March 12."


def test_a_known_value_takes_the_place_of_a_detection_inside_it():
    sent = _sent("password: Ab9#4155550132", "I typed Ab9#4155550132 twice")
    assert sent[1] == "I typed [PASSWORD_1] twice"


def test_an_allowed_value_and_a_disabled_type_stay(monkeypatch):
    vault = Vault(synthetic=False)
    _sent("password: hunter2", "phone 5550132", vault=vault)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "hunter2")
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PHONE")
    assert _sent("I typed hunter2 and 5550132", vault=vault) == ["I typed hunter2 and 5550132"]


def test_a_value_is_not_known_after_the_setting_that_found_it_is_turned_off(monkeypatch):
    vault = Vault(synthetic=False)
    _sent("password: hunter2", vault=vault)
    monkeypatch.setattr(settings, "DETECT_LABELED_SECRETS", False)
    assert _sent("password: hunter2, hunter2", vault=vault) == ["password: hunter2, hunter2"]


def test_settings_schemas_model_names_and_ids_stay():
    tool = {"type": "function", "function": {"name": "hunter2", "parameters": {"type": "object", "maximum": 5550132}}}
    call = {"id": "hunter2", "type": "function", "function": {"name": "hunter2", "arguments": "{}"}}
    body = {
        "model": "hunter2", "seed": 5550132, "tools": [tool],
        "messages": [
            {"role": "user", "content": "password: hunter2, phone 5550132"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "hunter2", "content": "ok"},
        ],
    }
    sent = pii_engine.redact_payload(json.loads(json.dumps(body)), Vault(synthetic=False), request_format="openai_chat")
    assert (sent["model"], sent["seed"], sent["tools"]) == ("hunter2", 5550132, [tool])
    assert sent["messages"][1]["tool_calls"] == [call]
    assert sent["messages"][2]["tool_call_id"] == "hunter2"


def test_a_session_replaces_a_value_an_earlier_request_gave_away():
    vault = Vault(synthetic=False)
    _sent("password: hunter2", vault=vault)
    assert _sent("Is hunter2 weak?", vault=vault) == ["Is [PASSWORD_1] weak?"]
    assert _sent("Is hunter2 weak?") == ["Is hunter2 weak?"]


def _process(server: FakeRedisServer) -> RedisVaultStore:
    """The store of one proxy process, on the shared fake server."""
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    return store


CHANGES = {
    "no change": None,
    "an allowed value": ("REDACTION_ALLOW_VALUES", "hunter2"),
    "a type turned off": ("REDACTION_DISABLED_TYPES", "PASSWORD"),
    "labels turned off": ("DETECT_LABELED_SECRETS", False),
}


@pytest.mark.parametrize("shared", [False, True], ids=["one process", "two processes on Redis"])
@pytest.mark.parametrize("change", sorted(CHANGES))
def test_a_later_request_knows_the_value_until_a_detector_setting_changes(change, shared, monkeypatch):
    server = FakeRedisServer()
    first, second = (_process(server), _process(server)) if shared else [VaultStore()] * 2
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    assert _sent("password: hunter2", vault=first.get_vault("s1")) == ["password: [PASSWORD_1]"]
    if CHANGES[change] is not None:
        monkeypatch.setattr(settings, *CHANGES[change])
    sent = _sent("password: hunter2, hunter2", vault=second.get_vault("s1"))
    alone = _sent("Is hunter2 weak?", vault=second.get_vault("s1"))
    if change == "no change":
        assert sent + alone == ["password: [PASSWORD_1], [PASSWORD_1]", "Is [PASSWORD_1] weak?"]
    else:
        assert sent + alone == ["password: hunter2, hunter2", "Is hunter2 weak?"]


def test_known_values_are_stored_in_redis_once(monkeypatch):
    server = FakeRedisServer()
    for _turn in range(3):
        _sent("password: hunter2", "phone 5550132", vault=_process(server).get_vault("s1"))
    assert len([key for fields in server.hashes.values() for key in fields if key.startswith("k:")]) == 2
    before = len(server.writes)
    vault = _process(server).get_vault("s1")
    loaded = len(server.writes)
    _sent("password: hunter2, Is 5550132 right?", vault=vault)
    assert loaded >= before and len(server.writes) == loaded


def test_a_full_session_keeps_no_more_known_values_than_entries():
    vault = Vault(synthetic=False)
    vault.max_entries = 10
    for request in range(20):
        with pytest.raises(VaultEntryLimitExceeded):
            _sent("\n".join(f"password: Pw{request:02}{number:03}#x" for number in range(50)), vault=vault)
    known = vault.known_values
    assert 0 < len(known.values) <= 10 and len(known._index._lengths) <= 10
    assert "Pw19049#x" in known.values  # the newest stay


NUMBER = 5550132


def _argument_bodies(arguments: str) -> dict:
    call = {"id": "c1", "type": "function", "function": {"name": "find", "arguments": arguments}}
    result = json.dumps({"customer_id": str(NUMBER)})
    return {
        "chat": ("/v1/chat/completions", {"messages": [
            {"role": "user", "content": f"Look up {NUMBER}"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "c1", "content": result},
        ]}, lambda body: body["messages"][1]["tool_calls"][0]["function"]["arguments"]),
        "chat, function_call": ("/v1/chat/completions", {"messages": [
            {"role": "user", "content": f"Look up {NUMBER}"},
            {"role": "assistant", "content": None, "function_call": call["function"]},
            {"role": "function", "name": "find", "content": result},
        ]}, lambda body: body["messages"][1]["function_call"]["arguments"]),
        "responses": ("/v1/responses", {"input": [
            {"role": "user", "content": f"Look up {NUMBER}"},
            {"type": "function_call", "call_id": "c1", "name": "find", "arguments": arguments},
            {"type": "function_call_output", "call_id": "c1", "output": result},
        ]}, lambda body: body["input"][1]["arguments"]),
    }


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
@pytest.mark.parametrize("name", ["chat", "chat, function_call", "responses"])
def test_tool_call_arguments_stay_json(name, mode, httpx_mock):
    sent = {"id": NUMBER, "ids": [1, NUMBER], "note": f'say "{NUMBER}", or: {NUMBER}, now', "text": str(NUMBER)}
    path, body, arguments_of = _argument_bodies(json.dumps(sent))[name]
    httpx_mock.add_response(url=f"https://api.openai.com{path}", json={"choices": []})
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode}
    response = client.post(path, headers=headers, json={"model": "x", **body})
    assert response.status_code == 200, response.text
    provider_got = json.loads(httpx_mock.get_requests()[-1].content)
    arguments = json.loads(arguments_of(provider_got))
    stand_in = str(arguments["id"])
    assert arguments["ids"][0] == 1 and str(arguments["ids"][1]) == stand_in
    assert arguments["note"] == f'say "{stand_in}", or: {stand_in}, now' and arguments["text"] == stand_in
    assert f"Look up {stand_in}" in json.dumps(provider_got)
    assert str(NUMBER) not in json.dumps(provider_got)


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
@pytest.mark.parametrize("label_first", [True, False])
def test_a_known_number_in_a_message_or_tool_result_that_is_json_is_replaced(label_first, mode, httpx_mock):
    httpx_mock.add_response(url=CHAT, json={"choices": []}, is_reusable=True)
    call = {"id": "c1", "type": "function", "function": {"name": "find", "arguments": "{}"}}
    label = {"role": "user", "content": f"My phone is {NUMBER}, remember it."}
    messages = [
        {"role": "user", "content": f'[{NUMBER}, "note"]'},
        {"role": "assistant", "content": None, "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "c1", "content": f'{{"rows": [{{"id": {NUMBER}, "n": -{NUMBER}}}]}}'},
    ]
    messages = [label, *messages] if label_first else [*messages, label]
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode, "X-Session-ID": f"json-{label_first}-{mode}"}
    stand_ins = set()
    for _turn in range(2):
        response = client.post("/v1/chat/completions", headers=headers, json={"model": "x", "messages": messages})
        assert response.status_code == 200, response.text
        got = [m["content"] for m in json.loads(httpx_mock.get_requests()[-1].content)["messages"]]
        assert str(NUMBER) not in json.dumps(got)
        named, listed, result = (got[0], got[1], got[3]) if label_first else (got[3], got[0], got[2])
        row = json.loads(result)["rows"][0]
        stand_ins |= {str(json.loads(listed)[0]), str(row["id"]), str(row["n"])[1:], named[12:-14]}
        messages = [*messages, {"role": "user", "content": f"Is {NUMBER} right?"}]
    assert len(stand_ins) == 1


@pytest.mark.parametrize(
    "spans, known, expected",
    [
        ([(5, 15)], (0, 12), [(0, 15)]),
        ([(0, 8)], (3, 15), [(0, 15)]),
        ([(0, 4), (8, 12)], (2, 10), [(0, 12)]),
        ([(0, 12)], (3, 9), [(0, 12)]),
        ([(0, 4)], (4, 9), [(0, 4), (4, 9)]),
    ],
)
def test_a_known_value_over_part_of_a_detection_leaves_no_part_out(spans, known, expected):
    text = "abcdefghijklmnop"
    found = with_known(
        text, [(start, end, "PERSON", text[start:end]) for start, end in spans], [(*known, "PASSWORD", text[slice(*known)])]
    )
    assert [span[:2] for span in found] == expected
    assert all(text[start:end] == value for start, end, _type, value in found)


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC"])
def test_a_mode_that_stores_nothing_replaces_the_value_in_the_whole_request(mode, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "test-secret-for-known-values")
    httpx_mock.add_response(url=CHAT, json={"choices": []})
    messages = [{"role": "user", "content": text} for text in ("Is hunter2 weak?", "password: hunter2", "ok, hunter2")]
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode}
    response = client.post("/v1/chat/completions", headers=headers, json={"model": "x", "messages": messages})
    assert response.status_code == 200, response.text
    assert "hunter2" not in httpx_mock.get_requests()[-1].content.decode()


def test_an_mcp_call_replaces_the_value_in_every_argument():
    params = {"name": "note", "arguments": {"text": "Ana 5550132", "customer": '{"customer_phone": "5550132"}'}}
    scanned = scan_request_sync(route="mcp", method="tools/call", body=params, vault=Vault(synthetic=False))
    assert scanned.body["name"] == "note"
    assert scanned.body["arguments"] == {"text": "Ana [PHONE_1]", "customer": '{"customer_phone": "[PHONE_1]"}'}


def test_the_guard_route_replaces_the_value_in_every_text(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "known-values-key")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"known-values-key"}))
    texts = ["Is hunter2 weak?", "password: hunter2", "ok, hunter2"]
    response = client.post("/v1/guard/redact", headers={"Authorization": "Bearer known-values-key"},
                           json={"session_id": "known-values-guard", "texts": texts})
    assert response.status_code == 200, response.text
    assert "hunter2" not in response.text


def test_the_search_finds_the_longest_value_and_takes_no_longer_with_more_values():
    known = KnownValues()
    for number in range(2_000):
        known.add(f"Pw{number:05}#x", "PASSWORD")
    known.add("Pw00007#x y9", "PASSWORD")
    assert [span[3] for span in known.find("a Pw00007#x y9 b Pw00008#x c Pw99999#x")] == ["Pw00007#x y9", "Pw00008#x"]
    assert len(known._index._lengths) < len(known.values)
