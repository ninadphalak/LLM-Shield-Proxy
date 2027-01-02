"""The earlier turns of a chat reach the provider as they went out before, so a chat goes on.

1. Claude signs its thinking, and its API refuses a request in which that text has changed. The proxy
   changed it: a value the model made up ("john.doe@example.com" in an example) reached the client as
   written and was replaced when the client sent the block back. Every later turn was then refused.
2. Claude's newer models also refuse a request in which something before a signed block has changed. The
   proxy changed that too: a value that only a later message gives away was then replaced in the earlier
   messages as well ("abcd1234" in a file, and later "the token is abcd1234").

The provider here follows Anthropic's documentation: a signed block must come back as it was written,
after the same text as last time and after the same signed block, and the oldest blocks may be left out.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import earlier_turns, previous_turns
from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api.earlier_turns import Entries, _undone, differences, signed_runs
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.vault import RedisVaultStore, VaultStore
from tests.fake_redis import FakeRedisServer

ADA = "ada.berg@acme-corp.com"
MADE_UP = "john.doe@example.com"
KEY = "client-key-one"
SECRET = "ref_" + "9fK2mQ7xW4tZ"
MESSAGES = "/v1/messages"
BEDROCK = "/model/anthropic.claude-opus-5-6-v1:0/invoke"
CONVERSE = "/model/anthropic.claude-opus-5-6-v1:0/converse"
VERTEX = "/v1/projects/p/locations/us-east5/publishers/anthropic/models/claude-opus-5-6:rawPredict"
ADAPTIVE = {"thinking": {"type": "adaptive", "display": "summarized"}}

# What the model thinks and says. {v} is the first address it finds in the request.
THOUGHTS = [
    f"They want an example. I can use {MADE_UP} and +1 (415) 555-0132 in it.",
    f"The user is {{v}}. A test user: Jane Miller, {MADE_UP}, 4111 1111 1111 1111.",
    f"The file ends with PASSWORD={SECRET}.",
    "Mail {v}",
    "{v}, {v} and “{v}”: three times 😀",
    "Nothing of note here.",
    "",
]


class Claude:
    """The provider. It keeps what it signed and refuses what its documentation says it refuses."""

    checks_history = True

    def __init__(self):
        self.signed, self.bodies, self.refused, self.thoughts = {}, [], [], list(THOUGHTS)
        self.interleaved = False

    def __call__(self, request):
        body = json.loads(request.content)
        self.bodies.append(body)
        converse = "/converse" in str(request.url)
        before, previous = [body.get("system"), body.get("tools")], None
        for number, message in enumerate(body["messages"]):
            blocks = message["content"]
            for block in [{"type": "text", "text": blocks}] if isinstance(blocks, str) else blocks:
                thinking = self._thinking(block, converse)
                if thinking is None:
                    before.append(block)
                    continue
                text, signature = thinking
                known = self.signed.get(signature)
                if known != (text, before, previous) and (self.checks_history or not known or known[0] != text):
                    self.refused.append((number, text))
                    error = f"messages.{number}: `thinking` blocks cannot be modified."
                    return httpx.Response(400, json={"type": "error", "error": {"type": "invalid_request_error", "message": error}})
                previous = signature
        seen = re.findall(r"[\w.+-]+@[\w-]+(?:\.\w+)+", json.dumps(body["messages"][0], ensure_ascii=False))
        value = seen[0] if seen else "someone"
        thought = self.thoughts[(len(body["messages"]) // 2) % len(self.thoughts)].replace("{v}", value)
        blocks = [{"type": "thinking", "thinking": thought}, {"type": "text", "text": f"Like {MADE_UP} or {value}."}]
        if self.interleaved:
            blocks += [{"type": "thinking", "thinking": f"Also {MADE_UP}."}, {"type": "text", "text": "Done."}]
        for block in blocks:
            if block["type"] == "text":
                before.append({"text": block["text"]} if converse else block)
            else:
                block["signature"] = hashlib.sha256(json.dumps([len(self.signed), block["thinking"]]).encode()).hexdigest()
                self.signed[block["signature"]] = (block["thinking"], list(before), previous)
                previous = block["signature"]
        if converse:
            content = [
                {"text": b["text"]} if b["type"] == "text"
                else {"reasoningContent": {"reasoningText": {"text": b["thinking"], "signature": b["signature"]}}}
                for b in blocks
            ]  # fmt: skip
            return httpx.Response(200, json={"output": {"message": {"role": "assistant", "content": content}}, "stopReason": "end_turn"})
        reply = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "content": blocks,
                 "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}  # fmt: skip
        if body.get("stream"):
            return httpx.Response(200, content=self._events(reply), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=reply)

    @staticmethod
    def _thinking(block, converse):
        if converse and "reasoningContent" in block:
            text = block["reasoningContent"]["reasoningText"]
            return text["text"], text["signature"]
        return (block["thinking"], block["signature"]) if block.get("type") == "thinking" else None

    @staticmethod
    def _events(reply):
        rng = random.Random(len(json.dumps(reply)))
        events = [{"type": "message_start", "message": {**reply, "content": []}}]
        for index, block in enumerate(reply["content"]):
            kind = block["type"]
            events.append({"type": "content_block_start", "index": index, "content_block": {"type": kind, kind: ""}})
            rest = block[kind]
            while rest:
                cut = rng.randint(1, 9)
                events.append({"type": "content_block_delta", "index": index, "delta": {"type": f"{kind}_delta", kind: rest[:cut]}})
                rest = rest[cut:]
            if kind == "thinking":
                delta = {"type": "signature_delta", "signature": block["signature"]}
                events.append({"type": "content_block_delta", "index": index, "delta": delta})
            events.append({"type": "content_block_stop", "index": index})
        events += [{"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}}, {"type": "message_stop"}]
        return "".join(f"event: {e['type']}\ndata: {json.dumps(e, ensure_ascii=False)}\n\n" for e in events).encode()


def _content(answer, stream):
    """The blocks of the reply, as an SDK puts them together."""
    if not stream:
        reply = answer.json()
        return reply["content"] if "content" in reply else reply["output"]["message"]["content"]
    blocks = []
    for line in answer.text.splitlines():
        event = json.loads(line[6:]) if line.startswith("data: ") else {}
        if event.get("type") == "content_block_start":
            blocks.append(dict(event["content_block"]))
        elif event.get("type") == "content_block_delta":
            for field in ("text", "thinking", "signature"):
                if field in event["delta"]:
                    blocks[event["index"]][field] = blocks[event["index"]].get(field, "") + event["delta"][field]
    return blocks


@pytest.fixture(params=["memory", "redis"])
def store(request, monkeypatch):
    monkeypatch.setattr(earlier_turns, "memory", Entries())
    monkeypatch.setattr(earlier_turns, "_paused_until", 0.0)
    monkeypatch.setattr(previous_turns, "_paused_until", 0.0)
    if request.param == "memory":
        made = VaultStore()
        made.fake = None
    else:
        made = RedisVaultStore("redis://fake")
        made.fake = FakeRedisServer()
        made._sync_client, made._async_client = made.fake.sync_client(), made.fake.async_client()
    monkeypatch.setattr(proxy_main, "vault_store", made)
    return made


@pytest.fixture
def claude(monkeypatch, httpx_mock):
    for name, value in {
        "valid_virtual_keys_set": {KEY, "client-key-two"}, "UPSTREAM_API_KEY": "unused", "UPSTREAM_BASE_URL": "https://api.anthropic.com",
        "ENABLE_CANARY_TRIPWIRE": False, "ENABLE_SYNTHETIC_SWAPPING": True,
    }.items():  # fmt: skip
        monkeypatch.setattr(settings, name, value)
    provider = Claude()
    httpx_mock.add_callback(provider, is_reusable=True, is_optional=True)
    return provider


@pytest.fixture
def chat(store, claude):
    """chat(turns, ...) -> the history of a chat with that many more turns."""
    with TestClient(proxy_main.app) as client:

        def talk(turns, history=None, path=MESSAGES, stream=False, key=KEY, headers=(), first=f"I am {ADA}. Show me an example.", **options):
            history = [] if history is None else history
            for _ in range(turns):
                question = first if not history else "One more, please."
                history.append({"role": "user", "content": [{"text": question}] if path == CONVERSE else question})
                body = {"model": "claude-opus-5-6", "max_tokens": 900, **ADAPTIVE, "messages": history, **options}
                if path == CONVERSE:
                    body = {"messages": history}
                elif stream:
                    body["stream"] = True
                answer = client.post(path, json=body, headers={"Authorization": f"Bearer {key}", **dict(headers)})
                assert answer.status_code == 200, (len(history), answer.text, claude.refused)
                history.append({"role": "assistant", "content": _content(answer, stream)})
            return history

        talk.client = client
        yield talk


def _restart(monkeypatch, store):
    """What a restart of the proxy leaves: no entries, and other stand-ins."""
    earlier_turns.memory.clear()
    if store.fake is not None:
        store.fake = FakeRedisServer()
        store._sync_client, store._async_client = store.fake.sync_client(), store.fake.async_client()
    monkeypatch.setattr(vault_module, "_SYNTHETIC_SEED_KEY", None)


@pytest.mark.parametrize("interleaved", [False, True])
@pytest.mark.parametrize(("path", "stream"), [(MESSAGES, False), (MESSAGES, True), (BEDROCK, False), (CONVERSE, False), (VERTEX, False)])
def test_a_chat_goes_on_whatever_the_thinking_holds(chat, claude, path, stream, interleaved):
    claude.interleaved = interleaved
    history = chat(8, path=path, stream=stream)
    got, sent = json.dumps(history), json.dumps(claude.bodies)
    assert ADA in got and ADA not in sent
    assert MADE_UP in got and SECRET in got
    assert not claude.refused
    assert len(list(signed_runs(claude.bodies[-1]))) == 7 * (1 + interleaved)


@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "SCRUB", "HMAC", "STATELESS_CRYPTO"])
@pytest.mark.parametrize("stream", [False, True])
def test_the_other_masking_modes_too(chat, claude, monkeypatch, mode, stream):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a" * 32)
    chat(5, stream=stream, headers={"X-Shield-Masking-Mode": mode})
    # STATELESS_CRYPTO gives a value another stand-in in each request: then the old thinking is left out.
    assert not claude.refused or mode == "STATELESS_CRYPTO"
    assert ADA not in json.dumps(claude.bodies)


@pytest.mark.parametrize("stream", [False, True])
def test_with_a_session_and_with_response_redaction(chat, claude, monkeypatch, stream):
    chat(5, stream=stream, headers={"X-Session-ID": "s1"})
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    history = chat(5, stream=stream)
    assert MADE_UP not in json.dumps(history)
    assert ADA not in json.dumps(claude.bodies)


def _sent_thinking(body):
    return [texts[-1][0][texts[-1][1]] for _, texts in signed_runs(body)]


@pytest.mark.parametrize("change", ["{} Ask bob.lopez@acme-corp.com too.", "bob.lopez@acme-corp.com", "x{}"])
def test_text_the_client_wrote_into_a_block_is_scanned(chat, claude, change):
    history = chat(1)
    block = history[-1]["content"][0]
    block["thinking"] = change.format(block["thinking"])
    answer = chat.client.post(MESSAGES, headers={"Authorization": f"Bearer {KEY}"}, json={
        "model": "other", "messages": [*history, {"role": "user", "content": "go on"}]})  # fmt: skip
    # The provider refuses what it has not written, and takes the request without it.
    assert answer.status_code == 200 and len(claude.refused) == 1
    assert claude.refused[0][1] not in ("", block["thinking"])
    for body in claude.bodies[1:]:
        sent = json.dumps(body["messages"][1]["content"][:-1])
        assert "bob.lopez" not in sent and MADE_UP not in sent and ADA not in sent


@pytest.mark.parametrize("lost", ["entries", "key", "signature"])
def test_a_block_that_is_not_known_is_scanned(chat, claude, monkeypatch, store, lost):
    claude.thoughts = [f"The user is {{v}}, not {MADE_UP}."]
    history, key = chat(1), KEY
    if lost == "entries":
        _restart(monkeypatch, store)
    elif lost == "key":
        key = "client-key-two"
    else:
        history[-1]["content"][0]["signature"] = "c2lnbmF0dXJl"
    chat.client.post(MESSAGES, headers={"Authorization": f"Bearer {key}"}, json={
        "model": "other", "messages": [*history, {"role": "user", "content": "go on"}]})  # fmt: skip
    (text,) = _sent_thinking(claude.bodies[1])
    assert ADA not in text and MADE_UP not in text and text.startswith("The user is ")


@pytest.mark.parametrize("path", [MESSAGES, CONVERSE])
@pytest.mark.parametrize("first", [f"I am {ADA}.", "Show me an example."])
def test_a_chat_goes_on_after_a_restart(chat, claude, monkeypatch, store, path, first):
    history = chat(3, path=path, first=first)
    _restart(monkeypatch, store)
    chat(3, history, path=path)
    assert ADA not in json.dumps(claude.bodies)
    assert len(claude.refused) == 1  # once, and not again on each turn
    # The newest thinking is still there.
    assert len(list(signed_runs(claude.bodies[-1]))) >= 2


def test_what_the_provider_still_takes_is_not_left_out(chat, claude, monkeypatch, store):
    claude.thoughts = ["Nothing of note here."]
    history = chat(3, first="Show me an example.")
    _restart(monkeypatch, store)
    claude.signed = {s: (text, None, None) for s, (text, _, _) in claude.signed.items()}
    monkeypatch.setattr(Claude, "checks_history", False)
    chat(2, history)
    assert not claude.refused and len(list(signed_runs(claude.bodies[-1]))) == 4


def test_another_refusal_is_passed_on(chat, claude, httpx_mock):
    history = chat(1)
    httpx_mock.reset()
    error = {"type": "error", "error": {"type": "invalid_request_error", "message": "adaptive thinking is not supported on this model"}}
    httpx_mock.add_response(400, json=error)
    answer = _ask(chat, [*history, {"role": "user", "content": "go on"}], model="claude-haiku-4-5")
    assert answer.status_code == 400 and "not supported" in answer.text
    assert len(httpx_mock.get_requests()) == 1


@pytest.mark.parametrize("stream", [False, True])
def test_a_second_refusal_is_passed_on(chat, claude, httpx_mock, stream):
    history = chat(1)
    httpx_mock.reset()
    error = {"type": "error", "error": {"type": "invalid_request_error", "message": "Invalid `signature` in `thinking` block"}}
    httpx_mock.add_response(400, json=error, is_reusable=True)
    answer = _ask(chat, [*history, {"role": "user", "content": "go on"}], model="claude-opus-5-6", stream=stream)
    assert answer.status_code == 400 and "signature" in answer.text
    first, second = [json.loads(request.content) for request in httpx_mock.get_requests()]
    assert len(list(signed_runs(first))) == 1 and not list(signed_runs(second))


def test_blocks_that_follow_each_other_are_left_out_together(chat, claude, monkeypatch, store):
    history = chat(2, first="Show me an example.")
    thought = history[1]["content"][0]
    plain = {"type": "thinking", "thinking": "Nothing of note here.", "signature": "b3RoZXI="}
    history[1]["content"] = [thought, plain, {"type": "redacted_thinking", "data": "ZGF0YQ=="}, {"type": "text", "text": "Done."}]
    history[3]["content"] = [plain, {"type": "text", "text": "Done."}]
    _restart(monkeypatch, store)
    chat.client.post(MESSAGES, headers={"Authorization": f"Bearer {KEY}"}, json={
        "model": "claude-opus-5-6", "messages": [*history, {"role": "user", "content": "go on"}]})  # fmt: skip
    sent = claude.bodies[-1]["messages"]
    assert [block["type"] for block in sent[1]["content"]] == ["text"]
    body = {"messages": [{"role": "assistant", "content": [
        {"type": "thinking", "thinking": "", "signature": "a"}, {"type": "redacted_thinking", "data": "x"},
        {"type": "text", "text": "t"}, {"type": "thinking", "thinking": "", "signature": "b"}]}]}  # fmt: skip
    assert earlier_turns._leave_out(body, {"a"}) == ["a"]
    assert [block["type"] for block in body["messages"][0]["content"]] == ["text", "thinking"]


def test_a_message_of_thinking_alone_is_not_sent_empty(chat, claude, monkeypatch, store):
    history = chat(1)
    history[-1]["content"] = history[-1]["content"][:1]
    _restart(monkeypatch, store)
    chat.client.post(MESSAGES, headers={"Authorization": f"Bearer {KEY}"}, json={
        "model": "claude-opus-5-6", "messages": [*history, {"role": "user", "content": "go on"}]})  # fmt: skip
    assert all(message["content"] for message in claude.bodies[-1]["messages"])


def test_what_is_kept_holds_no_text_and_no_value(chat, store, claude):
    claude.thoughts = [f"The user is {{v}}, not {MADE_UP}, and that is all."]
    chat(2)
    if store.fake is None:
        kept = repr(earlier_turns.memory._of)
    else:
        kept = repr([(k, v) for k, v in vars(store.fake).items() if "turns" in repr(v)])
        assert "vault:turns:v1:" in kept
    assert ADA not in kept and MADE_UP not in kept and "that is all" not in kept and ".berg" not in kept


def test_a_slow_or_failing_store_does_not_stop_a_chat(chat, claude, store, monkeypatch):
    if store.fake is None:
        pytest.skip("only Redis can fail")
    claude.thoughts = ["Nothing of note here."]
    history = chat(1, first="Hello.")

    async def fails(self, call):
        call.close()
        raise OSError("down")

    monkeypatch.setattr(earlier_turns.Chat, "_answer", fails)
    answer = chat.client.post(MESSAGES, headers={"Authorization": f"Bearer {KEY}"}, json={
        "model": "claude-opus-5-6", "messages": [*history, {"role": "user", "content": "go on"}]})  # fmt: skip
    assert answer.status_code == 200


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("name", ["reasoning_details", "thinking_blocks"])
def test_signed_reasoning_of_an_openai_shaped_reply(chat, store, monkeypatch, httpx_mock, name, stream):
    """As OpenRouter and LiteLLM give Claude's thinking to an OpenAI client."""
    httpx_mock.reset()
    bodies, wrote = [], []
    kind, field = ("reasoning.text", "text") if name == "reasoning_details" else ("thinking", "thinking")

    def provider(request):
        body = json.loads(request.content)
        bodies.append(body)
        value = re.search(r"[\w.+-]+@[\w.-]+\w", json.dumps(body))[0]
        wrote.append(f"The user is {value}, not {MADE_UP}")
        entry = {"type": kind, field: wrote[-1], "signature": "c2ln" * 9, "index": 0}
        if not stream:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": "Done.", name: [entry]}}]})
        pieces = [wrote[-1]] if name == "thinking_blocks" else [wrote[-1][at : at + 5] for at in range(0, len(wrote[-1]), 5)]
        deltas = [{name: [{"type": kind, field: piece, "index": 0}]} for piece in pieces]
        deltas += [{name: [{"type": kind, field: "", "signature": entry["signature"], "index": 0}]}, {"content": "Done."}]
        chunks = [{"choices": [{"index": 0, "delta": delta}]} for delta in deltas]
        chunks.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        text = "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks) + "data: [DONE]\n\n"
        return httpx.Response(200, text=text, headers={"content-type": "text/event-stream"})

    httpx_mock.add_callback(provider, is_reusable=True)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    history = [{"role": "user", "content": f"I am {ADA}."}]
    ask = {"headers": {"Authorization": f"Bearer {KEY}"}}
    answer = chat.client.post("/v1/chat/completions", json={"model": "claude", "stream": stream, "messages": history}, **ask)
    if stream:
        said = {"type": kind, field: "", "index": 0}
        for line in answer.text.splitlines():
            if line.startswith("data: {"):
                for entry in json.loads(line[6:])["choices"][0]["delta"].get(name, []):
                    said[field] += entry.get(field) or ""
                    said.update({"signature": entry["signature"]} if entry.get("signature") else {})
        message = {"role": "assistant", "content": "Done.", name: [said]}
    else:
        message = answer.json()["choices"][0]["message"]
    if name == "reasoning_details" or not stream:
        assert message[name][0][field] == f"The user is {ADA}, not {MADE_UP}"
    history += [message, {"role": "user", "content": "go on"}]
    chat.client.post("/v1/chat/completions", json={"model": "claude", "messages": history}, **ask)
    assert bodies[-1]["messages"][1][name][0][field] == wrote[0]
    assert ADA not in json.dumps(bodies)


@pytest.mark.parametrize(("client", "provider"), [
    ("", ""), ("same", "same"), ("", "x"), ("x", ""), ("I am Ada.", "I am Bob."), ("Ada", "Maria Lopez"),
    ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab", "aaaaaaaaaaaaaaaaaab"), ("😀 é Ada\u2028", "😀 é Eve\u2028"),
])  # fmt: skip
def test_differences_are_undone(client, provider):
    assert _undone(client, differences(client, provider)) == provider


def test_differences_of_random_texts_are_undone():
    rng = random.Random(7)
    words = ["mail", "the", "user", "a", "a", "note,", "and", "then", "😀", "\n", "é"]
    for _ in range(2000):
        client, provider = [], []
        for _ in range(rng.randint(0, 60)):
            word = rng.choice(words)
            client.append(word)
            provider.append("".join(rng.choices("abc @.", k=rng.randint(0, 30))) if rng.random() < 0.1 else word)
        one, other = " ".join(client), " ".join(provider)
        assert _undone(one, differences(one, other)) == other


def test_differences_of_long_texts_are_found_quickly():
    text = "The user asked for an example with a name and an address. " * 9000
    client = text.replace("name", "ada.berg@acme-corp.com")
    start = time.perf_counter()
    assert _undone(client, differences(client, text)) == text
    assert differences("x" * 200_000, "y" * 200_000) is None
    assert time.perf_counter() - start < 5


def test_entries_have_a_limit_and_a_lifetime(monkeypatch):
    entries = Entries(max_bytes=10 * 500)
    for number in range(100):
        entries.put("one" if number % 10 else "two", bytes([number]), b"x" * 100)
        assert entries.get("two", bytes([0])) is not None
    assert entries.held_bytes <= entries.max_bytes and entries.get("one", bytes([1])) is None
    assert entries.get("one", bytes([99])) == b"x" * 100 and entries.get("two", bytes([99])) is None
    monkeypatch.setattr(settings, "NEXT_TURN_VALUES_SECONDS", -1)
    assert entries.get("one", bytes([99])) is None and entries.get("two", bytes([0])) is None
    assert entries.held_bytes == 0 and not entries._of


# A value that reads as nothing much alone, and the text that later says what it is.
HASH = hashlib.sha1(b"a commit").hexdigest()
PASSWORD = "hunter" + "2X9q"
TOKEN = "zq8-" + "41" + "-bluebird-7"
GIVEN_AWAY = {
    "token": (f"the file holds {TOKEN} and no more", f"API_TOKEN={TOKEN}"),
    "password": (f"rows:\n1,{PASSWORD},3\n", f"password: {PASSWORD}"),
}


def _ask(chat, messages, path=MESSAGES, **options):
    headers = {"Authorization": f"Bearer {KEY}", **dict(options.pop("headers", ()))}
    return chat.client.post(path, json={"model": "m", "messages": messages, **options}, headers=headers)


@pytest.fixture
def echo(chat, httpx_mock):
    """Any provider. echo.bodies holds what it got."""
    httpx_mock.reset()
    chat.bodies = []

    def provider(request):
        chat.bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "x", "object": "x", "choices": [], "output": [], "candidates": [], "content": []})

    httpx_mock.add_callback(provider, is_reusable=True, is_optional=True)
    return chat


@pytest.mark.parametrize("session", [(), (("X-Session-ID", "s1"),)])
@pytest.mark.parametrize("name", GIVEN_AWAY)
@pytest.mark.parametrize("tool", [False, True])
def test_a_message_stays_as_it_went_out(echo, name, tool, session):
    first, later = GIVEN_AWAY[name]
    value = {"token": TOKEN, "password": PASSWORD}[name]
    block = [{"type": "tool_result", "tool_use_id": "t", "content": first}] if tool else first
    history = [{"role": "user", "content": block}]
    for question in (later, "and now?", f"again {value}", "bye"):
        assert _ask(echo, history, headers=session).status_code == 200
        history += [{"role": "assistant", "content": f"I see {value}."}, {"role": "user", "content": question}]
    _ask(echo, history, headers=session)
    bodies = [body["messages"] for body in echo.bodies]
    for before, after in zip(bodies, bodies[1:]):
        assert after[: len(before)] == before
    assert value in json.dumps(bodies[-1][0])
    assert value not in json.dumps(bodies[1][2]) and value not in json.dumps(bodies[-1][3:])


@pytest.mark.parametrize("session", [(), (("X-Session-ID", "s1"),)])
@pytest.mark.parametrize("tool", [False, True])
def test_a_hash_of_the_log_gives_nothing_away_where_it_stands_alone(echo, tool, session):
    """The provider has it from "commit <hash>", so the hash alone goes out as written, and no message changes."""
    log = f"commit {HASH}\nAuthor: A\n\n    Fix it\n"
    block = [{"type": "tool_result", "tool_use_id": "t", "content": log}] if tool else log
    history = [{"role": "user", "content": block}]
    for question in (HASH, "and now?", f"again {HASH}", "bye"):
        assert _ask(echo, history, headers=session).status_code == 200
        history += [{"role": "assistant", "content": f"I see {HASH[:7]}."}, {"role": "user", "content": question}]
    _ask(echo, history, headers=session)
    bodies = [body["messages"] for body in echo.bodies]
    for before, after in zip(bodies, bodies[1:]):
        assert after[: len(before)] == before
    assert bodies[-1] == history


@pytest.mark.parametrize("session", [(), (("X-Session-ID", "s1"),)])
def test_in_a_history_from_elsewhere_the_value_is_hidden_everywhere(echo, session):
    for first, later in GIVEN_AWAY.values():
        _ask(echo, [
            {"role": "user", "content": first}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": later}
        ], headers=session)  # fmt: skip
    for body, value in zip(echo.bodies, (TOKEN, PASSWORD), strict=True):
        assert value not in json.dumps(body)


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(
    "failure, sent", [(httpx.ConnectError("refused"), False), (httpx.ConnectTimeout("slow"), False), (httpx.ReadError("lost"), True), (500, True)]
)
def test_a_message_that_did_not_reach_the_provider_was_not_sent(echo, monkeypatch, httpx_mock, failure, sent, stream):
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    first, later = GIVEN_AWAY["token"]
    history = [{"role": "user", "content": first}]
    httpx_mock.reset()

    def provider(request):
        if isinstance(failure, Exception):
            raise failure
        return httpx.Response(failure, json={})

    httpx_mock.add_callback(provider, is_reusable=True)
    assert _ask(echo, history, stream=stream).status_code >= 500
    httpx_mock.reset()
    httpx_mock.add_callback(lambda request: echo.bodies.append(json.loads(request.content)) or httpx.Response(200, json={}))
    _ask(echo, history + [{"role": "assistant", "content": "Hm."}, {"role": "user", "content": later}])
    (body,) = echo.bodies
    assert (TOKEN in json.dumps(body["messages"][0])) is sent
    assert TOKEN not in json.dumps(body["messages"][2])


def test_a_changed_or_new_message_gets_no_old_text(echo):
    first, later = GIVEN_AWAY["token"]
    said = [{"role": "assistant", "content": "ok"}, {"role": "user", "content": later}]
    _ask(echo, [{"role": "user", "content": first}])
    _ask(echo, [{"role": "user", "content": first + "!"}, *said])
    _ask(echo, [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": first}, *said])
    assert all(TOKEN not in json.dumps(body) for body in echo.bodies[1:])
    # Another caller, and one that is not known any more.
    history = [{"role": "user", "content": first}, *said]
    _ask(echo, history, headers={"Authorization": "Bearer client-key-two"})
    assert TOKEN not in json.dumps(echo.bodies[-1])
    _ask(echo, history)
    assert TOKEN in json.dumps(echo.bodies[-1])


def test_another_provider_gets_the_value_hidden(echo, monkeypatch):
    first, later = GIVEN_AWAY["token"]
    history = [{"role": "user", "content": first}]
    _ask(echo, history)
    history += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": later}]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    _ask(echo, history)
    assert TOKEN not in json.dumps(echo.bodies[-1])


def test_after_it_was_forgotten_the_value_is_hidden_everywhere(echo, monkeypatch, store):
    first, later = GIVEN_AWAY["token"]
    history = [{"role": "user", "content": first}]
    _ask(echo, history)
    _restart(monkeypatch, store)
    history += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": later}]
    _ask(echo, history)
    assert TOKEN not in json.dumps(echo.bodies[-1])
    _ask(echo, [*history, {"role": "assistant", "content": "ok"}, {"role": "user", "content": "go on"}])
    assert echo.bodies[-1]["messages"][:3] == echo.bodies[-2]["messages"]


def test_the_system_prompt_stays_too(echo):
    first, later = GIVEN_AWAY["token"]
    history = [{"role": "user", "content": "hi"}]
    _ask(echo, history, system=first)
    history += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": later}]
    _ask(echo, history, system=first)
    assert echo.bodies[0]["system"] == echo.bodies[1]["system"] == first
    _ask(echo, history, system=f"New: {first}")
    assert TOKEN not in json.dumps(echo.bodies[2])


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/responses", "/v1beta/models/gemini-3-pro:generateContent"])
def test_the_other_formats(echo, path):
    first, later = GIVEN_AWAY["token"]
    turns = [("user", first), ("assistant", "ok"), ("user", later), ("assistant", "ok"), ("user", "go on")]
    if "gemini" in path:
        name = "contents"
        items = [{"role": "model" if role == "assistant" else role, "parts": [{"text": text}]} for role, text in turns]
    else:
        name = "input" if "responses" in path else "messages"
        items = [{"role": role, "content": text} for role, text in turns]
    for end in (1, 3, 5):
        body = {name: items[:end]} if "gemini" in path else {"model": "m", name: items[:end]}
        answer = echo.client.post(path, json=body, headers={"Authorization": f"Bearer {KEY}"})
        assert answer.status_code == 200, answer.text
    bodies = [body[name] for body in echo.bodies]
    assert bodies[1][:1] == bodies[0] and bodies[2][:3] == bodies[1]
    assert TOKEN in json.dumps(bodies[2][0]) and TOKEN not in json.dumps(bodies[2][1:])


@pytest.mark.parametrize("session", [(), (("X-Session-ID", "s1"),)])
def test_a_claude_chat_with_a_value_given_away_late_goes_on(chat, claude, session):
    first, later = GIVEN_AWAY["token"]
    history = chat(1, first=first, headers=session)
    history += [{"role": "user", "content": later}]
    answer = _ask(chat, history, model="claude-opus-5-6", headers=session, **ADAPTIVE)
    history.append({"role": "assistant", "content": answer.json()["content"]})
    chat(2, history, headers=session)
    assert not claude.refused
    assert len(list(signed_runs(claude.bodies[-1]))) == 3

