"""api/previous_turns.py: whose values a follow-up turn finds, for how long, and what a client is
told when there are none. In memory and in Redis, through the app with a stand-in provider."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import types

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api import previous_turns
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault, VaultStore
from tests.fake_redis import FakeRedisServer

ADA = "ada.berg@acme-corp.com"
BOB = "bob.lopez@acme-corp.com"
HEADER = "x-shield-previous-response"
KEY = "client-key-one"


@pytest.fixture(params=["memory", "redis"])
def store(request, monkeypatch):
    monkeypatch.setattr(previous_turns, "memory_store", previous_turns.ReplyCopies())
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
def talk(store, monkeypatch, httpx_mock):
    """talk(text, previous=..., **options) -> (reply text, header). The provider repeats what it got
    in all turns; its reply ids are resp_1, resp_2, ..."""
    for name, value in {
        "valid_virtual_keys_set": {KEY, "client-key-two"}, "UPSTREAM_API_KEY": "unused", "UPSTREAM_BASE_URL": "https://api.openai.com",
        "ENABLE_CANARY_TRIPWIRE": False, "ENABLE_SYNTHETIC_SWAPPING": True,
    }.items():  # fmt: skip
        monkeypatch.setattr(settings, name, value)
    said: list[str] = []

    def provider(request):
        import httpx

        body = json.loads(request.content)
        said.append(body["input"] if isinstance(body["input"], str) else json.dumps(body["input"]))
        reply = {"id": f"resp_{len(said)}", "object": "response", "status": "completed", "output": [
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": " / ".join(said)}]}
        ]}  # fmt: skip
        if body.get("stream"):
            events = [{"type": "response.created", "response": {**reply, "output": []}}, {"type": "response.completed", "response": reply}]
            return httpx.Response(200, text="".join(f"data: {json.dumps(e)}\n\n" for e in events), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=reply)

    httpx_mock.add_callback(provider, is_reusable=True, is_optional=True)

    with TestClient(proxy_main.app) as client:

        def ask(text, previous=None, key=KEY, headers=(), path="/v1/responses", **options):
            body = {"model": "m", "input": text, **({"previous_response_id": previous} if previous else {}), **options}
            answer = client.post(path, json=body, headers={"Authorization": f"Bearer {key}", **dict(headers)})
            if answer.status_code == 400:
                return answer.json()["error"], "refused"
            assert answer.status_code == 200, answer.text
            return answer.text, answer.headers.get(HEADER)

        ask.said = said
        yield ask


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_turns_two_and_three_find_the_values_of_turn_one(talk, mode, stream):
    ways = {"headers": {"X-Shield-Masking-Mode": mode}, "stream": stream}
    talk(f"mail {ADA}", **ways)
    text, header = talk(f"and mail {BOB}", "resp_1", **ways)
    assert f"mail {ADA} / and mail {BOB}" in text and header is None
    text, header = talk("who?", "resp_2", **ways)
    assert f"mail {ADA} / and mail {BOB} / who?" in text and header is None
    assert "acme-corp" not in "".join(talk.said)
    assert talk.said[0].split()[-1] != talk.said[1].split()[-1], "two values got one stand-in"


def test_two_follow_ups_of_one_reply_do_not_mix(talk):
    tag = {"headers": {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"}}
    talk("hello", **tag)
    talk(f"mail {ADA}", "resp_1", **tag)
    text, _ = talk(f"mail {BOB}", "resp_1", **tag)
    assert talk.said[1:] == ["mail [EMAIL_1]", "mail [EMAIL_1]"]
    assert ADA not in text and BOB in text


@pytest.mark.parametrize("stream", [False, True])
def test_a_reply_that_is_not_known_is_said_so_now_and_later(talk, caplog, stream):
    with caplog.at_level(logging.WARNING, previous_turns.__name__):
        assert talk("who?", "resp_from_before", stream=stream)[1] == "unknown"
        assert talk("and now?", "resp_1", stream=stream)[1] == "unknown"
    assert len(caplog.records) == 2 and "resp_" not in caplog.text


def test_an_earlier_turn_without_a_value_is_known(talk):
    talk("hello")
    assert talk("and now?", "resp_1")[1] is None


def test_another_key_or_role_finds_nothing(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    text, header = talk("who?", "resp_1", key="client-key-two")
    assert ADA not in text and header == "unknown"
    name = previous_turns.Turn(store, "k", "analyst", Vault())._name
    assert name("resp_1") != previous_turns.Turn(store, "k", "support", Vault())._name("resp_1")


def test_callers_without_a_key_are_not_mixed(talk, monkeypatch):
    monkeypatch.setattr(settings, "valid_virtual_keys_set", set())
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    talk(f"mail {ADA}", key="")
    text, header = talk("who?", "resp_1", key="")
    assert ADA not in text and header == "unknown"


@pytest.mark.parametrize("off", ["store", "setting"])
def test_nothing_is_kept_when_it_is_turned_off(talk, store, monkeypatch, off):
    if off == "setting":
        monkeypatch.setattr(settings, "KEEP_VALUES_FOR_NEXT_TURN", False)
    talk(f"mail {ADA}", **({"store": False} if off == "store" else {}))
    assert not previous_turns.memory_store._sessions and not (store.fake and store.fake.keys())
    assert talk("who?", "resp_1")[1] == "unknown"


def test_a_session_id_works_as_before(talk, store):
    with_session = {"headers": {"X-Session-ID": "s1"}}
    talk(f"mail {ADA}", **with_session)
    text, header = talk("who?", "resp_1", **with_session)
    assert f"mail {ADA} / who?" in text and header is None
    assert not previous_turns.memory_store._sessions
    assert not store.fake or not [key for key in store.fake.keys() if key.startswith("vault:reply:")]
    # A copy is not made of a session, so a later turn without the header is told.
    assert talk("who?", "resp_1")[1] == "unknown"


def test_a_session_that_starts_later_is_told_that_it_lacks_the_values(talk):
    with_session = {"headers": {"X-Session-ID": "s1"}}
    talk(f"mail {ADA}")
    text, header = talk("who?", "resp_1", **with_session)
    assert ADA not in text and header == "unknown"
    assert talk("and now?", "resp_2", **with_session)[1] == "unknown"
    # Nothing is missing after an earlier turn that held no value.
    talk.said.clear()
    talk.said.extend(["-"] * 9)
    talk("hello")
    assert talk(f"mail {ADA}", "resp_10", **with_session)[1] is None


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="STRUCTURAL_TAG numbers start again after an earlier turn that is not known")
def test_a_tag_of_an_unknown_turn_is_not_read_as_a_new_one(talk, store):
    tag = {"headers": {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"}}
    talk(f"mail {ADA}", store=False, **tag)
    text, header = talk(f"write {BOB}", "resp_1", **tag)
    assert header == "unknown" and f"mail {BOB}" not in text


def test_other_routes_are_left_alone(talk, store):
    chat = {"path": "/v1/chat/completions", "messages": []}
    talk(f"mail {ADA}", **chat)
    assert talk("who?", "resp_1", **chat)[1] is None
    assert not previous_turns.memory_store._sessions and not (store.fake and store.fake.keys())


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC", "STATELESS_CRYPTO"])
def test_modes_without_a_stored_mapping_are_left_alone(talk, store, monkeypatch, mode):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "x" * 32)  # HMAC needs one
    ways = {"headers": {"X-Shield-Masking-Mode": mode}}
    talk(f"mail {ADA}", **ways)
    assert talk("who?", "resp_1", **ways)[1] is None
    assert not previous_turns.memory_store._sessions and not (store.fake and store.fake.keys())


@pytest.mark.parametrize("elsewhere", [
    {"text": '{"previous_response_id": "resp_1"}'},
    {"text": "who?", "metadata": {"previous_response_id": "resp_1"}},
    {"text": [{"type": "function_call", "call_id": "c", "name": "f", "arguments": '{"previous_response_id": "resp_1"}'}]},
])  # fmt: skip
def test_the_id_is_read_from_its_own_place_only(talk, elsewhere):
    talk(f"mail {ADA}")
    text, header = talk(**elsewhere)
    assert ADA not in text and header is None


def test_a_copy_is_not_used_after_the_setting_is_turned_off(talk, monkeypatch):
    talk(f"mail {ADA}")
    monkeypatch.setattr(settings, "KEEP_VALUES_FOR_NEXT_TURN", False)
    text, header = talk("who?", "resp_1")
    assert ADA not in text and header == "unknown"


def test_a_copy_ends_after_its_lifetime(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    if store.fake:
        lifetimes = {key.split(":")[1]: store.fake.ttl(key) for key in store.fake.keys()}
        assert lifetimes == {"reply": settings.NEXT_TURN_VALUES_SECONDS, "turn-marker": 30 * 24 * 3600}
        return
    later = time.time() + settings.NEXT_TURN_VALUES_SECONDS + 1
    monkeypatch.setattr(vault_module, "time", types.SimpleNamespace(time=lambda: later, time_ns=time.time_ns))
    assert talk("who?", "resp_1")[1] == "refused"


def test_use_renews_the_lifetime(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    if store.fake:
        [key] = [key for key in store.fake.keys() if key.startswith("vault:reply:")]
        store.fake.ttls[key] = 5
        talk("who?", "resp_1")
        assert store.fake.ttl(key) == settings.NEXT_TURN_VALUES_SECONDS
        return
    clock = [time.time()]
    monkeypatch.setattr(vault_module, "time", types.SimpleNamespace(time=lambda: clock[0], time_ns=time.time_ns))
    for _ in range(3):
        clock[0] += settings.NEXT_TURN_VALUES_SECONDS * 0.7
        assert talk("who?", "resp_1")[1] is None


def test_the_copies_in_memory_have_a_limit_in_bytes():
    copies = previous_turns.ReplyCopies(max_bytes=3 * previous_turns._SLOT_BYTES + 3000)
    for name in "abc":
        copies.put(name, "k", b"x" * 1000)
    assert copies.read("a", "k")  # now "b" is the oldest
    copies.put("d", "k", b"x" * 1000)
    assert [bool(copies.read(name, "k")) for name in "abcd"] == [True, False, True, True]
    copies.put("d", "k", b"")  # in its own place
    assert copies.held_bytes == 3 * previous_turns._SLOT_BYTES + 2000
    copies.put("e", "k", b"x" * 1_000_000)  # larger than the limit: not kept, the others stay
    assert [bool(copies.read(name, "k")) for name in "ace"] == [True, True, False]
    assert copies.held_bytes == 3 * previous_turns._SLOT_BYTES + 2000 and len(copies._sessions) == 3
    copies.ttl_seconds = -1
    copies._evict_expired()
    assert copies.held_bytes == 0 and not copies._copies


def test_a_running_proxy_drops_old_copies_that_nobody_asks_for(store, monkeypatch):
    if store.fake:
        pytest.skip("Redis expires the key itself")
    copies = previous_turns.memory_store
    copies.put("a", "k", b"x")
    copies.ttl_seconds = -1
    monkeypatch.setattr(settings, "POLICIES_RELOAD_INTERVAL_SECONDS", 0.05)
    with TestClient(proxy_main.app):
        deadline = time.monotonic() + 5
        while copies._copies and time.monotonic() < deadline:
            time.sleep(0.02)
    assert not copies._copies and copies.held_bytes == 0


def test_a_copy_made_in_a_session_holds_no_values(talk, store):
    talk(f"mail {ADA}")
    talk(f"mail {BOB}", "resp_1", headers={"X-Session-ID": "s1"})
    if store.fake:
        copies = [value for key, value in store.fake.strings.items() if key.startswith("vault:reply:")]
    else:
        copies = [copy.decode() for copy in previous_turns.memory_store._copies.values()]
    assert len(copies) == 2 and sum(ADA in copy for copy in copies) == 1
    assert not any(BOB in copy for copy in copies)


def test_the_copies_in_memory_are_bounded(talk, store, monkeypatch):
    if store.fake:
        pytest.skip("Redis has its own limits")
    monkeypatch.setattr(previous_turns, "memory_store", previous_turns.ReplyCopies(max_capacity=2))
    for _ in range(4):
        talk(f"mail {ADA}")
    assert len(previous_turns.memory_store._sessions) == 2 and not store._sessions
    assert talk("who?", "resp_4")[1] is None


def test_a_store_that_fails_does_not_stop_the_request(talk, store, monkeypatch, caplog):
    if not store.fake:
        pytest.skip("only Redis can fail")
    talk(f"mail {ADA}")

    def broken(*args, **kwargs):
        raise ConnectionError(f"GET {ADA}")

    monkeypatch.setattr(store.fake, "get", broken)
    monkeypatch.setattr(store.fake, "setex", broken)
    text, header = talk(f"mail {BOB}", "resp_1")
    assert BOB in text and ADA not in text and header == "unknown"
    assert "ConnectionError" in caplog.text and ADA not in caplog.text


@pytest.mark.parametrize("stream", [False, True])
def test_a_store_that_does_not_answer_is_asked_once_and_then_left_alone(talk, store, monkeypatch, caplog, stream):
    if not store.fake:
        pytest.skip("only Redis can be slow")
    talk(f"mail {ADA}")
    monkeypatch.setattr(previous_turns, "_STORE_WAIT_SECONDS", 0.2)
    asked = []

    async def hang(*args):
        asked.append(args)
        await asyncio.sleep(30)

    monkeypatch.setattr(previous_turns.Turn, "_read", hang)
    monkeypatch.setattr(previous_turns.Turn, "_write", hang)
    started = time.perf_counter()
    assert talk("who?", "resp_1", stream=stream)[1] == "unknown"  # `_read` waits, `_write` is not tried
    talk("hello", stream=stream)
    assert talk("who?", "resp_3", stream=stream)[1] == "unknown"
    assert len(asked) == 1 and time.perf_counter() - started < 5
    assert [r.levelname for r in caplog.records if r.name == previous_turns.__name__] == ["WARNING"]

    monkeypatch.setattr(previous_turns, "_paused_until", 0.0)  # the pause is over
    talk("hello", stream=stream)  # now `_write` waits
    assert len(asked) == 2


def test_the_store_is_given_one_second():
    assert previous_turns._STORE_WAIT_SECONDS == 1.0


async def test_a_streamed_reply_is_kept_before_its_id_goes_out(store, monkeypatch):
    event = b'data: {"type": "response.created", "response": {"id": "resp_a"}}\r\n\r\n'

    async def provider():
        for at in range(0, len(event), 7):
            yield event[at : at + 7]

    turn = previous_turns.Turn(store, "k", "r", Vault())
    turn.scanned({})
    sent = b""
    async for piece in turn.watch(provider()):
        sent += piece
        if b'}}\r\n' in sent:
            assert await turn._read(turn._name("resp_a"))
    assert sent == event

    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 20)  # a longer line is not gathered
    turn = previous_turns.Turn(store, "k2", "r", Vault())
    turn.scanned({})
    assert b"".join([piece async for piece in turn.watch(provider())]) == event
    assert not await turn._read(turn._name("resp_a"))


@pytest.mark.parametrize("values, inline", [(5, True), (2000, False), (0, True)])
async def test_a_large_copy_is_written_off_the_event_loop_and_once_a_stream(store, monkeypatch, values, inline):
    vault = Vault()
    vault.synthetic = False
    for number in range(values):
        vault.get_or_create_token(f"user{number}@acme-corp.com", "EMAIL")
    threads, dumps = [], previous_turns.jsonio.dumps

    def noted(value):
        threads.append(threading.current_thread())
        return dumps(value)

    monkeypatch.setattr(previous_turns.jsonio, "dumps", noted)

    async def provider():
        for kind in ("created", "in_progress", "completed"):
            yield f'data: {{"type": "response.{kind}", "response": {{"id": "resp_a"}}}}\n\n'.encode()

    turn = previous_turns.Turn(store, "k", "r", vault)
    turn.scanned({})
    async for _ in turn.watch(provider()):
        pass
    assert [thread is threading.current_thread() for thread in threads] == [inline]
    copy = await turn._read(turn._name("resp_a"))
    assert (len(copy) <= previous_turns._INLINE_BYTES) is inline
    assert await turn._marked(turn._marker_name("resp_a")) is bool(values)
    later = previous_turns.Turn(store, "k", "r", Vault())
    await later.load(b'{"previous_response_id": "resp_a"}')
    assert later._vault.token_to_original == vault.token_to_original


@pytest.mark.parametrize("value, count", [("\x01" * 300, 9), ("\U0001f600" * 300, 9), ("a", 500), ("x" * 3000, 1)])
def test_a_copy_that_passes_the_limit_is_seen_as_large(value, count):
    vault = Vault()
    for number in range(count):
        vault.get_or_create_token(f"{value}{number}", "PASSWORD")
        vault.known_values.add(f"{value}{number}", "PASSWORD")
    copy = previous_turns._copy_of(vault, True)
    assert previous_turns._is_large(vault) or len(copy) <= previous_turns._INLINE_BYTES


_BACKSLASH = chr(92)
_KEY_FILE = (("A" * 64 + _BACKSLASH + "n") * 30)[:-2]  # as JSON writes the lines of a key


@pytest.mark.parametrize("value", ["\x01" * 500, _BACKSLASH * 4000, _KEY_FILE, _BACKSLASH + "u00fcber"], ids=["control", "backslashes", "key", "word"])
@pytest.mark.parametrize("count", [1, 8, 30])
def test_the_estimate_is_never_below_a_copy_with_values_as_json_writes_them(monkeypatch, value, count):
    vault, values = Vault(), [f"{value}{number}" for number in range(count)]
    for one in values:
        vault.get_or_create_token(one, "PASSWORD")
        vault.known_values.add(one, "PASSWORD")
    vault.note_json_written(values)
    monkeypatch.setattr(previous_turns, "_INLINE_BYTES", len(previous_turns._copy_of(vault, True)) - 1)
    assert previous_turns._is_large(vault)


def test_how_values_were_written_counts_for_the_size_by_itself():
    vault = Vault()
    vault.note_json_written([f"{_KEY_FILE}{number}" for number in range(40)])
    assert len(previous_turns._copy_of(vault, True)) > previous_turns._INLINE_BYTES
    assert previous_turns._is_large(vault)


def test_a_value_known_by_its_label_and_a_sent_url_are_copied(talk):
    talk(f"password: kX9-blue7Q and https://files.example.com/u/{ADA}/list")
    text, _ = talk("I typed kX9-blue7Q", "resp_1")
    assert "kX9-blue7Q" not in talk.said[1]
    assert f"https://files.example.com/u/{ADA}/list" in text and "I typed kX9-blue7Q" in text


def _lose_copies(store):
    """What a lifetime that ended, a full memory or a full Redis leaves: the markers."""
    if store.fake:
        for key in [key for key in store.fake.keys() if key.startswith("vault:reply:")]:
            store.fake.delete(key)
    else:
        for place in list(previous_turns.memory_store._sessions):
            previous_turns.memory_store._drop(place)


def _markers(store):
    if store.fake:
        return [key for key in store.fake.keys() if key.startswith("vault:turn-marker:")]
    return list(previous_turns.memory_store.markers._sessions)


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_a_turn_whose_values_are_gone_is_refused(talk, store, caplog, mode, stream):
    ways = {"headers": {"X-Shield-Masking-Mode": mode}, "stream": stream}
    talk(f"mail {ADA}", **ways)
    talk("hello", "resp_1", **ways)  # holds the value of the turn before it
    _lose_copies(store)
    for previous in ("resp_1", "resp_2"):
        error, outcome = talk(f"mail {BOB}", previous, **ways)
        assert outcome == "refused" and len(talk.said) == 2, "the request went to the provider"
        assert (error["type"], error["param"], error["code"]) == ("invalid_request_error", "previous_response_id", "earlier_turn_expired")
        for word in ("Start a new conversation", f"{settings.NEXT_TURN_VALUES_SECONDS} seconds", "NEXT_TURN_VALUES_SECONDS", "EXPIRED_TURN_POLICY=answer"):
            assert word in error["message"]
        assert not any(value in error["message"] + caplog.text for value in (previous, ADA, BOB))
    # A session that starts later does not hide the loss.
    assert talk("who?", "resp_1", headers={"X-Session-ID": "s1"})[1] == "refused"


def test_the_operator_can_have_such_a_request_answered(talk, store, monkeypatch):
    monkeypatch.setattr(settings, "EXPIRED_TURN_POLICY", "answer")
    talk(f"mail {ADA}")
    _lose_copies(store)
    text, header = talk("who?", "resp_1")
    assert ADA not in text and header == "unknown"
    assert talk("who?", "resp_1", headers={"X-Session-ID": "s1"})[1] == "unknown"


def test_only_a_turn_with_values_leaves_a_marker(talk, store, monkeypatch):
    talk("hello")
    talk(f"mail {ADA}", store=False)
    talk(f"mail {ADA}", headers={"X-Session-ID": "s1"})
    monkeypatch.setattr(settings, "KEEP_VALUES_FOR_NEXT_TURN", False)
    talk(f"mail {ADA}")
    assert not _markers(store)
    monkeypatch.setattr(settings, "KEEP_VALUES_FOR_NEXT_TURN", True)
    _lose_copies(store)
    assert talk("and now?", "resp_1")[1] == "unknown"
    talk(f"mail {ADA}")
    assert len(_markers(store)) == 1
    monkeypatch.setattr(settings, "KEEP_VALUES_FOR_NEXT_TURN", False)  # markers are not read either
    _lose_copies(store)
    assert talk("who?", "resp_6")[1] == "unknown"


def test_another_key_does_not_learn_that_the_turn_exists(talk, store):
    talk(f"mail {ADA}")
    _lose_copies(store)
    assert talk("who?", "resp_1", key="client-key-two")[1] == "unknown"
    assert talk("who?", "resp_1")[1] == "refused"


def test_a_marker_holds_no_id_and_no_value_and_needs_the_key_of_the_proxy(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    [marker] = _markers(store)
    assert len(marker.split(":")[-1]) == 64 and not (store.fake and store.fake.strings[marker] != "1")
    turn = previous_turns.Turn(store, "k", "r", Vault())
    names = {turn._name("resp_1"), turn._marker_name("resp_1")}
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "another-key-of-this-proxy-0123456789")
    assert len(names | {turn._marker_name("resp_1")}) == 3


def test_a_marker_ends_too(talk, store, monkeypatch):
    monkeypatch.setattr(settings, "NEXT_TURN_VALUES_SECONDS", 50)
    monkeypatch.setattr(settings, "EXPIRED_TURN_MARKER_SECONDS", 60)
    talk(f"mail {ADA}")
    _lose_copies(store)
    if store.fake:
        assert store.fake.ttl(_markers(store)[0]) == 60
        return
    clock = [time.time() + 40]
    for module in (previous_turns, vault_module):
        monkeypatch.setattr(module, "time", types.SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic, time_ns=time.time_ns))
    assert talk("who?", "resp_1")[1] == "refused"
    clock[0] += 30  # to have been read did not renew it
    assert talk("who?", "resp_1")[1] == "unknown"
    previous_turns.memory_store._evict_expired()
    assert not _markers(store)


def test_the_markers_in_memory_are_bounded():
    markers = previous_turns.Markers(2)
    for name in "abac":  # "a" again: "b" is now the oldest
        markers.put(name, "k", 60)
    assert [markers.has(name, "k") for name in "abc"] == [True, False, True]


@pytest.mark.parametrize("configured", [True, False])
def test_a_caller_that_writes_much_does_not_push_out_the_markers_of_another(talk, store, monkeypatch, configured):
    if store.fake:
        pytest.skip("Redis has its own limits")
    monkeypatch.setattr(previous_turns.memory_store, "markers", previous_turns.Markers(20))
    if not configured:  # each caller sends a provider key of its own
        monkeypatch.setattr(settings, "valid_virtual_keys_set", set())
        monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    quiet, busy = ("client-key-two", KEY) if configured else ("sk-proj-quiet-caller-0123456789", "sk-proj-busy-caller-0123456789")
    talk(f"mail {ADA}", key=quiet)
    markers = previous_turns.memory_store.markers
    talk(f"mail {ADA}", key=busy)
    busy_id = list(markers._key_tenant.values())[-1]
    for number in range(500):
        markers.put(f"n{number}", busy_id, 60 * 60)
        assert len(markers._sessions) <= 20
    talk(f"mail {ADA}", key=busy)
    assert len(markers._sessions) == 20
    _lose_copies(store)
    assert talk("who?", "resp_1", key=quiet)[1] == "refused"


def test_callers_share_the_markers_fairly(monkeypatch):
    monkeypatch.setattr(settings, "valid_virtual_keys_set", set())
    markers = previous_turns.Markers(20)
    for number in range(30):
        markers.put(f"q{number}", "quiet", 60)
    for number in range(500):
        markers.put(f"b{number}", "busy", 60)
    held = [sum(markers.has(f"{letter}{number}", key) for number in range(500)) for letter, key in (("q", "quiet"), ("b", "busy"))]
    assert held == [10, 10] and markers.has("q29", "quiet") and not markers.has("q19", "quiet")


@pytest.mark.parametrize("configured", [True, False])
def test_callers_share_the_bytes_of_the_copies_fairly(monkeypatch, configured):
    from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

    quiet, busy = get_virtual_key_id(KEY), get_virtual_key_id("client-key-two")
    monkeypatch.setattr(settings, "valid_virtual_keys_set", {KEY, "client-key-two"} if configured else set())
    slot = previous_turns._SLOT_BYTES
    copies = previous_turns.ReplyCopies(max_bytes=10 * (slot + 1000))
    for number in range(3):  # more copies than the busy caller will have, but fewer bytes
        copies.put(f"q{number}", quiet, b"x" * 1000)
    for number in range(50):
        copies.put(f"b{number}", busy, b"x" * (3 * (slot + 1000) - slot))
        assert copies.held_bytes <= copies.max_bytes
    assert all(copies.read(f"q{number}", quiet) for number in range(3))
    assert [number for number in range(50) if copies.read(f"b{number}", busy)] == [48, 49]
    assert copies.held_bytes == sum(copies._bytes_of.values()) == 9 * (slot + 1000)
    copies.ttl_seconds = -1
    copies._evict_expired()
    assert copies.held_bytes == 0 and not copies._bytes_of


def test_a_marker_that_cannot_be_read_does_not_refuse(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    _lose_copies(store)

    async def broken(*args):
        raise ConnectionError

    monkeypatch.setattr(previous_turns.Turn, "_marked", broken)
    assert talk("who?", "resp_1")[1] == "unknown"


def test_the_values_of_a_turn_live_longer_than_a_session(monkeypatch):
    monkeypatch.setattr(settings, "SESSION_TTL_SECONDS", 5)
    assert previous_turns.ReplyCopies().ttl_seconds == settings.NEXT_TURN_VALUES_SECONDS == 8 * 3600
    assert VaultStore().ttl_seconds == 5


def test_a_count_is_not_refused(talk, store):
    talk(f"mail {ADA}")
    _lose_copies(store)
    assert talk("who?", "resp_1", path="/v1/responses/input_tokens")[1] == "unknown"
    assert talk("who?", "resp_1", path="/v1/responses/compact")[1] == "refused"


@pytest.mark.parametrize("call", ["_marked", "_mark"])
def test_a_marker_call_that_hangs_ends_at_the_limit(talk, store, monkeypatch, call):
    talk(f"mail {ADA}")
    _lose_copies(store)
    monkeypatch.setattr(previous_turns, "_STORE_WAIT_SECONDS", 0.2)
    asked = []

    async def hang(*args):
        asked.append(args)
        await asyncio.sleep(30)

    monkeypatch.setattr(previous_turns.Turn, call, hang)
    started = time.perf_counter()
    if call == "_marked":
        for _ in range(2):  # the second one is not tried: the store is left alone for a while
            assert talk("who?", "resp_1")[1] == "unknown"
    else:
        for _ in range(2):
            assert talk(f"mail {ADA}")[1] is None
    assert len(asked) == 1 and time.perf_counter() - started < 5


def test_the_marker_is_written_before_the_copy(talk, store, monkeypatch):
    async def broken(*args):
        raise ConnectionError

    with monkeypatch.context() as patch:
        patch.setattr(previous_turns.Turn, "_write", broken)
        talk(f"mail {ADA}")
    monkeypatch.setattr(previous_turns, "_paused_until", 0.0)
    assert talk("who?", "resp_1")[1] == "refused"


def test_a_marker_lives_at_least_as_long_as_the_copy(talk, store, monkeypatch):
    monkeypatch.setattr(settings, "EXPIRED_TURN_MARKER_SECONDS", 1)
    talk(f"mail {ADA}")
    [marker] = _markers(store)
    left = store.fake.ttl(marker) if store.fake else previous_turns.memory_store.markers.ttl_seconds
    assert left > settings.NEXT_TURN_VALUES_SECONDS - 60


def test_a_session_turn_that_leaves_a_copy_leaves_no_marker(talk, store):
    talk(f"mail {ADA}")
    talk(f"mail {BOB}", "resp_1", headers={"X-Session-ID": "s1"})
    assert len(_markers(store)) == 1


def test_a_refusal_logs_the_address_without_its_values(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    _lose_copies(store)
    url_scan = proxy_main.url_scan
    logged, handle = [], url_scan.LogStateMiddleware.__call__

    async def watched(self, scope, receive, send):
        await handle(self, scope, receive, send)
        logged.append(url_scan.logged_target(scope["state"], "as sent"))

    monkeypatch.setattr(url_scan.LogStateMiddleware, "__call__", watched)
    assert talk("who?", "resp_1", path=f"/v1/responses?user={BOB}")[1] == "refused"
    [target] = logged
    assert "v1/responses" in target and BOB not in target
