"""api/previous_turns.py: whose values a follow-up turn finds, for how long, and what a client is
told when there are none. In memory and in Redis, through the app with a stand-in provider."""

from __future__ import annotations

import json
import logging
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
    monkeypatch.setattr(previous_turns, "memory_store", VaultStore())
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
        said.append(body["input"])
        reply = {"id": f"resp_{len(said)}", "object": "response", "status": "completed", "output": [
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": " / ".join(said)}]}
        ]}  # fmt: skip
        if body.get("stream"):
            events = [{"type": "response.created", "response": {**reply, "output": []}}, {"type": "response.completed", "response": reply}]
            return httpx.Response(200, text="".join(f"data: {json.dumps(e)}\n\n" for e in events), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=reply)

    httpx_mock.add_callback(provider, is_reusable=True, is_optional=True)

    with TestClient(proxy_main.app) as client:

        def ask(text, previous=None, key=KEY, headers=(), **options):
            body = {"model": "m", "input": text, **({"previous_response_id": previous} if previous else {}), **options}
            answer = client.post("/v1/responses", json=body, headers={"Authorization": f"Bearer {key}", **dict(headers)})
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


def test_a_reply_that_is_not_known_is_said_so_now_and_later(talk, caplog):
    with caplog.at_level(logging.WARNING, previous_turns.__name__):
        assert talk("who?", "resp_from_before")[1] == "unknown"
        assert talk("and now?", "resp_1")[1] == "unknown"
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


def test_a_copy_ends_after_its_lifetime(talk, store, monkeypatch):
    talk(f"mail {ADA}")
    if store.fake:
        assert [store.fake.ttl(key) for key in store.fake.keys()] == [settings.SESSION_TTL_SECONDS]
        return
    later = time.time() + settings.SESSION_TTL_SECONDS + 1
    monkeypatch.setattr(vault_module, "time", types.SimpleNamespace(time=lambda: later, time_ns=time.time_ns))
    assert talk("who?", "resp_1")[1] == "unknown"


def test_the_copies_in_memory_are_bounded(talk, store, monkeypatch):
    if store.fake:
        pytest.skip("Redis has its own limits")
    monkeypatch.setattr(previous_turns, "memory_store", VaultStore(max_capacity=2))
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


def test_a_value_known_by_its_label_and_a_sent_url_are_copied(talk):
    talk(f"password: kX9-blue7Q and https://files.example.com/u/{ADA}/list")
    text, _ = talk("I typed kX9-blue7Q", "resp_1")
    assert "kX9-blue7Q" not in talk.said[1]
    assert f"https://files.example.com/u/{ADA}/list" in text and "I typed kX9-blue7Q" in text
