"""STORED_VALUES_ENCRYPTION_KEYS: the real values in Redis are encrypted with the operator's own key.

What the store holds is read as text, so a value in clear anywhere (a content, a field name) fails the
test. The keys change while a session and a conversation live, and values stored in clear text before stay
readable and are encrypted when they are used again.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import subprocess
import sys

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.policy_file import PolicyFileError, read_policies
from llm_shield_proxy.engines import stored_values
from llm_shield_proxy.engines.stored_values import Place, SessionFields
from llm_shield_proxy.engines.vault import RedisVaultStore
from llm_shield_proxy.security import circuit_breaker, vault_client
from llm_shield_proxy.security.stored_values_keys import parse
from tests.fake_redis import FakeRedisServer
from tests.test_a_follow_up_turn_finds_its_values import ADA, BOB, store, talk  # noqa: F401  (fixtures)
from tests.test_stored_values_can_be_deleted import delete  # noqa: F401  (fixture)

OLD, NEW = secrets.token_hex(32), secrets.token_hex(32)
PASSWORD = "hunter2pass"
URL = "https://files.example/ada.berg"
FOUND_WITH = ({"a"}, ("b",), 1)


@pytest.fixture(autouse=True)
def forget_the_last_warning(monkeypatch):
    monkeypatch.setattr(stored_values, "_warned_at", -1000.0)


@pytest.fixture
def use(monkeypatch):
    """use(keys): what the setting holds from now on."""
    return lambda keys: monkeypatch.setattr(settings, "STORED_VALUES_ENCRYPTION_KEYS", keys)


@pytest.fixture(params=["fake", "real"])
def redis_store(request):
    """A store on the fake server, and on a real one where CI gives one. `everything()` is what it holds, as text."""
    if request.param == "fake":
        server = FakeRedisServer()
        made = RedisVaultStore("redis://fake")
        made._sync_client, made._async_client = server.sync_client(), server.async_client()
        made.everything = server.everything
        yield made
        return
    url = os.environ.get("SHIELD_TEST_REDIS_URL")
    if not url:
        pytest.skip("SHIELD_TEST_REDIS_URL is not set; no real Redis server available")
    made = RedisVaultStore(url)
    client = made.sync_client
    prefix = f"tenant-{secrets.token_hex(4)}"
    made.tenant = prefix
    made.everything = lambda: json.dumps([[key, client.hgetall(key)] for key in client.keys(f"vault:v2:{prefix}:*")])
    yield made
    for key in client.keys(f"vault:v2:{prefix}:*"):
        client.delete(key)


def _open(redis_store, session="chat-1"):
    return redis_store.get_vault(session, getattr(redis_store, "tenant", "tenant"))


def _fill(vault):
    """One value of each kind that a session keeps. The stand-ins of the first two."""
    restorable = vault.get_or_create_token(ADA, "EMAIL")
    one_way = vault.get_or_create_one_way_token(BOB, "EMAIL")
    vault.own_urls_changed([URL], [])
    vault.note_json_written([ADA])
    vault.save_known({PASSWORD: "PASSWORD"}, ("x", {"y"}, 1))
    return restorable, one_way


def _holds_all(vault, restorable, one_way):
    assert vault.rehydrate(f"to {restorable}") == f"to {ADA}"
    assert vault.rehydrate(f"to {one_way}") == f"to {one_way}"
    assert vault.get_or_create_token(ADA, "EMAIL") == restorable
    assert vault.get_or_create_one_way_token(BOB, "EMAIL") == one_way
    assert vault.own_urls.listed() == [URL]
    assert vault.json_written == {ADA}
    assert list(vault.stored_known) == [PASSWORD]


def _in_clear(redis_store):
    held = redis_store.everything()
    return [value for value in (ADA, BOB, PASSWORD, URL) if value in held]


def test_no_value_of_a_session_is_in_clear(redis_store, use):
    use(NEW)
    stand_ins = _fill(_open(redis_store))
    assert _in_clear(redis_store) == []
    _holds_all(_open(redis_store), *stand_ins)
    _holds_all(asyncio.run(redis_store.get_vault_async("chat-1", getattr(redis_store, "tenant", "tenant"))), *stand_ins)


def test_without_the_setting_nothing_changes(redis_store, use):
    use(None)
    _fill(_open(redis_store))
    assert _in_clear(redis_store) == [ADA, BOB, PASSWORD, URL]
    assert "enc1:" not in redis_store.everything()


def test_values_stored_before_are_read_and_then_encrypted(redis_store, use):
    use("")
    stand_ins = _fill(_open(redis_store))
    use(NEW)
    _holds_all(_open(redis_store), *stand_ins)
    assert _in_clear(redis_store) == []
    _holds_all(_open(redis_store), *stand_ins)


def test_a_key_is_changed_while_a_session_lives(redis_store, use):
    use(OLD)
    stand_ins = _fill(_open(redis_store))
    use(f"{OLD},{NEW}")  # every replica learns the new key first
    _holds_all(_open(redis_store), *stand_ins)
    use(f" {NEW} , {OLD} ")
    _holds_all(_open(redis_store), *stand_ins)
    use(NEW)  # the session was used since, so nothing is left under the old key
    _holds_all(_open(redis_store), *stand_ins)


@pytest.mark.parametrize(
    "before, after",
    [(OLD, f"none,{OLD}"), (None, NEW), (OLD, f"{NEW},{OLD}"), (f"none,{NEW}", NEW), (NEW, f"none,{NEW}")],
    ids=["back to clear", "on", "new key", "second replica on", "second replica not yet"],
)
def test_the_last_record_of_a_known_value_is_the_one_that_is_read(redis_store, use, before, after):
    """A value found under other detector settings is written again. An older record in another form must not win,
    or the value is no longer known and a later message with it is sent as written."""
    use(before)
    first = _open(redis_store)
    first.save_known({PASSWORD: "PASSWORD"}, ("x", {"y"}, 1))
    use(after)
    second = _open(redis_store)
    second.save_known({PASSWORD: "PASSWORD"}, ("x", {"y"}, 2))
    newest = second.stored_known[PASSWORD]
    for _ in range(2):
        assert _open(redis_store).stored_known == {PASSWORD: newest}
    fields = redis_store.sync_client.hgetall(second._redis_key)
    assert len([name for name in fields if name.startswith(("k:", "k#"))]) == 1


def test_encrypting_again_does_not_replace_a_newer_record(use):
    """A replica that does not know the key wrote the clear one, before or after: the encrypted one stays."""
    server = FakeRedisServer()
    client = server.sync_client()
    use(NEW)
    fields = SessionFields("s")
    name, newer = fields.stored("k:" + PASSWORD, "newer:PASSWORD")
    client.hset("s", mapping={"k:" + PASSWORD: "older:PASSWORD", name: newer})
    clear, _, outdated = fields.read(client.hgetall("s"))
    assert clear == {"k:" + PASSWORD: "newer:PASSWORD"}
    made = RedisVaultStore("redis://fake")
    made._sync_client = client
    made._encrypt_again("s", outdated, fields)
    assert client.hgetall("s") == {name: newer}


def test_replicas_can_learn_the_key_before_one_of_them_encrypts(redis_store, use):
    use(f"none,{NEW}")
    stand_ins = _fill(_open(redis_store))
    assert _in_clear(redis_store) == [ADA, BOB, PASSWORD, URL]
    use(NEW)
    _holds_all(_open(redis_store), *stand_ins)
    use(f"none,{NEW}")  # a replica that still has the first step
    _holds_all(_open(redis_store), *stand_ins)
    assert _in_clear(redis_store) == []  # it does not put them back in clear


def test_a_dropped_url_goes_under_each_name_it_can_have(redis_store, use):
    use(OLD)
    vault = _open(redis_store)
    vault.own_urls_changed([URL], [])
    use(f"{NEW},{OLD}")
    _open(redis_store).own_urls_changed(["https://b.example"], [URL])
    assert _open(redis_store).own_urls.listed() == ["https://b.example"]


def test_a_value_whose_key_is_gone_stays_a_stand_in(redis_store, use, caplog):
    use(OLD)
    restorable, _ = _fill(_open(redis_store))
    use(NEW)
    with caplog.at_level(logging.WARNING):
        vault = _open(redis_store)
        _open(redis_store)
    assert vault.rehydrate(restorable) == restorable
    # Never given to another value, and the value gets a stand-in of its own.
    again = vault.get_or_create_token(ADA, "EMAIL")
    assert again != restorable and _open(redis_store).rehydrate(again) == ADA
    said = [r.getMessage() for r in caplog.records if "cannot be decrypted" in r.getMessage()]
    assert len(said) == 1
    assert not any(part in caplog.text for part in (ADA, OLD, NEW, "chat-1", restorable))


def test_two_requests_that_find_one_value_get_one_stand_in(redis_store, use):
    use(NEW)
    first, second = _open(redis_store), _open(redis_store)
    assert first.get_or_create_token(ADA, "EMAIL") == second.get_or_create_token(ADA, "EMAIL")
    assert redis_store.sync_client.hget(first._redis_key, "n") == "1"


def test_a_session_deleted_meanwhile_does_not_come_back(redis_store, use):
    use(None)
    vault = _open(redis_store)
    _fill(vault)
    use(NEW)
    raw = redis_store.sync_client.hgetall(vault._redis_key)
    *_, outdated = redis_store._build("chat-1", vault.virtual_key_id, vault._redis_key, raw, None)
    assert outdated
    assert redis_store.clear_session("chat-1", vault.virtual_key_id)
    redis_store._encrypt_again(vault._redis_key, outdated, stored_values.SessionFields(vault._redis_key))
    assert redis_store.sync_client.exists(vault._redis_key) == 0


def test_a_value_written_meanwhile_is_kept(use, monkeypatch):
    """Another request adds a value between the read and the write: the transaction is tried again."""
    server = FakeRedisServer()
    made = RedisVaultStore("redis://fake")
    made._sync_client = server.sync_client()
    use(None)
    vault = made.get_vault("chat-1", "tenant")
    token = vault.get_or_create_token(ADA, "EMAIL")
    use(NEW)
    hmget, late = server.hmget, []

    def and_a_write(key, fields):
        if not late:
            late.append(made.sync_client.hset(key, "t:late", "r:EMAIL:late@example.org"))
        return hmget(key, fields)

    monkeypatch.setattr(server, "hmget", and_a_write)
    made.get_vault("chat-1", "tenant")
    assert server.hashes[vault._redis_key]["t:" + token].startswith("enc1:")
    assert made.get_vault("chat-1", "tenant").rehydrate("late") == "late@example.org"


def test_what_is_encrypted_opens_only_in_its_own_place():
    keys = parse(NEW)
    sealed = Place("vault:v2:tenant:chat-1", keys).seal(ADA, "t:x")
    assert Place("vault:v2:tenant:chat-1", keys).open(sealed, "t:x") == ADA
    assert Place("vault:v2:tenant:chat-2", keys).open(sealed, "t:x") is None
    assert Place("vault:v2:tenant:chat-1", keys).open(sealed, "t:y") is None
    assert Place("vault:v2:tenant:chat-1", parse(OLD)).open(sealed, "t:x") is None
    for damaged in (sealed[:-4], sealed[:20], sealed + "!", "enc1:", "enc1::", sealed.replace("=", "") + "A"):
        assert Place("vault:v2:tenant:chat-1", keys).open(damaged, "t:x") is None
    assert Place("p", keys).seal(ADA) != Place("p", keys).seal(ADA)
    assert Place("p", keys).open(Place("p", keys).seal("half \ud83d of a pair")) == "half \ud83d of a pair"


def test_a_version_that_does_not_know_the_form_restores_nothing_wrong(redis_store, use):
    """What 1.17.0 reads from an encrypted hash: no value, and no error."""
    from llm_shield_proxy.engines.vault import _parse_redis_vault

    use(NEW)
    vault = _open(redis_store)
    _fill(vault)
    state, reserved, _ = _parse_redis_vault(redis_store.sync_client.hgetall(vault._redis_key), None)
    assert state["token_to_original"] == {} and state["stored_known"] == {} and state["json_written"] == []


@pytest.fixture
def held(store):  # noqa: F811
    if not store.fake:
        pytest.skip("in memory nothing is encrypted")
    return store.fake.everything


def test_a_follow_up_turn_and_its_copy(held, talk, use):  # noqa: F811
    use(OLD)
    talk(f"mail {ADA}")
    assert ADA not in held()
    text, header = talk("who?", "resp_1")
    assert ADA in text and header is None
    use(f"{NEW},{OLD}")
    text, header = talk("who?", "resp_2")
    assert ADA in text and header is None
    use(NEW)  # resp_2 was written again under the new key when it was used
    text, header = talk("who?", "resp_2")
    assert ADA in text and header is None


def test_a_copy_from_before_is_read_and_then_encrypted(held, talk, use):  # noqa: F811
    use(None)
    talk(f"mail {ADA}")
    assert ADA in held()
    use(NEW)
    text, _ = talk("who?", "resp_1")
    assert ADA in text and ADA not in held()


def test_a_copy_that_is_used_in_a_session_is_encrypted_too(held, talk, use):  # noqa: F811
    use(None)
    talk(f"mail {ADA}")
    assert ADA in held()
    use(NEW)
    talk("who?", "resp_1", headers={"X-Session-ID": "chat-1"}, store=False)
    assert ADA not in held()


def test_a_turn_whose_key_is_gone_is_refused_as_an_expired_one(held, talk, use):  # noqa: F811
    use(OLD)
    talk(f"mail {ADA}")
    use(NEW)
    error, status = talk("who?", "resp_1")
    assert status == "refused" and error["code"] == "earlier_turn_expired"


@pytest.mark.parametrize("keys_at_the_delete", [OLD, f"{NEW},{OLD}", NEW, None], ids=["same", "both", "gone", "off"])
def test_stored_values_can_be_deleted_whatever_the_key(held, talk, delete, use, keys_at_the_delete):  # noqa: F811
    use(OLD)
    talk(f"mail {ADA}")
    talk(f"and {BOB}", "resp_1")
    talk("thanks", "resp_2")
    talk(f"mail {ADA}", headers={"X-Session-ID": "chat-1"})
    use(keys_at_the_delete)
    assert delete("chat-1", "resp_3") == (200, {"session_deleted": True, "turns_deleted": 3})
    assert "vault:reply:" not in held() and "vault:v2:" not in held()


@pytest.mark.parametrize(
    "value, says",
    [
        ("not-a-key", "entry number 1 is not a 256-bit key"),
        (f"{NEW},{OLD[:-2]}", "entry number 2 is not a 256-bit key"),
        (f"{NEW},none", "entry number 2 is not a 256-bit key"),
        ("00" * 32, "entry number 1 is one byte repeated"),
        (f"none,{'ab' * 32}", "entry number 2 is one byte repeated"),
        (" , ", "it has commas and no key"),
    ],
    ids=["no key", "short", "none at the end", "zeros", "one byte", "only commas"],
)
def test_a_key_that_cannot_be_used_stops_the_start(value, says, tmp_path):
    with pytest.raises(ValueError, match=says) as caught:
        parse(value)
    env = {**os.environ, "STORED_VALUES_ENCRYPTION_KEYS": value, "PORT": "0"}
    done = subprocess.run(
        [sys.executable, "-m", "llm_shield_proxy.cli"], cwd=tmp_path, env={**env, "PYTHONPATH": os.getcwd()},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    output = done.stdout + done.stderr
    assert done.returncode != 0 and "STORED_VALUES_ENCRYPTION_KEYS" in output and says in output, output[-1500:]
    for part in value.split(","):
        assert part.strip() in ("", "none") or (part not in output and part not in str(caught.value))


@pytest.mark.parametrize("value", [OLD[:-1], f"{NEW};{OLD}", f"{NEW},{OLD[:-2]}"], ids=["short", "semicolon", "second one short"])
def test_a_refused_key_is_not_printed_when_uvicorn_starts_the_app(value, tmp_path):
    done = subprocess.run(
        [sys.executable, "-c", "import llm_shield_proxy.api.main"], cwd=tmp_path,
        env={**os.environ, "STORED_VALUES_ENCRYPTION_KEYS": value, "PYTHONPATH": os.getcwd()},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    output = done.stdout + done.stderr
    assert done.returncode != 0 and "is not a 256-bit key" in output
    assert not [key for key in (NEW, OLD) if key[:8] in output or key[-10:-2] in output]


def test_the_list_can_come_from_vault_and_a_bad_one_there_changes_nothing(use, monkeypatch, caplog):
    use(None)
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
    held = {"STORED_VALUES_ENCRYPTION_KEYS": NEW}
    monkeypatch.setattr(vault_client.vault_provider, "_cached_secrets", held)
    sealed = Place("p").seal(ADA)
    assert ADA not in sealed and stored_values.refusal() == ""
    held["STORED_VALUES_ENCRYPTION_KEYS"] = "no key"
    assert Place("p").open(sealed) == ADA and Place("p").open(sealed) == ADA
    assert caplog.text.count("was not applied") == 1 and "no key" not in caplog.text
    assert "entry number 1" in stored_values.refusal()


def test_an_entry_that_is_gone_from_vault_does_not_switch_encryption_off(use, monkeypatch, caplog):
    """Writing another secret there can drop it."""
    use(None)
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
    held = {"STORED_VALUES_ENCRYPTION_KEYS": NEW}
    monkeypatch.setattr(vault_client.vault_provider, "_cached_secrets", held)
    sealed = Place("p").seal(ADA)
    del held["STORED_VALUES_ENCRYPTION_KEYS"]
    for _ in range(2):
        assert ADA not in Place("p").seal(ADA) and Place("p").open(sealed) == ADA
    assert caplog.text.count("the entry is gone from HashiCorp Vault") == 1
    held["STORED_VALUES_ENCRYPTION_KEYS"] = f"none,{NEW}"
    assert Place("p").seal(ADA) == ADA
    del held["STORED_VALUES_ENCRYPTION_KEYS"]  # after `none` it is a decision
    assert Place("p").open(sealed) is None


def test_the_start_up_summary_says_how_the_values_are_stored(use, monkeypatch):
    from llm_shield_proxy.core.startup_checks import _session_store_state

    monkeypatch.setattr(settings, "REDIS_URL", "redis://cache:6379/0")
    for keys, says in (
        (None, "values in clear text"),
        (NEW, "values encrypted"),
        (f"{NEW},{OLD}", "values encrypted (1 older key for reading)"),
        (f"none,{NEW}", "values in clear text (encrypted ones are read)"),
    ):
        use(keys)
        assert _session_store_state(settings).endswith(f"start), {says}")


def test_the_digest_key_of_the_loop_breaker_is_not_in_the_store_beside_encrypted_values(use, monkeypatch):
    """With it a reader of Redis could test guesses of a request against the digests."""
    server = FakeRedisServer()
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", None)
    monkeypatch.setattr(circuit_breaker, "_redis_digest_key", None)
    use(NEW)
    key = asyncio.run(circuit_breaker._shared_digest_key(server.async_client()))
    assert len(key) == 32 and server.everything() == ""
    use(None)
    assert asyncio.run(circuit_breaker._shared_digest_key(server.async_client())) != key


def test_a_role_cannot_hold_the_keys(tmp_path):
    key, path = secrets.token_hex(32), tmp_path / "policies.yaml"
    path.write_text(f"roles:\n  r:\n    STORED_VALUES_ENCRYPTION_KEYS: {key}\n", encoding="utf-8")
    with pytest.raises(PolicyFileError, match="is not a setting or a key that a role can hold") as refused:
        read_policies(str(path), fail_closed=True)
    assert key not in str(refused.value)
