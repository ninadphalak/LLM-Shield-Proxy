"""The Redis session vault: small writes, and one placeholder never means two values.

1.7.3 rewrote the whole session vault as one JSON document after every new token, so a
request with N new values sent N growing documents to Redis (O(N^2) bytes). Each request
also loaded the document, changed its copy and wrote it back, so two requests in one
session at the same time could both mint `[EMAIL_1]` for different people. The last write
won, and a reply could then be restored with the other person's value.

The fake Redis below records every write. No network is used.
"""

from __future__ import annotations

import json
import logging
import time

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.reply_urls import note_own_urls
from llm_shield_proxy.engines.vault import RedisVaultStore
from tests.fake_redis import FakeRedisServer

ALICE = "alice.example@example.com"
BOB = "bob.example@example.com"
CAROL = "carol.example@example.com"


def _store(server: FakeRedisServer) -> RedisVaultStore:
    """One proxy replica's store, talking to the shared fake server."""
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    return store


@pytest.fixture
def server() -> FakeRedisServer:
    return FakeRedisServer()


def _restores(vault, token: str, value: str) -> bool:
    return vault.rehydrate(f"to {token} now", retention_length=0) == f"to {value} now"


def assert_restores(vault, token: str, value: str) -> None:
    """Fails with a fixed message, so test output never carries the value."""
    if not _restores(vault, token, value):
        raise AssertionError("a placeholder did not restore to its own value")


def assert_absent(value: str, text: str) -> None:
    if value in text:
        raise AssertionError("a value reached text it must not reach")


# -- Two requests in one session at the same time ---------------------------------------


def test_interleaved_requests_never_map_one_placeholder_to_two_values(server):
    replica_a, replica_b = _store(server), _store(server)
    # Both requests load the session before either mints.
    request_a = replica_a.get_vault("conv-1", "key-1")
    request_b = replica_b.get_vault("conv-1", "key-1")
    request_a.synthetic = request_b.synthetic = False

    token_a = request_a.get_or_create_token(ALICE, "EMAIL")
    token_b = request_b.get_or_create_token(BOB, "EMAIL")

    assert token_a != token_b
    later = replica_a.get_vault("conv-1", "key-1")
    assert_restores(later, token_a, ALICE)
    assert_restores(later, token_b, BOB)
    assert_restores(request_a, token_a, ALICE)
    assert_restores(request_b, token_b, BOB)


async def test_interleaved_async_loads_never_share_a_placeholder(server):
    replica_a, replica_b = _store(server), _store(server)
    request_a = await replica_a.get_vault_async("conv-2", "key-1")
    request_b = await replica_b.get_vault_async("conv-2", "key-1")
    request_a.synthetic = request_b.synthetic = False

    tokens_a = [request_a.get_or_create_token(f"a{i}.{ALICE}", "EMAIL") for i in range(5)]
    tokens_b = [request_b.get_or_create_token(f"b{i}.{BOB}", "EMAIL") for i in range(5)]

    assert not set(tokens_a) & set(tokens_b)
    later = await replica_b.get_vault_async("conv-2", "key-1")
    for i, token in enumerate(tokens_a):
        assert_restores(later, token, f"a{i}.{ALICE}")
    for i, token in enumerate(tokens_b):
        assert_restores(later, token, f"b{i}.{BOB}")


def test_colliding_synthetic_stand_ins_for_different_people_stay_distinct(server, monkeypatch):
    # Faker draws from finite lists, so two values can get the same stand-in. Force it.
    monkeypatch.setattr(vault_module, "_synthetic_for", lambda fake, entity_type, seed: "Alex")
    replica_a, replica_b = _store(server), _store(server)
    request_a = replica_a.get_vault("conv-3", "key-1")
    request_b = replica_b.get_vault("conv-3", "key-1")
    request_a.synthetic = request_b.synthetic = True

    token_a = request_a.get_or_create_token("Alice Example", "PERSON")
    token_b = request_b.get_or_create_token("Bob Example", "PERSON")

    assert token_a != token_b
    later = replica_a.get_vault("conv-3", "key-1")
    assert_restores(later, token_a, "Alice Example")
    assert_restores(later, token_b, "Bob Example")


def test_the_same_value_minted_twice_at_once_restores_to_itself(server):
    replica_a, replica_b = _store(server), _store(server)
    request_a = replica_a.get_vault("conv-4", "key-1")
    request_b = replica_b.get_vault("conv-4", "key-1")
    request_a.synthetic = request_b.synthetic = False

    token_a = request_a.get_or_create_token(ALICE, "EMAIL")
    token_b = request_b.get_or_create_token(ALICE, "EMAIL")

    later = replica_a.get_vault("conv-4", "key-1")
    assert_restores(later, token_a, ALICE)
    assert_restores(later, token_b, ALICE)
    assert later.get_or_create_token(ALICE, "EMAIL") in {token_a, token_b}


# -- Write volume -------------------------------------------------------------------------


async def test_one_request_with_1000_values_makes_only_small_writes(server):
    vault = await _store(server).get_vault_async("conv-5", "key-1")
    vault.synthetic = False
    server.writes.clear()

    text = " ".join(f"user{i}@example.com" for i in range(1000))
    redacted = pii_engine.redact_text(text, vault, metered=False)

    assert_absent("user999@example.com", redacted)
    largest = max(size for _, _, size in server.writes)
    total = sum(size for _, _, size in server.writes)
    assert largest < 256, "a write carries more than one entry"
    assert len(server.writes) <= 4 * 1000
    assert total < 200_000, "write volume grows faster than the number of values"


async def test_values_minted_on_one_replica_restore_on_another(server):
    vault = await _store(server).get_vault_async("conv-6", "key-1")
    vault.synthetic = False
    token = vault.get_or_create_token(CAROL, "EMAIL")

    other = await _store(server).get_vault_async("conv-6", "key-1")
    assert_restores(other, token, CAROL)
    assert other.get_or_create_token(CAROL, "EMAIL") == token


async def test_ttl_is_set_on_mint_and_rolled_on_load(server):
    store = _store(server)
    vault = await store.get_vault_async("conv-7", "key-1")
    vault.get_or_create_token(CAROL, "EMAIL")
    keys = [k for k in server.keys() if "conv-7" in k]
    assert keys and all(server.ttl(k) == store.ttl for k in keys)

    for key in keys:
        server.expire(key, 5)
    await store.get_vault_async("conv-7", "key-1")
    assert all(server.ttl(k) == store.ttl for k in keys)


async def test_tenants_with_one_session_id_stay_apart(server):
    store = _store(server)
    vault_a = await store.get_vault_async("same", "tenant-a")
    token = vault_a.get_or_create_token(ALICE, "EMAIL")
    vault_b = await store.get_vault_async("same", "tenant-b")
    empty = not vault_b.token_to_original
    assert empty
    assert vault_b.rehydrate(token) == token


async def test_clear_session_removes_every_stored_form(server):
    store = _store(server)
    server.setex("key-1:conv-8", 3600, json.dumps({"token_to_original": {"[EMAIL_1]": ALICE}}))
    vault = await store.get_vault_async("conv-8", "key-1")
    vault.get_or_create_token(BOB, "EMAIL")
    await store.clear_session_async("conv-8", "key-1")
    assert not [k for k in server.keys() if "conv-8" in k]


# -- Rolling upgrade: vaults 1.7.3 wrote -------------------------------------------------


def _legacy(token_to_original: dict, counters: dict) -> str:
    """The JSON document 1.7.3 kept under `<virtual key id>:<session id>`."""
    return json.dumps(
        {
            "original_to_token": {v: t for t, v in token_to_original.items()},
            "token_to_original": token_to_original,
            "one_way_original_to_token": {},
            "type_counters": counters,
            "max_token_length": max(len(t) for t in token_to_original),
        }
    )


async def test_a_vault_written_by_1_7_3_is_read_and_its_numbers_are_not_reused(server):
    legacy = _legacy({"[EMAIL_1]": CAROL}, {"EMAIL": 1})
    server.setex("key-1:conv-9", 3600, legacy)

    vault = await _store(server).get_vault_async("conv-9", "key-1")
    vault.synthetic = False
    assert_restores(vault, "[EMAIL_1]", CAROL)
    assert vault.get_or_create_token(CAROL, "EMAIL") == "[EMAIL_1]"
    new_token = vault.get_or_create_token(BOB, "EMAIL")
    assert new_token != "[EMAIL_1]"
    # The document stays as 1.7.3 wrote it, so 1.7.3 replicas can still read it.
    unchanged = server.get("key-1:conv-9") == legacy
    assert unchanged


async def test_a_placeholder_the_two_formats_disagree_on_is_not_restored(server):
    store = _store(server)
    vault = await store.get_vault_async("conv-10", "key-1")
    vault.synthetic = False
    token = vault.get_or_create_token(BOB, "EMAIL")
    # A 1.7.3 replica, unaware of the new format, used the same placeholder for Carol.
    server.setex("key-1:conv-10", 3600, _legacy({token: CAROL}, {"EMAIL": 1}))

    later = await store.get_vault_async("conv-10", "key-1")
    untouched = later.rehydrate(f"to {token}") == f"to {token}"
    assert untouched, "an ambiguous placeholder was restored"


async def test_unreadable_stored_data_degrades_to_an_empty_vault(server):
    server.setex("key-1:conv-11", 3600, "{not json")
    vault = await _store(server).get_vault_async("conv-11", "key-1")
    empty = not vault.token_to_original
    assert empty
    token = vault.get_or_create_token(ALICE, "EMAIL")
    assert_restores(vault, token, ALICE)


# -- HTTP boundary --------------------------------------------------------------------------


@pytest.fixture
def redis_backed(server, monkeypatch):
    from llm_shield_proxy.api import guard_router, main

    store = _store(server)
    monkeypatch.setattr(main, "vault_store", store)
    monkeypatch.setattr(guard_router, "vault_store", store)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-guard")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-guard"}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")
    return server


def test_guard_redact_then_rehydrate_through_redis(redis_backed):
    client = TestClient(app)
    headers = {"Authorization": "Bearer vk-guard", "X-Session-ID": "guard-1",
               "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
    redacted = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"mail {ALICE}"]})
    assert redacted.status_code == 200
    masked = redacted.json()["texts"][0]
    assert_absent(ALICE, masked)
    restored = client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [masked]})
    round_trip = restored.json()["texts"] == [f"mail {ALICE}"]
    assert round_trip
    assert max(size for _, _, size in redis_backed.writes) < 256


def test_provider_route_restores_through_redis(redis_backed, httpx_mock):
    def echo(request):
        import httpx

        sent = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": sent}}]})

    httpx_mock.add_callback(echo, method="POST", url="https://api.openai.com/v1/chat/completions")
    client = TestClient(app)
    reply = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer vk-guard", "X-Session-ID": "chat-1",
                 "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json={"model": "m", "messages": [{"role": "user", "content": f"mail {ALICE}"}]},
    )
    assert reply.status_code == 200
    forwarded = httpx_mock.get_requests()[0].content.decode()
    assert_absent(ALICE, forwarded)
    round_trip = reply.json()["choices"][0]["message"]["content"] == f"mail {ALICE}"
    assert round_trip


def test_a_non_post_json_body_is_redacted_through_redis(redis_backed, httpx_mock):
    httpx_mock.add_response(method="PUT", url="https://api.openai.com/v1/files/f1", json={"ok": True})
    client = TestClient(app)
    reply = client.put(
        "/v1/files/f1",
        headers={"Authorization": "Bearer vk-guard", "X-Session-ID": "put-1",
                 "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json={"note": f"owner {ALICE}"},
    )
    assert reply.status_code == 200
    assert_absent(ALICE, httpx_mock.get_requests()[0].content.decode())
    claims = [f for k, fields in redis_backed.hashes.items() for f in fields if f.startswith("t:")]
    assert claims, "the value was not claimed in Redis"


def test_fail_open_fallback_mints_through_redis(redis_backed, httpx_mock, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("engine fault")

    monkeypatch.setattr(pii_engine, "redact_payload", broken)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    httpx_mock.add_response(method="POST", url="https://api.openai.com/v1/chat/completions",
                            json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
    client = TestClient(app)
    reply = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer vk-guard", "X-Session-ID": "open-1",
                 "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
        json={"model": "m", "messages": [{"role": "user", "content": f"mail {ALICE}"}]},
    )
    assert reply.status_code == 200
    assert_absent(ALICE, httpx_mock.get_requests()[0].content.decode())
    claims = [f for fields in redis_backed.hashes.values() for f in fields if f.startswith("t:")]
    assert claims, "the fallback did not claim the value in Redis"


# -- Guard redact audit counts with the Redis store -------------------------------------------


def _redact_records(session: str, lines: list) -> list:
    found = []
    for line in list(lines):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("event") == "PII_REDACTION_EVENT" and record.get("session_id") == session:
            found.append(record)
    return found


@pytest.fixture
def audit_lines():
    lines: list = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    handler = _Capture()
    audit = logging.getLogger("llm_shield.audit")
    audit.addHandler(handler)
    try:
        yield lines
    finally:
        audit.removeHandler(handler)


def _wait_for_records(session: str, lines: list, count: int) -> list:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and len(_redact_records(session, lines)) < count:
        time.sleep(0.02)
    time.sleep(0.1)
    return _redact_records(session, lines)


def _emails_counted() -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value("llm_shield_pii_redacted_total", {"entity_type": "EMAIL"}) or 0.0


def test_guard_redact_counts_zero_for_a_value_an_earlier_call_stored(redis_backed, audit_lines):
    """Each request gets its own vault object, loaded from Redis. A value an earlier call
    stored is already in it and counts zero; a new value sent twice counts once."""
    client = TestClient(app)
    headers = {"Authorization": "Bearer vk-guard", "X-Session-ID": "guard-count-1",
               "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
    first = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"mail {ALICE}"]})
    second = client.post("/v1/guard/redact", headers=headers, json={"texts": [f"mail {ALICE}", f"and {BOB} and {BOB}"]})
    assert [first.status_code, second.status_code] == [200, 200]
    events = _wait_for_records("guard-count-1", audit_lines, 2)
    assert [e["entity_breakdown"] for e in events] == [{"EMAIL": 1}, {"EMAIL": 1}]
    joined = "\n".join(audit_lines)
    assert_absent(ALICE, joined)
    assert_absent(BOB, joined)


async def test_one_new_value_sent_by_two_vaults_at_once_counts_once_in_total(redis_backed, audit_lines, monkeypatch):
    """Two redacts on one session, as two processes would run them: each has its own vault
    object on the same Redis key, and both load the session before either stores the value.
    The first stores it; the second's claim is answered "existing", so it counts zero.
    Before, the second counted it as well and the record and the metric said two."""
    import asyncio
    import threading

    import httpx

    real_redact = pii_engine.redact_text
    release = threading.Event()
    held = threading.Event()

    def holding_redact(text, vault, active_profile=None):
        if text.startswith("hold"):
            held.set()
            release.wait(20)
        return real_redact(text, vault, active_profile=active_profile)

    monkeypatch.setattr(pii_engine, "redact_text", holding_redact)
    headers = {"Authorization": "Bearer vk-guard", "X-Session-ID": "guard-count-2", "X-Shield-Masking-Mode": "SYNTHETIC"}
    before = _emails_counted()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test", timeout=30) as http:
        # Loaded with an empty session, then held before it stores the value.
        first = asyncio.create_task(http.post("/v1/guard/redact", headers=headers, json={"texts": [f"hold {ALICE}"]}))
        try:
            for _ in range(500):
                if held.is_set():
                    break
                await asyncio.sleep(0.01)
            assert held.is_set()
            second = await http.post("/v1/guard/redact", headers=headers, json={"texts": [f"mail {ALICE}"]})
            assert second.status_code == 200
        finally:
            release.set()
        assert (await first).status_code == 200
    events = _wait_for_records("guard-count-2", audit_lines, 2)
    assert sorted(e["total_entities_redacted"] for e in events) == [0, 1]
    assert _emails_counted() - before == 1
    # Both calls hold the same placeholder for the value.
    assert first.result().json()["texts"][0].split(" ", 1)[1] == second.json()["texts"][0].split(" ", 1)[1]


# -- the URLs a caller sent -----------------------------------------------------------------


@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "SYNTHETIC"])
def test_guard_gives_the_callers_own_url_back_through_redis(redis_backed, mode):
    client = TestClient(app)
    headers = {"Authorization": "Bearer vk-guard", "X-Session-ID": f"guard-url-{mode}", "X-Shield-Masking-Mode": mode}
    page = f"see https://crm.example/c/{ALICE} ok"
    masked = client.post("/v1/guard/redact", headers=headers, json={"texts": [page]}).json()["texts"][0]
    assert_absent(ALICE, masked)
    other = masked.replace("/c/", "/other/")
    texts = client.post("/v1/guard/rehydrate", headers=headers, json={"texts": [masked, other]}).json()["texts"]
    assert texts[0] == page
    assert_absent(ALICE, texts[1])
    step = {"text": masked, "carry": "", "final": True}
    assert client.post("/v1/guard/rehydrate/stream", headers=headers, json=step).json()["text"] == page
    if mode == "SYNTHETIC":
        assert texts[1] == "see https://crm.example/other/[EMAIL_REDACTED] ok"


def test_the_stored_urls_are_bounded_and_live_as_long_as_the_session(server):
    vault = _store(server).get_vault("urls", "tenant")
    token = vault.get_or_create_token(ALICE, "EMAIL")
    key = next(key for key in server.hashes)
    for number in range(400):
        note_own_urls(_store(server).get_vault("urls", "tenant") if number % 50 == 0 else vault, "", f"https://a.example/{number}/{token}")
    stored = [name for name in server.hashes[key] if name.startswith("u:")]
    assert 200 < len(stored) <= 256 + 8 and sum(map(len, stored)) <= 66 * 1024
    assert server.ttl(key) > 0
    loaded = _store(server).get_vault("urls", "tenant")
    assert loaded.own_urls.holds(f"https://a.example/399/{token}")
    assert not loaded.own_urls.holds(f"https://a.example/1/{token}")
    assert_restores(loaded, token, ALICE)


def test_urls_that_cannot_be_stored_do_not_fail_the_request(server, monkeypatch, caplog):
    vault = _store(server).get_vault("urls-down", "tenant")
    token = vault.get_or_create_token(ALICE, "EMAIL")
    monkeypatch.setattr(vault, "_client", None)
    note_own_urls(vault, "", f"https://a.example/{token}")
    assert "not stored" in caplog.text and token not in caplog.text
    assert vault.rehydrate(f"https://a.example/{token}") == f"https://a.example/{ALICE}"
