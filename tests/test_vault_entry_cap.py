"""A session vault holds at most VAULT_MAX_ENTRIES_PER_SESSION values; the stream tail
check does not grow with the number of tokens.

1.7.3 had no limit: one session could collect any number of values, and every streamed
delta then did work for every token in the vault, on the event loop.
"""

from __future__ import annotations

import random
import types

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault, VaultStore
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer
from tests.fake_redis import FakeRedisServer

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
CAP = 5

client = TestClient(app)


def _emails(start: int, count: int) -> str:
    return " ".join(f"person{i}@example.com" for i in range(start, start + count))


def _chat(text: str) -> dict:
    return {"model": "m", "messages": [{"role": "user", "content": text}]}


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    from llm_shield_proxy.api import guard_router, main

    store = VaultStore()
    monkeypatch.setattr(main, "vault_store", store)
    monkeypatch.setattr(guard_router, "vault_store", store)
    monkeypatch.setattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", CAP)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-cap")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-cap"}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")
    return store


@pytest.fixture
def upstream(httpx_mock):
    httpx_mock.add_response(
        method="POST", url=OPENAI_CHAT, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]},
        is_reusable=True, is_optional=True,
    )
    return httpx_mock


def _headers(session: str = "cap-1") -> dict:
    return {"Authorization": "Bearer vk-cap", "X-Session-ID": session, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}


def _assert_refused(response) -> None:
    assert response.status_code == 413
    error = response.json()["error"]
    assert error["type"] == "vault_entry_limit_exceeded"
    assert "VAULT_MAX_ENTRIES_PER_SESSION=5" in error["message"]
    quoted = "@example.com" in response.text
    assert not quoted, "the refusal repeats a value"


def test_values_up_to_the_cap_pass_and_the_next_one_is_refused(upstream):
    assert client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(0, CAP))).status_code == 200
    # The same values again add nothing to the vault.
    assert client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(0, CAP))).status_code == 200
    _assert_refused(client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(CAP, 1))))
    assert len(upstream.get_requests()) == 2, "the refused request was forwarded"


def test_one_request_over_the_cap_is_refused_whole(upstream):
    _assert_refused(client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(0, CAP + 1))))
    assert not upstream.get_requests()


def test_a_request_without_a_session_id_has_the_same_cap(upstream):
    headers = {"Authorization": "Bearer vk-cap"}
    _assert_refused(client.post("/v1/chat/completions", headers=headers, json=_chat(_emails(0, CAP + 1))))


def test_zero_means_no_cap(upstream, monkeypatch):
    monkeypatch.setattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", 0)
    assert client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(0, 50))).status_code == 200


def test_a_role_can_raise_the_cap(upstream, monkeypatch):
    monkeypatch.setattr(
        settings, "_flattened_policies", types.MappingProxyType({"vk-cap": {"VAULT_MAX_ENTRIES_PER_SESSION": 100}})
    )
    monkeypatch.setattr(settings, "_policies_loaded", True)
    assert client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(0, 50))).status_code == 200


def test_a_non_post_json_body_is_refused(httpx_mock):
    _assert_refused(client.put("/v1/files/f1", headers=_headers(), json={"note": _emails(0, CAP + 1)}))
    assert not httpx_mock.get_requests()


def test_a_plain_text_body_is_refused_under_fail_open(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    response = client.put(
        "/v1/files/f1", headers={**_headers(), "Content-Type": "text/plain"}, content=_emails(0, CAP + 1)
    )
    _assert_refused(response)
    assert not httpx_mock.get_requests()


def test_the_fail_open_fallback_is_refused_too(httpx_mock, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("engine fault")

    monkeypatch.setattr(pii_engine, "redact_payload", broken)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    _assert_refused(client.post("/v1/chat/completions", headers=_headers(), json=_chat(_emails(0, CAP + 1))))
    assert not httpx_mock.get_requests()


def test_the_guard_api_is_refused():
    response = client.post("/v1/guard/redact", headers=_headers("guard-cap"), json={"texts": [_emails(0, CAP + 1)]})
    _assert_refused(response)


def test_the_redis_store_has_the_same_cap(upstream, monkeypatch):
    from llm_shield_proxy.api import main

    server = FakeRedisServer()
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    monkeypatch.setattr(main, "vault_store", store)
    assert client.post("/v1/chat/completions", headers=_headers("r1"), json=_chat(_emails(0, CAP))).status_code == 200
    _assert_refused(client.post("/v1/chat/completions", headers=_headers("r1"), json=_chat(_emails(CAP, 1))))


# -- The stream tail check ----------------------------------------------------------------


def _tail_hold_as_1_7_3(vault: Vault, text: str) -> int:
    """The per-token loop 1.7.3 ran for every delta, kept here as the reference."""
    max_k = 0
    for token in vault.token_to_original:
        for k in range(min(len(text), len(token) - 1), max_k, -1):
            if text.endswith(token[:k]):
                max_k = k
                break
        if len(token) <= len(text) and vault._is_word_char(token[-1]) and text.endswith(token):
            max_k = max(max_k, len(token))
    return max_k


def test_the_indexed_tail_check_matches_the_old_loop():
    rng = random.Random(7)
    vault = Vault(synthetic=False)
    words = ["Maya", "Alex", "Jo", "ref_ab12cd34ef56", "[EMAIL_12]", "[EMAIL_1]", "Christopher"]
    for i, word in enumerate(words):
        vault._register_restorable(f"value-{i}", word)
    alphabet = "MayAlexJo[]_EMAIL0123ref ab.\n"
    for _ in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 30)))
        if rng.random() < 0.5:
            word = rng.choice(words)
            text += word[: rng.randint(1, len(word))]
        assert vault.tail_hold_length(text) == _tail_hold_as_1_7_3(vault, text)


def test_a_token_split_across_deltas_is_restored_in_a_large_vault():
    vault = Vault(synthetic=False)
    for i in range(5000):
        vault.get_or_create_token(f"person{i}@example.com", "EMAIL")
    buffer = SSERehydrationBuffer(vault)
    out = buffer.process_delta_text("write to [EMAIL_43")
    out += buffer.process_delta_text("21] today")
    out += buffer.process_delta_text("", is_final=True)
    restored = out == "write to person4320@example.com today"
    assert restored


def test_tokens_added_after_the_index_was_built_are_held_too():
    vault = Vault(synthetic=False)
    vault.get_or_create_token("first@example.com", "EMAIL")
    assert vault.tail_hold_length("see [EMAIL_2") == 0
    vault.get_or_create_token("second@example.com", "EMAIL")
    assert vault.tail_hold_length("see [EMAIL_2") == len("[EMAIL_2")
    # A token written into the map directly (as some callers and tests do) is seen too.
    vault.token_to_original["[CUSTOM_9]"] = "x"
    assert vault.tail_hold_length("see [CUSTOM") == len("[CUSTOM")


def test_a_stream_reply_from_the_proxy_restores_values(httpx_mock):
    sse = (
        b'data: {"choices":[{"delta":{"content":"mail [EMAIL_"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"1] now"}}]}\n\n'
        b"data: [DONE]\n\n"
    )
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, content=sse,
                            headers={"content-type": "text/event-stream"})
    body = {"model": "m", "stream": True, "messages": [{"role": "user", "content": "I am person0@example.com"}]}
    with client.stream("POST", "/v1/chat/completions", headers=_headers("stream-1"), json=body) as response:
        text = "".join(response.iter_text())
    restored = "person0@example.com" in text and "[EMAIL_" not in text
    assert restored



# -- The cap under concurrency, Redis store ---------------------------------------------------

import asyncio  # noqa: E402
import threading  # noqa: E402

from llm_shield_proxy.engines.vault import VaultEntryLimitExceeded  # noqa: E402


def _redis_store(server: FakeRedisServer) -> RedisVaultStore:
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    return store


def _claims(server: FakeRedisServer, key_part: str) -> int:
    return sum(
        1 for key, fields in server.hashes.items() if key_part in key for field in fields if field.startswith("t:")
    )


def _count(server: FakeRedisServer, key_part: str) -> int:
    return sum(int(fields.get("n", 0)) for key, fields in server.hashes.items() if key_part in key)


def _race(server: FakeRedisServer, session: str, values_per_request: list[list[str]]) -> list[object]:
    """Each request loads the session, all wait at a barrier, then all mint at once."""
    barrier = threading.Barrier(len(values_per_request))
    outcomes: list[object] = [None] * len(values_per_request)

    def request(index: int, values: list[str]) -> None:
        vault = _redis_store(server).get_vault(session, "key-1")
        vault.synthetic = False
        barrier.wait()
        try:
            outcomes[index] = [vault.get_or_create_token(v, "EMAIL") for v in values]
        except VaultEntryLimitExceeded as refused:
            outcomes[index] = refused

    threads = [threading.Thread(target=request, args=(i, v)) for i, v in enumerate(values_per_request)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return outcomes


def _fill(server: FakeRedisServer, session: str, count: int, virtual_key_id: str = "key-1") -> None:
    vault = _redis_store(server).get_vault(session, virtual_key_id)
    vault.synthetic = False
    for i in range(count):
        vault.get_or_create_token(f"held{i}@example.com", "EMAIL")


def test_racing_requests_for_the_last_slot_admit_exactly_one():
    server = FakeRedisServer()
    _fill(server, "race-1", CAP - 1)
    outcomes = _race(server, "race-1", [[f"new{i}@example.com"] for i in range(8)])
    refused = [o for o in outcomes if isinstance(o, VaultEntryLimitExceeded)]
    assert len(refused) == 7
    assert _claims(server, "race-1") == CAP
    assert _count(server, "race-1") == CAP


def test_requests_adding_several_values_never_take_the_session_past_the_cap():
    server = FakeRedisServer()
    _fill(server, "race-2", 2)
    _race(server, "race-2", [[f"r{r}v{v}@example.com" for v in range(3)] for r in range(4)])
    # Claims made before a request was refused stay (that request was not forwarded,
    # so none of its placeholders reached a provider); the total still never passes the cap.
    assert _claims(server, "race-2") == CAP
    assert _count(server, "race-2") == CAP


def test_a_value_already_held_does_not_count_again():
    server = FakeRedisServer()
    _fill(server, "full", CAP)
    vault = _redis_store(server).get_vault("full", "key-1")
    vault.synthetic = False
    vault.get_or_create_token("held0@example.com", "EMAIL")  # already in the vault
    assert _count(server, "full") == CAP
    with pytest.raises(VaultEntryLimitExceeded):
        vault.get_or_create_token("one-more@example.com", "EMAIL")
    assert _count(server, "full") == CAP and _claims(server, "full") == CAP


def test_the_same_new_stand_in_minted_by_two_requests_counts_once():
    server = FakeRedisServer()
    first = _redis_store(server).get_vault("same", "key-1")
    second = _redis_store(server).get_vault("same", "key-1")
    first.synthetic = second.synthetic = True
    assert first.get_or_create_token("Alice Example", "PERSON") == second.get_or_create_token("Alice Example", "PERSON")
    assert _count(server, "same") == 1 and _claims(server, "same") == 1


def test_entries_in_a_1_7_3_document_count_toward_the_cap():
    import json

    server = FakeRedisServer()
    legacy = {f"[EMAIL_{i}]": f"old{i}@example.com" for i in range(1, CAP)}  # CAP - 1 entries
    server.setex("key-1:legacy", 3600, json.dumps({
        "original_to_token": {v: t for t, v in legacy.items()}, "token_to_original": legacy,
        "one_way_original_to_token": {}, "type_counters": {"EMAIL": CAP - 1}, "max_token_length": 9,
    }))
    outcomes = _race(server, "legacy", [[f"new{i}@example.com"] for i in range(4)])
    assert sum(isinstance(o, VaultEntryLimitExceeded) for o in outcomes) == 3
    assert _count(server, "legacy") == CAP


def test_concurrent_http_requests_at_the_last_slot(monkeypatch, httpx_mock):
    """Real requests through the proxy; all load the session before any of them mints."""
    from llm_shield_proxy.api import main

    server = FakeRedisServer()
    store = _redis_store(server)
    from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

    _fill(server, "http-race", CAP - 1, get_virtual_key_id("vk-cap"))
    requests = 6
    loaded = asyncio.Barrier(requests)
    real_get = store.get_vault_async

    async def get_vault_after_everyone_loaded(*args, **kwargs):
        vault = await real_get(*args, **kwargs)
        await loaded.wait()
        return vault

    monkeypatch.setattr(store, "get_vault_async", get_vault_after_everyone_loaded)
    monkeypatch.setattr(main, "vault_store", store)
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": [{"message": {"content": "ok"}}]},
                            is_reusable=True, is_optional=True)

    async def run() -> list[int]:
        import httpx

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as ac:
            replies = await asyncio.gather(*[
                ac.post("/v1/chat/completions", headers=_headers("http-race"),
                        json=_chat(f"request-marker-{i} writes from new{i}@example.com"))
                for i in range(requests)
            ])
        return [r.status_code for r in replies]

    statuses = asyncio.run(run())
    assert sorted(statuses) == [200] + [413] * (requests - 1)
    forwarded = [r.content.decode() for r in httpx_mock.get_requests()]
    assert len(forwarded) == 1
    winner = statuses.index(200)
    leaked = [i for i in range(requests) if i != winner and any(f"request-marker-{i} " in body for body in forwarded)]
    assert not leaked, "a refused request was forwarded"
    assert _count(server, "http-race") == CAP and _claims(server, "http-race") == CAP


def test_the_in_memory_store_holds_the_cap_across_threads():
    """One Vault object per session; the check and the mint share its lock."""
    store = VaultStore()
    first = store.get_vault("mem-race", "key-1")
    first.synthetic = False
    for i in range(CAP - 1):
        first.get_or_create_token(f"held{i}@example.com", "EMAIL")
    barrier = threading.Barrier(8)
    refused: list[int] = []

    def request(index: int) -> None:
        vault = store.get_vault("mem-race", "key-1")
        barrier.wait()
        try:
            vault.get_or_create_token(f"new{index}@example.com", "EMAIL")
        except VaultEntryLimitExceeded:
            refused.append(index)

    threads = [threading.Thread(target=request, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(refused) == 7
    assert len(store.get_vault("mem-race", "key-1").original_to_token) == CAP


def test_a_guard_batch_past_the_cap_is_refused_whole_on_redis(monkeypatch):
    from llm_shield_proxy.api import guard_router
    from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

    server = FakeRedisServer()
    monkeypatch.setattr(guard_router, "vault_store", _redis_store(server))
    _fill(server, "guard-race", CAP - 1, get_virtual_key_id("vk-cap"))
    response = client.post("/v1/guard/redact", headers=_headers("guard-race"),
                           json={"texts": ["a new0@example.com", "b new1@example.com"]})
    _assert_refused(response)
    assert _count(server, "guard-race") == CAP and _claims(server, "guard-race") == CAP
