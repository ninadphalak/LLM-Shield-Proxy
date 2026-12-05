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

