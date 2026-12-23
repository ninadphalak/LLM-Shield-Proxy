"""The agent loop breaker keeps a digest and a count, never request text.

In 1.7.3 the breaker kept the first 4 KiB of every request body, before redaction, per
session: in process memory, and with REDIS_URL in Redis as plaintext for ten minutes. Its
state was keyed by the bare session id, so two virtual keys with the same session id
shared it. ENABLE_AGENT_BREAKER was never read, and any caller could switch the breaker
off with the X-Shield-Bypass-Breaker header.

Every test goes through the HTTP boundary with a stubbed provider.
"""

from __future__ import annotations

import json
import types

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import RedisVaultStore
from llm_shield_proxy.security import circuit_breaker
from tests.fake_redis import FakeRedisServer

EMAIL = "jane.doe@example.com"
SSN = "219-09-9999"
OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)


def _step(text: str = f"I am {EMAIL}, SSN {SSN}. Please help me file my taxes.") -> dict:
    """An agent step without `tool_calls`: compared by its whole body."""
    return {**_payload(text), "messages": [*_payload(text)["messages"], {"role": "tool", "content": f"found {SSN}"}]}


def _payload(text: str = f"I am {EMAIL}, SSN {SSN}. Please help me file my taxes.") -> dict:
    return {"model": "m", "messages": [{"role": "user", "content": text}]}


def _loop_payload() -> dict:
    return {
        "model": "m",
        "messages": [
            {"role": "user", "content": f"Look up the account of {EMAIL}."},
            {
                "role": "assistant",
                "tool_calls": [
                    {"type": "function", "function": {"name": "lookup", "arguments": json.dumps({"email": EMAIL})}}
                ],
            },
        ],
    }


@pytest.fixture(autouse=True)
def _breaker_defaults(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", True)
    monkeypatch.setattr(settings, "AGENT_BREAKER_THRESHOLD", 3)
    monkeypatch.setattr(settings, "AGENT_BREAKER_ALLOW_CLIENT_BYPASS", False, raising=False)
    circuit_breaker.circuit_breaker_cache.clear()
    yield
    circuit_breaker.circuit_breaker_cache.clear()


@pytest.fixture
def upstream(httpx_mock):
    httpx_mock.add_response(
        method="POST",
        url=OPENAI_CHAT,
        json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]},
        is_reusable=True,
        is_optional=True,
    )
    return httpx_mock


@pytest.fixture
def fake_redis(monkeypatch):
    server = FakeRedisServer()
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    monkeypatch.setattr(circuit_breaker, "vault_store", store)
    return server


def _post(payload: dict, session: str = "conv-1001", **headers: str):
    return client.post(
        "/v1/chat/completions", json=payload, headers={**BYOK, "X-Session-ID": session, **headers}
    )


def _holds_request_text(held: str) -> bool:
    """True when any piece of the request text is in `held`.

    A bool, so a failing assertion never prints the held text (or the values in it).
    """
    return any(piece in held for piece in (EMAIL, SSN, "taxes", "lookup"))


def _memory_state() -> str:
    """Everything the in-memory breaker holds, as text."""
    held = []
    for key, metrics in circuit_breaker.circuit_breaker_cache.items():
        held.append(repr(key))
        held.append(repr(vars(metrics)))
    return "\n".join(held)


def test_memory_state_holds_no_request_text(upstream):
    for _ in range(2):
        assert _post(_step()).status_code == 200
    held = _memory_state()
    assert held, "the breaker kept no state at all"
    assert not _holds_request_text(held), "the breaker holds request text in memory"


def test_redis_receives_no_request_text(upstream, fake_redis):
    for _ in range(2):
        assert _post(_step()).status_code == 200
    assert fake_redis.writes, "the breaker wrote nothing to Redis"
    stored = fake_redis.everything()
    assert not _holds_request_text(stored), "the breaker wrote request text to Redis"
    session_stored = "conv-1001" in stored
    assert not session_stored, "the session id is stored as given"
    assert not circuit_breaker.circuit_breaker_cache, "Redis mode also kept a memory copy"


@pytest.mark.parametrize("backend", ["memory", "redis"])
def test_a_real_loop_still_trips(upstream, request, backend):
    if backend == "redis":
        request.getfixturevalue("fake_redis")
    assert _post(_loop_payload()).status_code == 200
    assert _post(_loop_payload()).status_code == 200
    tripped = _post(_loop_payload())
    assert tripped.status_code == 429
    assert tripped.json()["consecutive_turns"] == 3
    assert tripped.headers["X-Shield-Circuit-Breaker"] == "TRIPPED"


def test_a_tool_result_without_its_tool_calls_is_compared_by_the_whole_body(upstream):
    for _ in range(2):
        assert _post(_step()).status_code == 200
    assert _post(_step("Another question")).status_code == 200
    for _ in range(2):
        assert _post(_step()).status_code == 200
    assert _post(_step()).status_code == 429


@pytest.mark.parametrize("backend", ["memory", "redis"])
def test_disabled_breaker_keeps_no_state(upstream, monkeypatch, request, backend):
    server = request.getfixturevalue("fake_redis") if backend == "redis" else None
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", False)
    for _ in range(4):
        assert _post(_loop_payload()).status_code == 200
    assert not circuit_breaker.circuit_breaker_cache
    if server is not None:
        assert not [k for k in server.keys() if "breaker" in k]


@pytest.mark.parametrize("backend", ["memory", "redis"])
def test_two_virtual_keys_with_one_session_id_do_not_share_state(upstream, monkeypatch, request, backend):
    if backend == "redis":
        request.getfixturevalue("fake_redis")
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-alice,vk-bob")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-alice", "vk-bob"}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")
    alice = {"Authorization": "Bearer vk-alice", "X-Session-ID": "shared-id"}
    bob = {"Authorization": "Bearer vk-bob", "X-Session-ID": "shared-id"}

    for _ in range(2):
        assert client.post("/v1/chat/completions", json=_loop_payload(), headers=alice).status_code == 200
    # In 1.7.3 this was Bob's third "repeat" in the shared record and answered 429.
    assert client.post("/v1/chat/completions", json=_loop_payload(), headers=bob).status_code == 200
    assert client.post("/v1/chat/completions", json=_loop_payload(), headers=alice).status_code == 429


def test_the_client_header_no_longer_switches_the_breaker_off(upstream):
    for _ in range(2):
        assert _post(_loop_payload(), **{"X-Shield-Bypass-Breaker": "true"}).status_code == 200
    assert _post(_loop_payload(), **{"X-Shield-Bypass-Breaker": "true"}).status_code == 429


def test_an_operator_can_honour_the_header_again(upstream, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_BREAKER_ALLOW_CLIENT_BYPASS", True)
    for _ in range(4):
        assert _post(_loop_payload(), **{"X-Shield-Bypass-Breaker": "true"}).status_code == 200
    assert not circuit_breaker.circuit_breaker_cache
    # Without the header the breaker still runs.
    for _ in range(2):
        assert _post(_loop_payload()).status_code == 200
    assert _post(_loop_payload()).status_code == 429


def test_a_role_can_switch_the_breaker_off_for_its_keys(upstream, monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-poller")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-poller"}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")
    monkeypatch.setattr(
        settings, "_flattened_policies", types.MappingProxyType({"vk-poller": {"ENABLE_AGENT_BREAKER": False}})
    )
    monkeypatch.setattr(settings, "_policies_loaded", True)
    headers = {"Authorization": "Bearer vk-poller", "X-Session-ID": "poll-1"}
    for _ in range(4):
        assert client.post("/v1/chat/completions", json=_loop_payload(), headers=headers).status_code == 200


def test_records_in_the_old_format_are_ignored(upstream, fake_redis):
    # What 1.7.3 wrote: request text under the bare session id.
    old = {"entropy_history": [4.1], "tool_call_hashes": ["abc"], "consecutive_duplicate_count": 7,
           "_last_bounded_payload": json.dumps(_loop_payload())}
    fake_redis.setex("circuit_breaker:conv-1001", 600, json.dumps(old))
    # And something unreadable wherever the new state lives.
    assert _post(_loop_payload()).status_code == 200
    for key in [k for k in fake_redis.keys() if k.startswith(circuit_breaker.REDIS_KEY_PREFIX)]:
        if key in fake_redis.strings:
            fake_redis.strings[key] = "{not json"
    assert _post(_loop_payload()).status_code == 200
    assert _post(_loop_payload()).status_code == 200
    assert _post(_loop_payload()).status_code == 429
    # The old record is left to expire; it is never read or rewritten.
    assert fake_redis.strings["circuit_breaker:conv-1001"] == json.dumps(old)


def test_a_growing_conversation_with_a_long_system_prompt_does_not_trip(upstream):
    # 1.7.3 compared only the first 4 KiB of each request, so any conversation whose
    # first 4 KiB stayed the same looked like a loop from the third turn on.
    messages = [{"role": "system", "content": "You are a helpful assistant. " * 200}]
    for turn in range(5):
        messages.append({"role": "user", "content": f"Question {turn}: tell me about topic {turn}."})
        assert _post({"model": "m", "messages": list(messages)}).status_code == 200
        messages.append({"role": "assistant", "content": f"Answer {turn}."})
