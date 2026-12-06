"""What the client sees when the session store (Redis) fails.

The store holds the session vault that maps placeholders back to values. When it is
down, slow, or returns data the proxy cannot read:

* FAIL_CLOSED (default): the request is refused with HTTP 503 in the client's API
  shape and nothing is forwarded.
* FAIL_OPEN: the request is redacted with a vault kept for this request only; the raw
  body is never forwarded, and the reply is restored from that vault.
* When the store fails later, while the request's new values are claimed in it, the
  request is refused with the same 503 in both modes, and the value never reaches a log.
* A reply whose placeholders cannot be restored keeps the placeholders. It is never an
  error page, and never carries another session's values.
* Stored data the proxy cannot read (in the 1.7.3 document or the session's hash) never
  blocks the session.

The store is a localhost RESP server (`tests.fault_harness.FakeRedis`) driven by the
real redis client, so timeouts and dropped connections are the client's own.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Iterator

import httpx
import pytest

import llm_shield_proxy.api.guard_router as guard_module
import llm_shield_proxy.api.health as health_module
import llm_shield_proxy.api.main as main_module
import llm_shield_proxy.security.circuit_breaker as breaker_module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import REDIS_VAULT_KEY_PREFIX, RedisVaultStore
from tests.fault_harness import FakeRedis, ProxyServer, StubConnection, StubProvider, chat_chunk, chat_reply, sse_events

EMAIL = "jane.doe@example.com"
OTHER_EMAIL = "rob.roe@example.org"
BYOK = "sk-proj-reliability-store-key"


@pytest.fixture(scope="module")
def stub() -> Iterator[StubProvider]:
    server = StubProvider()
    yield server
    server.close()


@pytest.fixture(scope="module")
def proxy() -> Iterator[ProxyServer]:
    settings.ENABLE_EXT_PROC = False
    server = ProxyServer(app)
    yield server
    server.stop()


@pytest.fixture
def redis(monkeypatch, stub) -> Iterator[FakeRedis]:
    """A fresh fake Redis wired in as the session store for one test."""
    fake = FakeRedis()
    store = RedisVaultStore(fake.url)
    for module in (main_module, health_module, guard_module, breaker_module):
        monkeypatch.setattr(module, "vault_store", store)
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 20.0)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    yield fake
    fake.close()


def _echo(conn: StubConnection) -> str:
    return conn.json["messages"][-1]["content"]


def _chat(proxy: ProxyServer, text: str, session: str = "s1", stream: bool = False, mode: str = "STRUCTURAL_TAG",
          path: str = "/v1/chat/completions") -> httpx.Response:
    return httpx.post(
        proxy.url + path,
        headers={"Authorization": f"Bearer {BYOK}", "X-Session-ID": session, "X-Shield-Masking-Mode": mode},
        json={"model": "m", "max_tokens": 10, "stream": stream, "messages": [{"role": "user", "content": text}]},
        timeout=30,
    )


async def _reply_echo(conn: StubConnection) -> None:
    await conn.json_reply(chat_reply(f"Noted: {_echo(conn)}"))


# --- store down ---------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages"])
def test_store_down_fail_closed_refuses_with_a_clear_error(proxy, stub, redis, path):
    redis.stop_listening()
    stub.reset(_reply_echo)
    response = _chat(proxy, f"mail {EMAIL}", path=path)
    assert response.status_code == 503
    body = response.json()
    assert "session store" in body["error"]["message"]
    if path == "/v1/messages":
        assert body["type"] == "error"
    assert stub.requests == []


def test_store_down_fail_open_guard_redact_uses_a_request_vault(proxy, redis, monkeypatch):
    """FAIL_OPEN keeps the request flowing, redacted with a vault that is not saved."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-store-test"}))
    redis.stop_listening()
    response = httpx.post(
        proxy.url + "/v1/guard/redact",
        headers={"Authorization": "Bearer vk-store-test", "X-Session-ID": "g1"},
        json={"texts": [f"mail {EMAIL}"]},
        timeout=30,
    )
    assert response.status_code == 200, response.text
    assert EMAIL not in response.text


def test_store_down_fail_open_provider_route_never_forwards_raw(proxy, stub, redis, monkeypatch):
    """On the provider route the session store also holds the agent breaker's state. A gate
    that cannot read its state denies, so the answer is a clear 503 or a redacted request,
    never a bare 500 and never the raw body."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    redis.stop_listening()
    stub.reset(_reply_echo)
    response = _chat(proxy, f"mail {EMAIL}")
    assert response.status_code in (200, 503), response.text
    assert EMAIL not in stub.all_received()
    if response.status_code == 503:
        assert "session store" in response.json()["error"]["message"]
        assert stub.requests == []


def test_store_down_guard_redact_follows_the_failure_mode(proxy, stub, redis, monkeypatch):
    """The guard API loads the same session vault, so it fails the same way."""
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-store-test"}))
    redis.stop_listening()
    response = httpx.post(
        proxy.url + "/v1/guard/redact",
        headers={"Authorization": "Bearer vk-store-test", "X-Session-ID": "g1"},
        json={"texts": [f"mail {EMAIL}"]},
        timeout=30,
    )
    assert response.status_code == 503
    assert "session store" in response.json()["error"]["message"]
    assert EMAIL not in response.text


# --- store goes away during a request -----------------------------------------------


def test_store_lost_while_the_provider_answers_still_restores_the_reply(proxy, stub, redis):
    async def slow_echo(conn: StubConnection) -> None:
        redis.stop_listening()
        await asyncio.sleep(0.2)
        await conn.json_reply(chat_reply(f"Noted: {_echo(conn)}"))

    stub.reset(slow_echo)
    response = _chat(proxy, f"mail {EMAIL}")
    assert response.status_code == 200
    assert EMAIL in response.json()["choices"][0]["message"]["content"]
    assert EMAIL not in stub.all_received()


def test_store_lost_mid_stream_still_restores_the_stream(proxy, stub, redis):
    async def stream(conn: StubConnection) -> None:
        text = f"Noted: {_echo(conn)}"
        await conn.sse_head()
        await conn.chunk(chat_chunk(text[:10]))
        redis.stop_listening()
        await asyncio.sleep(0.2)
        await conn.chunk(chat_chunk(text[10:]))
        await conn.chunk(b"data: [DONE]\n\n")
        await conn.end_chunks()

    stub.reset(stream)
    response = _chat(proxy, f"mail {EMAIL}", stream=True)
    assert response.status_code == 200
    content = "".join(
        e["choices"][0]["delta"].get("content", "")
        for e in sse_events(response.text)
        if isinstance(e, dict) and e.get("choices")
    )
    assert EMAIL in content
    assert sse_events(response.text)[-1] == "[DONE]"


# --- store fails after the vault loaded, while new values are claimed ---------------
#
# Each new value is claimed in the session's Redis hash while the request is redacted
# (entry count, then the token). A store that fails there refuses the request with the
# same 503 as a store that fails at load, in both failure modes: part of the body may
# already be redacted with tokens nobody can restore, and nothing raw may leave.
# "readonly" is a ResponseError, whose pipeline text carries the claim (the value), so
# the logs are checked too.

_STORE_FAILURES = {
    "readonly": ("HSETNX", "READONLY You can't write against a read only replica."),
    "out-of-memory": ("HINCRBY", "OOM command not allowed when used memory > 'maxmemory'."),
    "connection-cut": ("HINCRBY", None),
}


def _send(proxy: ProxyServer, route: str, text: str) -> httpx.Response:
    session = {"X-Session-ID": "mint", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
    if route == "guard":
        return httpx.post(
            proxy.url + "/v1/guard/redact",
            headers={"Authorization": "Bearer vk-store-test", **session},
            json={"texts": [text]},
            timeout=60,
        )
    if route == "non-post-json":
        return httpx.put(
            proxy.url + "/v1/files/f1",
            headers={"Authorization": f"Bearer {BYOK}", **session},
            json={"purpose": text},
            timeout=60,
        )
    if route == "non-post-text":
        return httpx.put(
            proxy.url + "/v1/files/f1",
            headers={"Authorization": f"Bearer {BYOK}", "Content-Type": "text/plain", **session},
            content=text.encode(),
            timeout=60,
        )
    path = "/v1/messages" if route == "messages" else "/v1/chat/completions"
    return httpx.post(
        proxy.url + path,
        headers={"Authorization": f"Bearer {BYOK}", **session},
        json={"model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": text}]},
        timeout=60,
    )


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("failure", list(_STORE_FAILURES))
@pytest.mark.parametrize("route", ["chat", "messages", "guard", "non-post-json", "non-post-text"])
def test_store_failing_while_values_are_claimed_refuses_with_a_clear_error(
    proxy, stub, redis, monkeypatch, caplog, route, failure, mode
):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-store-test"}))
    stub.reset(_reply_echo)
    command, error = _STORE_FAILURES[failure]
    redis.fail_commands[command] = error
    caplog.set_level(logging.DEBUG)

    response = _send(proxy, route, f"mail {EMAIL}")

    if route == "non-post-text" and mode == "FAIL_CLOSED":
        # Only FAIL_OPEN redacts a body that is not JSON; FAIL_CLOSED refuses it first.
        assert response.status_code == 415, response.text
        assert stub.requests == []
        return
    assert response.status_code == 503, response.text
    body = response.json()
    assert "session store" in (body.get("error") or {}).get("message", ""), body
    if route == "messages":
        assert body["type"] == "error"
    assert stub.requests == []
    assert EMAIL not in response.text
    assert EMAIL not in caplog.text


@pytest.mark.parametrize("route", ["chat", "non-post-json"])
def test_fail_open_second_pass_on_a_failed_store_is_refused(proxy, stub, redis, monkeypatch, route):
    """FAIL_OPEN answers a failed request walk with one text-level pass over the body. That
    pass claims new values too, so a store that fails there gets the same 503."""
    from llm_shield_proxy.engines.pii_engine import pii_engine

    def walk_fails(*args, **kwargs):
        raise RuntimeError("walk failed")

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(pii_engine, "redact_payload", walk_fails)
    redis.fail_commands["HINCRBY"] = "OOM command not allowed when used memory > 'maxmemory'."
    stub.reset(_reply_echo)

    response = _send(proxy, route, f"mail {EMAIL}")

    assert response.status_code == 503, response.text
    assert "session store" in response.json()["error"]["message"]
    assert stub.requests == []


def test_store_answering_again_serves_the_session_as_before(proxy, stub, redis):
    """The refusal above keeps nothing: the next request in the session is served."""
    stub.reset(_reply_echo)
    redis.fail_commands["HSETNX"] = "READONLY You can't write against a read only replica."
    assert _chat(proxy, f"mail {EMAIL}", session="back").status_code == 503
    redis.fail_commands.clear()
    response = _chat(proxy, f"mail {EMAIL}", session="back")
    assert response.status_code == 200, response.text
    assert EMAIL in response.json()["choices"][0]["message"]["content"]
    assert EMAIL not in stub.all_received()


# --- the per-session entry cap holds on the request-only vault ------------------------


@pytest.mark.parametrize("route", ["chat", "guard"])
def test_fail_open_request_vault_keeps_the_session_entry_cap(proxy, stub, redis, monkeypatch, route):
    """FAIL_OPEN with the store down redacts with a vault kept for this request. It holds
    at most VAULT_MAX_ENTRIES_PER_SESSION values, like a session vault: one value more is
    HTTP 413, never forwarded."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", False)
    monkeypatch.setattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", 1)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-store-test"}))
    redis.stop_listening()
    stub.reset(_reply_echo)

    one = _send(proxy, route, f"mail {EMAIL}")
    assert one.status_code == 200, one.text

    two = _send(proxy, route, f"mail {EMAIL} and {OTHER_EMAIL}")
    assert two.status_code == 413, two.text
    assert "VAULT_MAX_ENTRIES_PER_SESSION" in two.text
    assert OTHER_EMAIL not in stub.all_received()


# --- other checks that read the store ------------------------------------------------


def test_store_down_mcp_tool_policy_denies_with_a_clear_error(proxy, stub, redis, monkeypatch):
    """With REDIS_URL and no OPA or Vault, the MCP route reads each key's tool policy from
    the store. A policy that cannot be read denies: HTTP 503, nothing sent to the MCP
    server, never a bare 500."""
    import llm_shield_proxy.engines.vault as vault_module

    monkeypatch.setattr(vault_module, "vault_store", main_module.vault_store)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-store-test"}))
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", stub.url)
    redis.stop_listening()
    stub.reset(_reply_echo)
    response = httpx.post(
        proxy.url + "/v1/mcp",
        headers={"X-Shield-Virtual-Key": "vk-store-test"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup", "arguments": {}}},
        timeout=30,
    )
    assert response.status_code == 503, response.text
    assert "session store" in response.json()["error"]["message"]
    assert stub.requests == []


def test_store_down_rate_limit_still_limits(proxy, stub, redis, monkeypatch):
    """The rate limiter keeps its buckets in the store. With the store down it counts in
    this process instead, so the limit still holds and nothing is a 500."""
    import llm_shield_proxy.security.rate_limit as rate_limit_module

    monkeypatch.setattr(rate_limit_module, "vault_store", main_module.vault_store)
    # Buckets made by earlier tests keep their own rate; start from none.
    monkeypatch.setattr(rate_limit_module.rate_limiter, "_in_memory_buckets", {})
    monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 1)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 1)
    redis.stop_listening()
    stub.reset(_reply_echo)
    key = "sk-proj-reliability-rate-limit-key"
    statuses = [
        httpx.post(
            proxy.url + "/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}"},
            json={"model": "m", "messages": [{"role": "user", "content": "hello"}]},
            timeout=30,
        ).status_code
        for _ in range(2)
    ]
    assert statuses == [200, 429]


# --- slow store ---------------------------------------------------------------------


def test_slow_store_is_bounded_and_fails_closed(proxy, stub, redis):
    """The store client's socket timeout (5 s) bounds the wait; then FAIL_CLOSED applies."""
    redis.delay = 7.0
    stub.reset(_reply_echo)
    started = time.monotonic()
    response = _chat(proxy, f"mail {EMAIL}")
    assert time.monotonic() - started < 9.0
    assert response.status_code == 503
    assert stub.requests == []


# --- unreadable or old data ---------------------------------------------------------


@pytest.mark.parametrize(
    "stored",
    [
        "not json at all",
        json.dumps(["a", "list"]),
        json.dumps({"token_to_original": ["wrong", "type"], "original_to_token": "x"}),
        json.dumps({"token_to_original": {"": "an empty token", "[EMAIL_7]": ""}}),
    ],
    ids=["not-json", "json-list", "wrong-field-types", "empty-token-or-value"],
)
def test_unreadable_session_data_is_ignored_not_an_error(proxy, stub, redis, stored):
    from llm_shield_proxy.api.main import get_virtual_key_id

    redis.data[f"{get_virtual_key_id(BYOK)}:s1"] = stored
    stub.reset(_reply_echo)
    response = _chat(proxy, f"mail {EMAIL}")
    assert response.status_code == 200, response.text
    assert EMAIL in response.json()["choices"][0]["message"]["content"]
    assert EMAIL not in stub.all_received()


def test_vault_expiring_between_request_and_reply_still_restores(proxy, stub, redis):
    async def expire_then_answer(conn: StubConnection) -> None:
        redis.data.clear()
        await conn.json_reply(chat_reply(f"Noted: {_echo(conn)}"))

    stub.reset(expire_then_answer)
    response = _chat(proxy, f"mail {EMAIL}")
    assert response.status_code == 200
    assert EMAIL in response.json()["choices"][0]["message"]["content"]


def test_unknown_placeholders_stay_placeholders_and_never_restore_another_session(proxy, stub, redis):
    # Session A has two values: [EMAIL_1] and [EMAIL_2].
    stub.reset(_reply_echo)
    assert _chat(proxy, f"mail {OTHER_EMAIL} and {EMAIL}", session="A").status_code == 200

    # Session B has one value; the reply names A's second token and one nobody has.
    async def foreign_tokens(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply(f"{_echo(conn)} [EMAIL_2] [EMAIL_9]"))

    stub.reset(foreign_tokens)
    response = _chat(proxy, "mail rob.smith@example.net", session="B")
    assert response.status_code == 200
    content = response.json()["choices"][0]["message"]["content"]
    assert "[EMAIL_2]" in content and "[EMAIL_9]" in content
    assert EMAIL not in content and OTHER_EMAIL not in content
    assert "rob.smith@example.net" in content


# --- unreadable data in the session's Redis hash -------------------------------------


def _hash_key(session: str) -> str:
    from llm_shield_proxy.api.main import get_virtual_key_id

    return f"{REDIS_VAULT_KEY_PREFIX}{get_virtual_key_id(BYOK)}:{session}"


@pytest.mark.parametrize(
    "where, stored",
    [
        ("hash", {"t:[EMAIL_1]": "no claim here", "t:": "r:EMAIL:", "x": "y"}),
        ("hash", "a string where the hash belongs"),
        ("legacy", {"a": "hash where the 1.7.3 document belongs"}),
    ],
    ids=["hash-junk-fields", "hash-key-wrong-type", "legacy-key-wrong-type"],
)
def test_unreadable_hash_data_is_ignored_not_an_error(proxy, stub, redis, where, stored):
    from llm_shield_proxy.api.main import get_virtual_key_id

    key = _hash_key("s1") if where == "hash" else f"{get_virtual_key_id(BYOK)}:s1"
    redis.data[key] = stored
    stub.reset(_reply_echo)
    for _ in range(2):
        response = _chat(proxy, f"mail {EMAIL}")
        assert response.status_code == 200, response.text
        assert EMAIL in response.json()["choices"][0]["message"]["content"]
    assert EMAIL not in stub.all_received()


@pytest.mark.parametrize("bad", ["many", "1.5", "", "-3"])
def test_unreadable_counters_in_the_hash_are_repaired(proxy, stub, redis, bad):
    """The entry count and the tag numbers are counted up in Redis for every new value. A
    count that is not a whole number made every new value fail; it is set again from the
    values the hash holds, and the entry cap keeps counting from there."""
    stub.reset(_reply_echo)
    assert _chat(proxy, f"mail {EMAIL}", session="cnt").status_code == 200
    fields = redis.data[_hash_key("cnt")]
    counters = [name for name in fields if not name.startswith("t:")]
    assert "n" in counters and any(name.startswith("c:") for name in counters)
    for name in counters:
        fields[name] = bad

    response = _chat(proxy, f"mail {EMAIL} and {OTHER_EMAIL}", session="cnt")
    assert response.status_code == 200, response.text
    content = response.json()["choices"][0]["message"]["content"]
    assert EMAIL in content and OTHER_EMAIL in content
    assert EMAIL not in stub.all_received() and OTHER_EMAIL not in stub.all_received()
    fields = redis.data[_hash_key("cnt")]
    claims = [name for name in fields if name.startswith("t:")]
    assert fields["n"] == str(len(claims)) == "2"
