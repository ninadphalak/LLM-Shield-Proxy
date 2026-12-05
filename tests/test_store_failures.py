"""What the client sees when the session store (Redis) fails.

The store holds the session vault that maps placeholders back to values. When it is
down, slow, or returns data the proxy cannot read:

* FAIL_CLOSED (default): the request is refused with HTTP 503 in the client's API
  shape and nothing is forwarded.
* FAIL_OPEN: the request is redacted with a vault kept for this request only; the raw
  body is never forwarded, and the reply is restored from that vault.
* A reply whose placeholders cannot be restored keeps the placeholders. It is never an
  error page, and never carries another session's values.

The store is a localhost RESP server (`tests.fault_harness.FakeRedis`) driven by the
real redis client, so timeouts and dropped connections are the client's own.
"""

from __future__ import annotations

import asyncio
import json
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
from llm_shield_proxy.engines.vault import RedisVaultStore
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
    ],
    ids=["not-json", "json-list", "wrong-field-types"],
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
