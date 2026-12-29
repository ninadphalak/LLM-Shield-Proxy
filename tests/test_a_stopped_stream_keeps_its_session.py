"""A client that stops a streamed reply keeps its session's stand-ins.

A later turn can bring an earlier stand-in back without the client sending its value again
(`previous_response_id`, a stored conversation), so the session must still know it. The
session ends by SESSION_TTL_SECONDS, as after a reply that was read to its end. A request
without a session id has a vault of its own, which goes with the request (a Responses request
leaves a copy for the next turn: test_a_follow_up_turn_finds_its_values.py). Over real
sockets, with the in-memory store and with the Redis store.
"""

from __future__ import annotations

import asyncio
import gc
import json
from typing import Any, Iterator, List

import httpx
import pytest

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault, VaultStore
from llm_shield_proxy.observability.metrics import llm_shield_sse_active_streams
from tests.fault_harness import (
    FakeRedis,
    ProxyServer,
    StubConnection,
    StubProvider,
    chat_chunk,
    chat_reply,
    wait_until,
)

FIRST = "bo.berg" + "@acme-corp.com"
SECOND = "ana.lopez" + "@acme-corp.com"
KEY = "sk-" + "proj-" + "stopped-stream-test-key"
PATHS = ["/v1/chat/completions", "/v1/messages", "/v1/responses"]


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


@pytest.fixture(params=["memory", "redis"])
def store(request, monkeypatch, stub) -> Iterator[Any]:
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    if request.param == "memory":
        made: Any = VaultStore()
        monkeypatch.setattr(proxy_main, "vault_store", made)
        yield made
        return
    fake = FakeRedis()
    made = RedisVaultStore(fake.url)
    monkeypatch.setattr(proxy_main, "vault_store", made)
    yield made
    fake.close()


def _body(path: str, text: str, stream: bool) -> dict:
    if path == "/v1/responses":
        return {"model": "m", "stream": stream, "input": text}
    body: dict = {"model": "m", "stream": stream, "messages": [{"role": "user", "content": text}]}
    if path == "/v1/messages":
        body["max_tokens"] = 50
    return body


def _sent_text(conn: StubConnection) -> str:
    body = conn.json
    return body["input"] if "input" in body else body["messages"][-1]["content"]


def _event(path: str, text: str) -> bytes:
    if path == "/v1/chat/completions":
        return chat_chunk(text)
    if path == "/v1/messages":
        event = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}
    else:
        event = {"type": "response.output_text.delta", "item_id": "i", "output_index": 0, "content_index": 0,
                 "sequence_number": 1, "delta": text}
    return f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()


def _reply(path: str, text: str) -> dict:
    if path == "/v1/messages":
        return {"id": "m", "type": "message", "role": "assistant", "content": [{"type": "text", "text": text}]}
    if path == "/v1/responses":
        return {"id": "r", "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}]}
    return chat_reply(text)


def _headers(session: str = "") -> dict:
    return {"Authorization": f"Bearer {KEY}", **({"X-Session-ID": session} if session else {})}


def _stop_a_stream(client: httpx.Client, proxy: ProxyServer, path: str, text: str, session: str = "") -> None:
    """Asks for a stream that never ends, reads its first bytes and leaves."""
    before = llm_shield_sse_active_streams._value.get()
    with client.stream("POST", proxy.url + path, headers=_headers(session), json=_body(path, text, True)) as response:
        assert response.status_code == 200
        next(response.iter_raw())
    assert wait_until(lambda: llm_shield_sse_active_streams._value.get() == before, 10, 0.005)


@pytest.mark.parametrize("path", PATHS)
def test_a_stand_in_from_before_the_stop_is_still_restored(proxy, stub, store, path):
    sent: List[str] = []

    async def provider(conn: StubConnection) -> None:
        text = _sent_text(conn)
        sent.append(text)
        if text.startswith("What"):
            # Provider-side state: the reply names both values of the earlier turns.
            await conn.json_reply(_reply(path, " and ".join(sent[:2])))
        elif conn.json["stream"]:
            await conn.sse_head()
            while True:
                await conn.chunk(_event(path, "more words "))
                await asyncio.sleep(0.02)
        else:
            await conn.json_reply(_reply(path, "ok"))

    stub.reset(provider)
    with httpx.Client(timeout=30) as client:
        client.post(proxy.url + path, headers=_headers("keeps"), json=_body(path, f"mail {FIRST}", False))
        _stop_a_stream(client, proxy, path, f"copy {SECOND}", "keeps")
        answer = client.post(
            proxy.url + path, headers=_headers("keeps"), json=_body(path, "What did I say?", False)
        ).text

    assert FIRST not in sent[0] and SECOND not in sent[1]
    assert f"mail {FIRST} and copy {SECOND}" in answer


def _live_vaults() -> int:
    gc.collect()
    return sum(isinstance(o, Vault) for o in gc.get_objects())


def test_a_stopped_stream_without_a_session_id_leaves_no_vault(proxy, stub, store):
    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        while True:
            await conn.chunk(chat_chunk("more words "))
            await asyncio.sleep(0.01)

    stub.reset(forever)
    with httpx.Client(timeout=30) as client:
        _stop_a_stream(client, proxy, PATHS[0], f"mail {FIRST}")
        before = _live_vaults()
        for number in range(25):
            _stop_a_stream(client, proxy, PATHS[0], f"mail user{number}@acme-corp.com")
    # One finished request may still be held by the event loop when it is counted.
    assert wait_until(lambda: _live_vaults() <= before + 1, 5), (_live_vaults(), before)
    if isinstance(store, VaultStore):
        assert len(store._sessions) == 0


def test_a_stopped_session_still_ends_by_its_time_limit(proxy, stub, store):
    if not isinstance(store, VaultStore):
        pytest.skip("Redis expires the key itself")

    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        while True:
            await conn.chunk(chat_chunk("more words "))
            await asyncio.sleep(0.01)

    stub.reset(forever)
    with httpx.Client(timeout=30) as client:
        _stop_a_stream(client, proxy, PATHS[0], f"mail {FIRST}", "ends")
    assert len(store._sessions) == 1
    store.ttl_seconds = -1  # every session is past its time
    store._evict_expired()
    assert len(store._sessions) == 0
