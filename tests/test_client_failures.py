"""What the proxy does when the client fails: disconnects, and bodies at the size limit.

A client that goes away must not leave a provider connection or a task behind. A body at
the size limit is handled the same way whatever its content type, and never reaches the
provider unscanned.
"""

from __future__ import annotations

import asyncio
import json
from typing import Iterator

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.metrics import llm_shield_sse_active_streams
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, chat_chunk, chat_reply, wait_until

EMAIL = "jane.doe@example.com"
BYOK = "sk-proj-reliability-test-key"
VIRTUAL_KEY = "vk-reliability-client-test"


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


@pytest.fixture(autouse=True)
def configured(monkeypatch, stub):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 20.0)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))


# --- disconnects --------------------------------------------------------------------


def test_client_that_leaves_mid_request_releases_the_provider_connection(proxy, stub):
    async def slow(conn: StubConnection) -> None:
        await asyncio.sleep(15)
        await conn.json_reply(chat_reply("late"))

    stub.reset(slow)
    tasks_before = proxy.tasks()
    with pytest.raises(httpx.ReadTimeout):
        httpx.post(
            proxy.url + "/v1/chat/completions",
            headers={"Authorization": f"Bearer {BYOK}"},
            json={"model": "m", "messages": [{"role": "user", "content": "hello"}]},
            timeout=1.0,
        )
    assert wait_until(lambda: len(stub.connections) == 1, 5)
    # The provider connection is closed soon after the client left, not when the
    # provider finally answers 15 s later.
    assert wait_until(stub.all_closed, 5)
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)


def test_client_that_leaves_mid_stream_releases_the_provider_connection(proxy, stub):
    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        while True:
            await conn.chunk(chat_chunk("more "))
            await asyncio.sleep(0.05)

    stub.reset(forever)
    tasks_before = proxy.tasks()
    streams_before = llm_shield_sse_active_streams._value.get()
    with httpx.stream(
        "POST",
        proxy.url + "/v1/chat/completions",
        headers={"Authorization": f"Bearer {BYOK}"},
        json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "hello"}]},
        timeout=10.0,
    ) as response:
        for _ in response.iter_bytes():
            break
    assert wait_until(stub.all_closed, 5)
    assert wait_until(lambda: llm_shield_sse_active_streams._value.get() == streams_before, 5)
    assert wait_until(lambda: proxy.tasks() <= tasks_before, 5), (proxy.tasks(), tasks_before)


# --- bodies at the size limit -------------------------------------------------------

_CONTENT_TYPES = [
    "application/json",
    "text/plain",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=xyz",
    "application/octet-stream",
]


def _json_body_of_size(size: int) -> bytes:
    """A chat body of exactly `size` bytes that carries EMAIL."""
    shell = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"{EMAIL} "}]})
    pad = size - len(shell.encode())
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"{EMAIL} " + "a" * pad}]}).encode()
    assert len(body) == size
    return body


@pytest.mark.parametrize("content_type", _CONTENT_TYPES)
@pytest.mark.parametrize("extra", [0, 1], ids=["at-limit", "one-over"])
def test_body_at_the_size_limit_is_handled_alike_for_every_content_type(proxy, stub, monkeypatch, content_type, extra):
    limit = 64 * 1024
    monkeypatch.setattr(settings, "MAX_PAYLOAD_SIZE_BYTES", limit)

    async def echo(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply("ok"))

    stub.reset(echo)
    body = _json_body_of_size(limit + extra)
    response = httpx.post(
        proxy.url + "/v1/chat/completions",
        headers={"Authorization": f"Bearer {BYOK}", "Content-Type": content_type},
        content=body,
        timeout=30,
    )
    if extra:
        assert response.status_code == 413
        assert stub.requests == []
    else:
        # The proxy parses the body as JSON whatever the header says.
        assert response.status_code == 200, response.text
        assert len(stub.requests) == 1
    assert EMAIL not in stub.all_received()
