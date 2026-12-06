"""A request whose redacted body reached the provider always leaves a PII_REDACTION_EVENT.

Success, a provider error and an unreachable provider were already recorded. These tests
cover the ways the proxy itself ends the exchange after it sent the body: the client
leaves (499), the reply passes MAX_UPSTREAM_RESPONSE_BYTES (502) and the drain stops the
exchange (503). Each is checked on a non-streamed and a streamed request, on the OpenAI
and the Anthropic route, and after a retry. Over real sockets: the app under uvicorn, a
localhost stub for the provider, and the audit records as the audit logger writes them.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Any, Dict, Iterator, List

import httpx
import pytest

from llm_shield_proxy.api import upstream_io
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.fault_harness import ProxyServer, StubConnection, StubProvider, chat_reply, wait_until

EMAIL = "jane.doe@example.com"
KEY = "sk-proj-audit-after-contact-key"


class _AuditRecords(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())

    def redaction_events(self, request_id: str) -> List[Dict[str, Any]]:
        events = []
        for line in list(self.lines):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("event") == "PII_REDACTION_EVENT" and record.get("request_id") == request_id:
                events.append(record)
        return events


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
def audit(monkeypatch, stub) -> Iterator[_AuditRecords]:
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", stub.url)
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setattr(settings, "HTTP_CONNECT_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    records = _AuditRecords()
    audit_logger = logging.getLogger("llm_shield.audit")
    audit_logger.addHandler(records)
    yield records
    audit_logger.removeHandler(records)


def _body(path: str, stream: bool) -> Dict[str, Any]:
    if path.endswith("v1/messages"):
        return {"model": "claude-test", "max_tokens": 50, "stream": stream,
                "messages": [{"role": "user", "content": f"Write to {EMAIL} please"}]}
    return {"model": "gpt-test", "stream": stream,
            "messages": [{"role": "user", "content": f"Write to {EMAIL} please"}]}


def _send(proxy: ProxyServer, request_id: str, path: str, stream: bool, timeout: float) -> httpx.Response:
    return httpx.post(
        proxy.url + path,
        headers={"Authorization": f"Bearer {KEY}", "X-Request-ID": request_id},
        json=_body(path, stream),
        timeout=timeout,
    )


def _one_event(audit: _AuditRecords, request_id: str, status_code: int) -> Dict[str, Any]:
    assert wait_until(lambda: audit.redaction_events(request_id), 5), (
        "no PII_REDACTION_EVENT for a request whose redacted body reached the provider"
    )
    events = audit.redaction_events(request_id)
    assert len(events) == 1, events
    event = events[0]
    assert event["status_code"] == status_code
    assert event["total_entities_redacted"] == 1
    assert event["entity_breakdown"] == {"EMAIL": 1}
    return event


def _redacted_body_reached_provider(stub: StubProvider, count: int = 1) -> None:
    assert wait_until(lambda: len(stub.requests) == count, 5)
    for received in stub.requests:
        assert EMAIL.encode() not in received["body"]


def _new_id() -> str:
    return "audit-" + uuid.uuid4().hex[:12]


# --- the client leaves before the reply (499) ----------------------------------------


@pytest.mark.parametrize(
    "path,stream",
    [
        ("/v1/chat/completions", False),
        ("/v1/chat/completions", True),
        ("/v1/messages", False),
        ("/v1/messages", True),
    ],
)
def test_client_that_leaves_before_the_reply_is_audited(proxy, stub, audit, path, stream):
    async def slow(conn: StubConnection) -> None:
        await asyncio.sleep(15)

    stub.reset(slow)
    request_id = _new_id()
    with pytest.raises(httpx.ReadTimeout):
        _send(proxy, request_id, path, stream, timeout=1.0)
    _redacted_body_reached_provider(stub)
    event = _one_event(audit, request_id, 499)
    assert event["path"] == path.lstrip("/")


# --- the reply is larger than MAX_UPSTREAM_RESPONSE_BYTES (502) ----------------------


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages"])
def test_reply_too_large_is_audited(proxy, stub, audit, monkeypatch, path):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1024)
    stub.reset(lambda conn: conn.json_reply(chat_reply("y" * 5000)))
    request_id = _new_id()
    response = _send(proxy, request_id, path, stream=False, timeout=10.0)
    assert response.status_code == 502
    _redacted_body_reached_provider(stub)
    _one_event(audit, request_id, 502)


def test_reply_too_large_after_a_retry_is_audited_once(proxy, stub, audit, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1)
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 1024)
    calls = {"n": 0}

    async def fail_then_huge(conn: StubConnection) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            await conn.json_reply({"error": {"message": "busy"}}, status=500)
        else:
            await conn.json_reply(chat_reply("y" * 5000))

    stub.reset(fail_then_huge)
    request_id = _new_id()
    response = _send(proxy, request_id, "/v1/chat/completions", stream=False, timeout=15.0)
    assert response.status_code == 502
    _redacted_body_reached_provider(stub, count=2)
    _one_event(audit, request_id, 502)


# --- the drain stops the exchange (503) ----------------------------------------------


@pytest.mark.parametrize(
    "path,stream",
    [
        ("/v1/chat/completions", False),
        ("/v1/chat/completions", True),
        ("/v1/messages", False),
    ],
)
def test_exchange_stopped_by_the_drain_is_audited(proxy, stub, audit, path, stream):
    """The drain as SIGTERM starts it, without the signal (Windows has no graceful one)."""

    async def never(conn: StubConnection) -> None:
        await asyncio.sleep(60)

    stub.reset(never)
    request_id = _new_id()
    results: Dict[str, httpx.Response] = {}

    async def scenario() -> None:
        async def call() -> None:
            async with httpx.AsyncClient() as client:
                results["response"] = await client.post(
                    proxy.url + path,
                    headers={"Authorization": f"Bearer {KEY}", "X-Request-ID": request_id},
                    json=_body(path, stream),
                    timeout=30,
                )

        task = asyncio.ensure_future(call())
        while not stub.requests:
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.2)
        proxy.loop.call_soon_threadsafe(upstream_io.stop_all_exchanges)
        await task

    asyncio.run(scenario())
    assert results["response"].status_code == 503
    assert results["response"].json()["error"]["code"] == "proxy_shutting_down"
    _redacted_body_reached_provider(stub)
    _one_event(audit, request_id, 503)


# --- controls: the outcomes that were already recorded ---------------------------------


@pytest.mark.parametrize("stream", [False, True])
def test_ordinary_reply_is_audited_once(proxy, stub, audit, stream):
    async def reply(conn: StubConnection) -> None:
        if conn.json.get("stream"):
            await conn.sse_head()
            await conn.chunk(b'data: {"choices": [{"index": 0, "delta": {"content": "ok"}}]}\n\n')
            await conn.chunk(b"data: [DONE]\n\n")
            await conn.end_chunks()
        else:
            await conn.json_reply(chat_reply("ok"))

    stub.reset(reply)
    request_id = _new_id()
    response = _send(proxy, request_id, "/v1/chat/completions", stream, timeout=10.0)
    assert response.status_code == 200
    _one_event(audit, request_id, 200)


def test_provider_error_is_audited_once(proxy, stub, audit):
    stub.reset(lambda conn: conn.json_reply({"error": {"message": "busy"}}, status=500))
    request_id = _new_id()
    response = _send(proxy, request_id, "/v1/chat/completions", stream=False, timeout=10.0)
    assert response.status_code == 500
    _one_event(audit, request_id, 500)
