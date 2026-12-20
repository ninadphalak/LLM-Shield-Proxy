"""A refused start waits for audit lines already queued, so the refusal is the last line.

The start-up audit record is written by two background threads (the hash-chain worker,
then the stdout listener). On a busy machine it came out after the server's "Application
startup failed", and `test_refused_start_ends_with_the_refusal.py` failed now and then.
Here the worker is slowed on purpose, so the order no longer depends on the machine.
"""

from __future__ import annotations

import asyncio
import time

from llm_shield_proxy.core import startup_checks
from llm_shield_proxy.core.startup_checks import StartupRefusal, StartupRefusalReporter
from llm_shield_proxy.observability import audit
from llm_shield_proxy.observability.audit import AuditLogger

DELAY = 0.3


def _slow_signing(monkeypatch) -> None:
    real = audit._AUDIT_SIGNING_KEY

    class _SlowKey:
        def sign(self, data: bytes) -> bytes:
            time.sleep(DELAY)
            return real.sign(data)

    monkeypatch.setattr(audit, "_AUDIT_SIGNING_KEY", _SlowKey())


def _pending() -> int:
    queues = [AuditLogger._log_queue, audit._stdout_queue]
    return sum(q.unfinished_tasks for q in queues if q is not None)


def _queue_one_event() -> None:
    AuditLogger._enqueue_log("INFO", {"event": "TEST_QUEUED_BEFORE_REFUSAL", "service": "LLM-Shield"})


def test_waiting_returns_once_the_queued_line_is_written(monkeypatch):
    assert AuditLogger.wait_for_pending_output()
    _slow_signing(monkeypatch)
    started = time.monotonic()
    _queue_one_event()
    assert AuditLogger.wait_for_pending_output(timeout=10)
    assert _pending() == 0
    assert time.monotonic() - started >= DELAY * 0.8


def test_waiting_gives_up_after_its_timeout(monkeypatch):
    assert AuditLogger.wait_for_pending_output()
    _slow_signing(monkeypatch)
    _queue_one_event()
    assert AuditLogger.wait_for_pending_output(timeout=0.01) is False
    assert AuditLogger.wait_for_pending_output(timeout=10)


def test_the_refusal_is_reported_only_after_the_queued_line(monkeypatch):
    assert AuditLogger.wait_for_pending_output()
    _slow_signing(monkeypatch)
    monkeypatch.setattr(startup_checks, "_refused", [])  # what the command's exit status reads
    seen = []

    async def app(scope, receive, send):
        await receive()
        try:
            _queue_one_event()
            raise StartupRefusal("SHIELD_ENCRYPTION_KEY is refused for this test.")
        except StartupRefusal as exc:
            await send({"type": "lifespan.startup.failed", "message": str(exc)})

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        seen.append((message, _pending()))

    asyncio.run(StartupRefusalReporter(app)({"type": "lifespan"}, receive, send))

    assert seen == [
        ({"type": "lifespan.startup.failed", "message": "SHIELD_ENCRYPTION_KEY is refused for this test."}, 0)
    ]
