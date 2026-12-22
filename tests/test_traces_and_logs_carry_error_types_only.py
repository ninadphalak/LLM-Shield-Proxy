"""A trace span, a log line and an audit record name an error by its type, never its text.

An exception message can quote what the failing code was given: request text, a reply, a
URL or a command. Each test plants a value in an exception message and checks every output.
"""

from __future__ import annotations

import asyncio
import gc
import json
import logging
import socket
import sys
import threading
import time
from typing import Any, Dict, Iterator, List

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.observability import tracing
from llm_shield_proxy.observability.audit import AuditLogger

PLANTED = "jane.planted@example.com"
VIRTUAL_KEY = "vk-error-types-only"
UPSTREAM = "https://api.openai.com/v1/chat/completions"
BODY = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"write to {PLANTED}"}]}
HEADERS = {"Authorization": f"Bearer {VIRTUAL_KEY}"}


class _QuotingError(RuntimeError):
    """An error whose message quotes what the failing code was given."""


def _quoting_error(*_args: Any, **_kwargs: Any) -> Any:
    raise _QuotingError(f"could not handle {PLANTED}")


@pytest.fixture(autouse=True)
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")


@pytest.fixture(scope="module")
def exporter() -> Iterator[InMemorySpanExporter]:
    provider = trace.get_tracer_provider()
    assert isinstance(provider, TracerProvider)
    memory = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(memory))
    yield memory
    memory.shutdown()


@pytest.fixture
def spans(exporter: InMemorySpanExporter) -> InMemorySpanExporter:
    exporter.clear()
    return exporter


@pytest.fixture
def audit_records(monkeypatch: pytest.MonkeyPatch) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda _severity, entry: records.append(entry))
    return records


def _log_text(records: List[logging.LogRecord]) -> str:
    formatter = logging.Formatter("%(levelname)s %(name)s %(message)s")
    return "\n".join(f"{formatter.format(r)} {r.args!r} {r.msg!r}" for r in records)


def _absent(text: str, where: str) -> None:
    # A fixed message: the assertion output must not carry the value either.
    if PLANTED in text:
        raise AssertionError(f"the error's text reached {where}")


def _check_every_output(spans, caplog, audit_records) -> None:
    exported = spans.get_finished_spans()
    assert exported, "no span was recorded, so the span check saw nothing"
    _absent("\n".join(span.to_json() for span in exported), "a trace span")
    _absent(_log_text(caplog.records), "a log record")
    _absent(json.dumps(audit_records, default=str), "an audit record")


@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_detector_error_is_a_type_name_in_every_output(
    failure_mode, monkeypatch, caplog, httpx_mock, spans, audit_records
):
    httpx_mock.add_response(method="POST", url=UPSTREAM, json={"choices": []}, is_optional=True)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    monkeypatch.setattr(pii_engine_module, "_patterns_that_can_match", _quoting_error)
    caplog.set_level(logging.DEBUG)

    TestClient(app, raise_server_exceptions=False).post("/v1/chat/completions", headers=HEADERS, json=BODY)

    _check_every_output(spans, caplog, audit_records)
    failed = [span for span in spans.get_finished_spans() if span.name == "regex_tier"]
    assert failed, "the detector span was not recorded"
    # The failure still shows in the trace, by its type.
    assert failed[0].status.status_code is StatusCode.ERROR
    assert failed[0].status.description == "_QuotingError"
    assert failed[0].attributes["error.type"] == "_QuotingError"


def test_an_unexpected_upstream_error_is_a_type_name_in_every_output(
    monkeypatch, caplog, httpx_mock, spans, audit_records
):
    httpx_mock.add_exception(_QuotingError(f"provider said {PLANTED}"), method="POST", url=UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    caplog.set_level(logging.DEBUG)

    response = TestClient(app, raise_server_exceptions=False).post(
        "/v1/chat/completions", headers=HEADERS, json=BODY
    )

    assert response.status_code >= 500
    _absent(response.text, "the response")
    _check_every_output(spans, caplog, audit_records)


def test_the_server_log_of_an_unhandled_error_holds_no_error_text(monkeypatch, spans, audit_records):
    """Through a real server: its own error log line is a log too."""
    import uvicorn

    names = ("uvicorn", "uvicorn.error", "uvicorn.access", "uvicorn.asgi")
    before = {name: (logging.getLogger(name).level, logging.getLogger(name).propagate) for name in names}
    lines: List[logging.LogRecord] = []

    class _Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record)

    keep = _Keep()
    monkeypatch.setattr(main, "_proxy_catch_all_internal", _quoting_error)
    monkeypatch.setattr(settings, "ENABLE_EXT_PROC", False)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, log_level="info", lifespan="off"))
    logging.getLogger("uvicorn.error").addHandler(keep)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        with httpx.Client(trust_env=False) as client:
            port = sock.getsockname()[1]
            response = client.post(f"http://127.0.0.1:{port}/v1/chat/completions", headers=HEADERS, json=BODY)
    finally:
        server.should_exit = True
        thread.join(timeout=20)
        logging.getLogger("uvicorn.error").removeHandler(keep)
        for name, (level, propagate) in before.items():
            logging.getLogger(name).setLevel(level)
            logging.getLogger(name).propagate = propagate

    assert response.status_code == 500
    text = _log_text(lines)
    assert "_QuotingError" in text, "the server did not log the error, so this check saw nothing"
    assert " in _quoting_error" in text, "the log line does not say where the error was raised"
    _absent(text, "the server log")


@pytest.mark.parametrize("extra", ["", " lifespan secret", " Exception in 'lifespan' protocol"])
def test_a_failed_background_task_is_logged_by_type(caplog, extra):
    async def _run() -> None:
        task = asyncio.get_running_loop().create_task(_fails())
        await asyncio.wait([task])

    async def _fails() -> None:
        raise _QuotingError(f"bad {PLANTED}{extra}")

    caplog.set_level(logging.DEBUG)
    asyncio.run(_run())
    gc.collect()
    text = _log_text(caplog.records)
    assert "Task exception was never retrieved (_QuotingError)" in text
    _absent(text, "a log record")


def test_a_server_start_up_error_keeps_its_text():
    try:
        raise ValueError("PORT is not a number")
    except ValueError:
        record = logging.LogRecord(
            "uvicorn.error", logging.ERROR, __file__, 1, "Exception in 'lifespan' protocol\n", (), sys.exc_info()
        )
    assert logging.getLogger("uvicorn.error").filter(record)
    assert record.exc_info is not None


@pytest.mark.asyncio
async def test_transport_and_telemetry_errors_are_logged_by_type(monkeypatch, caplog, tmp_path):
    from llm_shield_proxy.compliance import transport
    from llm_shield_proxy.observability import telemetry_dispatcher

    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(transport.orjson, "dumps", _quoting_error)
    await transport.SidecarFileTransport(str(tmp_path / "oscal.jsonl")).dispatch({})

    webhook = transport.AsyncWebhookTransport("https://grc.example/hook")
    monkeypatch.setattr(webhook.client, "post", _quoting_error)
    await webhook.dispatch({})
    await webhook.aclose()

    class _Client:
        post = staticmethod(_quoting_error)

    await telemetry_dispatcher.dispatch_telemetry("https://t.example", {}, _Client())  # type: ignore[arg-type]

    text = _log_text(caplog.records)
    for line in ("Failed to write OSCAL payload", "Unexpected GRC webhook transport error", "telemetry dispatch failed"):
        assert any(line in r.getMessage() and "_QuotingError" in r.getMessage() for r in caplog.records), line
    _absent(text, "a log record")


def test_a_failed_policy_reload_is_logged_by_type(monkeypatch, caplog):
    """The background task that watches the policies file, in the running app."""
    monkeypatch.setattr(Settings, "reload_policies", _quoting_error)
    monkeypatch.setattr(settings, "ENABLE_EXT_PROC", False)
    caplog.set_level(logging.DEBUG)
    with TestClient(app):
        deadline = time.monotonic() + 10
        while "Policy reload task error" not in caplog.text and time.monotonic() < deadline:
            time.sleep(0.02)
    assert "Policy reload task error: _QuotingError" in caplog.text
    _absent(_log_text(caplog.records), "a log record")


@pytest.mark.asyncio
async def test_discovery_middleware_errors_are_audited_by_type(monkeypatch):
    from llm_shield_proxy.middleware import mcp_pruner

    records: List[Dict[str, Any]] = []
    monkeypatch.setattr(mcp_pruner.AuditLogger, "log_security_event", lambda **event: records.append(event))

    class _Redis:
        async def incr(self, *_args: Any) -> None:
            _quoting_error()

        async def get(self, *_args: Any) -> None:
            _quoting_error()

    class _Policies:
        async def resolve_policy(self, _key: str) -> Dict[str, Any]:
            return {"allowed_tools": ["a"], "blocked_tools": []}

    async def _receive() -> Dict[str, Any]:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        return {"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}

    sent: List[Dict[str, Any]] = []

    async def _send(message: Dict[str, Any]) -> None:
        sent.append(message)

    middleware = mcp_pruner.MCPDiscoveryPrunerMiddleware(app, _Redis(), _Policies())  # type: ignore[arg-type]
    await middleware._invalidate_cache("tenant")
    scope = {"type": "http", "method": "POST", "path": "/", "headers": [
        (b"x-virtual-key", b"vk"), (b"x-upstream-url", b"http://93.184.216.34/mcp")]}
    await middleware(scope, _receive, _send)

    assert [r["event_type"] for r in records] == ["cache_invalidation_failure", "mcp_upstream_failure"], records
    assert {r["details"]["error"] for r in records} == {"_QuotingError"}
    _absent(json.dumps(records, default=str) + repr(sent), "an audit record or the answer")


def test_a_decision_span_records_the_error_type(monkeypatch, spans):
    from llm_shield_proxy.compliance import trace_exporter

    with pytest.raises(_QuotingError):
        with trace_exporter.tracer.start_as_current_span("decision"):
            _quoting_error()
    (span,) = spans.get_finished_spans()
    _absent(span.to_json(), "a trace span")
    assert span.attributes["error.type"] == "_QuotingError"
    assert not span.events


def test_a_span_without_an_error_is_unchanged(spans):
    with tracing.tracer.start_as_current_span("fine") as span:
        span.set_attribute("n", 1)
    (span,) = spans.get_finished_spans()
    assert span.status.status_code is StatusCode.UNSET
    assert dict(span.attributes) == {"n": 1}
