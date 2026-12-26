"""A session store error never puts the caller's value in a log, a reply, an audit record
or a trace.

With REDIS_URL set, each new value is recorded in Redis with a pipeline whose HSETNX
carries the value. When Redis refuses that command, redis-py raises an error whose
message quotes the command, value included. The error class is all an operator needs:
before this fix, FAIL_CLOSED on the provider routes and every failure on
/v1/guard/redact wrote the message (and for the guard the traceback) to the ERROR log.

The fake Redis raises the redis-py exception types and, inside a pipeline, rewrites the
message the way redis-py does. No network is used.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable, Dict, List

import pytest
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from redis import exceptions as redis_exceptions

from llm_shield_proxy.api import guard_router, main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.vault import RedisVaultStore
from llm_shield_proxy.observability.audit import AuditLogger
from tests.fake_redis import FakeRedisServer

VALUE = "jane.doe@example.com"
VIRTUAL_KEY = "vk-logs"
OPENAI = "https://api.openai.com"

client = TestClient(app, raise_server_exceptions=False)


def _connection_error_quoting_the_command(command: str) -> Exception:
    # redis-py does not put the command in a connection error. This one does, so the
    # test also covers a client or wrapper that is less careful.
    return redis_exceptions.ConnectionError(f"Error 104 while writing {command} to socket.")


ERRORS: Dict[str, Callable[[str], Exception]] = {
    "readonly-replica": lambda _: redis_exceptions.ReadOnlyError("You can't write against a read only replica."),
    "out-of-memory": lambda _: redis_exceptions.OutOfMemoryError(
        "command not allowed when used memory > 'maxmemory'."
    ),
    "no-permission": lambda _: redis_exceptions.NoPermissionError(
        "this user has no permissions to run the 'hsetnx' command"
    ),
    "other-response-error": lambda _: redis_exceptions.ResponseError("NOREPLICAS Not enough good replicas to write."),
    "connection-error": _connection_error_quoting_the_command,
}

ROUTES: Dict[str, Any] = {
    "chat": (
        "/v1/chat/completions",
        {"model": "m", "messages": [{"role": "user", "content": f"Write to {VALUE} please"}]},
    ),
    "messages": (
        "/v1/messages",
        {"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": f"Write to {VALUE} please"}]},
    ),
    "guard": ("/v1/guard/redact", {"texts": [f"Write to {VALUE} please"]}),
}

# What each route answers when the store fails: 503 session_store_unavailable on every
# route (the guard API answered a bare 500 before the store-failure handling).
EXPECTED_STATUS = {"chat": 503, "messages": 503, "guard": 503}


class ClaimRefusingRedis(FakeRedisServer):
    """Accepts every command except the HSETNX that records a value, which it refuses."""

    def __init__(self, make_error: Callable[[str], Exception]) -> None:
        super().__init__()
        self.make_error = make_error
        self.raised: List[Exception] = []

    def hsetnx(self, key: str, field: str, value: Any) -> bool:
        if field.startswith("t:"):
            error = self.make_error(f"HSETNX {key} {field} {value}")
            self.raised.append(error)
            raise error
        return super().hsetnx(key, field, value)


def _install(monkeypatch: pytest.MonkeyPatch, server: FakeRedisServer) -> None:
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    monkeypatch.setattr(main, "vault_store", store)
    monkeypatch.setattr(guard_router, "vault_store", store)
    monkeypatch.setattr(vault_module, "vault_store", store)


@pytest.fixture(autouse=True)
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", VIRTUAL_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")


@pytest.fixture(scope="module")
def spans():
    """Every span the app finishes during this module, from the app's own provider."""
    provider = trace.get_tracer_provider()
    # observability/tracing.py installs the SDK provider when the app is imported.
    assert isinstance(provider, TracerProvider), "the app's tracer provider is not the SDK provider"
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    yield exporter
    # A shut-down exporter keeps nothing, so later modules do not fill it.
    exporter.shutdown()


@pytest.fixture
def upstream(httpx_mock):
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/chat/completions",
        json={"choices": [{"message": {"role": "assistant", "content": "done"}}]},
        is_reusable=True,
        is_optional=True,
    )
    httpx_mock.add_response(
        method="POST",
        url=f"{OPENAI}/v1/messages",
        json={"id": "m1", "type": "message", "role": "assistant", "model": "m",
              "content": [{"type": "text", "text": "done"}]},
        is_reusable=True,
        is_optional=True,
    )
    return httpx_mock


@pytest.fixture
def audit_records(monkeypatch: pytest.MonkeyPatch) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    monkeypatch.setattr(AuditLogger, "_enqueue_log", lambda _severity, entry: records.append(entry))
    return records


def _post(route: str):
    path, body = ROUTES[route]
    headers = {"Authorization": f"Bearer {VIRTUAL_KEY}", "X-Session-ID": "s1"}
    return client.post(path, headers=headers, json=body)


def _log_text(records: List[logging.LogRecord]) -> str:
    """Each record as a handler would write it: message, arguments and any traceback."""
    formatter = logging.Formatter("%(levelname)s %(name)s %(message)s")
    return "\n".join(f"{formatter.format(r)} {r.args!r} {r.msg!r}" for r in records)


def _span_text(exporter: InMemorySpanExporter) -> str:
    return "\n".join(span.to_json() for span in exporter.get_finished_spans())


def _absent(text: str, where: str) -> None:
    # A fixed message: the assertion output must not carry the value either.
    if VALUE in text:
        raise AssertionError(f"the caller's value reached {where}")


@pytest.mark.parametrize("error", sorted(ERRORS))
@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
@pytest.mark.parametrize("route", sorted(ROUTES))
def test_a_refused_store_write_keeps_the_value_out_of_every_output(
    route, failure_mode, error, monkeypatch, caplog, upstream, audit_records, spans
):
    server = ClaimRefusingRedis(ERRORS[error])
    _install(monkeypatch, server)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    spans.clear()
    caplog.set_level(logging.DEBUG)

    response = _post(route)

    # The fake did what redis-py does: the error it raised quotes the value. Without
    # this the test would pass for the wrong reason.
    assert server.raised, "the store was never asked to record the value"
    if VALUE not in str(server.raised[0]):
        raise AssertionError("the fake error does not quote the command")

    assert response.status_code == EXPECTED_STATUS[route]
    _absent(response.text, "the response body")
    _absent(json.dumps(dict(response.headers)), "the response headers")
    _absent(_log_text(caplog.records), "a log record")
    _absent(json.dumps(audit_records, default=str), "an audit record")
    assert spans.get_finished_spans(), "no span was recorded, so the span check saw nothing"
    _absent(_span_text(spans), "a trace span")
    for request in upstream.get_requests():
        _absent(request.content.decode("utf-8", "replace"), "the provider")

    # Still useful to an operator: an ERROR line names the error class.
    error_class = type(server.raised[0]).__name__
    assert any(
        r.levelno >= logging.ERROR and error_class in r.getMessage() for r in caplog.records
    ), "no ERROR line names the failure"


def test_a_healthy_store_still_redacts_and_restores(monkeypatch, upstream, caplog):
    """Normal traffic is unchanged: each route answers, the provider sees no value."""
    _install(monkeypatch, FakeRedisServer())
    caplog.set_level(logging.DEBUG)

    for route in sorted(ROUTES):
        response = _post(route)
        assert response.status_code == 200, route
        if route == "guard":
            _absent(response.text, "the redacted text")
    assert len(upstream.get_requests()) == 2
    for request in upstream.get_requests():
        _absent(request.content.decode("utf-8", "replace"), "the provider")
    _absent(_log_text(caplog.records), "a log record")


# -- Other handlers that log an error raised while holding a caller's text ---------------
#
# Each one is given an error whose message quotes the value, as a store or parser error
# can. The log keeps the error class and drops the message and the traceback.


class _QuotingError(RuntimeError):
    pass


def _quoting_error(*_args: Any, **_kwargs: Any) -> None:
    raise _QuotingError(f"could not handle {VALUE}")


def _assert_logged_without_value(records: List[logging.LogRecord], level: int) -> None:
    _absent(_log_text(records), "a log record")
    assert any(
        r.levelno >= level and "_QuotingError" in r.getMessage() for r in records
    ), "no log line names the failure"


def test_guard_rehydrate_error_is_logged_without_the_value(monkeypatch, caplog):
    _install(monkeypatch, FakeRedisServer())
    monkeypatch.setattr(guard_router, "_rehydrate_bounded", _quoting_error)
    caplog.set_level(logging.DEBUG)
    response = client.post(
        "/v1/guard/rehydrate",
        headers={"Authorization": f"Bearer {VIRTUAL_KEY}", "X-Session-ID": "s1"},
        json={"texts": ["[EMAIL_1]"]},
    )
    assert response.status_code == 500
    _absent(response.text, "the response body")
    _assert_logged_without_value(caplog.records, logging.ERROR)


def test_guard_rehydrate_stream_error_is_logged_without_the_value(monkeypatch, caplog):
    _install(monkeypatch, FakeRedisServer())
    monkeypatch.setattr(guard_router.SSERehydrationBuffer, "process_delta_text", _quoting_error)
    caplog.set_level(logging.DEBUG)
    response = client.post(
        "/v1/guard/rehydrate/stream",
        headers={"Authorization": f"Bearer {VIRTUAL_KEY}", "X-Session-ID": "s1"},
        json={"text": "[EMAIL_1]", "carry": "", "final": True},
    )
    assert response.status_code == 500
    _absent(response.text, "the response body")
    _assert_logged_without_value(caplog.records, logging.ERROR)


def test_ext_proc_body_error_is_logged_without_the_value(monkeypatch, caplog):
    from llm_shield_proxy.api import grpc_service
    from llm_shield_proxy.engines.pii_engine import pii_engine

    monkeypatch.setattr(pii_engine, "redact_payload", _quoting_error)
    caplog.set_level(logging.DEBUG)
    from llm_shield_proxy.engines import request_scan

    body = json.dumps({"messages": [{"role": "user", "content": VALUE}]}).encode("utf-8")
    with pytest.raises(request_scan.RequestRefused) as refused:
        grpc_service.ExtProcService()._process_request_body(body, None)
    # The refusal goes to the client, and nothing goes upstream; it still names no value.
    assert refused.value.status_code == 503
    _absent(json.dumps(refused.value.content), "the refusal")
    _assert_logged_without_value(caplog.records, logging.ERROR)


@pytest.mark.asyncio
async def test_ext_proc_stream_error_is_logged_without_the_value(caplog):
    from llm_shield_proxy.api import grpc_service

    class FailingStream:
        async def recv_message(self) -> None:
            _quoting_error()

    caplog.set_level(logging.DEBUG)
    with pytest.raises(grpc_service.grpclib.GRPCError) as failed:
        await grpc_service.ExtProcService().process(FailingStream())  # type: ignore[arg-type]
    _absent(str(failed.value), "the status Envoy gets")
    _assert_logged_without_value(caplog.records, logging.ERROR)


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_reply_sibling_scan_error_is_logged_without_the_value(monkeypatch, caplog, mode):
    from llm_shield_proxy.engines.pii_engine import pii_engine
    from llm_shield_proxy.streaming import reply_scan, streaming

    tails, vault = streaming._SiblingPathTails(), vault_module.Vault()
    assert tails.scan(".note", "write to jane.doe", vault) == "write to jane.doe"
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(pii_engine, "detect_spans", _quoting_error)
    caplog.set_level(logging.DEBUG)
    if mode == "FAIL_CLOSED":
        with pytest.raises(reply_scan.ReplyScanFailed) as failed:
            tails.scan(".note", "@example.com", vault)
        _absent(str(failed.value), "the error")
    else:
        assert tails.scan(".note", "@example.com", vault) == "@example.com"
    _assert_logged_without_value(caplog.records, logging.ERROR if mode == "FAIL_CLOSED" else logging.WARNING)


def test_vault_save_callback_error_is_logged_without_the_value(caplog):
    caplog.set_level(logging.DEBUG)
    vault = vault_module.Vault(save_callback=_quoting_error)
    vault.get_or_create_token(VALUE, "EMAIL")
    _assert_logged_without_value(caplog.records, logging.DEBUG)
