"""A failed provider call never puts the provider URL, or a value from it, in a log.

The upstream URL can carry a personal value in its path (an account or tenant segment of
UPSTREAM_BASE_URL or FALLBACK_BASE_URL) and the client may send a key in the query string.
Before this fix three log lines named the full URL when a provider call failed: the httpx
library's own `HTTP Request:` line, the UPSTREAM_RETRY_ATTEMPT audit record and the
PROVIDER_FAILOVER_TRIGGERED audit record. They now name the scheme and host only; the
proxy's own retry line names the error type, the status and that host.

A failing durable audit sink is covered too: the audit worker logged the sink's exception
with its message and traceback, and that message can quote a record. It now logs the type,
and the OS error name (ENOSPC, EACCES) when the cause is an OS error.
So does a failed token metric on a reply, which logged the exception message.

The stub provider is pytest-httpx; the client is the ASGI app. No network is used.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from types import SimpleNamespace
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.observability.audit_sink import JSONLFileAuditSink
from llm_shield_proxy.observability.log_safety import url_origin

client = TestClient(app, raise_server_exceptions=False)

PERSON = "jane.doe@example.com"
QUERY_KEY = "AIzaSyLogCheck0123456789abcdefghijklmno"
CLIENT_KEY = "sk-proj-mock-key-0123456789abcdef"
BASE = f"https://api.openai.com/accounts/{PERSON}/v1"
UPSTREAM = f"{BASE}/chat/completions"
FALLBACK_BASE = f"https://fallback.example.net/tenants/{PERSON}/v1"
FALLBACK = f"{FALLBACK_BASE}/chat/completions"
FORBIDDEN = (PERSON, quote(PERSON, safe=""), "jane.doe%40example.com", QUERY_KEY, "/accounts/", "/tenants/")
SSE = b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BASE)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True, raising=False)
    monkeypatch.setattr(settings, "MAX_RETRIES", 2, raising=False)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None, raising=False)
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", False, raising=False)


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    real_sleep = asyncio.sleep

    async def _sleep(delay, *args, **kwargs):
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", _sleep)


def _drain_audit_queue() -> None:
    deadline = time.time() + 5
    while AuditLogger._log_queue.unfinished_tasks and time.time() < deadline:
        time.sleep(0.01)


def _logged(caplog) -> str:
    _drain_audit_queue()
    formatter = logging.Formatter("%(name)s %(levelname)s %(message)s")
    lines = (formatter.format(record) for record in caplog.records)
    # The test client logs its own call to the proxy (http://testserver/...?key=...): that is
    # this harness, not the proxy.
    return "\n".join(line for line in lines if "http://testserver" not in line)


def _assert_no_url_values(text: str) -> None:
    for value in FORBIDDEN:
        assert value not in text, value


def _chat(stream: bool, content: str = "hello"):
    return client.post(
        f"/v1/chat/completions?key={QUERY_KEY}",
        headers={"Authorization": f"Bearer {CLIENT_KEY}"},
        json={"model": "gpt-test", "stream": stream, "messages": [{"role": "user", "content": content}]},
    )


def _ok(httpx_mock, url: str, stream: bool) -> None:
    if stream:
        httpx_mock.add_response(
            method="POST", url=url, headers={"content-type": "text/event-stream"}, content=SSE
        )
    else:
        httpx_mock.add_response(
            method="POST", url=url, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]}
        )


STREAM = pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])


@STREAM
def test_a_connection_error_with_retries_logs_type_and_host_only(httpx_mock, caplog, stream):
    caplog.set_level(logging.DEBUG)
    # The message names the URL, as some transports and wrappers do.
    httpx_mock.add_exception(
        httpx.ConnectError(f"could not connect to {UPSTREAM}?key={QUERY_KEY}"),
        method="POST", url=UPSTREAM, is_reusable=True,
    )
    response = _chat(stream)

    assert response.status_code == 503
    assert len(httpx_mock.get_requests()) == 3
    text = _logged(caplog)
    _assert_no_url_values(text)
    assert "ConnectError" in text
    assert '"url": "https://api.openai.com"' in text
    assert '"event": "UPSTREAM_RETRY_ATTEMPT"' in text


@STREAM
def test_a_5xx_with_retries_logs_status_and_host_only(httpx_mock, caplog, stream):
    caplog.set_level(logging.DEBUG)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=503, json={"error": {"message": "down"}}, is_reusable=True)
    response = _chat(stream)

    assert response.status_code == 503
    assert len(httpx_mock.get_requests()) == 3
    text = _logged(caplog)
    _assert_no_url_values(text)
    assert "Upstream request attempt failed (HTTP 503, https://api.openai.com)" in text or (
        "Upstream streaming attempt failed (HTTP 503, https://api.openai.com)" in text
    )
    assert "HTTP Request: POST https://api.openai.com " in text


@STREAM
def test_a_retried_429_logs_status_and_host_only(httpx_mock, monkeypatch, caplog, stream):
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", True, raising=False)
    caplog.set_level(logging.DEBUG)
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=429, headers={"retry-after": "0"},
        json={"error": {"message": "slow down", "code": "rate_limit_exceeded"}}, is_reusable=True,
    )
    response = _chat(stream)

    assert response.status_code == 429
    assert len(httpx_mock.get_requests()) == 3
    text = _logged(caplog)
    _assert_no_url_values(text)
    assert "HTTP 429, https://api.openai.com" in text


@STREAM
def test_failover_logs_both_hosts_and_neither_path(httpx_mock, monkeypatch, caplog, stream):
    monkeypatch.setattr(settings, "MAX_RETRIES", 0, raising=False)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", FALLBACK_BASE, raising=False)
    caplog.set_level(logging.DEBUG)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=502, json={"error": {"message": "bad"}})
    _ok(httpx_mock, FALLBACK, stream)
    response = _chat(stream)

    assert response.status_code == 200
    assert [str(r.url) for r in httpx_mock.get_requests()] == [UPSTREAM, FALLBACK]
    text = _logged(caplog)
    _assert_no_url_values(text)
    assert '"fallback_url": "https://fallback.example.net"' in text
    assert "HTTP Request: POST https://fallback.example.net " in text


def test_a_normal_reply_is_unchanged_and_its_request_line_names_the_host(httpx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    _ok(httpx_mock, UPSTREAM, stream=False)
    response = _chat(stream=False)

    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "ok"
    # The provider still gets the full URL; only the log line is shortened.
    assert str(httpx_mock.get_requests()[0].url) == UPSTREAM
    text = _logged(caplog)
    _assert_no_url_values(text)
    assert 'HTTP Request: POST https://api.openai.com "HTTP/1.1 200 OK"' in text


@pytest.fixture
def failing_durable_sink():
    original = (AuditLogger._durability, AuditLogger._durable_sink)

    class _Sink:
        def append(self, serialized_record: str) -> None:
            # A sink that quotes what it could not write, as a file or network sink may.
            raise OSError(f"No space left on device while writing owner={PERSON} record={serialized_record[:80]}")

    _drain_audit_queue()
    AuditLogger._durability = "durable"
    AuditLogger._durable_sink = _Sink()  # type: ignore[assignment]
    yield
    _drain_audit_queue()
    AuditLogger._durability, AuditLogger._durable_sink = original


def test_a_failing_durable_sink_logs_the_error_type_only(httpx_mock, caplog, failing_durable_sink):
    caplog.set_level(logging.DEBUG)
    _ok(httpx_mock, UPSTREAM, stream=False)
    response = _chat(stream=False)

    # Durable mode refuses to answer without the audit record.
    assert response.status_code == 500
    text = _logged(caplog)
    assert PERSON not in text
    assert "No space left on device" not in text
    assert "Audit worker failed to persist an event (OSError)" in text


LABEL_VALUE = "john.roe@example.org"


class _FailingCounter:
    def labels(self, **_labels):
        raise ValueError(f"invalid label value for owner {LABEL_VALUE}")


@STREAM
def test_a_failed_token_metric_logs_the_error_type_only(httpx_mock, monkeypatch, caplog, stream):
    from llm_shield_proxy.observability import metrics

    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True, raising=False)
    monkeypatch.setattr(metrics, "llm_shield_tokens_total", _FailingCounter())
    caplog.set_level(logging.DEBUG)
    usage = {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}
    if stream:
        sse = b'data: {"model":"gpt-test","choices":[{"delta":{"content":"ok"}}],"usage":' + (
            str(usage).replace("'", '"').encode() + b"}\n\ndata: [DONE]\n\n"
        )
        httpx_mock.add_response(method="POST", url=UPSTREAM, headers={"content-type": "text/event-stream"}, content=sse)
    else:
        httpx_mock.add_response(
            method="POST", url=UPSTREAM,
            json={"model": "gpt-test", "choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": usage},
        )
    response = _chat(stream)

    assert response.status_code == 200
    text = _logged(caplog)
    assert LABEL_VALUE not in text
    assert "token metrics (ValueError)" in text


def test_user_info_in_the_upstream_url_is_never_logged(httpx_mock, monkeypatch, caplog):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://svc-user:Pa55-word-77@api.openai.com/v1")
    caplog.set_level(logging.DEBUG)
    httpx_mock.add_response(method="POST", status_code=503, json={"error": {"message": "down"}}, is_reusable=True)
    response = _chat(stream=False)

    assert response.status_code == 503
    text = _logged(caplog)
    assert "Pa55-word-77" not in text
    assert "svc-user" not in text
    assert "Upstream request attempt failed (HTTP 503, https://api.openai.com)" in text


def test_the_origin_keeps_the_ascii_host_port_and_ipv6_brackets():
    assert url_origin("https://bücher.example:8443/accounts/x?key=1") == "https://xn--bcher-kva.example:8443"
    assert url_origin("http://[::1]:8080/v1") == "http://[::1]:8080"
    assert url_origin("https://api.openai.com:443/v1") == "https://api.openai.com"
    assert url_origin("not a url") == "<unparsed URL>"


def test_an_unwritable_durable_sink_logs_the_os_error_name_not_its_path(httpx_mock, caplog, tmp_path):
    path = tmp_path / PERSON / "audit.jsonl"
    sink = JSONLFileAuditSink(str(path), fsync=False)
    path.mkdir()  # a directory where the file should be: every append fails in the OS
    original = (AuditLogger._durability, AuditLogger._durable_sink)
    _drain_audit_queue()
    AuditLogger._durability, AuditLogger._durable_sink = "durable", sink
    try:
        caplog.set_level(logging.DEBUG)
        _ok(httpx_mock, UPSTREAM, stream=False)
        response = _chat(stream=False)
        text = _logged(caplog)
    finally:
        AuditLogger._durability, AuditLogger._durable_sink = original

    assert response.status_code == 500
    assert PERSON not in text
    assert "audit.jsonl" not in text
    # EACCES on Windows, EISDIR on Linux and macOS.
    assert re.search(r"Audit worker failed to persist an event \(AuditPersistenceError, E[A-Z]+\)", text)


def test_a_failed_redaction_metric_logs_the_error_type_only(httpx_mock, monkeypatch, caplog):
    from llm_shield_proxy.observability import metrics

    monkeypatch.setattr(metrics, "llm_shield_pii_redacted_total", _FailingCounter())
    caplog.set_level(logging.DEBUG)
    # The audit logger is set to INFO; its debug line shows only when an operator lowers it.
    caplog.set_level(logging.DEBUG, logger="llm_shield.audit")
    _ok(httpx_mock, UPSTREAM, stream=False)
    response = _chat(stream=False, content="write to anna.lee@example.org")

    assert response.status_code == 200
    text = _logged(caplog)
    assert LABEL_VALUE not in text
    assert "Metrics recording exception: ValueError" in text


def test_a_failed_candidate_decode_logs_the_error_type_only(httpx_mock, monkeypatch, caplog):
    def _raise(probe, *args, **kwargs):
        raise ValueError(f"cannot decode {probe}")

    monkeypatch.setattr(pii_engine_module, "unquote", _raise)
    monkeypatch.setattr(pii_engine_module, "html", SimpleNamespace(unescape=_raise))
    caplog.set_level(logging.DEBUG)
    _ok(httpx_mock, UPSTREAM, stream=False)
    response = _chat(stream=False, content="ask zed.quill%40example.org or zed.quill&#64;example.org")

    assert response.status_code == 200
    text = _logged(caplog)
    assert "zed.quill" not in text
    assert "Percent candidate decode failed: ValueError" in text
    assert "HTML entity candidate decode failed: ValueError" in text
