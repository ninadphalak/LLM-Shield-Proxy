"""The proxy process: start-up with bad settings, SIGTERM drain, and what health reports.

* A setting that cannot be used stops `llm-shield-proxy` with one line per problem
  naming the setting and the fix, exit status 2, no traceback, and never the value.
* SIGTERM: the listener closes at once, open requests finish, a stream that would run
  for ever ends with an error event before DRAIN_TIMEOUT_SECONDS, and the process exits.
* /healthz says the process is alive; /readyz says whether it can serve: it reports a
  session store or detector model that is not available.
"""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, Iterator, List

import httpx
import pytest

import llm_shield_proxy.api.health as health_module
import llm_shield_proxy.api.main as main_module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import RedisVaultStore
from tests.fault_harness import (
    FakeRedis,
    ProxyServer,
    StubConnection,
    StubProvider,
    chat_chunk,
    chat_reply,
    free_port,
    sse_events,
    wait_until,
)

REPO = Path(__file__).resolve().parent.parent
EMAIL = "jane.doe@example.com"
DRAIN = 4

# On Windows, Popen.send_signal(SIGTERM) calls TerminateProcess: the process ends at once,
# with no handler and no drain, so there is nothing to observe.
needs_posix_sigterm = pytest.mark.skipif(
    sys.platform == "win32", reason="SIGTERM ends a Windows process at once, without a drain"
)


def _proxy_env(**extra: str) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SHIELD_", "LLM_SHIELD"))}
    env.update(
        PYTHONPATH=str(REPO),
        ENABLE_EXT_PROC="false",
        ENABLE_OPEN_BYOK_PASSTHROUGH="true",
        TELEMETRY_ENABLED="false",
        TELEMETRY_ENDPOINT_URL="",
        MAX_RETRIES="0",
    )
    env.update(extra)
    return env


def _start(tmp_path: Path, port: int, **extra: str) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(port)],
        cwd=tmp_path,
        env=_proxy_env(**extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


# --- start-up with bad settings -----------------------------------------------------

_BAD_SETTINGS = [
    ("PORT", "eighty-SECRETVALUE"),
    ("SHIELD_FAILURE_MODE", "FAIL_SIDEWAYS-SECRETVALUE"),
    ("HTTP_TIMEOUT_SECONDS", "soon-SECRETVALUE"),
    ("UPSTREAM_BASE_URL", "api.openai.com/SECRETVALUE"),
    ("REDIS_URL", "cache-SECRETVALUE"),
    ("WORKERS", "many-SECRETVALUE"),
]


@pytest.mark.parametrize("name,value", _BAD_SETTINGS, ids=[name for name, _ in _BAD_SETTINGS])
def test_a_bad_setting_stops_start_up_with_one_clear_line(tmp_path, name, value):
    proc = _start(tmp_path, free_port(), **{name: value})
    try:
        out, err = proc.communicate(timeout=60)
    finally:
        proc.kill()
    lines = [line for line in err.splitlines() if line.strip()]
    assert proc.returncode == 2, (proc.returncode, err[-2000:])
    assert "Traceback" not in err + out
    naming = [line for line in lines if name in line]
    assert len(naming) == 1, lines
    assert "Fix" in naming[0]
    # The value can be a key: it is never printed.
    assert "SECRETVALUE" not in err + out


@pytest.mark.parametrize("name,value", [("UPSTREAM_BASE_URL", "api.openai.com/SECRETVALUE"), ("REDIS_URL", "cache-SECRETVALUE")])
def test_url_refusal_names_the_setting_that_starts_anyway(tmp_path, name, value):
    """An operator who does not use the URL (AIR_GAPPED_MODE, clients that always name
    their provider) learns from the refusal itself how to start as 1.8.0 did."""
    proc = _start(tmp_path, free_port(), **{name: value})
    try:
        out, err = proc.communicate(timeout=60)
    finally:
        proc.kill()
    assert proc.returncode == 2, (proc.returncode, err[-2000:])
    naming = [line for line in err.splitlines() if name in line]
    assert len(naming) == 1, err[-2000:]
    assert "STARTUP_URL_CHECK=warn" in naming[0]
    assert "SECRETVALUE" not in err + out


def test_url_check_set_to_warn_starts_with_a_warning(tmp_path):
    """STARTUP_URL_CHECK=warn is the 1.8.0 behaviour: the proxy starts and serves what does
    not need the URL. The problem is still named, once, without the value."""
    port = free_port()
    proc = _start(tmp_path, port, REDIS_URL="cache-SECRETVALUE", STARTUP_URL_CHECK="warn")
    try:
        assert wait_until(lambda: _get(port, "/healthz") == 200, 60), proc.stderr.read() if proc.poll() else ""
    finally:
        proc.terminate()
        out, err = proc.communicate(timeout=30)
    naming = [line for line in err.splitlines() if "REDIS_URL" in line]
    assert len(naming) == 1, err[-2000:]
    assert "SECRETVALUE" not in err + out


def test_good_settings_start_normally(tmp_path):
    """Control: the checks do not stop a valid configuration."""
    port = free_port()
    proc = _start(tmp_path, port)
    try:
        assert wait_until(lambda: _get(port, "/healthz") == 200, 60)
    finally:
        proc.terminate()
        proc.communicate(timeout=30)


def _get(port: int, path: str) -> int:
    try:
        return httpx.get(f"http://127.0.0.1:{port}{path}", timeout=2).status_code
    except httpx.HTTPError:
        return 0


# --- SIGTERM drain ------------------------------------------------------------------


@pytest.fixture
def stub() -> Iterator[StubProvider]:
    server = StubProvider()
    yield server
    server.close()


@needs_posix_sigterm
def test_sigterm_finishes_requests_ends_streams_and_exits(tmp_path, stub):
    async def behave(conn: StubConnection) -> None:
        text = f"Noted: {conn.json['messages'][-1]['content']}"
        if conn.json.get("stream"):
            await conn.sse_head()
            await conn.chunk(chat_chunk(text))
            while True:
                await conn.chunk(chat_chunk(" more"))
                await asyncio.sleep(0.2)
        await asyncio.sleep(1.0)
        await conn.json_reply(chat_reply(text))

    stub.reset(behave)
    port = free_port()
    proc = _start(tmp_path, port, UPSTREAM_BASE_URL=stub.url, DRAIN_TIMEOUT_SECONDS=str(DRAIN))
    try:
        assert wait_until(lambda: _get(port, "/healthz") == 200, 60), proc.stderr.read() if proc.poll() else ""
        results: Dict[str, object] = {}

        def call(stream: bool) -> None:
            body = {"model": "m", "stream": stream, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
            response = httpx.post(
                f"http://127.0.0.1:{port}/v1/chat/completions",
                headers={"Authorization": "Bearer sk-proj-drain-test"},
                json=body,
                timeout=60,
            )
            results["stream" if stream else "json"] = (response.status_code, response.text, time.monotonic())

        threads = [threading.Thread(target=call, args=(flag,)) for flag in (True, False)]
        for thread in threads:
            thread.start()
        assert wait_until(lambda: len(stub.requests) == 2, 20)

        sent = time.monotonic()
        proc.send_signal(signal.SIGTERM)

        # Not ready at once: the listener is closed (or /readyz says 503).
        assert wait_until(lambda: _get(port, "/readyz") in (0, 503), 1.5)

        for thread in threads:
            thread.join(timeout=DRAIN + 10)
        status, text, _ = results["json"]  # type: ignore[misc]
        assert status == 200 and EMAIL in text

        status, text, ended = results["stream"]  # type: ignore[misc]
        assert status == 200
        events = sse_events(text)
        assert EMAIL in text
        errors = [e for e in events if isinstance(e, dict) and "error" in e]
        assert [e["error"]["code"] for e in errors] == ["proxy_shutting_down"], events[-3:]
        assert events[-1] == "[DONE]"
        assert ended - sent < DRAIN + 1.0

        proc.wait(timeout=DRAIN + 10)
        assert proc.returncode in (0, -signal.SIGTERM), proc.returncode
        assert time.monotonic() - sent < DRAIN + 8
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.communicate(timeout=30)


# --- health and readiness -----------------------------------------------------------


@pytest.fixture(scope="module")
def proxy() -> Iterator[ProxyServer]:
    settings.ENABLE_EXT_PROC = False
    server = ProxyServer(app)
    yield server
    server.stop()


def test_store_down_is_not_ready_but_alive(proxy, monkeypatch):
    fake = FakeRedis()
    try:
        store = RedisVaultStore(fake.url)
        monkeypatch.setattr(health_module, "vault_store", store)
        monkeypatch.setattr(main_module, "vault_store", store)
        assert httpx.get(proxy.url + "/readyz", timeout=5).status_code == 200
        health_module._readyz_cache.clear()
        fake.stop_listening()
        ready = httpx.get(proxy.url + "/readyz", timeout=5)
        assert ready.status_code == 503
        assert ready.json()["components"]["redis"] == "degraded"
        assert httpx.get(proxy.url + "/healthz", timeout=5).status_code == 200
    finally:
        fake.close()


def test_readyz_says_draining_once_shutdown_is_requested(proxy, monkeypatch):
    """The state SIGTERM sets, set directly: this runs on Windows too. One open connection,
    as a load balancer's probe keeps, so the answer comes from /readyz, not a closed port."""
    with httpx.Client(base_url=proxy.url, timeout=5) as client:
        assert client.get("/readyz").status_code == 200  # also fills the 2 s result cache
        monkeypatch.setattr(main_module.app_state, "shutdown_requested", True)
        ready = client.get("/readyz")
        assert ready.status_code == 503
        assert ready.json()["status"] == "draining"
        assert client.get("/healthz").status_code == 200
        monkeypatch.setattr(main_module.app_state, "shutdown_requested", False)
        assert client.get("/readyz").status_code == 200


def test_missing_detector_model_is_not_ready_but_alive(proxy, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER3_ONNX_NER", True)
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", "/nonexistent/model.onnx")
    monkeypatch.setattr(pii_engine, "enable_tier3", True)
    monkeypatch.setattr(pii_engine, "_onnx_session", None)
    ready = httpx.get(proxy.url + "/readyz", timeout=5)
    assert ready.status_code == 503
    assert ready.json()["components"]["pii_engine"] == "degraded"
    health = httpx.get(proxy.url + "/healthz", timeout=5)
    assert health.status_code == 200
    assert health.json()["name_redaction"] == "unavailable"


@needs_posix_sigterm
def test_drain_timeout_zero_keeps_waiting_for_open_streams(tmp_path, stub):
    """DRAIN_TIMEOUT_SECONDS=0 is the 1.7.3 behaviour: no limit, the stream is not stopped."""

    async def forever(conn: StubConnection) -> None:
        await conn.sse_head()
        while True:
            await conn.chunk(chat_chunk(" more"))
            await asyncio.sleep(0.2)

    stub.reset(forever)
    port = free_port()
    proc = _start(tmp_path, port, UPSTREAM_BASE_URL=stub.url, DRAIN_TIMEOUT_SECONDS="0")
    try:
        assert wait_until(lambda: _get(port, "/healthz") == 200, 60)
        received: List[bytes] = []

        def read() -> None:
            try:
                with httpx.stream(
                    "POST",
                    f"http://127.0.0.1:{port}/v1/chat/completions",
                    headers={"Authorization": "Bearer sk-proj-drain-test"},
                    json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    timeout=30,
                ) as response:
                    for piece in response.iter_bytes():
                        received.append(piece)
            except httpx.HTTPError:
                pass

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        assert wait_until(lambda: len(received) > 0, 20)
        proc.send_signal(signal.SIGTERM)
        time.sleep(3.0)
        before = len(received)
        time.sleep(1.0)
        assert proc.poll() is None
        assert len(received) > before
        assert b"proxy_shutting_down" not in b"".join(received)
    finally:
        proc.kill()
        proc.communicate(timeout=30)
