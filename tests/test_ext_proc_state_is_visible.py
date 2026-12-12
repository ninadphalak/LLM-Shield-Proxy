"""The Envoy ext_proc listener never goes missing silently.

Since 1.7.3 the listener's gRPC libraries are the `ext-proc` extra (the container image has
them). A plain `pip install` without the extra must still start, so a listener that is merely
on by default and has no libraries is skipped with one start-up line. Everyone who wants the listener
is protected another way:

- any explicit ext_proc setting (ENABLE_EXT_PROC, EXT_PROC_SOCK_PATH) makes missing libraries
  a startup error that names the fix. The default socket directory existing (for example left
  by an earlier run) is named in the warning; up to 1.8.0 it also stopped the start;
- the state is visible to machines: `/healthz`, `/readyz` (component and warning) and the
  `llm_shield_ext_proc_listener` metric, plus one start-up line: INFO since 1.11.0 (a LiteLLM
  guardrail install has no Envoy), WARNING when the default socket directory exists.
"""

from __future__ import annotations

import logging
import sys

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

import llm_shield_proxy.api.main as main
from llm_shield_proxy.api.health import _readyz_cache
from llm_shield_proxy.core.config import settings

STATES = ("running", "disabled", "not_installed", "not_started")


@pytest.fixture
def ext_proc_on(monkeypatch, tmp_path):
    """ENABLE_EXT_PROC on by default, nothing set explicitly, default socket dir absent."""
    base = settings._base
    original_set = set(base.model_fields_set)
    original_enable = settings.ENABLE_EXT_PROC
    original_path = settings.EXT_PROC_SOCK_PATH
    default_path = str(tmp_path / "absent" / "ext_proc.sock")
    monkeypatch.setattr(main, "_DEFAULT_EXT_PROC_SOCK_PATH", default_path)
    settings.ENABLE_EXT_PROC = True
    settings.EXT_PROC_SOCK_PATH = default_path

    def mark(*explicit: str) -> None:
        fields = (original_set - {"ENABLE_EXT_PROC", "EXT_PROC_SOCK_PATH"}) | set(explicit)
        object.__setattr__(base, "__pydantic_fields_set__", fields)

    mark()
    _readyz_cache.clear()
    yield mark
    settings.ENABLE_EXT_PROC = original_enable
    settings.EXT_PROC_SOCK_PATH = original_path
    object.__setattr__(base, "__pydantic_fields_set__", original_set)
    _readyz_cache.clear()


@pytest.fixture
def without_grpc_libraries(monkeypatch):
    for name in ("llm_shield_proxy.api.grpc_service", "llm_shield_proxy.api.ext_proc_pb"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setitem(sys.modules, "grpclib", None)
    monkeypatch.setitem(sys.modules, "betterproto", None)


def _let_the_server_logger_reach_caplog(caplog, monkeypatch) -> None:
    """A server started earlier in this process may have set a level, turned propagation off or
    disabled the logger the start-up line is written to. Undone after the test."""
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        monkeypatch.setattr(logger, "propagate", True)
        monkeypatch.setattr(logger, "disabled", False)
        caplog.set_level(logging.INFO, logger=name)


def _metric(state: str) -> float:
    return REGISTRY.get_sample_value("llm_shield_ext_proc_listener", {"state": state})


def _assert_state(client: TestClient, state: str) -> None:
    assert client.get("/healthz").json()["ext_proc"] == state
    ready = client.get("/readyz").json()
    assert ready["components"]["ext_proc"] == state
    for name in STATES:
        assert _metric(name) == (1.0 if name == state else 0.0), name


def test_a_default_install_without_the_extra_starts_and_says_so_everywhere(
    ext_proc_on, without_grpc_libraries, caplog, monkeypatch
):
    """Since 1.11.0 the start-up line is one INFO line that names the missing library: most
    installs (LiteLLM's guardrail among them) have no Envoy. The machine-readable state is
    unchanged."""
    # The line goes to the server's logger; a server started earlier in this process may
    # have stopped it from reaching the root logger that caplog reads.
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    with caplog.at_level(logging.DEBUG):
        with TestClient(main.app) as client:
            _assert_state(client, "not_installed")
            warnings = client.get("/readyz").json()["warnings"]
            assert any(w["component"] == "ext_proc" and "llm-shield-proxy[ext-proc]" in w["detail"] for w in warnings)
    records = [r for r in caplog.records if "ext_proc" in r.getMessage()]
    # One line; with propagate forced on, a handler left by a server may report it twice.
    assert {(r.levelno, r.getMessage()) for r in records} == {(logging.INFO, records[0].getMessage())}
    line = records[0].getMessage()
    assert line.startswith("Envoy ext_proc listener off: its optional library betterproto is not installed.")
    assert "pip install 'llm-shield-proxy[ext-proc]'" in line and "ENABLE_EXT_PROC=false" in line
    assert "NOT running" not in line


@pytest.mark.parametrize("explicit", ["ENABLE_EXT_PROC", "EXT_PROC_SOCK_PATH"])
def test_any_explicit_ext_proc_setting_makes_missing_libraries_a_startup_error(ext_proc_on, without_grpc_libraries, explicit):
    ext_proc_on(explicit)

    with pytest.raises(RuntimeError, match=r"gRPC library betterproto is not installed\. .*pip install 'llm-shield-proxy\[ext-proc\]'"):
        with TestClient(main.app):
            pass


@pytest.fixture
def leftover_socket_dir(monkeypatch, tmp_path):
    """The default socket directory exists, for example left by an earlier run."""
    leftover = tmp_path / "leftover"
    leftover.mkdir()
    monkeypatch.setattr(main, "_DEFAULT_EXT_PROC_SOCK_PATH", str(leftover / "ext_proc.sock"))
    settings.EXT_PROC_SOCK_PATH = str(leftover / "ext_proc.sock")
    return leftover


def test_a_leftover_socket_directory_alone_does_not_stop_the_start(
    ext_proc_on, without_grpc_libraries, leftover_socket_dir, caplog
):
    """Up to 1.8.0 the directory alone refused a plain pip install. Now nothing in the
    settings asks for the listener, so the proxy starts and names the directory once."""
    ext_proc_on()

    with caplog.at_level(logging.DEBUG):
        with TestClient(main.app) as client:
            _assert_state(client, "not_installed")
    records = [r for r in caplog.records if "ext_proc" in r.getMessage()]
    assert [r.levelno for r in records] == [logging.WARNING]
    line = records[0].getMessage()
    assert str(leftover_socket_dir) in line and "ENABLE_EXT_PROC=true" in line and "betterproto" in line


def test_an_explicit_setting_with_the_socket_directory_still_refuses(
    ext_proc_on, without_grpc_libraries, leftover_socket_dir
):
    """A deployment that asks for the listener keeps its startup error."""
    ext_proc_on("ENABLE_EXT_PROC")

    with pytest.raises(RuntimeError, match="ext-proc"):
        with TestClient(main.app):
            pass


def test_a_running_listener_is_reported_as_running(ext_proc_on, monkeypatch):
    class _Server:
        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def started(_serve, _path):
        return _Server()

    monkeypatch.setattr(main, "_start_ext_proc", started)
    with TestClient(main.app) as client:
        _assert_state(client, "running")


def test_a_listener_that_cannot_bind_by_default_is_reported_as_not_started(ext_proc_on, monkeypatch):
    async def refused(_serve, _path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(main, "_start_ext_proc", refused)
    with TestClient(main.app) as client:
        _assert_state(client, "not_started")


def test_a_disabled_listener_is_reported_as_disabled(ext_proc_on):
    settings.ENABLE_EXT_PROC = False
    ext_proc_on("ENABLE_EXT_PROC")

    with TestClient(main.app) as client:
        _assert_state(client, "disabled")


def test_enable_ext_proc_false_writes_no_ext_proc_line(ext_proc_on, without_grpc_libraries, caplog, monkeypatch):
    settings.ENABLE_EXT_PROC = False
    ext_proc_on("ENABLE_EXT_PROC")
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    with caplog.at_level(logging.DEBUG):
        with TestClient(main.app) as client:
            _assert_state(client, "disabled")
    assert not [r.getMessage() for r in caplog.records if "ext_proc listener" in r.getMessage()]
