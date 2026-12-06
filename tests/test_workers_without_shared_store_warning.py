"""Starting more than one worker without REDIS_URL prints one warning, and still starts.

Without REDIS_URL each worker process keeps its own vault. A restore that reaches
another worker finds nothing and the reply keeps the stand-ins, with no error. The
proxy still starts, as 1.8.0 did, so no running setup breaks.
"""
from __future__ import annotations

import sys

import pytest

from llm_shield_proxy.api import cli
from llm_shield_proxy.core.config import settings


@pytest.fixture
def started(monkeypatch):
    calls: list[dict] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(settings, "STARTUP_URL_CHECK", "warn")
    return calls


def _run(monkeypatch, *argv: str) -> None:
    monkeypatch.setattr(sys, "argv", ["llm-shield-proxy", *argv])
    cli.main()


def _warnings(err: str) -> list[str]:
    return [line for line in err.splitlines() if "REDIS_URL" in line]


def test_several_workers_without_redis_warn_once_and_start(started, monkeypatch, capsys):
    monkeypatch.setattr(settings, "REDIS_URL", None)
    _run(monkeypatch, "--workers", "4")
    lines = _warnings(capsys.readouterr().err)
    assert len(lines) == 1, lines
    assert lines[0].startswith("WARNING:")
    assert "4 worker processes" in lines[0]
    assert started and started[0]["workers"] == 4


def test_the_workers_setting_warns_the_same_way(started, monkeypatch, capsys):
    monkeypatch.setattr(settings, "REDIS_URL", None)
    monkeypatch.setattr(settings, "WORKERS", 3)
    # No --workers flag: its default is WORKERS, read when the parser is built.
    _run(monkeypatch)
    assert len(_warnings(capsys.readouterr().err)) == 1
    assert started and started[0]["workers"] == 3


def test_one_worker_does_not_warn(started, monkeypatch, capsys):
    monkeypatch.setattr(settings, "REDIS_URL", None)
    _run(monkeypatch, "--workers", "1")
    assert _warnings(capsys.readouterr().err) == []
    assert started


def test_several_workers_with_redis_do_not_warn(started, monkeypatch, capsys):
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:26379/0")
    _run(monkeypatch, "--workers", "4")
    assert _warnings(capsys.readouterr().err) == []
    assert started
