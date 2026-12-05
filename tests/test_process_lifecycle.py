"""The proxy process: start-up with bad settings.

A setting that cannot be used stops `llm-shield-proxy` with one line per problem naming
the setting and the fix, exit status 2, no traceback, and never the value.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Dict

import httpx
import pytest

from tests.fault_harness import (
    free_port,
    wait_until,
)

REPO = Path(__file__).resolve().parent.parent
EMAIL = "jane.doe@example.com"
DRAIN = 4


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
