"""A refused start ends with the refusal. The start-up summary says what is in force, so it is
logged only once every check that can refuse the start has passed.

Each test starts the real command from its own folder, with stdout and stderr in one stream so
the order of the lines is the order an operator reads.
"""

from __future__ import annotations

import subprocess
import sys
from typing import List

from tests.fault_harness import free_port
from tests.test_first_hour_startup import CLIENT_KEY, WEAK_KEY, _env, _serving, app_dir, stub  # noqa: F401

BLOCK = "Start-up summary:"


def _command(port: int) -> List[str]:
    return [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(port)]


def test_a_refused_start_prints_no_summary_and_ends_with_the_refusal(app_dir):  # noqa: F811
    port = free_port()
    proc = subprocess.run(
        _command(port),
        cwd=app_dir,
        env=_env(VALID_VIRTUAL_KEYS=CLIENT_KEY, SHIELD_ENCRYPTION_KEY=WEAK_KEY),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=120,
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert proc.returncode != 0
    assert BLOCK not in proc.stdout, proc.stdout[-2000:]
    assert "SHIELD_ENCRYPTION_KEY" in lines[-2] and "Application startup failed" in lines[-1], lines[-4:]


def test_a_good_start_prints_the_summary_once(app_dir, stub):  # noqa: F811
    port = free_port()
    proc = subprocess.Popen(
        _command(port),
        cwd=app_dir,
        env=_env(VALID_VIRTUAL_KEYS=CLIENT_KEY, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="unused"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        assert _serving(proc, port)
    finally:
        proc.terminate()
        try:
            output, _ = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()
    assert output.count(BLOCK) == 1, output[-2000:]
    assert "Failure mode: FAIL_CLOSED" in output
