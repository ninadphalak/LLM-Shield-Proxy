"""`llm-shield-proxy --help` lists every subcommand, read from the dispatcher's own table.

Up to 1.8.0 it showed only the server options, so the subcommands could not be found.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from llm_shield_proxy import cli

REPO = Path(__file__).resolve().parent.parent


def test_help_lists_every_subcommand_and_the_server_options():
    result = subprocess.run(
        [sys.executable, "-m", "llm_shield_proxy.cli", "--help"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    lines = [line.strip() for line in result.stdout.splitlines()]
    assert cli.OPERATOR_COMMANDS
    for name in cli.OPERATOR_COMMANDS:
        assert any(line.split(" ")[0] == name for line in lines), name
    assert "--port" in result.stdout


@pytest.mark.parametrize("name", cli.OPERATOR_COMMANDS)
def test_each_subcommand_still_has_its_own_help(name, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.operator_main([name, "--help"])
    assert stopped.value.code == 0
    assert "usage:" in capsys.readouterr().out


@pytest.mark.parametrize("arguments", [["--help"], ["-h"], ["--port", "9", "--help"], ["agent", "--help"], ["assess", "--help"]], ids=" ".join)
@pytest.mark.parametrize("source", ["environment", "file"])
def test_help_answers_with_a_setting_that_stops_the_start(tmp_path, arguments, source):
    """The help is where a user looks after such a refusal."""
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    command = [sys.executable, "-m", "llm_shield_proxy.cli", *arguments]

    def run():
        return subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)

    expected = run().stdout
    if source == "environment":
        env["SHIELD_DEFAULT_MASKING_MODE"] = "SCRUBB"
    else:
        (tmp_path / ".env").write_text("SHIELD_DEFAULT_MASKING_MODE=SCRUBB\n", encoding="utf-8")
    result = run()
    assert result.returncode == 0 and result.stdout == expected and "usage:" in expected, result.stderr[-2000:]


@pytest.mark.parametrize("arguments", [["assess", "--input", "x"], ["agent", "claude", "--", "--help"], ["--no-such-option"]], ids=" ".join)
def test_everything_else_still_refuses_in_one_line(tmp_path, arguments):
    env = {**os.environ, "PYTHONPATH": str(REPO), "SHIELD_DEFAULT_MASKING_MODE": "SCRUBB"}
    command = [sys.executable, "-m", "llm_shield_proxy.cli", *arguments]
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
    (line,) = result.stderr.strip().splitlines()
    assert result.returncode == 2 and line.startswith("Setting SHIELD_DEFAULT_MASKING_MODE is not valid"), line
    assert "SCRUBB" not in line
