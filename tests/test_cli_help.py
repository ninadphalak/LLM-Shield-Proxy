"""`llm-shield-proxy --help` lists every subcommand, read from the dispatcher's own table.

Up to 1.8.0 it showed only the server options, so the subcommands could not be found.
"""

from __future__ import annotations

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
