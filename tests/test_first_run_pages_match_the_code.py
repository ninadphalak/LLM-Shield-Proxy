"""The first pages a newcomer reads say what the code does.

Up to 1.8.0 no page listed the llm-shield-proxy commands.
"""

from __future__ import annotations

from pathlib import Path

from llm_shield_proxy.cli import SUBCOMMANDS

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "website" / "docs"


def test_cli_page_lists_every_subcommand_and_is_in_the_sidebar():
    page = (DOCS / "cli.md").read_text(encoding="utf-8")
    for name in SUBCOMMANDS:
        assert f"`{name}`" in page or f"## {name}\n" in page, name
    assert "'cli'," in (REPO / "website" / "sidebars.ts").read_text(encoding="utf-8")
