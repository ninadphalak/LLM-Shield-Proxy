"""The first pages a newcomer reads say what the code does.

Up to 1.8.0 the troubleshooting page named a masking mode that does not exist as the default,
the home page said the provider sees placeholders (the default sends made-up values), the
deployment page said the proxy answers 401 when the provider key is missing (it answers 400),
the README said every setting is in .env.example, docker-compose.yml sent a mock key to OpenAI
when OPENAI_API_KEY was unset, and no page listed the commands.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from llm_shield_proxy.cli import SUBCOMMANDS
from llm_shield_proxy.core.config import Settings
from llm_shield_proxy.engines.masking import MaskingMode

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "website" / "docs"


# --- docs statements -----------------------------------------------------------------------


def test_masking_modes_named_in_the_docs_exist():
    named = set()
    for path in [REPO / "README.md", *DOCS.rglob("*.md"), *DOCS.rglob("*.mdx")]:
        named.update(re.findall(r"SHIELD_DEFAULT_MASKING_MODE[=:] ?([A-Z_]+)", path.read_text(encoding="utf-8")))
    assert named and named <= {mode.value for mode in MaskingMode}, named
    troubleshooting = (DOCS / "troubleshooting.md").read_text(encoding="utf-8")
    assert "STATEFUL" not in troubleshooting
    assert f"default masking mode, `SHIELD_DEFAULT_MASKING_MODE={Settings.model_fields['SHIELD_DEFAULT_MASKING_MODE'].default}`" in troubleshooting


def test_home_page_says_made_up_values_as_the_default_mode_sends():
    assert Settings.model_fields["SHIELD_DEFAULT_MASKING_MODE"].default == "SYNTHETIC"
    home = (REPO / "website" / "src" / "pages" / "index.tsx").read_text(encoding="utf-8")
    assert "sees placeholders" not in home and "The provider sees made-up values" in home


def test_deployment_page_gives_401_for_the_client_key_and_400_for_the_provider_key():
    page = (DOCS / "deployment.md").read_text(encoding="utf-8")
    assert "with a 401 until it has both" not in page
    assert "Without a client key it answers\n401; without a provider key it answers 400 (500 up to 1.15.0)." in page


def test_readme_does_not_claim_every_setting_is_in_env_example():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "every setting is described" not in readme


def test_cli_page_lists_every_subcommand_and_is_in_the_sidebar():
    page = (DOCS / "cli.md").read_text(encoding="utf-8")
    for name in SUBCOMMANDS:
        assert f"`{name}`" in page or f"## {name}\n" in page, name
    assert "'cli'," in (REPO / "website" / "sidebars.ts").read_text(encoding="utf-8")


# --- README compose path -------------------------------------------------------------------


def test_compose_stops_when_openai_key_is_unset_instead_of_sending_a_mock_key():
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text(encoding="utf-8"))
    env = dict(line.split("=", 1) for line in compose["services"]["llm-shield-proxy"]["environment"])
    assert re.fullmatch(r"\$\{OPENAI_API_KEY:\?[^}]+\}", env["OPENAI_API_KEY"]), env["OPENAI_API_KEY"]
    assert "llm-shield-proxy demo" in env["OPENAI_API_KEY"]


def test_readme_compose_block_installs_openai_before_the_example():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    block = readme[readme.index("docker compose up -d"):]
    block = block[: block.index("```")]
    assert block.index("pip install openai") < block.index("python examples/demo.py")
