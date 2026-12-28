"""The setup skill in skills/llm-shield-proxy-setup agrees with the code, the chart and the docs.

A coding agent follows the skill word for word on a person's machine, so a setting, command,
chart value or link that no longer exists must fail here first.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from llm_shield_proxy.cli import SUBCOMMANDS
from llm_shield_proxy.core.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL = REPO_ROOT / "skills" / "llm-shield-proxy-setup"
DOCS = REPO_ROOT / "website" / "docs"
VALUES = yaml.safe_load((REPO_ROOT / "deploy/helm/llm-shield-proxy/values.yaml").read_text(encoding="utf-8"))
FILES = sorted(SKILL.rglob("*.md"))
KUBERNETES = SKILL / "references" / "run-kubernetes.md"

# Names in capitals that are not settings of the proxy: values, a log event, other programs' variables.
NOT_SETTINGS = {
    "FAIL_CLOSED",
    "FAIL_OPEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "LLM_SHIELD_PROXY_API_KEY",
    "SHIELD_CLIENT_KEY",
}
# Results the leak check prints, and other words in capitals that stand in backticks.
NOT_SETTINGS_WORDS = {"NAME", "CLEAN", "LEAK"}

FENCE = re.compile(r"^```(\w*)\n(.*?)^```", re.MULTILINE | re.DOTALL)
INLINE_CODE = re.compile(r"`([^`\n]+)`")
LINK = re.compile(r"\]\(([^)\s]+)\)")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _inline_code(text: str) -> list[str]:
    return INLINE_CODE.findall(FENCE.sub("", text))


def _anchors(path: Path) -> set[str]:
    """The heading anchors of a page, made as GitHub and the docs site make them."""
    headings = re.findall(r"^#{1,6} (.+)$", FENCE.sub("", _text(path)), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", h.replace("`", "").lower()).strip().replace(" ", "-") for h in headings}


def _docs_routes() -> dict[str, Path]:
    """The address under /docs of every page, from its slug or its path."""
    routes = {}
    for page in [*DOCS.rglob("*.md"), *DOCS.rglob("*.mdx")]:
        head = re.match(r"---\n(.*?)\n---", _text(page), re.DOTALL)
        slug = re.search(r"^slug: *(\S+)", head[1], re.MULTILINE) if head else None
        route = slug[1] if slug else "/" + page.relative_to(DOCS).with_suffix("").as_posix().removesuffix("/index")
        routes[route.rstrip("/")] = page
    return routes


def test_front_matter_is_valid() -> None:
    # The limits are those of https://agentskills.io/specification.
    text = _text(SKILL / "SKILL.md")
    head = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    assert head, "SKILL.md must start with YAML front matter"
    fields = yaml.safe_load(head[1])
    assert set(fields) <= {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
    assert fields["name"] == SKILL.name
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fields["name"]) and len(fields["name"]) <= 64
    assert 1 <= len(fields["description"]) <= 1024
    assert len(text.splitlines()) < 500


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_setting_exists(path: Path) -> None:
    text = _text(path)
    names = set(re.findall(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b", text)) - NOT_SETTINGS
    names |= {c for c in _inline_code(text) if re.fullmatch(r"[A-Z]{2,}", c)} - NOT_SETTINGS_WORDS
    assert not names - set(Settings.model_fields)


def test_the_defaults_in_the_tables_are_the_defaults() -> None:
    checked = 0
    for line in _text(SKILL / "references" / "choose-settings.md").splitlines():
        row = re.search(r"\| `([A-Z][A-Z0-9_]+)`[^|]*\| (`[^`]+`|not set|empty) \|", line)
        if row:
            default = Settings.model_fields[row[1]].default
            shown = {None: "not set", "": "empty", True: "`true`", False: "`false`"}
            expected = shown[default] if default in (None, "") or isinstance(default, bool) else f"`{default}`"
            assert row[2] == expected, f"{row[1]}: the default is {expected}"
            checked += 1
    assert checked >= 10


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_subcommand_exists(path: Path) -> None:
    text = _text(path)
    code = "\n".join([*(body for _, body in FENCE.findall(text)), *_inline_code(text)])
    named = set(re.findall(r"(?<![\w/.-])llm-shield-proxy ([a-z][\w-]*)", code))
    assert not named - set(SUBCOMMANDS)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_link_resolves(path: Path) -> None:
    routes = _docs_routes()
    blob = "https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/"
    broken = []
    for link in LINK.findall(_text(path)):
        address, _, anchor = link.partition("#")
        if address.startswith("https://llmshieldproxy.com/docs/"):
            target = routes.get(address.removeprefix("https://llmshieldproxy.com/docs"))
        elif address.startswith(blob):
            target = REPO_ROOT / address.removeprefix(blob)
        elif address.startswith("https://"):
            continue
        else:
            target = path.parent / address if address else path
        if not (target and target.is_file()) or (anchor and anchor not in _anchors(target)):
            broken.append(link)
    assert not broken


def _missing_values(given: object, known: object, at: str = "") -> list[str]:
    """The keys of a values file that values.yaml does not have. Lists and empty maps are free form."""
    if not isinstance(given, dict) or not isinstance(known, dict) or (at and not known):
        return []
    missing = [f"{at}{key}" for key in given if key not in known]
    for key in given.keys() & known.keys():
        missing += _missing_values(given[key], known[key], f"{at}{key}.")
    return missing


def test_every_chart_value_exists() -> None:
    text = _text(KUBERNETES)
    blocks = [yaml.safe_load(body) for language, body in FENCE.findall(text) if language == "yaml"]
    assert blocks
    missing = [name for block in blocks for name in _missing_values(block, VALUES)]
    # In this file a dotted or camelCase name in backticks is a chart value.
    paths = {c for c in _inline_code(text) if re.fullmatch(r"[a-z]+[A-Za-z]*(\.[A-Za-z]+)+|[a-z]+[A-Z]\w*|resources", c)}
    paths -= {"my-values.yaml", "values.yaml", "ghcr.io"}
    assert paths
    for name in paths:
        node: object = VALUES
        for part in name.split("."):
            node = node.get(part, KeyError) if isinstance(node, dict) else KeyError
        if node is KeyError:
            missing.append(name)
    assert not missing
