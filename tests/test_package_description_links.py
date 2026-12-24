"""The description on the package page has no link that only works inside the repository.

PyPI shows README.md as the project page and cannot resolve a relative path, and a
version's description cannot be changed after upload. setup.py makes the links
absolute; README.md itself keeps them relative for GitHub.
"""

from __future__ import annotations

import re
import runpy
import subprocess
import sys
import types
from email import message_from_bytes
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"

# Inline links and images, reference definitions, HTML sources and links.
TARGETS = re.compile(
    r"""(?:\]\([ \t]*<?|^[ \t]{0,3}\[(?!\^)[^\]\n]+\]:[ \t]*<?|\b(?:src|srcset|href)=["'])([^\s<>()"']+)""",
    re.MULTILINE,
)
IN_REPOSITORY = re.compile(
    r"https://(?:github\.com/ninadphalak/LLM-Shield-Proxy/(?P<kind>blob|tree)/main/"
    r"|raw\.githubusercontent\.com/ninadphalak/LLM-Shield-Proxy/main/)(?P<path>[^#?]+)"
)


def _setup_py(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Run setup.py and return what it hands to setup(). Needs no setuptools."""
    passed: dict = {}
    fake = types.ModuleType("setuptools")
    fake.setup = lambda **kwargs: passed.update(kwargs)
    monkeypatch.setitem(sys.modules, "setuptools", fake)
    namespace = runpy.run_path(str(ROOT / "setup.py"))
    return {**namespace, "setup_kwargs": passed}


def _relative(text: str) -> list[str]:
    return [t for t in TARGETS.findall(text) if not re.match(r"https?://|mailto:", t)]


def test_the_package_description_has_no_relative_link(monkeypatch: pytest.MonkeyPatch) -> None:
    description = _setup_py(monkeypatch)["setup_kwargs"]["long_description"]
    assert _relative(README.read_text(encoding="utf-8")), "nothing to rewrite, so this check is vacuous"
    assert _relative(description) == []


def test_every_repository_link_in_the_description_points_at_something_real(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    description = _setup_py(monkeypatch)["setup_kwargs"]["long_description"]
    failures = []
    found = 0
    for url in TARGETS.findall(description):
        match = IN_REPOSITORY.match(url)
        if not match:
            continue
        found += 1
        target = ROOT / match["path"]
        if not target.exists():
            failures.append(f"{url}: not in the repository")
        elif target.is_dir() != (match["kind"] == "tree"):
            failures.append(f"{url}: a folder is written with a trailing slash and a file without")
    assert found, "no link into the repository found"
    assert not failures, "\n" + "\n".join(failures)


def test_only_link_targets_change(monkeypatch: pytest.MonkeyPatch) -> None:
    rewrite = _setup_py(monkeypatch)["package_description"]
    repo = "https://github.com/ninadphalak/LLM-Shield-Proxy"
    raw = "https://raw.githubusercontent.com/ninadphalak/LLM-Shield-Proxy/main"
    cases = {
        "[a](LICENSE)": f"[a]({repo}/blob/main/LICENSE)",
        "[a](./docs/x.md#part)": f"[a]({repo}/blob/main/docs/x.md#part)",
        "[`a`](dir/)": f"[`a`]({repo}/tree/main/dir/)",
        "[a](#part)": f"[a]({repo}#part)",
        "![a](img/x.png)": f"![a]({raw}/img/x.png)",
        "[![a](https://e.org/b.svg)](LICENSE)": f"[![a](https://e.org/b.svg)]({repo}/blob/main/LICENSE)",
        '<img src="img/x.svg">': f'<img src="{raw}/img/x.svg">',
        "[a]: LIMITATIONS.md": f"[a]: {repo}/blob/main/LIMITATIONS.md",
        "[a](https://e.org/x) [b](mailto:a@e.org)": "[a](https://e.org/x) [b](mailto:a@e.org)",
        "`[a](x.md)`": "`[a](x.md)`",
        "```md\n[a](x.md)\n```\n": "```md\n[a](x.md)\n```\n",
    }
    for before, after in cases.items():
        assert rewrite(before) == after


def test_the_built_metadata_carries_the_rewritten_description(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """setuptools reads pyproject.toml and setup.py from a tree shaped like the sdist."""
    pytest.importorskip("setuptools", minversion="77")
    for name in ("pyproject.toml", "setup.py", "README.md"):
        (tmp_path / name).write_bytes((ROOT / name).read_bytes())
    (tmp_path / "llm_shield_proxy").mkdir()
    (tmp_path / "llm_shield_proxy" / "__init__.py").write_text("", encoding="utf-8")
    subprocess.run(
        [sys.executable, "setup.py", "-q", "egg_info"], cwd=tmp_path, check=True, capture_output=True
    )
    metadata = message_from_bytes((tmp_path / "llm_shield_proxy.egg-info" / "PKG-INFO").read_bytes())
    description = metadata.get_payload(decode=True).decode("utf-8")
    assert metadata["Description-Content-Type"] == "text/markdown"
    # splitlines: setuptools writes PKG-INFO with the line endings of the platform.
    expected = _setup_py(monkeypatch)["setup_kwargs"]["long_description"]
    assert description.strip().splitlines() == expected.strip().splitlines()
    assert _relative(description) == []
