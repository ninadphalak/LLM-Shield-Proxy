"""The German and French quick start pages say the same as the English one, as far as a test can see.

A reader copies commands from these pages, so every code block must be the one of the English page. The name
of the Claude model is the exception: any current one works. The other checks catch a section, a setting, a
table row or a link that was added to the English page or changed there. No test here can tell that a
translated sentence is out of date.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS = REPO_ROOT / "website" / "docs"
ENGLISH = DOCS / "proxy.md"
LANGUAGES = ("de", "fr")
_FENCED = re.compile(r"^```.*?^```$", re.S | re.M)
# Links each translated page has on its own: to the English page, and to the issues for a mistake in it.
_OWN_LINKS = {"proxy.md", "https://github.com/ninadphalak/LLM-Shield-Proxy/issues"}


def _page(language: str) -> str:
    return (DOCS / f"proxy.{language}.md").read_text(encoding="utf-8")


def _english() -> str:
    return ENGLISH.read_text(encoding="utf-8")


def _code_blocks(text: str) -> list[str]:
    return [re.sub(r'model="claude-[^"]*"', 'model="claude"', block) for block in _FENCED.findall(text)]


def _prose(text: str) -> str:
    return _FENCED.sub("", text)


def _slug(heading: str) -> str:
    """The anchor the site gives an English heading without one of its own."""
    return re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")


def _links(text: str) -> set[str]:
    return set(re.findall(r"\]\(([^)\s]+)\)", _prose(text)))


def _values(text: str) -> Counter[str]:
    """Everything in backticks: settings, commands, messages and addresses. None of it is translated."""
    return Counter(re.findall(r"`([^`\n]+)`", _prose(text)))


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_code_block_is_the_english_one(language):
    blocks = _code_blocks(_english())
    assert len(blocks) > 10
    assert _code_blocks(_page(language)) == blocks


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_sections_are_the_same_and_keep_their_addresses(language):
    english = [(marks, _slug(title)) for marks, title in re.findall(r"^(##+) (.+)$", _prose(_english()), re.M)]
    assert len(english) > 10
    assert re.findall(r"^(##+) .+ \{#([\w-]+)\}$", _prose(_page(language)), re.M) == english


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_links_go_to_the_same_places(language):
    english = _links(_english()) - {f"proxy.{other}.md" for other in LANGUAGES}
    assert _links(_page(language)) - _OWN_LINKS == english


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_settings_and_messages_in_the_text_are_the_same(language):
    english = _values(_english())
    assert english["VALID_VIRTUAL_KEYS"]
    assert _values(_page(language)) == english


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_tables_have_as_many_rows(language):
    def rows(text: str) -> int:
        return sum(line.startswith("|") for line in _prose(text).splitlines())

    assert rows(_page(language)) == rows(_english())


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_page_can_be_found_and_says_its_language(language):
    assert f"(proxy.{language}.md)" in _english()
    assert f"'proxy.{language}'," in (REPO_ROOT / "website" / "sidebars.ts").read_text(encoding="utf-8")
    assert f'<div lang="{language}">' in _page(language)
