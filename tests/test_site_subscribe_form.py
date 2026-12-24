"""The signup form of the website, read from its source files. Nothing here reaches the network."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from llm_shield_proxy import cli

WEBSITE = Path(__file__).resolve().parents[1] / "website"
COMPONENT = "src/components/SecurityList/index.tsx"
SOURCE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".md", ".mdx", ".html"}


def _read(path: str) -> str:
    return (WEBSITE / path).read_text(encoding="utf-8")


def _site_sources() -> list[Path]:
    roots = [WEBSITE / name for name in ("src", "docs", "blog", "static")]
    return [p for root in roots for p in root.rglob("*") if p.suffix in SOURCE_SUFFIXES]


def test_the_form_posts_to_the_one_signup_url() -> None:
    component = _read(COMPONENT)
    config = _read("docusaurus.config.ts")

    assert f"const SECURITY_LIST_FORM_URL = '{cli.SECURITY_LIST_SIGNUP_URL}';" in config
    assert "securityListFormUrl: securityListFormAction(SECURITY_LIST_FORM_URL)," in config
    assert "siteConfig.customFields?.securityListFormUrl" in component
    assert re.findall(r"<form\b[^>]*>", component) == [
        '<form className={styles.form} action={url} method="post" rel="noreferrer">'
    ]


def test_no_other_site_file_holds_a_signup_url() -> None:
    copies = [p.relative_to(WEBSITE).as_posix() for p in _site_sources() if "embed-subscribe" in p.read_text("utf-8")]

    assert copies == [], "Use the SecurityList component. The URL belongs in docusaurus.config.ts."


def test_the_form_sends_only_the_email_address() -> None:
    component = _read(COMPONENT)

    assert re.findall(r'\bname="([^"]+)"', component.split("function SignupForm", 1)[1].split("</form>", 1)[0]) == ["email"]
    assert '<label htmlFor="security-list-email">' in component
    assert 'id="security-list-email"' in component


@pytest.mark.parametrize(
    ("page", "form"),
    [
        ("src/pages/index.tsx", "<SubscribeSection />"),
        ("docs/security-announcements.md", "<SecurityListForm />"),
        ("docs/releases/index.md", "<SubscribeSection />"),
        ("src/theme/BlogPostItem/Footer/index.tsx", "{isBlogPostPage && <SubscribeSection />}"),
    ],
)
def test_the_form_is_on_the_page_once(page: str, form: str) -> None:
    source = _read(page)

    assert source.count(form) == 1
    assert "@site/src/components/SecurityList'" in source


def test_the_site_loads_no_script_from_another_origin_except_the_visit_counter() -> None:
    tag = re.compile(r"<(?:script|iframe)\b[^>]*\bsrc\s*=", re.IGNORECASE)
    tagged = [p.relative_to(WEBSITE).as_posix() for p in _site_sources() if tag.search(p.read_text("utf-8"))]

    assert tagged == []
    assert re.findall(r"\bsrc: '(https?:[^']+)'", _read("docusaurus.config.ts")) == [
        "https://static.cloudflareinsights.com/beacon.min.js"
    ]
