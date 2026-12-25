"""Submitter-supplied link targets must never reach an `href` unvalidated.

The results wall and the corpus credits exist to render rows other people submit. React
escapes text but does NOT validate URLs, so a `javascript:` target interpolated into an
`href` executes on click, and React only warns about it in development. On a page whose
subject is other people's security defects, that is the one bug that must not ship.

This is a source-level guard rather than a behavioural test because the site has no JS
test runner. It is deliberately crude: it fails if any `href={...}` in these components
is not wrapped in `safeHref(...)`, which is a rule a reviewer can also apply by eye.
"""

from __future__ import annotations

import json
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Components that render third-party submitted data.
SUBMITTER_FACING = (
    ROOT / "website" / "src" / "components" / "ResultsWall" / "index.tsx",
    ROOT / "website" / "src" / "components" / "CorpusCredits" / "index.tsx",
)

HREF = re.compile(r"href=\{([^}]*)\}")


ASSIGNED_FROM_GUARD = re.compile(r"(?:const|let)\s+(\w+)\s*=\s*safeHref\(")


@pytest.mark.parametrize("path", SUBMITTER_FACING, ids=lambda p: p.parent.name)
def test_every_href_expression_is_validated(path: pathlib.Path) -> None:
    source = path.read_text(encoding="utf-8")
    # A component may call the guard inline, or bind its result to a name and use that.
    # Both are fine; anything else is a raw submitter value reaching the DOM.
    validated_names = set(ASSIGNED_FROM_GUARD.findall(source))
    unguarded = [
        expression.strip()
        for expression in HREF.findall(source)
        if "safeHref(" not in expression and expression.strip() not in validated_names
    ]
    assert not unguarded, (
        f"{path.name} interpolates an unvalidated link target into href: {unguarded}. "
        "Wrap it in safeHref() from website/src/utils/safeHref.ts, which drops any "
        "scheme that is not http, https or mailto."
    )


@pytest.mark.parametrize("path", SUBMITTER_FACING, ids=lambda p: p.parent.name)
def test_the_component_imports_the_guard(path: pathlib.Path) -> None:
    """A component with no links today still gets the import checked, so removing the
    last link does not quietly remove the protection for the next one added."""
    source = path.read_text(encoding="utf-8")
    assert "safeHref" in source


def test_the_guard_rejects_the_schemes_that_execute() -> None:
    """The blocklist is the point, so it is pinned here in the language that reads it.

    Kept as a source assertion rather than a JS execution test: the site ships no test
    runner, and a silently deleted scheme would otherwise be invisible until someone
    submitted a row that used it.
    """
    guard = (ROOT / "website" / "src" / "utils" / "safeHref.ts").read_text(encoding="utf-8")
    # Only these three may be allowed through.
    allowed = re.search(r"SAFE_SCHEMES = new Set\(\[([^\]]*)\]\)", guard)
    assert allowed, "the allowlist moved; this guard needs updating with it"
    schemes = {value.strip().strip("'\"") for value in allowed.group(1).split(",") if value.strip()}
    assert schemes == {"http", "https", "mailto"}, schemes

    # Tab, newline and carriage return must be removed BEFORE the scheme is read. A
    # browser ignores them anywhere in a URL, so `java<TAB>script:` reads as a scheme of
    # `java` to a checker that looks first and executes as `javascript:` in the browser.
    strip_index = guard.index("\\u0009")
    scheme_index = guard.index("SCHEME.exec(")
    assert strip_index < scheme_index

    # Interior spaces must NOT be stripped, only trimmed at the ends. Removing one
    # rewrites a legitimate link to a different destination. The trim is anchored; the
    # unanchored removal covers only the three characters above.
    assert "^[\\u0000-\\u0020]+|[\\u0000-\\u0020]+$" in guard


def test_a_run_that_is_not_an_independent_submission_is_not_counted_as_one():
    """Being sent from a fork does not make a run independent; the wall's count must know that."""
    data = (ROOT / "website" / "src" / "data" / "results-wall.ts").read_text(encoding="utf-8")
    block = data.split("export const NOT_INDEPENDENT", 1)[1].split("]);", 1)[0]
    for handle in ("ninadphalak", "teg0011"):
        assert f"['{handle}'," in block
    wall = (ROOT / "website" / "src" / "components" / "ResultsWall" / "index.tsx").read_text(encoding="utf-8")
    assert wall.count("!NOT_INDEPENDENT.has(") == 2, "replication and the submitter count both use the list"


ROW_REPORTS = {
    "1.13.0, response scan on": "llm-shield-proxy-1.13.0-response-on",
    "1.13.0, default settings": "llm-shield-proxy-1.13.0-response-off",
    "1.9.1, response scan on": "llm-shield-proxy-1.9.1-response-on",
    "1.9.1, default settings": "llm-shield-proxy-1.9.1-response-off",
    "1.115.0, Presidio guardrail on the request only (presidio_filter_scope: input)":
        "litellm-1.115.0-presidio-request-only",
    "1.115.0, Presidio pre_call guardrail with output_parse_pii": "litellm-1.115.0-presidio",
    "1.15.2, the patterns of its PII guide on requests and replies": "portkey-gateway-1.15.2-regex",
    "0.11.0, its DetectPII validator on messages and reply": "guardrails-ai-0.11.0-detect-pii",
    "0.25.0, Presidio rails: mask the request and check the reply": "nemo-guardrails-0.25.0",
}


@pytest.mark.parametrize("version", ROW_REPORTS)
def test_a_measured_row_says_what_its_report_says(version: str) -> None:
    data = (ROOT / "website" / "src" / "data" / "results-wall.ts").read_text(encoding="utf-8")
    row = data.split(f"version: '{version}'", 1)[1].split("\n  },", 1)[0]
    report = json.loads(
        (ROOT / "benchmarks" / "results" / "v2-response-split" / f"{ROW_REPORTS[version]}.json").read_text("utf-8")
    )
    metrics, sent = report["metrics"], report["checks"]["configured_upstream_boundary"]["leaked_entity_types"]
    shown = {key: float(value) for key, value in re.findall(r"(\w+N): ([\d.]+),", row)}
    assert shown == {
        "sentN": len(sent),
        "restoredN": metrics["fidelity_rate"],
        "leakWholeN": metrics["leak_rate"]["single_chunk"],
        "leakSplitN": metrics["leak_rate"]["adversarial"],
    }
    for arm, column in (("single_chunk", "leakWhole"), ("adversarial", "leakSplit")):
        cases = metrics["cases_by_condition"][arm]
        assert f"{column}: '{round(metrics['leak_rate'][arm] * cases)} of {cases}'" in row
