"""The dependency check fails on a serious weakness that has a fix, and lists the rest."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "dependency-check.yml"

spec = importlib.util.spec_from_file_location("check_dependency_audit", ROOT / "scripts" / "check_dependency_audit.py")
assert spec is not None and spec.loader is not None
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def _run(tmp_path, monkeypatch, severity: str, fixes: list[str], dependencies: list | None = None) -> int:
    monkeypatch.setattr(audit, "published_severity", lambda ids: severity)
    weakness = {"id": "PYSEC-2026-1", "aliases": ["GHSA-aaaa-bbbb-cccc"], "fix_versions": fixes}
    twin = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["PYSEC-2026-1"], "fix_versions": fixes}
    if dependencies is None:
        dependencies = [{"name": "example", "version": "1.0", "vulns": [weakness, twin]}]
    report = tmp_path / "audit.json"
    report.write_text(json.dumps({"dependencies": dependencies, "fixes": []}), encoding="utf-8")
    return audit.main([str(report)])


@pytest.mark.parametrize(
    ("severity", "fixes", "expected", "shown"),
    [
        ("CRITICAL", ["1.1"], 1, "::error::"),
        ("HIGH", ["1.1"], 1, "::error::"),
        ("UNKNOWN", ["1.1"], 1, "::error::"),
        ("CRITICAL", [], 0, "::warning::"),
        ("MODERATE", ["1.1"], 0, "example 1.0: moderate, fixed in 1.1"),
    ],
)
def test_what_fails_the_build(tmp_path, monkeypatch, capsys, severity, fixes, expected, shown):
    assert _run(tmp_path, monkeypatch, severity, fixes) == expected
    out = capsys.readouterr().out
    assert shown in out
    assert "1 known weaknesses" in out


def test_a_report_that_audited_nothing_fails(tmp_path, monkeypatch):
    skipped = [{"name": "example", "skip_reason": "not on PyPI"}]
    assert _run(tmp_path, monkeypatch, "LOW", [], skipped) == 1


def test_a_missing_report_fails(tmp_path):
    with pytest.raises(FileNotFoundError):
        audit.main([str(tmp_path / "none.json")])


def test_the_workflow_reads_only_and_pins_its_actions():
    text = WORKFLOW.read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets." not in text
    for job in workflow["jobs"].values():
        assert "permissions" not in job
        for step in job["steps"]:
            if "uses" in step:
                assert re.search(r"@[0-9a-f]{40}$", step["uses"]), step["uses"]
