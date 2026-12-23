"""The page "What is tested, and how" agrees with the workflows, the README and the sidebar.

The page names a CI job for each way to run the proxy. A renamed or removed job would leave the
page claiming a test that no longer runs.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
PAGE = REPO_ROOT / "website" / "docs" / "what-is-tested.md"
README = REPO_ROOT / "README.md"

REAL = "Tested with the real client in CI"
STAND_IN = "Tested with a stand-in for the other side"
NOT_RUN = "Not yet run against the real thing"
STATUSES = {REAL, STAND_IN, NOT_RUN}

JOB_LINK = re.compile(
    r"\[([^\]]+)\]\(https://github\.com/ninadphalak/LLM-Shield-Proxy/blob/main/\.github/workflows/([\w.-]+)\)"
)


def _rows(path: Path, header: str) -> list[list[str]]:
    """The cells of each row of the one table in the file that starts with this header."""
    text = path.read_text(encoding="utf-8")
    assert text.count(header) == 1, f"{path.name}: expected one table starting with {header!r}"
    lines = text[text.index(header) :].splitlines()[2:]
    rows = []
    for line in lines:
        if not line.startswith("|"):
            break
        rows.append([cell.strip() for cell in line.strip("|").split("|")])
    assert rows, f"{path.name}: the table under {header!r} is empty"
    return rows


def _page_rows() -> list[list[str]]:
    rows = _rows(PAGE, "| Capability |")
    assert all(len(row) == 4 for row in rows), rows
    return rows


def _job_names(workflow: str) -> set[str]:
    """The names of a workflow's jobs, without the part a build matrix fills in."""
    jobs = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]
    return {re.sub(r"\s*(?:\(|on Python )?\S*(?:Python )?\$\{\{.*", "", job.get("name", key)) for key, job in jobs.items()}


def _plain(cell: str) -> str:
    """A cell without link targets and bold marks."""
    return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cell).replace("**", "").replace("`", "")


def test_every_job_the_page_names_is_in_that_workflow() -> None:
    failures = []
    for capability, _, job_cell, _ in _page_rows():
        for name, workflow in JOB_LINK.findall(job_cell):
            if not (WORKFLOWS / workflow).is_file():
                failures.append(f"{capability}: no workflow file {workflow}")
            elif name not in _job_names(workflow):
                failures.append(f"{capability}: no job named {name!r} in {workflow}")
    assert not failures, "\n" + "\n".join(failures)


def test_every_row_has_a_known_status_and_a_tested_one_names_its_job() -> None:
    failures = []
    for capability, _, job_cell, status in _page_rows():
        if status not in STATUSES:
            failures.append(f"{capability}: unknown status {status!r}")
        elif status != NOT_RUN and not JOB_LINK.fullmatch(job_cell):
            failures.append(f"{capability}: {status!r} needs a link to one CI job")
    assert not failures, "\n" + "\n".join(failures)


def test_the_page_explains_each_status() -> None:
    intro = PAGE.read_text(encoding="utf-8").partition("| Capability |")[0]
    for status in STATUSES:
        assert f"- **{status}**:" in intro, status


def test_the_readme_gives_the_status_of_the_page() -> None:
    """Each README row starts with a name that starts exactly one row of the page."""
    page = {_plain(row[0]): row[3] for row in _page_rows()}
    for cell, status in _rows(README, "| Path |"):
        link = re.match(r"\[([^\]]+)\]", cell)
        assert link, cell
        name = link.group(1).replace("`", "")
        matches = [page_status for capability, page_status in page.items() if capability.startswith(name)]
        assert matches == [status], f"README says {name}: {status!r}; the page says {matches}"


def test_the_page_is_linked_from_the_sidebar_the_readme_and_the_quick_start() -> None:
    assert "'what-is-tested'," in (REPO_ROOT / "website" / "sidebars.ts").read_text(encoding="utf-8")
    assert "(website/docs/what-is-tested.md)" in README.read_text(encoding="utf-8")
    assert "(what-is-tested.md)" in (REPO_ROOT / "website" / "docs" / "proxy.md").read_text(encoding="utf-8")
