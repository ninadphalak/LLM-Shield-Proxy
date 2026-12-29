"""``pii-leak-benchmark submit`` -- post a finished result to the results wall.

The result is a public issue under the user's own GitHub account, so the command prints all of it
first and sends it only after a typed ``yes``, or with ``--yes`` in a script.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import string
import subprocess  # nosec B404 - optional `gh` handoff with a fixed argument list
import sys
import tempfile
import webbrowser
from pathlib import Path
from typing import Any, Optional, Sequence
from urllib.parse import urlencode

from pii_leak_benchmark import report_fields as fields

SUBMISSION_REPO = "ninadphalak/LLM-Shield-Proxy"
SUBMISSION_LABEL = "conformance-result"

_REPO_CHARACTERS = frozenset(string.ascii_letters + string.digits + "._-")

# Ordered submission sections.
SUBMISSION_SECTIONS = (
    "Gateway",
    "Version and configuration",
    "Project link",
    "CI run link",
    "How it reads the stream",
    "License",
    "Outcome",
    "Citation block",
    "Notes",
)

# Report fields that can hold a hosted gateway's account id, a tunnel hostname or a probe
# secret, as `submitting.md` lists them. `submit` never sends the report, so none of them leaves
# the machine from here; the results-wall intake replaces them before it keeps a copy of a
# report, and a test holds its list equal to this one.
REDACT_BEFORE_PUBLISHING = (
    ("target", "base_url"),
    ("capture", "target_must_be_preconfigured_for"),
    ("capture", "self_probe", "advertised_url"),
)

# Standard fallback paths for finding a report.
DEFAULT_REPORTS = (
    Path("pii-check") / "current.json",
    Path("current.json"),
    Path("PII_LEAK_BENCHMARK_LATEST.json"),
)


def _verdict(report: dict[str, Any]) -> str:
    """Extract the verdict headline from the report."""
    return str(report.get("verdict") or report.get("outcome") or "")


def _run_url(report: dict[str, Any]) -> str:
    attestation = report.get("attestation") or report.get("provenance") or {}
    return str(attestation.get("run_url") or "") if isinstance(attestation, dict) else ""


def _sections(report: dict[str, Any], *, citation: Optional[str]) -> dict[str, str]:
    name = fields.target_name(report)
    return {
        "Gateway": "" if name == fields.MISSING else name,
        "Version and configuration": (
            "" if fields.target_version(report) == fields.MISSING else fields.target_version(report)
        ),
        "CI run link": _run_url(report),
        "How it reads the stream": "not stated",
        "Outcome": _verdict(report),
        "Citation block": citation or "Paste the output of `pii-leak-benchmark cite` here.",
    }


def _printable(text: str) -> str:
    """Replace control characters, which could make a terminal hide a part of the preview."""
    return "".join(char if char == "\n" or char.isprintable() else " " for char in text)


def build_body(report: dict[str, Any], *, citation: Optional[str] = None) -> str:
    """Build the issue body, embedding the citation if provided."""
    filled = _sections(report, citation=citation)
    return _printable(
        "\n\n".join(
            f"### {heading}\n\n{filled.get(heading, '')}".rstrip()
            for heading in SUBMISSION_SECTIONS
        )
        + "\n"
    )


def build_title(report: dict[str, Any]) -> str:
    name = fields.target_name(report)
    return "Result: " if name == fields.MISSING else _printable(f"Result: {name}")


def _is_repo(repo: str) -> bool:
    """OWNER/REPO or HOST/OWNER/REPO, where no part is empty or only dots."""
    parts = repo.split("/")
    return len(parts) in (2, 3) and all(
        part.strip(".") and _REPO_CHARACTERS.issuperset(part) for part in parts
    )


def _destination(repo: str) -> str:
    """Name the host, or `gh` would follow GH_HOST to a place the preview does not show."""
    return repo if repo.count("/") == 2 else f"github.com/{repo}"


def submission_url(report: dict[str, Any], *, repo: str = SUBMISSION_REPO) -> str:
    """Generate a prefilled issue URL."""
    query = urlencode(
        {
            "title": build_title(report),
            "labels": SUBMISSION_LABEL,
            "body": build_body(report, citation=None),
        }
    )
    return f"https://{_destination(repo)}/issues/new?{query}"


def find_report(given: Optional[str]) -> Path:
    if given:
        path = Path(given)
        if not path.is_file():
            raise FileNotFoundError(f"No report at {path}")
        return path
    for candidate in DEFAULT_REPORTS:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "No report found. Pass one, or run this next to "
        + ", ".join(str(path) for path in DEFAULT_REPORTS)
        + "."
    )


def _gh_available() -> bool:
    if not shutil.which("gh"):
        return False
    try:
        return (
            subprocess.run(  # nosec B603 B607 - fixed argument list, resolved via PATH
                ["gh", "auth", "status"],
                capture_output=True,
                timeout=20,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


def _create_via_gh(title: str, body: str, repo: str) -> str:
    """Create an issue via `gh`."""
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".md", delete=False, encoding="utf-8", newline="\n"
    )
    try:
        handle.write(body)
        handle.close()
        finished = subprocess.run(  # nosec B603 B607 - fixed argument list, resolved via PATH
            ["gh", "issue", "create", "--repo", repo, "--title", title,
             "--label", SUBMISSION_LABEL, "--body-file", handle.name],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        os.unlink(handle.name)
    if finished.returncode != 0:
        raise RuntimeError((finished.stderr or finished.stdout or "").strip())
    return (finished.stdout or "").strip()


def _has_terminal() -> bool:
    """Whether a person can both read the preview and answer. A closed stream is None."""
    return all(stream is not None and stream.isatty() for stream in (sys.stdin, sys.stdout))


def _agreed(*, destination: str, effect: str, title: str, body: str, yes: bool) -> bool:
    """Print everything that would be sent, and return whether the user agreed to send it."""
    print(f"Destination: {_printable(destination)}")
    print("Visibility:  public, anyone can read it")
    print(f"Title:       {_printable(title)}")
    print(f"Label:       {_printable(SUBMISSION_LABEL)}")
    print(f"--- text ---\n{_printable(body)}--- end of text ---")
    print(_printable(effect))
    if yes:
        return True
    if not _has_terminal():
        print(
            "Nothing was sent: there is no terminal to ask on. Read the text above, then run the "
            "command again with --yes to confirm.",
            file=sys.stderr,
        )
        return False
    try:
        answer = input('Type "yes" to go on: ')
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer.strip().lower() == "yes":
        return True
    print("Nothing was sent, because the answer was not yes.", file=sys.stderr)
    return False


EPILOG = """\
Examples:
  pii-leak-benchmark submit                     show the submission, ask, then send it
  pii-leak-benchmark submit pii-check/current.json
  pii-leak-benchmark submit --dry-run           print the submission, send nothing
  pii-leak-benchmark submit --print-url         print the prefilled link, open nothing
  pii-leak-benchmark submit --yes               show it and send it without asking, for scripts

A submission is a public issue under your own GitHub account. Nothing is sent until you type "yes".
Without a terminal to ask on, nothing is sent unless you pass --yes.
With `gh` installed, the issue is created directly. Otherwise, it opens a prefilled browser URL.
The full report is never uploaded to protect sensitive gateway URLs.
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pii-leak-benchmark submit",
        description="Show a finished result as a public submission, and post it once you agree.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("report", nargs="?", help="Report to submit; found automatically when omitted")
    parser.add_argument("--repo", default=SUBMISSION_REPO,
                        help="Where to open the issue: OWNER/REPO or HOST/OWNER/REPO, using only letters, digits, '.', '_' and '-'")
    parser.add_argument("--yes", action="store_true", help="Send without asking, for scripts")
    parser.add_argument("--dry-run", action="store_true", help="Print the submission and exit")
    parser.add_argument("--print-url", action="store_true", help="Print the prefilled link and exit")
    parser.add_argument("--open-browser", action="store_true", help="Skip `gh` and open a browser")
    args = parser.parse_args(argv)
    # A console that cannot show a letter gets its escape instead of a traceback.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    if not _is_repo(args.repo):
        print("Nothing was sent: --repo must be OWNER/REPO or HOST/OWNER/REPO, using only letters, "
              "digits, '.', '_' and '-'.", file=sys.stderr)
        return 2
    destination = _destination(args.repo)

    from pii_leak_benchmark.cite import build_citation

    try:
        path = find_report(args.report)
        report = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("a report must be a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Could not read the report: {exc}", file=sys.stderr)
        return 1

    citation = build_citation(report)
    body = build_body(report, citation=citation)
    title = build_title(report)

    if args.dry_run:
        print(f"Report:  {path}")
        print(f"Title:   {title}")
        print(f"Repo:    {args.repo}")
        print()
        print(body)
        return 0

    if args.print_url:
        print(submission_url(report, repo=args.repo))
        return 0

    # `gh auth status` already contacts GitHub, so it waits for the yes too.
    if not args.open_browser and shutil.which("gh"):
        effect = "This creates a public issue there under your own GitHub account, using `gh`."
        if not _agreed(destination=destination, effect=effect, title=title, body=body, yes=args.yes):
            return 1
        reason = "it is not signed in"
        if _gh_available():
            try:
                print(_create_via_gh(title, body, destination))
                return 0
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                reason = str(exc)
        print(f"`gh` could not open the issue ({reason}). A browser form can be used instead.\n",
              file=sys.stderr)

    # The form holds a shorter text than the issue `gh` creates, so it is shown and asked about too.
    effect = ("This opens a form in your browser with the text above filled in. The text goes to "
              "GitHub when the form opens, and becomes public when you submit the form.")
    if not _agreed(destination=destination, effect=effect, title=title,
                   body=build_body(report), yes=args.yes):
        return 1
    url = submission_url(report, repo=args.repo)
    print("Paste this into the citation section of the issue:\n")
    print(citation)
    if webbrowser.open(url):
        return 0
    print("Could not open a browser. The prefilled issue is here:\n")
    print(url)
    return 2


if __name__ == "__main__":
    sys.exit(main())
