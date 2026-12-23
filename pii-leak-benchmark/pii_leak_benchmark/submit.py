"""``pii-leak-benchmark submit`` -- post a finished result to the results wall.

The result is a public issue under the user's own GitHub account, so the command prints the whole
text first and sends it only after a typed ``yes`` (or ``--yes`` in a script).
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
import re
import shutil
import subprocess  # nosec B404 - optional `gh` handoff with a fixed argument list
import sys
import tempfile
import unicodedata
import webbrowser
from pathlib import Path
from typing import Any, Optional, Sequence
from urllib.parse import urlencode

from pii_leak_benchmark import report_fields as fields
from pii_leak_benchmark.cite import build_citation

SUBMISSION_REPO = "ninadphalak/LLM-Shield-Proxy"
SUBMISSION_LABEL = "conformance-result"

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


# The one link a submission may carry: a run on github.com, which the results-wall intake reads.
_RUN_URL = re.compile(
    r"https://github\.com/[\w.-]+/[\w.-]+/actions/runs/\d+(?:/attempts/\d+)?/?", re.ASCII
)
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\d[T ][\d:.]+(?:Z|[+-]\d\d:?\d\d)?")

_URL = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_IP = re.compile(r"(?<![\w.-])\d{1,3}(?:\.\d{1,3}){3}(?![\w.-])|\[[0-9a-f:.]*:[0-9a-f:.]*\]", re.IGNORECASE)
_HOST_PORT = re.compile(r"(?<![\w.-])[a-z0-9][a-z0-9.-]*:\d{2,5}(?![\w.-])", re.IGNORECASE)
_LOCAL_HOST = re.compile(
    r"(?<![\w-])(?:localhost|[\w-]+\.(?:local|localhost|localdomain|internal|intranet|corp|lan|home|private|svc))"
    r"(?![\w-])",
    re.IGNORECASE,
)
# A dotted name such as `gw.example.com`. The label before the last one needs a letter, so that a
# version such as `1.2.beta` is not taken for one.
_HOST = re.compile(
    r"(?<![\w-])(?:[a-z0-9-]+\.)*[a-z0-9-]*[a-z][a-z0-9-]*\.[a-z]{2,}(?![\w-])", re.IGNORECASE
)
_FILE_PATH = re.compile(r"(?:^|[\s\"'=(])(?:~?[/\\]|\.{1,2}[/\\]|[a-z]:[/\\])|\\\\", re.IGNORECASE)
_KEY = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:sk|pk|rk)[-_][\w-]{8,}|gh[pousr]_\w{10,}|github_pat_\w{10,}"
    r"|xox[a-z]-[\w-]{8,}|AKIA[A-Z0-9]{12,}|AIza[\w-]{20,}|eyJ[\w-]{10,})|\bBearer\s+\S",
)


# The one shape accepted as a version without further checks: up to three numbers and at most one
# short word, with no dot in it. The word is too short to be one of the keys `_KEY` knows.
_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+){0,2}(?:[-+][0-9A-Za-z]{1,12})?")
# Four numbers anywhere in a version field; `_IP` lets them through when something is joined on.
_QUAD = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
# `registry.host/path/image:tag`. A tag of the version shape above is the version.
_IMAGE = re.compile(r"[\w-]+(?:\.[\w-]+)+(?::\d+)?/(?:[\w.-]+/)*[\w.-]+:(\w[\w.-]*)")


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip())
    except ValueError:
        return False
    return True


def private_detail(text: str, *, version: bool = False) -> Optional[str]:
    """Say what a text holds that must not be published, or None.

    `version` is for a version field. Four joined numbers there, `1.80.0.1` included, are treated
    as an IP address.
    """
    if version:
        if _is_address(text):
            return "a network address"
        if _VERSION.fullmatch(text):
            return None
    checks = [
        ("a URL", _URL),
        ("a network address", _IP),
        ("a network address", _HOST_PORT),
        ("an internal host name", _LOCAL_HOST),
        ("a file path", _FILE_PATH),
        ("something that looks like a key", _KEY),
        ("a host name", _HOST),
    ]
    if version:
        checks.append(("a network address", _QUAD))
    return next((label for label, pattern in checks if pattern.search(text)), None)


# What any other published text may hold. A list of address shapes is never complete, so this lists
# what is allowed: no colon, backslash, `@` or `=`, which also rules out every IPv6 address.
_PLAIN = re.compile(r"[\w .,+()/-]*")


def _text_problem(text: str, *, version: bool = False) -> Optional[str]:
    """Why a text from a report, or a typed version, is not published, or None."""
    found = private_detail(text, version=version)
    return found or (None if _PLAIN.fullmatch(text) else "not plain text")


def _is_name(text: str) -> bool:
    """A letter or digit, then letters of any script, digits, spaces and `-_+()`, 64 at most."""
    return 0 < len(text) <= 64 and text[0].isalnum() and all(
        char in " -_+()" or unicodedata.category(char)[0] in "LM" or unicodedata.category(char) == "Nd"
        for char in text
    )


def _name_problem(name: str) -> Optional[str]:
    """Why a name is not published, or None. `private_detail` still catches keys and `localhost`."""
    return private_detail(name) or (None if _is_name(name) else "not a plain name")


def _clean(node: Any, *, version: bool = False) -> Any:
    if isinstance(node, dict):
        return {key: _clean(value, version=key in ("target_version", "version"))
                for key, value in node.items()}
    if isinstance(node, list):
        return [_clean(value) for value in node]
    if isinstance(node, str) and not _TIMESTAMP.fullmatch(node) and _text_problem(node, version=version):
        return ""
    return node


def publishable(
    report: dict[str, Any], *, name: Optional[str] = None, version: Optional[str] = None
) -> tuple[dict[str, Any], list[str]]:
    """Copy a report without addresses, paths and keys; also return a note for each field emptied.

    `name` and `version` are what the user typed, and replace what the report holds.
    """
    notes = []
    report = copy.deepcopy(report)
    for node, key in ((report, "target_version"), (report.get("implementation"), "version")):
        image = _IMAGE.fullmatch(str(node.get(key))) if isinstance(node, dict) else None
        if image and _VERSION.fullmatch(image.group(1)):
            node[key] = image.group(1)
    recorded_name = fields.target_name(report)
    recorded_version = fields.target_version(report)
    for label, option, recorded, typed in (
        ("name", "--name", recorded_name, name),
        ("version", "--tool-version", recorded_version, version),
    ):
        if recorded == fields.MISSING:
            continue
        found = (_text_problem(recorded, version=True) if label == "version"
                 else _name_problem(" ".join(recorded.split())))
        if found and typed is None:
            notes.append(f"The gateway {label} in the report is {found}, so it was left out. "
                         f"Give the {label} with {option}.")

    cleaned = _clean(report)
    link = _run_url(report)
    for key in ("attestation", "provenance"):
        source = cleaned.get(key)
        if not isinstance(source, dict):
            continue
        if _RUN_URL.fullmatch(link):
            source["run_url"] = link
        else:
            source.pop("run_url", None)
            source.pop("repository", None)
    if link and not _RUN_URL.fullmatch(link):
        notes.append("The run link in the report is not a github.com Actions run, so it was left out.")

    if not isinstance(cleaned.get("implementation"), dict):
        cleaned["implementation"] = {}
    if name is not None:
        cleaned["implementation"]["name"] = " ".join(name.split())
    elif recorded_name != fields.MISSING:
        cleaned["implementation"]["name"] = (
            "" if _name_problem(" ".join(recorded_name.split())) else " ".join(recorded_name.split())
        )
    if version is not None:
        cleaned["target_version"] = " ".join(version.split())
    elif _text_problem(recorded_version, version=True):
        # Emptied, and the second place a version can stand must not be read instead.
        cleaned["target_version"] = ""
        cleaned["implementation"]["version"] = ""
    return cleaned, notes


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


def build_body(report: dict[str, Any], *, citation: Optional[str] = None) -> str:
    """Build the issue body from a report that `publishable` has cleaned."""
    filled = _sections(report, citation=citation)
    return (
        "\n\n".join(
            f"### {heading}\n\n{filled.get(heading, '')}".rstrip()
            for heading in SUBMISSION_SECTIONS
        )
        + "\n"
    )


def build_title(report: dict[str, Any]) -> str:
    name = fields.target_name(report)
    return "Result: " if name == fields.MISSING else f"Result: {name}"


def _prefilled_url(title: str, body: str, repo: str) -> str:
    query = urlencode({"title": title, "labels": SUBMISSION_LABEL, "body": body})
    return f"https://github.com/{repo}/issues/new?{query}"


def submission_url(report: dict[str, Any], *, repo: str = SUBMISSION_REPO) -> str:
    """Generate a prefilled issue URL, without the addresses, paths and keys a report can hold."""
    cleaned, _ = publishable(report)
    return _prefilled_url(build_title(cleaned), build_body(cleaned), repo)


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


def _gh_account() -> Optional[str]:
    """The github.com account `gh` posts as: its login, "" when `gh` does not say, None without one."""
    if not shutil.which("gh"):
        return None
    try:
        status = subprocess.run(  # nosec B603 B607 - fixed argument list, resolved via PATH
            ["gh", "auth", "status", "--hostname", "github.com"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if status.returncode != 0:
        return None
    text = f"{status.stdout or ''}\n{status.stderr or ''}"
    accounts = re.findall(r"account (\S+)[^\n]*(?:\n[^\n]*Active account: (true|false))?", text)
    active = [login for login, state in accounts if state != "false"]
    return active[0] if active else ""


def _create_via_gh(title: str, body: str, repo: str) -> str:
    """Create an issue via `gh`."""
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".md", delete=False, encoding="utf-8", newline="\n"
    )
    try:
        handle.write(body)
        handle.close()
        finished = subprocess.run(  # nosec B603 B607 - fixed argument list, resolved via PATH
            ["gh", "issue", "create", "--repo", f"github.com/{repo}", "--title", title,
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


def _confirmed(question: str) -> bool:
    try:
        return input(question).strip().lower() == "yes"
    except EOFError:
        return False


EPILOG = """\
Examples:
  pii-leak-benchmark submit --name my-gateway   show the text, ask, then post it
  pii-leak-benchmark submit pii-check/current.json --name my-gateway
  pii-leak-benchmark submit --dry-run           print the submission, send nothing
  pii-leak-benchmark submit --print-url         print the prefilled link, open nothing
  pii-leak-benchmark submit --name my-gateway --yes   post without asking, for scripts

A submission is a public issue under your own GitHub account. The command prints the title, the
text and the repository, and goes on only when you type "yes". Without a terminal to ask in, it
prints them and stops, unless you pass --yes.
With `gh` signed in, the issue is then created directly. Otherwise a prefilled form opens in your
browser, and nothing is posted until you submit that form.
The report is never uploaded. A URL, network address, file path or key found in it is left out.
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pii-leak-benchmark submit",
        description="Show a finished result as a public submission, and post it once you agree.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("report", nargs="?", help="Report to submit; found automatically when omitted")
    parser.add_argument("--name", help="Name of the gateway or tool you tested (not its address)")
    parser.add_argument("--tool-version", help="Its version, when the report has none or a wrong one")
    parser.add_argument("--repo", default=SUBMISSION_REPO, help="Where to open the issue")
    parser.add_argument("--yes", action="store_true", help="Post without asking, for scripts")
    parser.add_argument("--dry-run", action="store_true", help="Print the submission and exit")
    parser.add_argument("--print-url", action="store_true", help="Print the prefilled link and exit")
    parser.add_argument("--open-browser", action="store_true", help="Skip `gh` and open a browser")
    args = parser.parse_args(argv)
    # A piped Windows console may not be able to show a letter in a name; escape it, do not crash.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    for option, typed in (("--name", args.name), ("--tool-version", args.tool_version)):
        if not typed:
            continue
        if option == "--name" and not _is_name(" ".join(typed.split())):
            print("--name may hold only letters, digits, spaces and - _ + ( ), at most 64 characters, "
                  "because it becomes public; nothing was sent. Write a dotted product name with a "
                  'space, for example "one-api dev".', file=sys.stderr)
            return 1
        found = (private_detail(typed) if option == "--name"
                 else _text_problem(typed, version=True))
        if found:
            print(
                f"{option} holds {found}. This text becomes public, so it was refused and nothing "
                "was sent. Give the product's name or version, for example "
                '--name "LiteLLM" --tool-version 1.2.3.',
                file=sys.stderr,
            )
            return 1

    try:
        path = find_report(args.report)
        report = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("a report must be a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Could not read the report: {exc}", file=sys.stderr)
        return 1

    cleaned, notes = publishable(report, name=args.name or None, version=args.tool_version or None)
    if not _run_url(cleaned):
        notes.append(
            "There is no link to a public GitHub Actions run. The results wall needs one, so this "
            "submission will not become a row."
        )
    citation = build_citation(cleaned)
    title = build_title(cleaned)

    if args.print_url:
        for note in notes:
            print(f"Note: {note}", file=sys.stderr)
        print(_prefilled_url(title, build_body(cleaned), args.repo))
        return 0

    account = None if args.dry_run or args.open_browser else _gh_account()
    via_gh = account is not None
    # The browser form gets the short text: GitHub cuts off a prefilled link that is too long.
    body = build_body(cleaned, citation=citation if via_gh or args.dry_run else None)

    print(f"Report:  {path} (stays on this computer)")
    print(f"Title:   {title}")
    print(f"Repo:    {args.repo}")
    print(f"Label:   {SUBMISSION_LABEL}")
    if via_gh:
        print("Posted as: " + (account or "the GitHub account `gh` is signed in to"))
    print()
    print(body)
    for note in notes:
        print(f"Note: {note}")

    if args.dry_run:
        return 0

    if via_gh and fields.target_name(cleaned) == fields.MISSING:
        print("Nothing was sent: the gateway has no name. Add --name.", file=sys.stderr)
        return 1

    if via_gh:
        print(f"This will be a public issue at https://github.com/{args.repo}/issues, under your own "
              "GitHub account. Anyone can read it.")
        question = 'Type "yes" to post it: '
    else:
        print(f"This opens a form for a public issue at https://github.com/{args.repo}/issues in your "
              "browser, with the text above filled in. It is posted under your own GitHub account "
              "when you submit the form.")
        question = 'Type "yes" to open the form: '
    if not args.yes:
        if sys.stdin is None or not sys.stdin.isatty():  # None: stdin is closed
            print("Nothing was sent: there is no terminal to ask in. Read the text above, then run "
                  "the command again with --yes.", file=sys.stderr)
            return 2
        if not _confirmed(question):
            print("Nothing was sent.")
            return 0

    if via_gh:
        try:
            print(_create_via_gh(title, body, args.repo))
            return 0
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            print(f"`gh` could not open the issue ({exc}). Opening the form in a browser instead; "
                  "nothing is posted until you submit it.", file=sys.stderr)

    url = _prefilled_url(title, build_body(cleaned), args.repo)
    print("Paste this into the citation section of the form:\n")
    print(citation)
    if webbrowser.open(url):
        return 0
    print("Could not open a browser. The prefilled form is here:\n")
    print(url)
    return 2


if __name__ == "__main__":
    sys.exit(main())
