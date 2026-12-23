"""Decide whether a pip-audit report fails the build.

Used by `.github/workflows/dependency-check.yml`. pip-audit reports a known weakness without
its severity, so this looks the severity up in the public OSV database by advisory ID. A
weakness of high or critical severity that has a fixed release fails the build. Every other
one is listed. A fixable weakness whose severity nobody has published counts as high.

    pip-audit --path <site-packages> --format json --output audit.json
    python scripts/check_dependency_audit.py audit.json
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

ORDER = ["LOW", "MODERATE", "HIGH", "CRITICAL"]
SERIOUS = {"HIGH", "CRITICAL", "UNKNOWN"}


def published_severity(advisory_ids: list[str]) -> str:
    """The worst severity that any of the advisory's IDs carries in OSV, or UNKNOWN."""
    found = []
    for advisory_id in advisory_ids:
        # Only GitHub advisories carry a severity word, and OSV mirrors all of them.
        if not re.fullmatch(r"GHSA(-[0-9a-z]{4}){3}", advisory_id):
            continue
        with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{advisory_id}", timeout=30) as reply:
            severity = json.load(reply).get("database_specific", {}).get("severity")
        if severity in ORDER:
            found.append(severity)
    return max(found, key=ORDER.index, default="UNKNOWN")


def main(argv: list[str]) -> int:
    # A pip-audit that crashed leaves no report, and an empty one audited nothing.
    dependencies = json.loads(Path(argv[0]).read_text(encoding="utf-8"))["dependencies"]
    audited = [d for d in dependencies if "skip_reason" not in d]
    if not audited:
        print("::error::The pip-audit report holds no audited package.")
        return 1
    print(f"{len(audited)} packages audited")
    for dependency in dependencies:
        if "skip_reason" in dependency:
            print(f"not audited: {dependency['name']} ({dependency['skip_reason']})")

    failures = 0
    seen: set[frozenset[str]] = set()
    for dependency in audited:
        for weakness in dependency["vulns"]:
            ids = frozenset([weakness["id"], *weakness["aliases"]])
            if ids in seen:  # pip-audit lists an advisory once per ID it has
                continue
            seen.add(ids)
            severity = published_severity(sorted(ids))
            fixed = ", ".join(weakness["fix_versions"])
            line = (
                f"{dependency['name']} {dependency['version']}: {severity.lower()}, "
                f"{'fixed in ' + fixed if fixed else 'no fixed release'} ({', '.join(sorted(ids))})"
            )
            if severity in SERIOUS and fixed:
                failures += 1
                print(f"::error::{line}")
            elif severity in SERIOUS:
                print(f"::warning::{line}")
            else:
                print(line)
    print(f"{len(seen)} known weaknesses, {failures} fail the build")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
