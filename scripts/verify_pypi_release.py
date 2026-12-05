#!/usr/bin/env python3
"""Check that a package index serves exactly the files this release built.

Used by `.github/workflows/publish-pypi.yml` after each upload, and usable by hand:

    python scripts/verify_pypi_release.py --index pypi --version 1.7.3 --dist dist

It passes only when all of these hold:

1. The index JSON API lists the version with exactly the wheel and the sdist found in
   `--dist`, and the SHA-256 of each listed file equals the SHA-256 of the local file.
2. `pip download <project>==<version> --no-deps` from that index's simple API returns a
   wheel with the same SHA-256.

A new upload can take a few minutes to appear, so both checks retry a bounded number of
times. A file with the right name and the wrong hash fails at once: waiting cannot fix it.
Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess  # nosec B404
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

# Fixed index locations. Nothing from the command line becomes part of a URL host.
INDEXES = {
    "pypi": {"json": "https://pypi.org/pypi", "simple": "https://pypi.org/simple/"},
    "testpypi": {"json": "https://test.pypi.org/pypi", "simple": "https://test.pypi.org/simple/"},
}
VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
PROJECT_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]*[a-z0-9]$")


class VerificationError(Exception):
    """The index does not serve the files this release built."""


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def built_files(dist: Path, project: str, version: str) -> dict[str, str]:
    """Return {filename: sha256} for the one wheel and one sdist of this version."""
    stem = f"{project.replace('-', '_')}-{version}"
    expected = {f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"}
    found = {path.name for path in dist.iterdir() if path.is_file()}
    if found != expected:
        raise VerificationError(f"{dist} must hold exactly {sorted(expected)}, found {sorted(found)}.")
    return {name: sha256_of(dist / name) for name in sorted(expected)}


def listed_files(json_base: str, project: str, version: str) -> dict[str, str] | None:
    """Return {filename: sha256} the index lists for the version, or None if not listed yet."""
    url = f"{json_base}/{project}/{version}/json"
    try:
        # The host comes from INDEXES, never from the command line.
        with urllib.request.urlopen(url, timeout=30) as response:  # nosec B310
            document = json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    return {entry["filename"]: entry["digests"]["sha256"] for entry in document.get("urls", [])}


def compare(built: dict[str, str], listed: dict[str, str]) -> bool:
    """True when the listing matches. False when files are still missing. Raises on a mismatch."""
    for name, digest in listed.items():
        if name not in built:
            raise VerificationError(f"the index lists {name}, which this release did not build.")
        if digest != built[name]:
            raise VerificationError(
                f"the index serves {name} with SHA-256 {digest}, this release built {built[name]}. "
                "A file with this name was uploaded from a different build, for example by hand."
            )
    return set(listed) == set(built)


def wait_for_listing(
    index: str, project: str, version: str, built: dict[str, str], attempts: int, delay: float
) -> None:
    json_base = INDEXES[index]["json"]
    for attempt in range(1, attempts + 1):
        try:
            listed = listed_files(json_base, project, version)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as error:
            print(f"attempt {attempt}/{attempts}: could not read the {index} JSON API ({error})")
            listed = None
        if listed is not None and compare(built, listed):
            for name, digest in built.items():
                print(f"{index} lists {name} sha256={digest} (matches the built file)")
            return
        missing = sorted(set(built) - set(listed or {}))
        print(f"attempt {attempt}/{attempts}: {index} does not list {missing} yet")
        if attempt < attempts:
            time.sleep(delay)
    raise VerificationError(f"the version was not listed with both files after {attempts} attempts.")


def wait_for_pip_download(
    index: str, project: str, version: str, wheel: str, digest: str, attempts: int, delay: float
) -> None:
    for attempt in range(1, attempts + 1):
        with tempfile.TemporaryDirectory() as target:
            # A fixed argument list; project and version were validated in main().
            result = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "download",
                    "--no-deps",
                    "--no-cache-dir",
                    "--only-binary=:all:",
                    "--disable-pip-version-check",
                    "--index-url",
                    INDEXES[index]["simple"],
                    "--dest",
                    target,
                    f"{project}=={version}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            downloaded = Path(target) / wheel
            if result.returncode == 0 and downloaded.is_file():
                got = sha256_of(downloaded)
                if got != digest:
                    raise VerificationError(
                        f"pip downloaded {wheel} from {index} with SHA-256 {got}, this release built {digest}."
                    )
                print(f"pip download from {index} returned {wheel} sha256={got} (matches the built file)")
                return
            reason = (result.stderr.strip().splitlines() or ["no wheel downloaded"])[-1]
            print(f"attempt {attempt}/{attempts}: pip download from {index} failed: {reason}")
        if attempt < attempts:
            time.sleep(delay)
    raise VerificationError(f"pip could not download {project}=={version} after {attempts} attempts.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--index", choices=sorted(INDEXES), required=True)
    parser.add_argument("--project", default="llm-shield-proxy")
    parser.add_argument("--version", required=True, help="X.Y.Z, without the leading v")
    parser.add_argument("--dist", type=Path, required=True, help="directory with the built wheel and sdist")
    parser.add_argument("--attempts", type=int, default=20)
    parser.add_argument("--delay", type=float, default=15.0, help="seconds between attempts")
    args = parser.parse_args(argv)

    if not VERSION_PATTERN.fullmatch(args.version):
        parser.error("--version must look like 1.2.3")
    if not PROJECT_PATTERN.fullmatch(args.project):
        parser.error("--project must be a normalized project name, for example llm-shield-proxy")
    if args.attempts < 1:
        parser.error("--attempts must be at least 1")

    try:
        built = built_files(args.dist, args.project, args.version)
        for name, digest in built.items():
            print(f"built {name} sha256={digest}")
        wait_for_listing(args.index, args.project, args.version, built, args.attempts, args.delay)
        wheel = next(name for name in built if name.endswith(".whl"))
        wait_for_pip_download(args.index, args.project, args.version, wheel, built[wheel], args.attempts, args.delay)
    except VerificationError as error:
        print(f"::error::{args.project} {args.version} on {args.index}: {error}")
        return 1
    print(f"{args.project} {args.version} on {args.index}: verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
