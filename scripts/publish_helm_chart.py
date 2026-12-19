#!/usr/bin/env python3
"""Package the Helm chart for one proxy release and push it to an OCI registry.

Used by `.github/workflows/docker-publish.yml` on a published release, and by the
`supply-chain-dry-run` job in `ci.yml` against a throwaway registry on localhost.
Both run this file, so a pull request tests the same commands a release runs.

The packaged chart takes the release version as both its chart version and its
appVersion, so `helm install ... --version 1.13.0` installs proxy 1.13.0. Before it
pushes anything it refuses to publish:

* a chart whose rendered Deployment does not pin the proxy image to that release
  (a tag of exactly that version, or a digest). A versioned chart that deploys
  `latest` installs different code on different days.
* a version that is already in the registry. A published chart version must not
  change under someone who has already installed it.

Prints `ref=`, `digest=`, `version=` and `images=` lines, and appends them to `$GITHUB_OUTPUT`
when that is set, so the caller can sign `ref@digest`.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CHART = ROOT / "deploy" / "helm" / "llm-shield-proxy"

# SemVer 2.0 without build metadata. Helm accepts build metadata, but OCI tags cannot
# carry `+`, and Helm rewrites it to `_`, which then no longer matches the release tag.
VERSION_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?$"
)
DIGEST_RE = re.compile(r"^Digest:\s*(sha256:[0-9a-f]{64})\s*$", re.MULTILINE)
# OCI repository names are lower case. GHCR rejects `oci://ghcr.io/Owner/charts`.
REGISTRY_RE = re.compile(r"^oci://[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+$")
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}


class PublishError(Exception):
    """A reason not to publish. The message is shown to the person running the release."""


def release_version(raw: str) -> str:
    version = raw[1:] if raw.startswith("v") else raw
    if not VERSION_RE.fullmatch(version):
        raise PublishError(
            f"{raw!r} is not a release version. Expected vMAJOR.MINOR.PATCH, "
            "optionally with a pre-release suffix such as v1.13.0-rc.1."
        )
    return version


def check_registry(registry: str) -> str:
    registry = registry.rstrip("/")
    if not REGISTRY_RE.fullmatch(registry):
        raise PublishError(
            f"{registry!r} is not an OCI registry path. Expected oci://host/path, all lower case, "
            "for example oci://ghcr.io/owner/charts."
        )
    return registry


def run(cmd: list[str], *, check: bool = True, echo: bool = True) -> subprocess.CompletedProcess:
    print(">> " + " ".join(cmd), flush=True)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.stdout and echo:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.stderr:
        print(result.stderr, end="" if result.stderr.endswith("\n") else "\n", file=sys.stderr)
    if check and result.returncode != 0:
        raise PublishError(f"{cmd[0]} {cmd[1]} failed with exit code {result.returncode}")
    return result


def chart_metadata(chart_dir: Path) -> dict:
    chart_file = chart_dir / "Chart.yaml"
    if not chart_file.is_file():
        raise PublishError(f"no Chart.yaml in {chart_dir}")
    return yaml.safe_load(chart_file.read_text(encoding="utf-8"))


def workload_images(manifest_text: str) -> list[tuple[str, str]]:
    """(workload, image) for every container and init container in rendered workloads."""
    found = []
    for document in yaml.safe_load_all(manifest_text):
        if not isinstance(document, dict) or document.get("kind") not in WORKLOAD_KINDS:
            continue
        spec = document.get("spec") or {}
        if document["kind"] == "CronJob":
            spec = ((spec.get("jobTemplate") or {}).get("spec")) or {}
        pod = ((spec.get("template") or {}).get("spec")) or {}
        name = f"{document['kind']}/{(document.get('metadata') or {}).get('name', '?')}"
        for key in ("initContainers", "containers"):
            for container in pod.get(key) or []:
                found.append((name, str(container.get("image", ""))))
    return found


def check_images_pinned(manifest_text: str, version: str) -> list[str]:
    images = workload_images(manifest_text)
    if not images:
        raise PublishError("the chart rendered no workload with a container image")
    unpinned = [
        f"{workload}: {image}"
        for workload, image in images
        if "@sha256:" not in image and not image.endswith((f":{version}", f":v{version}"))
    ]
    if unpinned:
        raise PublishError(
            f"with its default values the chart does not run proxy {version}:\n  "
            + "\n  ".join(unpinned)
            + "\nA published chart version has to install the release it is named for. Leave "
            "`image.tag` empty so the chart uses the release tag for its appVersion, or set it "
            f"to v{version} or {version}."
        )
    return [image for _, image in images]


def already_published(helm: str, ref: str, version: str, plain_http: bool) -> bool:
    cmd = [helm, "show", "chart", f"oci://{ref}", "--version", version]
    if plain_http:
        cmd.append("--plain-http")
    return run(cmd, check=False).returncode == 0


def write_outputs(values: dict[str, str]) -> None:
    lines = [f"{key}={value}" for key, value in values.items()]
    for line in lines:
        print(line)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")


def publish(args: argparse.Namespace) -> dict[str, str]:
    version = release_version(args.version)
    registry = check_registry(args.registry)
    chart_dir = Path(args.chart).resolve()
    helm = args.helm

    meta = chart_metadata(chart_dir)
    name = meta.get("name")
    if not name:
        raise PublishError(f"{chart_dir / 'Chart.yaml'} has no name")
    for key in ("version", "appVersion"):
        if str(meta.get(key)) != version:
            # Not an error: the packaged chart takes the release version whatever the file
            # says. scripts/release.py keeps the two in step.
            print(
                f"::warning::Chart.yaml {key} is {meta.get(key)!r}; the published chart will say {version!r}."
            )

    ref = f"{registry[len('oci://'):]}/{name}"
    with tempfile.TemporaryDirectory() as tmp:
        dist = Path(args.dist).resolve() if args.dist else Path(tmp)
        dist.mkdir(parents=True, exist_ok=True)

        run([helm, "lint", str(chart_dir)])
        run([helm, "package", str(chart_dir), "--version", version, "--app-version", version,
             "--destination", str(dist)])
        package = dist / f"{name}-{version}.tgz"
        if not package.is_file():
            raise PublishError(f"helm package did not write {package}")

        rendered = run([helm, "template", "release-check", str(package)], echo=False).stdout
        images = check_images_pinned(rendered, version)
        print("Images in the packaged chart: " + ", ".join(sorted(set(images))))

        images_out = " ".join(sorted(set(images)))
        if args.package_only:
            return {"ref": ref, "version": version, "images": images_out, "package": str(package)}

        if already_published(helm, ref, version, args.plain_http):
            raise PublishError(
                f"{ref}:{version} is already in the registry. A published chart version is not "
                "replaced. If an earlier run pushed it but did not sign it, delete that version "
                "from the package and run the job again."
            )

        push = [helm, "push", str(package), registry]
        if args.plain_http:
            push.append("--plain-http")
        result = run(push)
        match = DIGEST_RE.search(result.stdout + "\n" + result.stderr)
        if not match:
            raise PublishError("helm push printed no digest, so there is nothing to sign")
        return {"ref": ref, "digest": match.group(1), "version": version, "images": images_out}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", required=True, help="Release tag or version, e.g. v1.13.0")
    parser.add_argument("--registry", required=True, help="OCI path, e.g. oci://ghcr.io/owner/charts")
    parser.add_argument("--chart", default=str(DEFAULT_CHART), help="Chart directory")
    parser.add_argument("--dist", help="Keep the packaged .tgz here (default: a temporary directory)")
    parser.add_argument("--plain-http", action="store_true", help="Registry speaks HTTP (local tests only)")
    parser.add_argument("--package-only", action="store_true", help="Package and check, push nothing")
    parser.add_argument("--helm", default=os.environ.get("HELM", "helm"), help="helm binary")
    args = parser.parse_args(argv)
    try:
        write_outputs(publish(args))
    except PublishError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
