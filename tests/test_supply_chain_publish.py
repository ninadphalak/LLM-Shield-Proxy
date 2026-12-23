"""The release supply chain: signed images, SBOM attestations and the Helm chart on GHCR.

Three layers:

* The publish script's own checks (version, registry path, image pinning), run with
  the real `helm` when it is on PATH.
* The workflow files: who may publish, on which events, and what gets signed. A
  pull request cannot run the release workflow, so its shape is the part a review can
  check.
* A round trip against a throwaway OCI registry on localhost, using the same tools a
  release uses: syft for the SBOM, cosign for signatures and attestations, and
  `scripts/publish_helm_chart.py` for the chart. It signs with a key generated for the
  test and uploads nothing to a transparency log, so it publishes nothing anywhere.
  It runs when `SHIELD_TEST_OCI_REGISTRY` names the registry and
  `SHIELD_TEST_IMAGE` an image pushed there; CI's `supply-chain-dry-run` job sets
  both and `SHIELD_REQUIRE_SUPPLY_CHAIN=1`, which turns a skip into a failure.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "publish_helm_chart.py"
CHART = ROOT / "deploy" / "helm" / "llm-shield-proxy"
DOCKER_PUBLISH = ROOT / ".github" / "workflows" / "docker-publish.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"

REQUIRE = os.environ.get("SHIELD_REQUIRE_SUPPLY_CHAIN") == "1"
REGISTRY = os.environ.get("SHIELD_TEST_OCI_REGISTRY", "")
TEST_IMAGE = os.environ.get("SHIELD_TEST_IMAGE", "")
HELM = os.environ.get("HELM", "helm")
COSIGN = os.environ.get("COSIGN", "cosign")
SYFT = os.environ.get("SYFT", "syft")
OIDC_ISSUER = "https://token.actions.githubusercontent.com"

MANIFEST_TYPES = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


def _load_script():
    spec = importlib.util.spec_from_file_location("publish_helm_chart", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


publish_helm_chart = _load_script()


def _missing(*tools: str) -> list[str]:
    return [tool for tool in tools if shutil.which(tool) is None]


def _require(reason_missing: list[str]) -> None:
    if not reason_missing:
        return
    message = "missing: " + ", ".join(reason_missing)
    if REQUIRE:
        pytest.fail(f"SHIELD_REQUIRE_SUPPLY_CHAIN=1 but {message}. Refusing to skip.")
    pytest.skip(message)


def _needs_helm() -> None:
    _require(_missing(HELM))


def _needs_round_trip() -> None:
    missing = _missing(HELM, COSIGN, SYFT)
    if not REGISTRY:
        missing.append("SHIELD_TEST_OCI_REGISTRY")
    if not TEST_IMAGE:
        missing.append("SHIELD_TEST_IMAGE")
    _require(missing)


def _run(cmd: list[str], *, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if check and result.returncode != 0:
        raise AssertionError(f"{cmd} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    return result


# --- The publish script ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [("v1.13.0", "1.13.0"), ("1.13.0", "1.13.0"), ("v2.0.0-rc.1", "2.0.0-rc.1")],
)
def test_release_version_accepts_release_tags(raw, expected):
    assert publish_helm_chart.release_version(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["v2-evidence-round-8", "mcp-check-v0.2.0", "pii-leak-benchmark-v0.1.0", "v1.13", "v1.13.0+build.5", "latest", ""],
)
def test_release_version_refuses_anything_that_is_not_a_proxy_release(raw):
    with pytest.raises(publish_helm_chart.PublishError):
        publish_helm_chart.release_version(raw)


@pytest.mark.parametrize(
    "registry", ["ghcr.io/owner/charts", "oci://ghcr.io/Owner/charts", "oci://ghcr.io", "https://ghcr.io/o/c"]
)
def test_registry_must_be_a_lower_case_oci_path(registry):
    with pytest.raises(publish_helm_chart.PublishError):
        publish_helm_chart.check_registry(registry)


def test_registry_path_is_normalised():
    assert publish_helm_chart.check_registry("oci://ghcr.io/owner/charts/") == "oci://ghcr.io/owner/charts"
    assert publish_helm_chart.check_registry("oci://localhost:5000/charts") == "oci://localhost:5000/charts"


def test_image_pinning_reads_every_container_of_every_workload():
    manifest = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: proxy}
spec:
  template:
    spec:
      initContainers: [{name: init, image: "busybox:1.36"}]
      containers: [{name: proxy, image: "ghcr.io/o/p:1.2.3"}]
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: job}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers: [{name: j, image: "ghcr.io/o/p@sha256:%s"}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: c}
data: {image: "ghcr.io/o/p:latest"}
""" % ("a" * 64)
    images = publish_helm_chart.workload_images(manifest)
    assert [image for _, image in images] == ["busybox:1.36", "ghcr.io/o/p:1.2.3", f"ghcr.io/o/p@sha256:{'a' * 64}"]
    with pytest.raises(publish_helm_chart.PublishError, match="busybox:1.36"):
        publish_helm_chart.check_images_pinned(manifest, "1.2.3")


def test_image_pinning_takes_the_v_prefixed_release_tag():
    manifest = """
kind: Deployment
metadata: {name: proxy}
spec: {template: {spec: {containers: [{name: p, image: "ghcr.io/o/p:v1.2.3"}]}}}
"""
    assert publish_helm_chart.check_images_pinned(manifest, "1.2.3") == ["ghcr.io/o/p:v1.2.3"]


def test_image_pinning_does_not_take_a_version_prefix_for_a_pin():
    manifest = """
kind: Deployment
metadata: {name: proxy}
spec: {template: {spec: {containers: [{name: p, image: "ghcr.io/o/p:11.2.3"}]}}}
"""
    with pytest.raises(publish_helm_chart.PublishError):
        publish_helm_chart.check_images_pinned(manifest, "1.2.3")


def _chart_copy(tmp_path: Path, *, tag: str, repository: str | None = None) -> Path:
    chart = tmp_path / "chart"
    shutil.copytree(CHART, chart)
    values_file = chart / "values.yaml"
    values = yaml.safe_load(values_file.read_text(encoding="utf-8"))
    values["image"]["tag"] = tag
    if repository:
        values["image"]["repository"] = repository
    values_file.write_text(yaml.safe_dump(values, sort_keys=False), encoding="utf-8")
    return chart


def test_a_chart_that_deploys_latest_is_not_published(tmp_path, capsys):
    _needs_helm()
    chart = _chart_copy(tmp_path, tag="latest")
    code = publish_helm_chart.main(
        ["--version", "v9.9.9", "--registry", "oci://localhost:5000/charts", "--chart", str(chart), "--package-only"]
    )
    assert code == 1
    assert ":latest" in capsys.readouterr().err


def test_a_chart_pinned_to_the_release_packages_under_the_release_version(tmp_path, capsys):
    _needs_helm()
    chart = _chart_copy(tmp_path, tag="9.9.9")
    dist = tmp_path / "dist"
    code = publish_helm_chart.main(
        ["--version", "v9.9.9", "--registry", "oci://localhost:5000/charts", "--chart", str(chart),
         "--package-only", "--dist", str(dist)]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "ref=localhost:5000/charts/llm-shield-proxy" in out
    assert "images=ghcr.io/ninadphalak/llm-shield-proxy:9.9.9" in out
    shown = yaml.safe_load(_run([HELM, "show", "chart", str(dist / "llm-shield-proxy-9.9.9.tgz")]).stdout)
    assert shown["version"] == "9.9.9"
    assert shown["appVersion"] == "9.9.9"


# --- The workflow files ---------------------------------------------------------------------


def _workflow(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _steps_by_name(job: dict) -> dict:
    return {step.get("name", ""): step for step in job["steps"]}


def test_image_signatures_and_sboms_are_written_to_both_registries():
    job = _workflow(DOCKER_PUBLISH)["jobs"]["build-sign-attest"]
    steps = _steps_by_name(job)
    sign = next(s for n, s in steps.items() if n.startswith("Keyless-Sign"))
    attest = next(s for n, s in steps.items() if n.startswith("Attach SBOM"))
    verify = next(s for n, s in steps.items() if n.startswith("Verify Signature"))
    for step in (sign, attest, verify):
        assert "${{ env.REGISTRY }}/${{ env.IMAGE_NAME_LOWER }}" in step["run"]
        assert "${DOCKERHUB_IMAGE}" in step["run"]
    name_step = steps["Compute lowercase image name"]
    assert "DOCKERHUB_IMAGE=docker.io/${DOCKERHUB_USERNAME}/llm-shield-proxy" in name_step["run"]
    assert job["outputs"]["digest"] == "${{ steps.build.outputs.digest }}"


def test_verification_names_this_exact_workflow_not_any_in_the_repository():
    jobs = _workflow(DOCKER_PUBLISH)["jobs"]
    for job_name, step_prefix in (("build-sign-attest", "Verify Signature"), ("publish-helm-chart", "Verify the chart")):
        step = next(s for n, s in _steps_by_name(jobs[job_name]).items() if n.startswith(step_prefix))
        assert step["env"]["IDENTITY"] == "${{ github.server_url }}/${{ github.workflow_ref }}"
        assert '--certificate-identity "$IDENTITY"' in step["run"]
        assert "--certificate-identity-regexp" not in step["run"]
        assert OIDC_ISSUER in step["run"]


def test_release_images_carry_the_tag_the_chart_app_version_names():
    meta = next(
        s for s in _workflow(DOCKER_PUBLISH)["jobs"]["build-sign-attest"]["steps"] if s.get("id") == "meta"
    )
    tags = meta["with"]["tags"].splitlines()
    assert "type=ref,event=tag" in tags
    # Below the exact tag (600), so `vX.Y.Z` stays the image's version label.
    assert "type=semver,pattern={{version}},priority=595" in tags


def test_latest_moves_only_for_a_release_tag():
    steps = _steps_by_name(_workflow(DOCKER_PUBLISH)["jobs"]["build-sign-attest"])
    entries = [line.strip() for line in steps["Extract Docker Metadata"]["with"]["tags"].splitlines() if line.strip()]
    assert [entry for entry in entries if "latest" in entry] == [
        "type=raw,value=latest,enable=${{ steps.floating.outputs.latest == 'true' }}"
    ]
    # The step behind that output starts from false and sets it only for a vX.Y.Z tag.
    floating = steps["Compute floating image tags"]["run"]
    assert "latest=false" in floating
    assert floating.index("^v([0-9]+)") < floating.index("latest=true")
    # A manual run on main still pushes a tag, and its name cannot be read as a release.
    assert "type=edge" in entries


def test_chart_is_published_only_for_a_proxy_release_after_the_image():
    job = _workflow(DOCKER_PUBLISH)["jobs"]["publish-helm-chart"]
    assert job["needs"] == "build-sign-attest"
    assert job["if"] == (
        "github.event_name == 'release' && startsWith(github.event.release.tag_name, 'v') && "
        "!contains(github.event.release.tag_name, 'evidence')"
    )
    assert job["permissions"] == {"contents": "read", "packages": "write", "id-token": "write"}

    steps = _steps_by_name(job)
    package = steps["Package and push the chart"]
    assert package["id"] == "chart"
    assert package["env"]["RELEASE_TAG"] == "${{ github.event.release.tag_name }}"
    assert "scripts/publish_helm_chart.py" in package["run"]
    assert "--plain-http" not in package["run"]
    assert "CHART_REGISTRY=oci://ghcr.io/" in steps["Compute the chart registry path"]["run"]

    packaged = steps["Package and check the chart"]
    assert packaged["id"] == "packaged"
    assert "--package-only" in packaged["run"]
    image_check = steps["The chart's image is the signed release image"]
    assert image_check["env"]["SIGNED_DIGEST"] == "${{ needs.build-sign-attest.outputs.digest }}"
    assert image_check["env"]["IMAGES"] == "${{ steps.packaged.outputs.images }}"
    sign = steps["Keyless-sign the chart digest"]
    assert 'cosign sign --yes "${{ steps.chart.outputs.ref }}@${{ steps.chart.outputs.digest }}"' in sign["run"]

    names = list(steps)
    # Every check before the push: a pushed chart version is not replaced.
    assert names.index("Package and check the chart") < names.index("The chart's image is the signed release image")
    assert names.index("The chart's image is the signed release image") < names.index("Package and push the chart")
    assert names.index("Package and push the chart") < names.index("Keyless-sign the chart digest")
    assert names.index("Keyless-sign the chart digest") < names.index("Verify the chart signature")


def test_pull_requests_cannot_reach_a_publishing_job():
    workflow = _workflow(DOCKER_PUBLISH)
    triggers = workflow[True] if True in workflow else workflow["on"]  # PyYAML reads `on:` as True
    assert set(triggers) == {"release", "workflow_dispatch"}


def test_the_ci_dry_run_has_no_publishing_rights_and_uses_a_local_registry():
    ci = _workflow(CI)
    assert ci["permissions"] == {"contents": "read"}
    job = ci["jobs"]["supply-chain-dry-run"]
    assert "permissions" not in job
    assert job["services"]["registry"]["ports"] == ["5000:5000"]
    text = yaml.safe_dump(job)
    assert "ghcr.io" not in text
    assert "docker.io" not in text
    assert "login" not in text
    steps = _steps_by_name(job)
    run_step = steps["Round trip against the local registry"]
    assert run_step["env"]["SHIELD_REQUIRE_SUPPLY_CHAIN"] == "1"
    assert run_step["env"]["SHIELD_TEST_OCI_REGISTRY"] == "localhost:5000"
    assert "tests/test_supply_chain_publish.py" in run_step["run"]


# --- Round trip against a local registry ------------------------------------------------------


def _registry_url(path: str) -> str:
    return f"http://{REGISTRY}/v2/{path}"


def _split(image: str) -> tuple[str, str]:
    """`host/repo:tag` -> (`repo`, `tag`)."""
    assert image.startswith(REGISTRY + "/"), f"{image} is not in {REGISTRY}"
    rest = image[len(REGISTRY) + 1:]
    repo, _, tag = rest.rpartition(":")
    return repo, tag


def _digest(image: str) -> str:
    repo, tag = _split(image)
    response = httpx.head(_registry_url(f"{repo}/manifests/{tag}"), headers={"Accept": MANIFEST_TYPES})
    response.raise_for_status()
    return response.headers["Docker-Content-Digest"]


def _retag(image: str, new_tag: str) -> str:
    repo, tag = _split(image)
    got = httpx.get(_registry_url(f"{repo}/manifests/{tag}"), headers={"Accept": MANIFEST_TYPES})
    got.raise_for_status()
    put = httpx.put(
        _registry_url(f"{repo}/manifests/{new_tag}"),
        content=got.content,
        headers={"Content-Type": got.headers["Content-Type"]},
    )
    put.raise_for_status()
    return f"{REGISTRY}/{repo}:{new_tag}"


@pytest.fixture
def signing_key(tmp_path):
    _needs_round_trip()
    keys = tmp_path / "keys"
    keys.mkdir()
    _run([COSIGN, "generate-key-pair", "--output-key-prefix", str(keys / "cosign")], env={"COSIGN_PASSWORD": ""})
    return keys


# Key-based, and nothing goes to a transparency log: the dry run must publish nothing.
LOCAL_SIGN = ["--use-signing-config=false", "--tlog-upload=false", "--allow-http-registry", "--yes"]
LOCAL_VERIFY = ["--insecure-ignore-tlog", "--allow-http-registry"]


def _sign(key_dir: Path, ref: str) -> None:
    _run([COSIGN, "sign", "--key", str(key_dir / "cosign.key"), *LOCAL_SIGN, ref], env={"COSIGN_PASSWORD": ""})


def _verify(key_dir: Path, ref: str, *, check: bool = True) -> subprocess.CompletedProcess:
    return _run([COSIGN, "verify", "--key", str(key_dir / "cosign.pub"), *LOCAL_VERIFY, ref], check=check)


def test_image_sbom_signature_and_attestation_round_trip(signing_key, tmp_path):
    ref = f"{TEST_IMAGE.rpartition(':')[0]}@{_digest(TEST_IMAGE)}"

    sbom_file = tmp_path / "sbom.spdx.json"
    _run(
        [SYFT, "scan", f"registry:{ref}", "-o", f"spdx-json={sbom_file}", "-q"],
        env={"SYFT_REGISTRY_INSECURE_USE_HTTP": "true", "SYFT_CHECK_FOR_APP_UPDATE": "false"},
    )
    sbom = json.loads(sbom_file.read_text(encoding="utf-8"))
    assert sbom["spdxVersion"] == "SPDX-2.3"
    names = {package["name"] for package in sbom["packages"]}
    # The proxy itself, a Python dependency, and the base image's OS packages.
    assert {"llm-shield-proxy", "pii-leak-benchmark", "fastapi", "httpx"} <= names
    assert {"libc6", "openssl"} & names

    _sign(signing_key, ref)
    assert _verify(signing_key, ref).returncode == 0

    _run(
        [COSIGN, "attest", "--key", str(signing_key / "cosign.key"), *LOCAL_SIGN,
         "--type", "spdxjson", "--predicate", str(sbom_file), ref],
        env={"COSIGN_PASSWORD": ""},
    )
    attested = _run(
        [COSIGN, "verify-attestation", "--key", str(signing_key / "cosign.pub"), *LOCAL_VERIFY,
         "--type", "spdxjson", ref]
    )
    envelope = json.loads(attested.stdout.splitlines()[0])
    statement = json.loads(base64.b64decode(envelope["payload"]))
    assert statement["predicateType"] == "https://spdx.dev/Document"
    assert statement["subject"][0]["digest"]["sha256"] == ref.rpartition("@sha256:")[2]
    assert len(statement["predicate"]["packages"]) == len(sbom["packages"])

    # A signature is only worth something if another key does not verify it.
    other = tmp_path / "other"
    other.mkdir()
    _run([COSIGN, "generate-key-pair", "--output-key-prefix", str(other / "cosign")], env={"COSIGN_PASSWORD": ""})
    assert _verify(other, ref, check=False).returncode != 0


def test_chart_publish_sign_and_pull_round_trip(signing_key, tmp_path, capsys):
    version = f"0.0.{time.time_ns() // 1_000_000}"  # fresh on every run of a long-lived registry
    image = _retag(TEST_IMAGE, version)
    repository = image.rpartition(":")[0]
    chart = _chart_copy(tmp_path, tag=version, repository=repository)
    registry = f"oci://{REGISTRY}/charts"
    args = ["--version", f"v{version}", "--registry", registry, "--chart", str(chart), "--plain-http"]

    assert publish_helm_chart.main(args) == 0
    outputs = dict(
        line.split("=", 1) for line in capsys.readouterr().out.splitlines()
        if line.split("=", 1)[0] in {"ref", "digest", "version", "images"}
    )
    assert outputs["ref"] == f"{REGISTRY}/charts/llm-shield-proxy"
    assert outputs["version"] == version
    assert outputs["digest"].startswith("sha256:")
    # What the release workflow checks before it signs the chart.
    assert outputs["images"] == image
    assert _digest(outputs["images"]) == _digest(TEST_IMAGE)

    # The same version is never pushed twice.
    assert publish_helm_chart.main(args) == 1
    assert "already in the registry" in capsys.readouterr().err

    chart_ref = f"{outputs['ref']}@{outputs['digest']}"
    _sign(signing_key, chart_ref)
    assert _verify(signing_key, chart_ref).returncode == 0

    pulled = tmp_path / "pulled"
    pulled.mkdir()
    _run([HELM, "pull", f"oci://{outputs['ref']}", "--version", version, "--plain-http", "--destination", str(pulled)])
    package = pulled / f"llm-shield-proxy-{version}.tgz"
    shown = yaml.safe_load(_run([HELM, "show", "chart", str(package)]).stdout)
    assert (shown["version"], shown["appVersion"]) == (version, version)
    rendered = _run([HELM, "template", "check", str(package)]).stdout
    assert [img for _, img in publish_helm_chart.workload_images(rendered)] == [image]
