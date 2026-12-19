"""The llm-shield-proxy PyPI publish workflow: who can reach it, with which tags, and what it may do.

`.github/workflows/publish-pypi.yml` uploads to PyPI with an OIDC token. These tests pin the
parts a reviewer cannot see run: the tag gate, the per-job permissions, that manual input
never becomes shell source, and that release.yml is not changed by it.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PUBLISH = ROOT / ".github" / "workflows" / "publish-pypi.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"

PROXY_RELEASE_GATE = (
    "startsWith(github.event.release.tag_name, 'v') && !contains(github.event.release.tag_name, 'evidence')"
)
PYPI_PUBLISH = "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086"


def _load(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    # PyYAML reads the bare key `on` as the boolean True.
    document["on"] = document.pop(True, document.get("on"))
    return document


def _tag_step():
    jobs = _load(PUBLISH)["jobs"]
    return next(step for step in jobs["build-llm-shield-proxy"]["steps"] if step.get("id") == "tag")


def test_runs_on_published_releases_and_on_a_manual_run_with_a_required_tag():
    document = _load(PUBLISH)

    assert document["on"]["release"] == {"types": ["published"]}
    assert document["on"]["workflow_dispatch"]["inputs"]["tag"]["required"] is True
    assert set(document["on"]) == {"release", "workflow_dispatch"}
    assert document["permissions"] == {}


def test_build_uses_the_proxy_release_gate_from_release_yml():
    publish = _load(PUBLISH)["jobs"]["build-llm-shield-proxy"]
    release = _load(RELEASE)["jobs"]["build-release-artifacts"]

    assert release["if"] == PROXY_RELEASE_GATE
    assert publish["if"] == f"github.event_name == 'workflow_dispatch' || ({PROXY_RELEASE_GATE})"


def test_only_the_two_publish_jobs_can_mint_an_oidc_token():
    jobs = _load(PUBLISH)["jobs"]

    assert jobs["build-llm-shield-proxy"]["permissions"] == {"contents": "read"}
    assert jobs["verify-llm-shield-proxy-testpypi"]["permissions"] == {"contents": "read"}
    assert jobs["verify-llm-shield-proxy-pypi"]["permissions"] == {"contents": "read"}
    for name, environment in (
        ("publish-llm-shield-proxy-testpypi", "testpypi"),
        ("publish-llm-shield-proxy-pypi", "pypi"),
    ):
        job = jobs[name]
        assert job["permissions"] == {"id-token": "write"}, name
        assert job["environment"] == environment, name
        # Nothing but the artifact download and the pinned upload action runs there.
        assert all("run" not in step for step in job["steps"]), name
        assert job["steps"][-1]["uses"] == PYPI_PUBLISH, name
        assert job["steps"][-1]["with"]["skip-existing"] is True, name
    assert jobs["publish-llm-shield-proxy-testpypi"]["steps"][-1]["with"]["repository-url"] == (
        "https://test.pypi.org/legacy/"
    )
    assert "repository-url" not in jobs["publish-llm-shield-proxy-pypi"]["steps"][-1]["with"]


def test_a_published_release_only_builds_and_checks_the_wheel():
    """Releases are uploaded by hand; only a manual run reaches the upload jobs."""
    jobs = _load(PUBLISH)["jobs"]

    assert jobs["publish-llm-shield-proxy-testpypi"]["if"] == "github.event_name == 'workflow_dispatch'"
    # The other three jobs need the TestPyPI upload, directly or through its check, so
    # GitHub skips them whenever it is skipped. None may run on its own.
    for name in ("verify-llm-shield-proxy-testpypi", "publish-llm-shield-proxy-pypi", "verify-llm-shield-proxy-pypi"):
        assert "if" not in jobs[name], name


def test_pypi_upload_waits_for_a_verified_testpypi_upload():
    jobs = _load(PUBLISH)["jobs"]

    assert jobs["publish-llm-shield-proxy-testpypi"]["needs"] == "build-llm-shield-proxy"
    assert set(jobs["verify-llm-shield-proxy-testpypi"]["needs"]) == {
        "build-llm-shield-proxy",
        "publish-llm-shield-proxy-testpypi",
    }
    assert set(jobs["publish-llm-shield-proxy-pypi"]["needs"]) == {
        "publish-llm-shield-proxy-testpypi",
        "verify-llm-shield-proxy-testpypi",
    }
    assert set(jobs["verify-llm-shield-proxy-pypi"]["needs"]) == {
        "build-llm-shield-proxy",
        "publish-llm-shield-proxy-pypi",
    }
    for name, index in (("verify-llm-shield-proxy-testpypi", "testpypi"), ("verify-llm-shield-proxy-pypi", "pypi")):
        commands = "\n".join(step.get("run", "") for step in jobs[name]["steps"])
        assert f'scripts/verify_pypi_release.py --index {index} --version "$VERSION" --dist dist' in commands


def test_manual_input_and_tag_names_never_become_shell_source():
    text = PUBLISH.read_text(encoding="utf-8")
    for job in _load(PUBLISH)["jobs"].values():
        for step in job["steps"]:
            run = step.get("run", "")
            assert "${{" not in run, step.get("name")
    assert _tag_step()["env"]["INPUT_TAG"] == "${{ inputs.tag }}"
    assert _tag_step()["env"]["RELEASE_TAG"] == "${{ github.event.release.tag_name }}"
    # The only other places a tag value appears are `with:` and `env:` values.
    assert text.count("${{ inputs.tag }}") == 1


def test_release_yml_cannot_be_started_by_hand():
    """A manual PyPI run must not reach the signing, Docker or mcp-ssrf-check jobs."""
    assert set(_load(RELEASE)["on"]) == {"release"}


def _run_tag_step(tmp_path, *, event, tag, ref, gh_draft="false", gh_fails=""):
    """Run the tag step's real script with a stand-in `gh` that records its calls."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "gh-calls"
    fake_gh = bin_dir / "gh"
    fake_gh.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$*" >> "{calls}"\n'
        f'case "$2" in *{gh_fails or "no-such-path"}*) exit 1;; esac\n'
        f'case "$2" in */releases/tags/*) echo "{gh_draft}";; esac\n',
        encoding="utf-8",
    )
    fake_gh.chmod(0o755)
    output = tmp_path / "github-output"
    output.write_text("", encoding="utf-8")
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "EVENT_NAME": event,
        "RELEASE_TAG": tag if event == "release" else "",
        "INPUT_TAG": tag if event == "workflow_dispatch" else "",
        "GH_TOKEN": "unused",
        "REPO": "owner/repo",
        "GITHUB_REF": ref,
        "GITHUB_OUTPUT": str(output),
    }
    result = subprocess.run(
        ["bash", "-e", "-c", _tag_step()["run"]],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    called = calls.read_text(encoding="utf-8") if calls.exists() else ""
    return result, called, output.read_text(encoding="utf-8")


needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="the workflow step is a bash script")


@needs_bash
@pytest.mark.parametrize("event", ["release", "workflow_dispatch"])
def test_a_published_proxy_release_tag_is_accepted(tmp_path, event):
    ref = "refs/tags/v1.7.3" if event == "release" else "refs/heads/main"
    result, called, output = _run_tag_step(tmp_path, event=event, tag="v1.7.3", ref=ref)

    assert result.returncode == 0, result.stdout + result.stderr
    assert output.splitlines() == ["tag=v1.7.3", "version=1.7.3"]
    assert "api repos/owner/repo/git/ref/tags/v1.7.3" in called
    assert "api repos/owner/repo/releases/tags/v1.7.3" in called


@needs_bash
@pytest.mark.parametrize(
    "tag",
    [
        "v2-evidence-round-8",
        "mcp-check-v0.2.1",
        "benchmark-v0.7.0",
        "v1.8.0-rc1",
        "v1.7",
        "1.7.3",
        "v1.7.3$(touch pwned)",
        "v1.7.3\n::stop-commands::x",
        "",
    ],
)
def test_any_other_tag_is_refused_before_it_is_used(tmp_path, tag):
    result, called, output = _run_tag_step(tmp_path, event="workflow_dispatch", tag=tag, ref="refs/heads/main")

    assert result.returncode == 1
    assert "The tag must look like v1.2.3" in result.stdout
    assert called == ""
    assert output == ""
    assert not (tmp_path / "pwned").exists()


@needs_bash
def test_a_manual_run_from_a_branch_other_than_main_is_refused(tmp_path):
    result, called, _ = _run_tag_step(tmp_path, event="workflow_dispatch", tag="v1.7.3", ref="refs/heads/feature")

    assert result.returncode == 1
    assert "Run this workflow from the main branch" in result.stdout
    assert called == ""


@needs_bash
@pytest.mark.parametrize(
    ("gh_fails", "gh_draft", "message"),
    [
        ("/git/ref/tags/", "false", "Tag v1.7.3 does not exist"),
        ("/releases/tags/", "false", "Tag v1.7.3 has no published GitHub Release"),
        ("no-such-path", "true", "The GitHub Release for v1.7.3 is a draft"),
    ],
)
def test_a_tag_without_a_published_release_is_refused(tmp_path, gh_fails, gh_draft, message):
    result, _, output = _run_tag_step(
        tmp_path, event="workflow_dispatch", tag="v1.7.3", ref="refs/heads/main", gh_fails=gh_fails, gh_draft=gh_draft
    )

    assert result.returncode == 1
    assert message in result.stdout
    assert output == ""


def _smoke_step():
    jobs = _load(PUBLISH)["jobs"]
    return next(step for step in jobs["build-llm-shield-proxy"]["steps"] if "selfcheck" in step.get("run", ""))


def _selfcheck_block(log_path, fake_selfcheck):
    """The step's selfcheck section, pointed at a stand-in binary and a test log path."""
    run = _smoke_step()["run"]
    block = run[run.index("status=0\n") : run.index('kill "$proxy"\n')]
    return block.replace("/tmp/clean/bin/pii-leak-benchmark", str(fake_selfcheck)).replace(
        "/tmp/selfcheck.log", str(log_path)
    )


@needs_bash
@pytest.mark.parametrize(
    ("code", "verdict"), [(0, "CLEAN"), (1, "LEAK or CHECK FAILED"), (2, "NOT MEASURED"), (7, "ERROR")]
)
def test_selfcheck_output_never_reaches_the_public_job_log(tmp_path, code, verdict):
    """selfcheck prints its synthetic values on a leak; the job log gets only the exit status."""
    specimen = "955-04-9506 dxlvbjbf@example.com"
    fake = tmp_path / "pii-leak-benchmark"
    fake.write_text(f'#!/usr/bin/env bash\necho "you sent: {specimen}"\necho "{specimen}" >&2\nexit {code}\n')
    fake.chmod(0o755)
    log = tmp_path / "selfcheck.log"

    result = subprocess.run(
        ["bash", "-e", "-c", _selfcheck_block(log, fake)], cwd=tmp_path, capture_output=True, text=True, check=False
    )

    assert specimen not in result.stdout + result.stderr
    assert specimen in log.read_text(encoding="utf-8")
    assert f"selfcheck exit={code} verdict={verdict} (output withheld from this public log)" in result.stdout
    assert (result.returncode == 0) is (code == 0)


def test_no_step_prints_or_uploads_selfcheck_output_or_the_proxy_log_after_it():
    text = PUBLISH.read_text(encoding="utf-8")
    run = _smoke_step()["run"]

    # The redirect is the only mention of the selfcheck log anywhere in the workflow.
    assert text.count("/tmp/selfcheck.log") == 1
    # The proxy log is printed only on a failed start, before selfcheck has generated a value.
    starts = run.index("pii-leak-benchmark selfcheck")
    assert run.count("/tmp/proxy.log") == 2
    assert run.rindex("/tmp/proxy.log") < starts
    for job in _load(PUBLISH)["jobs"].values():
        for step in job["steps"]:
            if "upload-artifact" in step.get("uses", ""):
                assert step["with"]["path"] == "dist/"
