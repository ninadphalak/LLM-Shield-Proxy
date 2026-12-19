"""The AWS ECS Terraform module and its examples, checked with the real `terraform` binary.

`terraform fmt` and `terraform validate` on the module and every example, and the module's
own `terraform test` suite (deploy/terraform/aws-ecs/tests), which plans against a mocked
AWS provider: the Bedrock task-role policy, BEDROCK_AUTH and their guards are checked
without AWS credentials.

Each run works on a copy of the module, so `terraform init` leaves nothing in the
repository. The tests skip without `terraform` on PATH; `SHIELD_REQUIRE_TERRAFORM=1` (set
by CI) turns the skip into a failure. Provider plugins come from the registry, or from a
local mirror through TF_CLI_ARGS_init (`-plugin-dir=...`) where the registry is not
reachable.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE = REPO_ROOT / "deploy" / "terraform" / "aws-ecs"
EXAMPLES = sorted(path.parent.name for path in (MODULE / "examples").glob("*/main.tf"))
REQUIRE_TERRAFORM = os.environ.get("SHIELD_REQUIRE_TERRAFORM") == "1"

if shutil.which("terraform") is None and REQUIRE_TERRAFORM:
    raise RuntimeError("SHIELD_REQUIRE_TERRAFORM=1 but terraform is not on PATH.")

pytestmark = pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform not on PATH")


def _terraform(workdir: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "CHECKPOINT_DISABLE": "1", "TF_IN_AUTOMATION": "1"}
    return subprocess.run(
        ["terraform", f"-chdir={workdir}", *args, "-no-color"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=600,
    )


def _ok(result: subprocess.CompletedProcess) -> None:
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.fixture(scope="module")
def module_copy(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("tf") / "aws-ecs"
    shutil.copytree(MODULE, root, ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", ".terraform.lock.hcl"))
    return root


def test_the_examples_are_found():
    assert {"openai", "bedrock", "bedrock-api-key"} <= set(EXAMPLES)


def test_module_and_examples_are_formatted():
    result = subprocess.run(
        ["terraform", f"-chdir={MODULE}", "fmt", "-check", "-recursive", "-diff", "-no-color"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, "terraform fmt would change:\n" + result.stdout + result.stderr


@pytest.mark.parametrize("example", [None, *EXAMPLES], ids=["module", *EXAMPLES])
def test_module_and_examples_validate(module_copy, example):
    workdir = module_copy if example is None else module_copy / "examples" / example
    _ok(_terraform(workdir, "init", "-backend=false", "-input=false"))
    _ok(_terraform(workdir, "validate"))


def test_module_test_suite_passes(module_copy):
    _ok(_terraform(module_copy, "init", "-backend=false", "-input=false"))
    result = _terraform(module_copy, "test")
    _ok(result)
    assert " 0 failed" in result.stdout and " passed" in result.stdout, result.stdout
