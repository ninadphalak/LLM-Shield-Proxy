"""n8n from `examples/integrations/n8n/docker-compose.yml`, against a stub provider.

The workflows in `n8n/` hold a Basic LLM Chain with the OpenAI Chat Model node. The credential
names the Shield as its Base URL, as the docs say. n8n's own command line imports and runs them.
The images are large, so this runs in the `tool-recipes` workflow only (RUN_N8N_RECIPE=true).
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from tests.recipe_harness import EMAIL, Stub, free_port, wait_for_http

if os.environ.get("RUN_N8N_RECIPE") != "true":
    pytest.skip("starts n8n in Docker: set RUN_N8N_RECIPE=true", allow_module_level=True)

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE = REPO_ROOT / "examples" / "integrations" / "n8n" / "docker-compose.yml"
FOLDER = Path(__file__).parent


def execution_result(output: str) -> dict:
    """The JSON document that `n8n execute` printed. n8n writes log lines to the same stream,
    before it and after it, for example when its task runner registers late."""
    start = 0 if output.startswith("{") else output.index("\n{") + 1
    return json.JSONDecoder().raw_decode(output, start)[0]


@pytest.fixture(scope="module")
def n8n(tmp_path_factory):
    log = tmp_path_factory.mktemp("stub")
    log.chmod(0o777)
    port = free_port()
    env = {
        **os.environ,
        "N8N_PORT": str(port),
        "OPENAI_API_KEY": "unused",
        "SHIELD_CLIENT_KEY": "recipe-test-client",
        "UPSTREAM_BASE_URL": "http://stub:9100",
        "RECIPE_HARNESS": (REPO_ROOT / "tests" / "recipe_harness.py").as_posix(),
        "RECIPE_LOG": log.as_posix(),
        # Git Bash on Windows would rewrite the paths inside the container.
        "MSYS_NO_PATHCONV": "1",
    }
    # The project directory makes `./n8n` in the override file mean the folder beside this test.
    compose = ["docker", "compose", "-p", "recipe-n8n", "--project-directory", str(FOLDER)]
    compose += ["-f", str(COMPOSE), "-f", str(FOLDER / "n8n.stub.yml")]

    def run(*arguments: str) -> str:
        """One n8n command in a container of its own, on the same data volume."""
        command = [*compose, "run", "--rm", "-T", "n8n", *arguments]
        done = subprocess.run(command, env=env, capture_output=True, text=True, encoding="utf-8", timeout=300)
        assert done.returncode == 0, f"{done.stdout[-3000:]}\n{done.stderr[-3000:]}"
        return done.stdout

    try:
        # The first start of the server makes the database and the key that credentials need.
        subprocess.run([*compose, "up", "-d"], env=env, check=True)
        wait_for_http(f"http://127.0.0.1:{port}/healthz/readiness", timeout=300)
        subprocess.run([*compose, "stop", "n8n"], env=env, check=True)
        run("import:credentials", "--input=/recipe/credentials.json")
        yield run, log / "requests.jsonl"
    finally:
        subprocess.run([*compose, "logs", "--tail", "40"], env=env, check=False)
        subprocess.run([*compose, "down", "-v"], env=env, check=False)


@pytest.mark.parametrize(
    ("workflow", "route"), [("chat-completions", "/v1/chat/completions"), ("responses", "/v1/responses")]
)
def test_n8n_shows_the_real_value_and_the_provider_gets_a_stand_in(n8n, workflow, route):
    run, log = n8n
    log.unlink(missing_ok=True)
    run("import:workflow", f"--input=/recipe/{workflow}.json")
    output = run("execute", f"--id={workflow.replace('-', '')}", "--rawOutput")
    result = execution_result(output)
    answer = json.dumps(result["data"]["resultData"]["runData"]["Ask"][0]["data"]["main"])
    assert EMAIL in answer

    received = Stub()
    try:
        for line in log.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            received.record(entry["path"], entry["body"])
        assert [path for path, _ in received.requests] == [route]
        received.assert_only_stand_ins()
    finally:
        received.server_close()
