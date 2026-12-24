"""Open WebUI from `examples/integrations/openwebui/docker-compose.yml`, against a stub provider.

The compose file is the one the docs give the reader. An override file adds the stub and turns
the login page off. The chat goes through Open WebUI's own API, streamed and not. The images are
large, so this runs in the `tool-recipes` workflow only (RUN_OPEN_WEBUI_RECIPE=true).
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.request
from pathlib import Path

import pytest

from tests.recipe_harness import EMAIL, MODEL, PROMPT, Stub, free_port, wait_for_http

if os.environ.get("RUN_OPEN_WEBUI_RECIPE") != "true":
    pytest.skip("starts Open WebUI in Docker: set RUN_OPEN_WEBUI_RECIPE=true", allow_module_level=True)

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE = REPO_ROOT / "examples" / "integrations" / "openwebui" / "docker-compose.yml"
OVERRIDE = Path(__file__).with_name("open-webui.stub.yml")


@pytest.fixture(scope="module")
def open_webui(tmp_path_factory):
    log = tmp_path_factory.mktemp("stub")
    log.chmod(0o777)
    port = free_port()
    env = {
        **os.environ,
        "OPENAI_API_KEY": "unused",
        "SHIELD_CLIENT_KEY": "sk-shield-recipe-test",
        "UPSTREAM_BASE_URL": "http://stub:9100",
        "OPENWEBUI_PORT": str(port),
        "RECIPE_HARNESS": (REPO_ROOT / "tests" / "recipe_harness.py").as_posix(),
        "RECIPE_LOG": log.as_posix(),
    }
    compose = ["docker", "compose", "-p", "recipe-open-webui", "-f", str(COMPOSE), "-f", str(OVERRIDE)]
    try:
        subprocess.run([*compose, "up", "-d"], env=env, check=True)
        url = f"http://127.0.0.1:{port}"
        wait_for_http(f"{url}/health", timeout=300)
        yield url, log / "requests.jsonl"
    finally:
        subprocess.run([*compose, "logs", "--tail", "60"], env=env, check=False)
        subprocess.run([*compose, "down", "-v"], env=env, check=False)


def call(url: str, body: object = None, token: str = "") -> str:
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=120) as response:
        return response.read().decode()


@pytest.mark.parametrize("stream", [False, True])
def test_open_webui_shows_the_real_value_and_the_provider_gets_a_stand_in(open_webui, stream):
    url, log = open_webui
    log.unlink(missing_ok=True)
    token = json.loads(call(f"{url}/api/v1/auths/signin", {"email": "", "password": ""}))["token"]
    models = json.loads(call(f"{url}/api/models", token=token))["data"]
    assert MODEL in [model["id"] for model in models]

    question = {"model": MODEL, "stream": stream, "messages": [{"role": "user", "content": PROMPT}]}
    answer = call(f"{url}/api/chat/completions", question, token)
    if stream:
        chunks = [json.loads(line[6:]) for line in answer.splitlines() if line.startswith("data: {")]
        text = "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks if c.get("choices"))
    else:
        text = json.loads(answer)["choices"][0]["message"]["content"]
    assert EMAIL in text

    received = Stub()
    try:
        for line in log.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            received.record(entry["path"], entry["body"])
        received.assert_only_stand_ins()
    finally:
        received.server_close()
