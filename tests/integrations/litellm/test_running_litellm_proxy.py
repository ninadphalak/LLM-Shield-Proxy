"""A running LiteLLM proxy with `config.builtin.yaml`, over HTTP from end to end.

`test_built_in_guardrail_contract.py` runs LiteLLM's guardrail in process. This one starts what
a reader of the docs starts: the Shield of this checkout, and `litellm --config` with
`examples/integrations/litellm/config.builtin.yaml`. Only the addresses in the file are changed.
A stub is the model provider and records what it receives.

Skipped unless LITELLM_BUILT_IN_GUARDRAIL_REQUIRED=true, which the `litellm-contract` workflow
sets: LiteLLM takes up to a minute to start.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import urllib.request
from pathlib import Path

import pytest
import yaml

from tests.recipe_harness import (
    CLIENT_KEY,
    EMAIL,
    PROMPT,
    clean_env,
    free_port,
    running,
    running_proxy,
    running_stub,
)

if os.environ.get("LITELLM_BUILT_IN_GUARDRAIL_REQUIRED") != "true":
    pytest.skip("starts a real LiteLLM proxy: set LITELLM_BUILT_IN_GUARDRAIL_REQUIRED=true", allow_module_level=True)

CONFIG = Path(__file__).resolve().parents[3] / "examples" / "integrations" / "litellm" / "config.builtin.yaml"
MASTER_KEY = "sk-" + secrets.token_hex(32)


@pytest.fixture(scope="module")
def stub_and_litellm(tmp_path_factory):
    folder = tmp_path_factory.mktemp("litellm")
    litellm = shutil.which("litellm", path=str(Path(sys.executable).parent)) or shutil.which("litellm")
    assert litellm, "the litellm command is not installed"
    with running_stub() as stub, running_proxy(stub.url, folder) as shield:
        config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
        config["model_list"][0]["litellm_params"]["api_base"] = f"{stub.url}/v1"
        config["guardrails"][0]["litellm_params"]["api_base"] = shield
        (folder / "config.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
        port = free_port()
        env = clean_env(
            folder / "litellm-home",
            LITELLM_MASTER_KEY=MASTER_KEY,
            LLM_SHIELD_PROXY_API_KEY=CLIENT_KEY,
            OPENAI_API_KEY="unused",
            LITELLM_LOCAL_MODEL_COST_MAP="True",
        )
        command = [litellm, "--config", "config.yaml", "--host", "127.0.0.1", "--port", str(port)]
        url = f"http://127.0.0.1:{port}"
        with running(command, f"{url}/health/liveliness", folder / "litellm.log", env=env, cwd=folder):
            yield stub, url


@pytest.mark.parametrize("stream", [False, True])
def test_the_provider_gets_a_stand_in_and_the_client_the_real_value(stub_and_litellm, stream):
    stub, url = stub_and_litellm
    stub.requests.clear()
    body = {"model": "my-model", "stream": stream, "messages": [{"role": "user", "content": PROMPT}]}
    request = urllib.request.Request(
        f"{url}/v1/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {MASTER_KEY}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        answer = response.read().decode()
    if stream:
        chunks = [json.loads(line[6:]) for line in answer.splitlines() if line.startswith("data: {")]
        text = "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks if c["choices"])
    else:
        text = json.loads(answer)["choices"][0]["message"]["content"]
    assert EMAIL in text
    stub.assert_only_stand_ins()
