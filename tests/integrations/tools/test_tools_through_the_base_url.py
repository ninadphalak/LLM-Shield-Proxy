"""The documented recipes, run with the real tools against a stub provider.

Each test starts the proxy of this checkout with the stub as its provider, points the real tool
at the proxy the way the docs say, and checks both halves: the stub received a stand-in, and the
tool showed the real value. Nothing here calls a real provider, and each tool gets an empty home
folder and a made-up key, so a login on this machine is not used.

These need the tools installed, so they run in the `tool-recipes` workflow, which sets
RUN_TOOL_RECIPES=true. There a missing tool fails the run. Everywhere else they are skipped.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.recipe_harness import CLIENT_KEY, EMAIL, MODEL, PROMPT, clean_env, running_proxy, running_stub

if os.environ.get("RUN_TOOL_RECIPES") != "true":
    pytest.skip("runs the real tools: set RUN_TOOL_RECIPES=true", allow_module_level=True)


@pytest.fixture
def stub():
    with running_stub() as server:
        yield server


@pytest.fixture
def proxy(stub, tmp_path):
    with running_proxy(stub.url, tmp_path) as url:
        yield url


def run_tool(name: str, *arguments: str, folder: Path, **env: str) -> str:
    command = shutil.which(name)
    assert command, f"{name} is not installed"
    work = folder / "empty-project"
    work.mkdir(exist_ok=True)
    done = subprocess.run(
        [command, *arguments],
        cwd=work,
        env=clean_env(folder / "tool-home", **env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    assert done.returncode == 0, f"{done.stdout}\n{done.stderr}"
    return done.stdout


def test_claude_code(stub, proxy, tmp_path):
    out = run_tool(
        "claude",
        "-p",
        PROMPT,
        folder=tmp_path,
        ANTHROPIC_BASE_URL=proxy,
        ANTHROPIC_AUTH_TOKEN=CLIENT_KEY,
        CLAUDE_CONFIG_DIR=str(tmp_path / "claude-config"),
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
    )
    assert EMAIL in out
    stub.assert_only_stand_ins()


# Continue sends a gpt-5 model to /v1/responses and other models to /v1/chat/completions.
@pytest.mark.parametrize(("model", "route"), [(MODEL, "/v1/chat/completions"), ("gpt-5", "/v1/responses")])
def test_continue_cli(stub, proxy, tmp_path, model, route):
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""name: shield
version: 0.0.1
schema: v1
models:
  - name: Through the Shield
    provider: openai
    model: {model}
    apiBase: {proxy}/v1
    apiKey: {CLIENT_KEY}
    roles: [chat]
""",
        encoding="utf-8",
    )
    out = run_tool("cn", "-p", PROMPT, "--config", str(config), folder=tmp_path, CONTINUE_TELEMETRY_ENABLED="0")
    assert EMAIL in out
    assert route in [path for path, _ in stub.requests]
    stub.assert_only_stand_ins()


def test_cline_cli(stub, proxy, tmp_path):
    env = {"CLINE_TELEMETRY_DISABLED": "1", "CLINE_TRUST_WORKSPACE": "1"}
    data = str(tmp_path / "cline-data")
    login = ["auth", "-p", "openai-compatible", "-k", CLIENT_KEY, "-m", MODEL, "-b", f"{proxy}/v1"]
    run_tool("cline", *login, "--data-dir", data, folder=tmp_path, **env)
    out = run_tool("cline", "--json", "--plan", "--data-dir", data, PROMPT, folder=tmp_path, **env)
    assert EMAIL in out.replace(PROMPT, "")
    stub.assert_only_stand_ins()


def test_aider(stub, proxy, tmp_path):
    out = run_tool(
        "aider",
        "--model",
        f"openai/{MODEL}",
        "--message",
        PROMPT,
        "--chat-mode",
        "ask",
        "--no-git",
        "--yes-always",
        "--no-check-update",
        "--no-show-model-warnings",
        "--analytics-disable",
        "--no-pretty",
        folder=tmp_path,
        OPENAI_API_BASE=f"{proxy}/v1",
        OPENAI_API_KEY=CLIENT_KEY,
    )
    assert f"Send it to {EMAIL}" in out
    stub.assert_only_stand_ins()


@pytest.mark.parametrize("stream", [False, True])
def test_openai_sdk(stub, proxy, stream):
    from openai import OpenAI

    client = OpenAI(base_url=f"{proxy}/v1", api_key=CLIENT_KEY)
    reply = client.chat.completions.create(model=MODEL, messages=[{"role": "user", "content": PROMPT}], stream=stream)
    if stream:
        text = "".join(chunk.choices[0].delta.content or "" for chunk in reply if chunk.choices)
    else:
        text = reply.choices[0].message.content
    assert EMAIL in text
    stub.assert_only_stand_ins()


@pytest.mark.parametrize("stream", [False, True])
def test_anthropic_sdk(stub, proxy, stream):
    from anthropic import Anthropic

    client = Anthropic(base_url=proxy, api_key=CLIENT_KEY)
    question = {"model": MODEL, "max_tokens": 100, "messages": [{"role": "user", "content": PROMPT}]}
    if stream:
        with client.messages.stream(**question) as reply:
            text = "".join(reply.text_stream)
    else:
        text = client.messages.create(**question).content[0].text
    assert EMAIL in text
    stub.assert_only_stand_ins()


def test_the_stub_would_catch_a_leak(stub, tmp_path):
    """The check itself: a client that goes past the proxy fails it."""
    import urllib.request

    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": PROMPT}]}).encode()
    urllib.request.urlopen(urllib.request.Request(f"{stub.url}/v1/chat/completions", data=body)).read()
    with pytest.raises(AssertionError):
        stub.assert_only_stand_ins()
