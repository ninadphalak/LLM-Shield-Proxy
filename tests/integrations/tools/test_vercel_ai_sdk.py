"""The Vercel AI SDK (`ai` with its OpenAI, Anthropic and OpenRouter providers), run with Node.

VERCEL_AI_DIR names a folder where the packages are installed:

    npm install ai @ai-sdk/openai @ai-sdk/anthropic @openrouter/ai-sdk-provider zod
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.recipe_harness import (
    CLIENT_KEY,
    EMAIL,
    MODEL,
    TOOL_ANSWER,
    TOOL_EMAIL,
    TOOLS_PROMPT,
    clean_env,
    running_proxy,
    running_stub,
)

FOLDER = os.environ.get("VERCEL_AI_DIR")
if os.environ.get("RUN_TOOL_RECIPES") != "true" or not FOLDER:
    pytest.skip("needs the Vercel AI SDK: set RUN_TOOL_RECIPES=true and VERCEL_AI_DIR", allow_module_level=True)

ROUTES = {
    "openai-responses": "/v1/responses",
    "openai-chat": "/v1/chat/completions",
    "anthropic": "/v1/messages",
    "openrouter": "/v1/chat/completions",
}


@pytest.mark.parametrize("mode", ["generate", "stream"])
@pytest.mark.parametrize("provider", ROUTES)
def test_a_tool_loop_sees_the_real_values(tmp_path, provider, mode):
    script = shutil.copy(Path(__file__).with_name("vercel_ai.mjs"), FOLDER)
    node = shutil.which("node")
    assert node, "node is not installed"
    with running_stub() as stub, running_proxy(stub.url, tmp_path) as proxy:
        env = clean_env(
            tmp_path / "node-home",
            SHIELD_URL=proxy,
            SHIELD_KEY=CLIENT_KEY,
            PROVIDER=provider,
            MODE=mode,
            MODEL=MODEL,
            PROMPT=TOOLS_PROMPT,
            TOOL_ANSWER=TOOL_ANSWER,
        )
        done = subprocess.run(
            [node, script], env=env, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False
        )
        assert done.returncode == 0, done.stderr
        seen = json.loads(done.stdout.splitlines()[-1])
        # The first tool gets the user's address, the second the one the first tool answered with.
        assert seen["toolArguments"] == [EMAIL, TOOL_EMAIL]
        assert seen["steps"] == 3
        assert TOOL_EMAIL in seen["text"]
        assert {path for path, _ in stub.requests} == {ROUTES[provider]}
        assert len(stub.requests) == 3
        stub.assert_only_stand_ins()
