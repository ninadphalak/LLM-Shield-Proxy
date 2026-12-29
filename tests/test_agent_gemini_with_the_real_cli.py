"""`llm-shield-proxy agent gemini` with the real Gemini CLI, where RUN_TOOL_RECIPES=true (the `tool-recipes` workflow).

The CLI gets an empty home folder and invented keys. HTTPS_PROXY names a listener that writes down each
host and refuses it, so nothing here reaches the internet.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from tests.recipe_harness import EMAIL, PROMPT, REPO_ROOT, StubHandler, _contacts, _cut, clean_env, running_stub

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_TOOL_RECIPES") != "true", reason="runs the real gemini: set RUN_TOOL_RECIPES=true"
)
PROVIDER_KEY = "AIza-invented-" + secrets.token_hex(12)
OTHER_KEY = "AIza-another-" + secrets.token_hex(12)


class GeminiStub(StubHandler):
    """Answers as the Gemini API does: random ids, a thought signature, the text in pieces."""

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.record(self.path, body)
        self.server.headers.append({name.lower(): value for name, value in self.headers.items()})
        if ":countTokens" in self.path:
            self._json({"totalTokens": 10})
            return
        found = _contacts(body)
        text = f"Send it to {found[-1]} and wait." if found else "Nothing to repeat."
        if '"model_choice"' in body:  # the CLI asks a small model which model to use
            text = json.dumps({"reasoning": text, "model_choice": "flash"})
        parts = [{"text": piece} for piece in _cut(text)]
        parts[-1]["thoughtSignature"] = base64.b64encode(secrets.token_bytes(600)).decode()
        base = {"modelVersion": "gemini-stub", "responseId": secrets.token_urlsafe(17)}
        usage = {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}
        done = {"finishReason": "STOP"}
        if ":streamGenerateContent" not in self.path:
            content = {"role": "model", "parts": parts}
            self._json({**base, "candidates": [{"index": 0, "content": content, **done}], "usageMetadata": usage})
            return
        events = [{**base, "candidates": [{"index": 0, "content": {"role": "model", "parts": [p]}}]} for p in parts]
        events[-1]["candidates"][0].update(done)
        events[-1]["usageMetadata"] = usage
        self._sse(events)


class Refuses(BaseHTTPRequestHandler):
    hosts: list[str] = []

    def log_message(self, *args) -> None:
        pass

    def do_CONNECT(self) -> None:
        self.hosts.append(self.path)
        self.send_error(502)


def _run(tmp_path: Path, saved: str | None, saved_in: str = "home", **settings: str):
    command = shutil.which("gemini")
    assert command, "gemini is not installed"
    home, project = tmp_path / "home", tmp_path / "project"
    for folder in (home, project):
        (folder / ".gemini").mkdir(parents=True)
    if saved:
        chosen = {"security": {"auth": {"selectedType": saved}}}
        (tmp_path / saved_in / ".gemini" / "settings.json").write_text(json.dumps(chosen), encoding="utf-8")
        login = "GOOGLE_GENAI_USE_GCA=true\nGOOGLE_CLOUD_ACCESS_TOKEN=ya29.invented\n"
        (project / ".env").write_text(login, encoding="utf-8")
    Refuses.hosts = []
    refusing = ThreadingHTTPServer(("127.0.0.1", 0), Refuses)
    threading.Thread(target=refusing.serve_forever, daemon=True).start()
    with running_stub(GeminiStub) as stub:
        env = clean_env(
            home,
            GEMINI_CLI_HOME=str(home),
            GEMINI_CLI_TRUST_WORKSPACE="true",
            NO_BROWSER="true",
            GEMINI_API_KEY=OTHER_KEY,
            UPSTREAM_API_KEY=PROVIDER_KEY,
            SHIELD_ENCRYPTION_KEY=secrets.token_hex(32),
            HTTPS_PROXY=f"http://127.0.0.1:{refusing.server_address[1]}",
            PYTHONPATH=os.pathsep.join([str(REPO_ROOT), *filter(None, sys.path)]),
            **settings,
        )
        argv = [sys.executable, "-m", "llm_shield_proxy.cli", "agent", "--agent-command", command]
        argv += ["--upstream", stub.url, "--proxy-log", str(tmp_path / "proxy.log"), "gemini", "-p", PROMPT]
        try:
            done = subprocess.run(
                argv, cwd=project, env=env, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", timeout=300
            )
        finally:
            refusing.shutdown()
            refusing.server_close()
    return stub, done


@pytest.mark.parametrize("profile", ["balanced", "strict", "permissive"])
@pytest.mark.parametrize("saved", [None, "oauth-personal"], ids=["no-saved-sign-in", "saved-google-login"])
def test_the_real_gemini_cli(tmp_path, profile, saved):
    stub, done = _run(tmp_path, saved, SHIELD_PROFILE=profile)

    assert done.returncode == 0 and EMAIL in done.stdout, done.stdout + done.stderr
    stub.assert_only_stand_ins()
    assert {headers.get("x-goog-api-key") for headers in stub.headers} == {PROVIDER_KEY}
    assert "sk-shield-agent-" not in json.dumps(stub.headers) and OTHER_KEY not in json.dumps(stub.headers)
    assert all(path.startswith("/v1beta/models/") for path, _ in stub.requests)
    assert not [host for host in Refuses.hosts if "cloudcode" in host or "generativelanguage" in host], Refuses.hosts


def test_a_project_that_picks_a_google_login_gets_no_prompt_out(tmp_path):
    """A trusted project's settings win over the forced API key. The login's address is then the closed one."""
    stub, done = _run(tmp_path, "oauth-personal", saved_in="project")

    assert done.returncode != 0 and not stub.requests
    # The CLI names the closed address in its error, or, when its requests go through a proxy, asks that proxy for it.
    assert ".invalid" in done.stderr or any(".invalid" in host for host in Refuses.hosts), done.stderr
    assert not [host for host in Refuses.hosts if "cloudcode" in host or "generativelanguage" in host], Refuses.hosts
