"""`llm-shield-proxy agent claude|codex|gemini` starts the proxy and runs the agent through it.

The plan tests check what each side gets without starting anything. The run tests start
the real proxy as a subprocess, a stand-in provider in this process, and a small Python
program in the agent's place, which sends one request the way the agent would.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import signal
import socket
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest
import tomllib

from llm_shield_proxy import cli, coding_agent
from llm_shield_proxy.coding_agent import (
    AGENTS,
    CODEX_KEY_VARIABLE,
    CODEX_PROVIDER_ID,
    PROXY_SECRETS,
    LaunchError,
    build_plan,
    kept_ids,
    load_or_create_key,
)

PROVIDER_KEY = "sk-provider-" + "k" * 24
KEY = "ab" * 32
EMAIL = "jane.doe@example.com"
AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"


def _environ(**extra: str) -> Dict[str, str]:
    base = {"PATH": os.environ.get("PATH", ""), "HOME": "/home/someone"}
    base.update(extra)
    return base


# ---- The plan ----------------------------------------------------------------------------


def test_a_continued_session_gets_the_same_stand_ins():
    """The client key and the session id are part of a stand-in, and an agent sends its conversation again."""
    ids = kept_ids(KEY, "claude", "/work/one")
    assert ids == kept_ids(KEY, "claude", "/work/one")
    others = [kept_ids("cd" * 32, "claude", "/work/one"), kept_ids(KEY, "codex", "/work/one"), kept_ids(KEY, "claude", "/work/two")]
    assert len({*ids, *(value for other in others for value in other)}) == 8
    assert KEY not in "".join(ids) and "work" not in "".join(ids)


@pytest.mark.parametrize("name", AGENTS)
def test_the_command_passes_them_on(name, tmp_path, monkeypatch, capsys):
    """Run twice in one folder, and once in another."""
    plans = []
    monkeypatch.setattr(coding_agent, "run", lambda plan, **_: plans.append(plan) or 0)
    monkeypatch.setenv("SHIELD_ENCRYPTION_KEY", KEY)
    monkeypatch.setenv("UPSTREAM_API_KEY", PROVIDER_KEY)
    for variable in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setenv(variable, PROVIDER_KEY)
    for folder in ("one", "one", "two"):
        (tmp_path / folder).mkdir(exist_ok=True)
        monkeypatch.chdir(tmp_path / folder)
        assert coding_agent.agent_main([name]) == 0, capsys.readouterr()
    first, again, other = [(plan.client_key, plan.session_id) for plan in plans]
    assert first == again and not set(first) & set(other)


def test_claude_reaches_the_proxy_and_holds_no_provider_key():
    environ = _environ(
        ANTHROPIC_API_KEY=PROVIDER_KEY,
        ANTHROPIC_AUTH_TOKEN="a-login-token",
        UPSTREAM_API_KEY="other",
        SHIELD_ENCRYPTION_KEY=KEY,
        VALID_VIRTUAL_KEYS="sk-old",
        NO_PROXY="corp.example",
    )
    plan = build_plan("claude", ["-p", "hi"], environ, port=4321, encryption_key=KEY)

    assert plan.upstream == "https://api.anthropic.com"
    assert plan.agent_argv == ["claude", "-p", "hi"]
    for name in PROXY_SECRETS:
        if name == "ANTHROPIC_AUTH_TOKEN":
            continue
        assert name not in plan.agent_env, name
    assert PROVIDER_KEY not in json.dumps(plan.agent_env)
    assert plan.agent_env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:4321"
    assert plan.agent_env["ANTHROPIC_AUTH_TOKEN"] == plan.client_key
    assert plan.agent_env["ANTHROPIC_CUSTOM_HEADERS"] == f"X-Session-ID: {plan.session_id}"
    assert plan.agent_env["NO_PROXY"].split(",") == ["corp.example", "127.0.0.1", "localhost"]

    # The settings file wins over an env block in the person's own settings files.
    env = plan.claude_settings["env"]  # type: ignore[index]
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:4321"
    assert env["ANTHROPIC_AUTH_TOKEN"] == plan.client_key
    for switch in coding_agent.CLAUDE_PROVIDER_SWITCHES:
        assert env[switch] == ""


def test_the_proxy_gets_the_keys_and_the_agent_defaults():
    environ = _environ(ANTHROPIC_API_KEY=PROVIDER_KEY, VALID_VIRTUAL_KEYS="sk-old")
    plan = build_plan("claude", [], environ, port=4321, encryption_key=KEY)

    assert plan.proxy_env["ANTHROPIC_API_KEY"] == PROVIDER_KEY
    assert plan.proxy_env["VALID_VIRTUAL_KEYS"] == plan.client_key
    assert plan.proxy_env["UPSTREAM_BASE_URL"] == "https://api.anthropic.com"
    assert plan.proxy_env["SHIELD_ENCRYPTION_KEY"] == KEY
    assert plan.proxy_env["SYNTAX_HASHES"] == "keep"
    assert plan.proxy_env["SCAN_CACHE_ENABLED"] == "true"
    assert plan.client_key.startswith("sk-shield-agent-")

    mine = build_plan("claude", [], dict(environ, SYNTAX_HASHES="redact", SCAN_CACHE_ENABLED="false"),
                      port=1, encryption_key=KEY)
    assert mine.proxy_env["SYNTAX_HASHES"] == "redact"
    assert mine.proxy_env["SCAN_CACHE_ENABLED"] == "false"


def test_relative_file_settings_mean_the_folder_the_command_runs_in(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    elsewhere = str(tmp_path / "other" / "ca.pem")
    environ = _environ(ANTHROPIC_API_KEY=PROVIDER_KEY, POLICIES_FILE_PATH="conf/policies.yaml",
                       AUDIT_SIGNING_KEY_FILE="audit.pem", CA_BUNDLE_FILE=elsewhere, CUSTOM_REGEX_PATH="")
    env = build_plan("claude", [], environ, port=1, encryption_key=KEY).proxy_env
    assert env["POLICIES_FILE_PATH"] == str(tmp_path / "conf" / "policies.yaml")
    assert env["AUDIT_SIGNING_KEY_FILE"] == str(tmp_path / "audit.pem")
    assert env["CA_BUNDLE_FILE"] == elsewhere and env["CUSTOM_REGEX_PATH"] == ""

    # The default name with no such file still means no per-key policy.
    environ["POLICIES_FILE_PATH"] = "policies.yaml"
    assert build_plan("claude", [], environ, port=1, encryption_key=KEY).proxy_env["POLICIES_FILE_PATH"] == "policies.yaml"
    (tmp_path / "policies.yaml").write_text("roles: {}\n", encoding="utf-8")
    assert build_plan("claude", [], environ, port=1, encryption_key=KEY).proxy_env["POLICIES_FILE_PATH"] == str(
        tmp_path / "policies.yaml")


def test_a_cloud_provider_switch_is_cleared_and_named():
    environ = _environ(ANTHROPIC_API_KEY=PROVIDER_KEY, CLAUDE_CODE_USE_BEDROCK="1", CLAUDE_CODE_USE_SOMETHING="1")
    plan = build_plan("claude", [], environ, port=1, encryption_key=KEY)

    assert "CLAUDE_CODE_USE_BEDROCK" not in plan.agent_env
    assert "CLAUDE_CODE_USE_SOMETHING" not in plan.agent_env
    assert plan.claude_settings["env"]["CLAUDE_CODE_USE_SOMETHING"] == ""  # type: ignore[index]
    assert any("CLAUDE_CODE_USE_BEDROCK" in note for note in plan.notes)


def test_claude_with_its_own_settings_flag_gets_no_second_one():
    environ = _environ(ANTHROPIC_API_KEY=PROVIDER_KEY)
    plan = build_plan("claude", ["--settings", "mine.json"], environ, port=1, encryption_key=KEY)

    assert plan.claude_settings is None
    assert plan.agent_argv == ["claude", "--settings", "mine.json"]
    assert plan.agent_env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:1"
    assert any("--settings" in note for note in plan.notes)


def test_codex_gets_a_provider_of_its_own_on_the_command_line():
    environ = _environ(OPENAI_API_KEY=PROVIDER_KEY)
    plan = build_plan("codex", ["exec", "fix it"], environ, port=4321, encryption_key=KEY)

    assert plan.upstream == "https://api.openai.com"
    assert plan.claude_settings is None
    assert plan.agent_argv[0] == "codex"
    assert plan.agent_argv[-2:] == ["exec", "fix it"]
    assert "OPENAI_API_KEY" not in plan.agent_env
    assert plan.agent_env[CODEX_KEY_VARIABLE] == plan.client_key

    overrides = [plan.agent_argv[i + 1] for i, arg in enumerate(plan.agent_argv[:-2]) if arg == "-c"]
    # Each value is TOML, as Codex parses it.
    flat = {}
    for override in overrides:
        key, value = override.split("=", 1)
        flat[key] = tomllib.loads(f"v = {value}")["v"]
    assert flat["model_provider"] == CODEX_PROVIDER_ID
    prefix = f"model_providers.{CODEX_PROVIDER_ID}."
    assert flat[prefix + "base_url"] == "http://127.0.0.1:4321/v1"
    assert flat[prefix + "env_key"] == CODEX_KEY_VARIABLE
    assert flat[prefix + "wire_api"] == "responses"
    assert flat[prefix + "http_headers"] == {"X-Session-ID": plan.session_id}


def test_gemini_reaches_the_proxy_and_no_saved_sign_in_can_take_it_elsewhere():
    environ = _environ(GEMINI_API_KEY=PROVIDER_KEY, GOOGLE_API_KEY="g", GOOGLE_GENAI_USE_GCA="true",
                       GOOGLE_VERTEX_BASE_URL="https://vertex.example", SANDBOX_ENV="MINE=1")
    plan = build_plan("gemini", ["-p", "hi"], environ, port=4321, encryption_key=KEY)

    assert plan.upstream == plan.proxy_env["UPSTREAM_BASE_URL"] == "https://generativelanguage.googleapis.com"
    assert plan.proxy_env["GEMINI_API_KEY"] == PROVIDER_KEY and PROVIDER_KEY not in json.dumps(plan.agent_env)
    assert plan.agent_argv == ["gemini", "-p", "hi"]
    env = plan.agent_env
    assert env["GOOGLE_GEMINI_BASE_URL"] == "http://127.0.0.1:4321"
    assert env["GEMINI_API_KEY"] == plan.client_key
    assert env["GEMINI_CLI_CUSTOM_HEADERS"] == f"X-Session-ID: {plan.session_id}"
    assert not set(coding_agent.GEMINI_PROVIDER_SWITCHES) & set(env)
    assert [n.split()[0] for n in plan.notes] == ["GOOGLE_API_KEY", "GOOGLE_GENAI_USE_GCA"]

    # The API key is forced, and each address of another sign-in is one that does not exist.
    closed = coding_agent.GEMINI_CLOSED_ADDRESS
    forced = {"GEMINI_CLI_AUTH_OVERRIDE": "gemini-api-key", "CODE_ASSIST_ENDPOINT": closed, "GOOGLE_VERTEX_BASE_URL": closed}
    assert closed.endswith(".invalid")
    assert {name: env[name] for name in forced} == forced
    assert env["SANDBOX_ENV"].split(",") == ["MINE=1", *(f"{name}={value}" for name, value in forced.items())]


def test_gemini_without_a_key_is_refused_before_anything_starts(tmp_path, monkeypatch, capsys):
    for name in PROXY_SECRETS:
        monkeypatch.delenv(name, raising=False)
    key_file = tmp_path / "key"
    assert coding_agent.agent_main(["--key-file", str(key_file), "gemini"]) == coding_agent.EXIT_COULD_NOT_RUN
    err = capsys.readouterr().err
    assert "Set GEMINI_API_KEY" in err and "does not use a Google login" in err
    assert not key_file.exists()


def test_the_gemini_dry_run_shows_no_whole_key(monkeypatch, capsys):
    monkeypatch.setenv("GEMINI_API_KEY", PROVIDER_KEY)
    assert coding_agent.agent_main(["--dry-run", "gemini"]) == 0
    out = capsys.readouterr().out
    line = next(line for line in out.splitlines() if line.startswith("Gemini CLI environment: "))
    env = json.loads(line.split(": ", 1)[1])
    assert env["GOOGLE_GEMINI_BASE_URL"].startswith("http://127.0.0.1:")
    assert env["GEMINI_API_KEY"] == "sk-shield-agent-..." and PROVIDER_KEY not in out


def test_another_upstream_needs_upstream_api_key():
    environ = _environ(ANTHROPIC_API_KEY=PROVIDER_KEY)
    with pytest.raises(LaunchError, match="UPSTREAM_API_KEY"):
        build_plan("claude", [], environ, port=1, encryption_key=KEY, upstream="https://gateway.example/anthropic")

    plan = build_plan("claude", [], dict(environ, UPSTREAM_API_KEY="x"), port=1, encryption_key=KEY,
                      upstream="https://gateway.example/anthropic/")
    assert plan.proxy_env["UPSTREAM_BASE_URL"] == "https://gateway.example/anthropic"


@pytest.mark.parametrize("upstream", ["ftp://host", "api.openai.com", "https://user:pw@host"])
def test_a_bad_upstream_is_refused(upstream):
    with pytest.raises(LaunchError, match="--upstream"):
        build_plan("codex", [], _environ(UPSTREAM_API_KEY="x"), port=1, encryption_key=KEY, upstream=upstream)


def test_the_key_table_matches_the_proxy():
    from llm_shield_proxy.api.main import PROVIDER_KEY_MAP

    for host, name in coding_agent.PROVIDER_KEY_FOR_HOST.items():
        assert PROVIDER_KEY_MAP[host] == name


# ---- The command line --------------------------------------------------------------------


def test_agent_is_a_subcommand():
    assert "agent" in cli.SUBCOMMANDS


def test_a_missing_provider_key_stops_before_anything_is_written(tmp_path, monkeypatch, capsys):
    for name in ("ANTHROPIC_API_KEY", "UPSTREAM_API_KEY", "ENABLE_VAULT_SECRETS", "SHIELD_ENCRYPTION_KEY"):
        monkeypatch.delenv(name, raising=False)
    key_file = tmp_path / "key"

    arguments = ["--key-file", str(key_file), "--upstream", "https://gateway.example", "claude"]
    assert coding_agent.agent_main(arguments) == coding_agent.EXIT_COULD_NOT_RUN

    err = capsys.readouterr().err
    assert "Set UPSTREAM_API_KEY" in err
    assert "claude.ai login" in err
    assert not key_file.exists()


def test_every_key_and_token_the_proxy_reads_is_kept_from_the_agent():
    from llm_shield_proxy.api.main import PROVIDER_KEY_MAP

    for name in ("GEMINI_API_KEY", "DEEPSEEK_API_KEY", "VAULT_TOKEN", "VAULT_SECRET_ID", "TELEMETRY_API_KEY",
                 "METRICS_BEARER_TOKEN", "SHIELD_WATERMARK_SECRET", *PROVIDER_KEY_MAP.values()):
        assert name in PROXY_SECRETS, name
    environ = {"PATH": "/bin", "ANTHROPIC_API_KEY": PROVIDER_KEY, "GEMINI_API_KEY": "g", "VAULT_TOKEN": "v"}
    plan = build_plan("claude", [], environ, port=1234, encryption_key=KEY)
    assert not {"GEMINI_API_KEY", "VAULT_TOKEN"} & set(plan.agent_env)
    assert plan.proxy_env["GEMINI_API_KEY"] == "g"


# What the proxy reads that is a credential, holds one, or is the path of one.
_CREDENTIALS_AND_THEIR_PATHS = {
    "REDIS_URL": "redis://:vault-password@127.0.0.1:6399/0",
    "VALID_VIRTUAL_KEYS": "sk-old",
    "SHIELD_ENCRYPTION_KEY": KEY,
    "UPSTREAM_API_KEY": PROVIDER_KEY,
    "FALLBACK_API_KEY": "f",
    "AUDIT_SIGNING_PRIVATE_KEY": "a",
    "AUDIT_SIGNING_KEY_FILE": os.path.abspath("/keys/audit.pem"),
    "AUDIT_DURABLE_PATH": os.path.abspath("/audit/log.jsonl"),
    "VAULT_ADDR": "https://vault.example",
    "VAULT_TOKEN": "v",
    "VAULT_ROLE_ID": "r",
    "VAULT_SECRET_ID": "s",
    "VAULT_SECRET_PATH": "secret/data/x",
    "OPA_URL": "https://user:pw@opa.example",
    "EGRESS_GATEWAY_URL": "https://user:pw@egress.example",
    "FALLBACK_BASE_URL": "https://fallback.example",
    "NER_PLUGIN_URL": "http://user:pw@127.0.0.1:9",
    "TELEMETRY_ENDPOINT_URL": "https://user:pw@otel.example",
    "UPSTREAM_MCP_BASE_URL": "https://user:pw@mcp.example",
    "SSL_CLIENT_KEY_PATH": os.path.abspath("/keys/client.pem"),
    "OUTBOUND_CLIENT_KEY": os.path.abspath("/keys/out.pem"),
    "POLICIES_FILE_PATH": os.path.abspath("/etc/policies.yaml"),
}


@pytest.mark.parametrize("agent", ["claude", "codex", "gemini"])
def test_the_agent_gets_no_proxy_setting_and_the_proxy_keeps_them(agent):
    environ = _environ(**_CREDENTIALS_AND_THEIR_PATHS)
    plan = build_plan(agent, [], environ, port=1234, encryption_key=KEY)

    assert not set(_CREDENTIALS_AND_THEIR_PATHS) & set(plan.agent_env)
    replaced = {"VALID_VIRTUAL_KEYS": plan.client_key}
    for name, value in _CREDENTIALS_AND_THEIR_PATHS.items():
        assert plan.proxy_env[name] == replaced.get(name, value), name


def test_a_new_proxy_setting_is_kept_from_the_agent_without_a_change_here():
    from llm_shield_proxy.core.config import Settings

    everything = {name: "x" for name in Settings.model_fields}
    plan = build_plan("codex", [], _environ(**everything), port=1, encryption_key=KEY)
    left = set(everything) & set(plan.agent_env)
    assert left == {"HOST", "PORT", "WORKERS", "LOG_LEVEL", "AWS_REGION"}


def test_a_setting_written_in_lower_case_is_kept_from_the_agent():
    """The proxy reads its settings in any letter case."""
    environ = _environ(ANTHROPIC_API_KEY=PROVIDER_KEY, redis_url="redis://:pw@127.0.0.1/0")
    plan = build_plan("claude", [], environ, port=1, encryption_key=KEY)
    assert "redis_url" not in plan.agent_env
    assert plan.proxy_env["redis_url"] == "redis://:pw@127.0.0.1/0"


def test_the_agent_keeps_the_rest_of_the_environment():
    mine = {"GITHUB_TOKEN": "g", "DATABASE_URL": "postgres://db", "EDITOR": "vi", "AWS_PROFILE": "dev",
            "AWS_SECRET_ACCESS_KEY": "a", "HTTPS_PROXY": "http://corp:3128", "LOG_LEVEL": "debug", "PORT": "3000"}
    plan = build_plan("claude", [], _environ(ANTHROPIC_API_KEY=PROVIDER_KEY, **mine), port=1, encryption_key=KEY)
    assert {name: plan.agent_env.get(name) for name in mine} == mine


def test_aws_keys_the_proxy_signs_with_are_kept_from_the_agent():
    keys = {"AWS_ACCESS_KEY_ID": "i", "AWS_SECRET_ACCESS_KEY": "s", "AWS_SESSION_TOKEN": "t"}
    environ = _environ(UPSTREAM_API_KEY=PROVIDER_KEY, BEDROCK_AUTH="sigv4", **keys)
    plan = build_plan("claude", [], environ, port=1, encryption_key=KEY)
    assert not set(keys) & set(plan.agent_env)
    assert {name: plan.proxy_env[name] for name in keys} == keys


def test_the_program_the_command_starts_sees_no_proxy_setting(tmp_path, monkeypatch):
    """The whole command, with a stand-in agent that writes down the names in its environment."""
    script = tmp_path / "names.py"
    script.write_text("import json, os\njson.dump(sorted(os.environ), open(os.environ['REPORT'], 'w'))\n")
    if os.name == "nt":
        program = tmp_path / "stand-in.cmd"
        program.write_text(f'@"{sys.executable}" "{script}"\n')
    else:
        program = tmp_path / "stand-in"
        program.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{script}'\n")
        program.chmod(0o755)
    for name in PROXY_SECRETS:
        monkeypatch.delenv(name, raising=False)
    given = {name: _CREDENTIALS_AND_THEIR_PATHS[name] for name in ("REDIS_URL", "UPSTREAM_API_KEY", "OPA_URL")}
    for name, value in {**given, "SHIELD_ENCRYPTION_KEY": secrets.token_hex(32), "PROJECT_SETTING": "1"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("REPORT", str(tmp_path / "names.json"))

    code = coding_agent.agent_main(
        ["--agent-command", str(program), "--proxy-log", str(tmp_path / "proxy.log"), "--quiet", "codex"]
    )

    assert code == 0, (tmp_path / "proxy.log").read_text()
    names = json.loads((tmp_path / "names.json").read_text())
    assert CODEX_KEY_VARIABLE in names and "PROJECT_SETTING" in names
    assert not {*given, "SHIELD_ENCRYPTION_KEY"} & set(names)


def test_dry_run_prints_the_plan_and_no_secret(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", PROVIDER_KEY)
    monkeypatch.setenv("REDIS_URL", _CREDENTIALS_AND_THEIR_PATHS["REDIS_URL"])
    monkeypatch.delenv("SHIELD_ENCRYPTION_KEY", raising=False)
    key_file = tmp_path / "key"

    assert coding_agent.agent_main(["--dry-run", "--key-file", str(key_file), "codex", "exec", "hi"]) == 0

    out = capsys.readouterr().out
    assert "Codex CLI" in out and "exec hi" in out
    assert out.split("forwarding to ", 1)[1].split()[0] == "https://api.openai.com"
    assert PROVIDER_KEY not in out
    removed = next(line for line in out.splitlines() if line.startswith("Removed from the agent's environment"))
    assert "OPENAI_API_KEY" in removed and "REDIS_URL" in removed
    assert "vault-password" not in out
    assert not key_file.exists()


def test_the_key_file_is_made_once_and_kept(tmp_path):
    path = tmp_path / "dir" / "key"
    first, created = load_or_create_key(path)
    second, created_again = load_or_create_key(path)

    assert created and not created_again
    assert first == second and len(first) == 64
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    path.write_text("not a key")
    with pytest.raises(LaunchError, match="64-character"):
        load_or_create_key(path)


# ---- Running it --------------------------------------------------------------------------

posix_only = pytest.mark.skipif(os.name != "posix", reason="the stand-in agent is a #! script")


class _Provider:
    """A stand-in provider on a free port that records every body and answers briefly."""

    def __init__(self) -> None:
        self.bodies: List[str] = []
        self.port = 0

    def app(self) -> Any:
        from starlette.applications import Starlette
        from starlette.requests import Request
        from starlette.responses import JSONResponse
        from starlette.routing import Route

        async def messages(request: Request) -> Any:
            self.bodies.append((await request.body()).decode())
            return JSONResponse({
                "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
                "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1},
            })

        async def responses(request: Request) -> Any:
            self.bodies.append((await request.body()).decode())
            return JSONResponse({
                "id": "resp_1", "object": "response", "status": "completed", "model": "m",
                "output": [{"id": "m1", "type": "message", "role": "assistant", "status": "completed",
                            "content": [{"type": "output_text", "text": "ok", "annotations": []}]}],
            })

        async def gemini(request: Request) -> Any:
            assert request.headers["x-goog-api-key"] == PROVIDER_KEY
            self.bodies.append((await request.body()).decode())
            content = {"role": "model", "parts": [{"text": "ok"}]}
            return JSONResponse({"candidates": [{"index": 0, "content": content, "finishReason": "STOP"}]})

        return Starlette(routes=[
            Route("/v1beta/models/m:generateContent", gemini, methods=["POST"]),
            Route("/v1/messages", messages, methods=["POST"]),
            Route("/v1/responses", responses, methods=["POST"]),
        ])

    def __enter__(self) -> "_Provider":
        import uvicorn

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        # uvicorn sets its loggers' levels for the whole process; later tests read their warnings.
        self.levels = {n: logging.getLogger(n).level for n in ("uvicorn", "uvicorn.error", "uvicorn.access")}
        self.server = uvicorn.Server(uvicorn.Config(self.app(), log_level="error", lifespan="off"))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [sock]}, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
        for name, level in self.levels.items():
            logging.getLogger(name).setLevel(level)


# The stand-in agent: finds the proxy and key the way the real agent would, sends one
# request with personal data in it, writes what it saw to REPORT and exits with code 7.
_FAKE_AGENT = """\
#!{python}
import json, os, signal, sys, urllib.request

args = sys.argv[1:]
report = {{"args": args, "env_names": sorted(os.environ)}}
if "--settings" in args:
    settings = json.load(open(args[args.index("--settings") + 1]))
    base, token = settings["env"]["ANTHROPIC_BASE_URL"], settings["env"]["ANTHROPIC_AUTH_TOKEN"]
    session = settings["env"]["ANTHROPIC_CUSTOM_HEADERS"].split(": ", 1)[1]
    url, body = base + "/v1/messages", {{"model": "m", "max_tokens": 5,
        "messages": [{{"role": "user", "content": "mail {email} key {aws}"}}]}}
elif "GOOGLE_GEMINI_BASE_URL" in os.environ:
    base, token = os.environ["GOOGLE_GEMINI_BASE_URL"], os.environ["GEMINI_API_KEY"]
    session = os.environ["GEMINI_CLI_CUSTOM_HEADERS"].split(": ", 1)[1]
    url, body = base + "/v1beta/models/m:generateContent", {{
        "contents": [{{"role": "user", "parts": [{{"text": "mail {email} key {aws}"}}]}}]}}
else:
    flat = {{}}
    for i, arg in enumerate(args):
        if arg == "-c":
            key, value = args[i + 1].split("=", 1)
            flat[key] = value
    prefix = "model_providers.{provider}."
    base = json.loads(flat[prefix + "base_url"])
    token = os.environ[json.loads(flat[prefix + "env_key"])]
    session = "s"
    url, body = base + "/responses", {{"model": "m", "input": "mail {email} key {aws}"}}

if os.environ.get("WAIT_FOR_SIGINT"):
    got = []
    signal.signal(signal.SIGINT, lambda *a: got.append(1))
    open(os.environ["READY_FILE"], "w").close()
    while not got:
        signal.pause()
    report["sigint"] = True

request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={{
    **({{"x-goog-api-key": token}} if "v1beta" in url else {{"Authorization": "Bearer " + token}}),
    "Content-Type": "application/json", "X-Session-ID": session}})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
with opener.open(request, timeout=30) as response:
    report["reply"] = json.loads(response.read())
report["url"] = url
json.dump(report, open(os.environ["REPORT"], "w"))
sys.exit(7)
"""


def _fake_agent(tmp_path: Path) -> Path:
    path = tmp_path / "fake-agent"
    path.write_text(_FAKE_AGENT.format(python=sys.executable, email=EMAIL, aws=AWS_KEY,
                                       provider=CODEX_PROVIDER_ID))
    path.chmod(0o755)
    return path


def _port_is_closed(port: int) -> bool:
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", port)) != 0


def _prepare(monkeypatch, tmp_path: Path, provider: _Provider) -> None:
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "VALID_VIRTUAL_KEYS", "SHIELD_ENCRYPTION_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("UPSTREAM_API_KEY", PROVIDER_KEY)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("REPORT", str(tmp_path / "report.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))


@posix_only
@pytest.mark.parametrize("agent", ["claude", "codex", "gemini"])
def test_the_agent_runs_through_the_proxy_and_the_proxy_stops_after(agent, tmp_path, monkeypatch):
    with _Provider() as provider:
        _prepare(monkeypatch, tmp_path, provider)
        port = coding_agent.free_port()
        code = coding_agent.agent_main([
            "--upstream", f"http://127.0.0.1:{provider.port}", "--port", str(port), "--quiet",
            "--agent-command", str(_fake_agent(tmp_path)), "--proxy-log", str(tmp_path / "proxy.log"),
            agent, "--extra", "arg",
        ])

        assert code == 7, (tmp_path / "proxy.log").read_text()
        report = json.loads((tmp_path / "report.json").read_text())
        assert report["url"].startswith(f"http://127.0.0.1:{port}/")
        assert report["args"][-2:] == ["--extra", "arg"]
        for name in PROXY_SECRETS:
            if (agent, name) in {("claude", "ANTHROPIC_AUTH_TOKEN"), ("gemini", "GEMINI_API_KEY")}:
                continue
            assert name not in report["env_names"], name

        # The provider got stand-ins, and the agent got the reply.
        assert len(provider.bodies) == 1
        assert EMAIL not in provider.bodies[0] and AWS_KEY not in provider.bodies[0]
        assert "ok" in json.dumps(report["reply"])
        assert _port_is_closed(port)
        assert (tmp_path / "config" / "llm-shield-proxy" / "agent-encryption-key").exists()


def test_a_relative_policies_path_is_in_force_for_the_agents_proxy(tmp_path, monkeypatch):
    """The agent's request is over its role's size limit: 413 from the proxy, nothing upstream."""
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "policies.yaml").write_text(
        "roles:\n  small:\n    MAX_PAYLOAD_SIZE_BYTES: 20\ndefault_role: small\n", encoding="utf-8")
    script = (
        "import json, os, sys, urllib.error, urllib.request as u\n"
        "body = json.dumps({'model': 'm', 'max_tokens': 5, 'messages': [{'role': 'user', 'content': 'hello'}]})\n"
        "r = u.Request(os.environ['ANTHROPIC_BASE_URL'] + '/v1/messages', data=body.encode(), headers={\n"
        "    'Authorization': 'Bearer ' + os.environ['ANTHROPIC_AUTH_TOKEN'], 'Content-Type': 'application/json'})\n"
        "try:\n    u.build_opener(u.ProxyHandler({})).open(r, timeout=30)\n"
        "except urllib.error.HTTPError as e:\n    sys.exit(41 if e.code == 413 else 1)\n"
        "sys.exit(0)\n"
    )
    monkeypatch.chdir(tmp_path)
    with _Provider() as provider:
        _prepare(monkeypatch, tmp_path, provider)
        monkeypatch.setenv("POLICIES_FILE_PATH", "conf/policies.yaml")
        # --settings is given, so the command adds none and Python gets its own options only.
        plan = build_plan("claude", ["-c", script, "--settings"], dict(os.environ), port=coding_agent.free_port(),
                          encryption_key=secrets.token_hex(32), upstream=f"http://127.0.0.1:{provider.port}", agent_command=sys.executable)
        log = tmp_path / "proxy.log"
        code = coding_agent.run(plan, proxy_log=str(log), quiet=True)
        assert code == 41, log.read_text(encoding="utf-8", errors="replace")[-3000:]
        assert provider.bodies == []


# ---- Inbound TLS settings ----------------------------------------------------------------


@pytest.fixture
def listener_tls(tmp_path) -> Dict[str, str]:
    """The settings of a proxy that serves https, with a certificate it can really use."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return {"TLS_CERT_FILE": str(tmp_path / "cert.pem"), "TLS_KEY_FILE": str(tmp_path / "key.pem")}


@pytest.mark.parametrize("where", ["environment", "a .env file above the proxy's folder"])
def test_the_agent_starts_with_inbound_tls_settings_present(where, tmp_path, monkeypatch, capsys, listener_tls):
    if where == "environment":
        for name, value in listener_tls.items():
            monkeypatch.setenv(name, value)
    else:
        # The proxy reads the nearest .env above its private folder, which is under the temp folder.
        (tmp_path / "temp").mkdir()
        (tmp_path / ".env").write_text("".join(f"{k}='{v}'\n" for k, v in listener_tls.items()), encoding="utf-8")
        monkeypatch.setattr(coding_agent.tempfile, "tempdir", str(tmp_path / "temp"))
    monkeypatch.setattr(coding_agent, "STARTUP_TIMEOUT_SECONDS", 45.0)
    script = (
        "import os, urllib.request as u\n"
        "u.build_opener(u.ProxyHandler({})).open(os.environ['ANTHROPIC_BASE_URL'] + '/livez', timeout=30)\n"
        "raise SystemExit(9)\n"
    )
    with _Provider() as provider:
        _prepare(monkeypatch, tmp_path, provider)
        plan = build_plan("claude", ["-c", script, "--settings"], dict(os.environ), port=coding_agent.free_port(),
                          encryption_key=secrets.token_hex(32), upstream=f"http://127.0.0.1:{provider.port}", agent_command=sys.executable)
        log = tmp_path / "proxy.log"
        code = coding_agent.run(plan, proxy_log=str(log))
    assert code == 9, log.read_text(encoding="utf-8", errors="replace")[-3000:]
    lines = [line for line in capsys.readouterr().err.splitlines() if "TLS_CERT_FILE" in line]
    assert len(lines) == (1 if where == "environment" else 0), lines
    assert not any(value in line for value in listener_tls.values() for line in lines)


@pytest.mark.parametrize("spelling", [str.upper, str.lower])
def test_only_the_inbound_tls_settings_are_kept_from_the_agents_proxy(spelling):
    inbound = {spelling(n): "x.pem" for n in ("TLS_CERT_FILE", "TLS_KEY_FILE", "CLIENT_CA_FILE")}
    outbound = {"CA_BUNDLE_FILE": os.path.abspath("ca.pem"), "OUTBOUND_CLIENT_CERT": os.path.abspath("out.pem")}
    plan = build_plan("codex", [], _environ(UPSTREAM_API_KEY="k", OPENAI_API_KEY="k", **inbound, **outbound), port=1, encryption_key=KEY)
    left = {n.upper(): v for n, v in plan.proxy_env.items() if n.upper() in {i.upper() for i in inbound}}
    assert not any(left.values())
    # On Linux the proxy reads a name in either case, so the old spelling must be gone, not joined.
    assert sorted(n for n in plan.proxy_env if n.upper() in {i.upper() for i in inbound}) == ["CLIENT_CA_FILE", "TLS_CERT_FILE", "TLS_KEY_FILE"]
    assert {n: plan.proxy_env[n] for n in outbound} == outbound
    assert plan.proxy_url.startswith("http://127.0.0.1:")
    assert len([n for n in plan.notes if "TLS_KEY_FILE" in n]) == 1


def test_the_same_settings_serve_https_when_the_proxy_is_started_normally(tmp_path, listener_tls):
    import ssl
    import subprocess
    import urllib.request

    port = coding_agent.free_port()
    argv = [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(port)]
    with open(tmp_path / "proxy.log", "wb") as log:
        env = dict(os.environ, ENABLE_EXT_PROC="false", TELEMETRY_ENABLED="false", **listener_tls)
        proxy = subprocess.Popen(argv, cwd=tmp_path, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        )
        deadline, status = time.monotonic() + 90, 0
        while status != 200 and proxy.poll() is None and time.monotonic() < deadline:
            try:
                status = opener.open(f"https://127.0.0.1:{port}/livez", timeout=2).status
            except OSError:
                time.sleep(0.2)
        assert status == 200, (tmp_path / "proxy.log").read_text(encoding="utf-8", errors="replace")[-3000:]
    finally:
        coding_agent.stop(proxy)


@posix_only
def test_ctrl_c_reaches_the_agent_and_not_the_proxy(tmp_path, monkeypatch):
    """Claude Code and Codex use Ctrl-C themselves. The proxy must outlive it."""
    import subprocess

    with _Provider() as provider:
        _prepare(monkeypatch, tmp_path, provider)
        ready = tmp_path / "ready"
        port = coding_agent.free_port()
        env = dict(os.environ, WAIT_FOR_SIGINT="1", READY_FILE=str(ready))
        wrapper = subprocess.Popen(
            [sys.executable, "-m", "llm_shield_proxy.cli", "agent", "--quiet",
             "--upstream", f"http://127.0.0.1:{provider.port}", "--port", str(port),
             "--agent-command", str(_fake_agent(tmp_path)), "claude"],
            env=env, start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 120
            while not ready.exists() and time.monotonic() < deadline and wrapper.poll() is None:
                time.sleep(0.1)
            assert ready.exists(), "the agent did not start"
            # What the terminal does on Ctrl-C: SIGINT to every process of its foreground group.
            os.killpg(wrapper.pid, signal.SIGINT)
            assert wrapper.wait(timeout=60) == 7
        finally:
            if wrapper.poll() is None:
                os.killpg(wrapper.pid, signal.SIGKILL)

        report = json.loads((tmp_path / "report.json").read_text())
        assert report["sigint"] is True
        assert len(provider.bodies) == 1 and EMAIL not in provider.bodies[0]
        assert _port_is_closed(port)


@posix_only
def test_a_proxy_that_cannot_start_stops_the_run_before_the_agent(tmp_path, monkeypatch, capsys):
    with _Provider() as provider:
        _prepare(monkeypatch, tmp_path, provider)
        # The port is taken, so the proxy cannot listen.
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            port = taken.getsockname()[1]
            code = coding_agent.agent_main([
                "--upstream", f"http://127.0.0.1:{provider.port}", "--port", str(port), "--quiet",
                "--agent-command", str(_fake_agent(tmp_path)), "claude",
            ])

    assert code == coding_agent.EXIT_COULD_NOT_RUN
    assert "was not started" in capsys.readouterr().err
    assert not (tmp_path / "report.json").exists()
    assert provider.bodies == []


def test_a_missing_agent_program_is_named(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", PROVIDER_KEY)
    monkeypatch.setenv("SHIELD_ENCRYPTION_KEY", KEY)
    code = coding_agent.agent_main(["--agent-command", str(tmp_path / "no-such-codex"), "codex"])

    assert code == coding_agent.EXIT_COULD_NOT_RUN
    assert "--agent-command" in capsys.readouterr().err


# ---- The temporary folder of a run --------------------------------------------------------


def _run_with_a_held_name(monkeypatch, tmp_path: Path, function: str, held: str, refusals: float) -> int:
    """The whole command with an agent that exits 7, while the system refuses to delete `held`.

    `function` (os.rmdir or os.unlink) fails the first `refusals` times, as it does on Windows
    while a process still uses the folder or the file. The proxy is a process that only waits.
    """
    script = tmp_path / "exits-7.py"
    script.write_text("import sys\nsys.exit(7)\n")
    if os.name == "nt":
        program = tmp_path / "stand-in.cmd"
        program.write_text(f'@"{sys.executable}" "{script}"\n')
    else:
        program = tmp_path / "stand-in"
        program.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{script}'\n")
        program.chmod(0o755)
    (tmp_path / "temp").mkdir()
    monkeypatch.setattr(coding_agent.tempfile, "tempdir", str(tmp_path / "temp"))
    # Not sys.executable: in a venv on Windows that is a launcher, whose child would hold the folder for real.
    python = getattr(sys, "_base_executable", sys.executable)
    monkeypatch.setattr(coding_agent, "proxy_argv", lambda port: [python, "-c", "import time; time.sleep(60)"])
    monkeypatch.setattr(coding_agent, "wait_until_ready", lambda *args: True)
    for name in PROXY_SECRETS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", PROVIDER_KEY)
    monkeypatch.setenv("SHIELD_ENCRYPTION_KEY", KEY)

    real, refused = getattr(os, function), []

    def refuse(path, *args, **kwargs):
        if os.path.basename(path).startswith(held) and len(refused) < refusals:
            refused.append(path)
            raise PermissionError(13, "The process cannot access the file", str(path))
        return real(path, *args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(os, function, refuse)
        code = coding_agent.agent_main(["--agent-command", str(program), "--quiet", "claude"])
    assert refused
    return code


def test_a_folder_in_use_for_a_moment_is_removed_and_the_agents_exit_code_kept(tmp_path, monkeypatch, capsys):
    code = _run_with_a_held_name(monkeypatch, tmp_path, "rmdir", "llm-shield-agent-", refusals=2)

    assert code == 7
    assert capsys.readouterr().err == ""
    assert list((tmp_path / "temp").iterdir()) == []


@pytest.mark.parametrize(
    "function, held, left",
    [("rmdir", "llm-shield-agent-", []), ("unlink", "proxy.log", ["proxy.log"])],
)
def test_a_folder_that_stays_in_use_is_named_and_the_agents_exit_code_kept(
    function, held, left, tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(coding_agent, "REMOVE_TIMEOUT_SECONDS", 0.3, raising=False)

    code = _run_with_a_held_name(monkeypatch, tmp_path, function, held, refusals=float("inf"))

    assert code == 7
    (folder,) = (tmp_path / "temp").iterdir()
    assert capsys.readouterr().err == f"llm-shield-proxy: could not remove the temporary folder {folder}\n"
    # The settings file holds the key of this run. It is gone in both cases.
    assert [path.name for path in folder.iterdir()] == left


# ---- How to resume ------------------------------------------------------------------------


def _run_the_stand_in(monkeypatch, tmp_path: Path, *arguments: str, terminal: bool) -> int:
    """The whole command with an agent that exits 7 and a proxy that only waits."""
    script = tmp_path / "exits-7.py"
    script.write_text("import sys\nprint('agent: last line', file=sys.stderr, flush=True)\nsys.exit(7)\n")
    if os.name == "nt":
        program = tmp_path / "stand-in.cmd"
        program.write_text(f'@"{sys.executable}" "{script}"\n')
    else:
        program = tmp_path / "stand-in"
        program.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{script}'\n")
        program.chmod(0o755)

    class _Input:
        def isatty(self) -> bool:
            return terminal

    python = getattr(sys, "_base_executable", sys.executable)
    monkeypatch.setattr(coding_agent, "proxy_argv", lambda port: [python, "-c", "import time; time.sleep(60)"])
    monkeypatch.setattr(coding_agent, "wait_until_ready", lambda *args: True)
    monkeypatch.setattr(sys, "stdin", _Input())
    for name in PROXY_SECRETS:
        monkeypatch.delenv(name, raising=False)
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "UPSTREAM_API_KEY"):
        monkeypatch.setenv(name, PROVIDER_KEY)
    monkeypatch.setenv("SHIELD_ENCRYPTION_KEY", KEY)
    return coding_agent.agent_main(["--agent-command", str(program), *arguments])


@pytest.mark.parametrize(
    "agent, name, resume",
    [
        ("claude", "Claude Code", "--resume <id>"),
        ("codex", "Codex CLI", "resume <id>"),
        ("gemini", "Gemini CLI", "--resume <id>"),
    ],
)
def test_the_last_line_says_how_to_resume_through_the_proxy(agent, name, resume, tmp_path, monkeypatch, capfd):
    code = _run_the_stand_in(monkeypatch, tmp_path, agent, terminal=True)

    assert code == 7
    lines = capfd.readouterr().err.splitlines()
    assert lines[-1] == (
        f"llm-shield-proxy: to resume through the proxy, run: llm-shield-proxy agent {agent} {resume} "
        f"(<id> is the one {name} printed)"
    )
    assert lines[-2] == "agent: last line"


def test_the_resume_line_keeps_the_other_upstream(tmp_path, monkeypatch, capsys):
    _run_the_stand_in(
        monkeypatch, tmp_path, "--upstream", "https://openrouter.ai/api", "codex", terminal=True
    )

    assert "llm-shield-proxy agent --upstream https://openrouter.ai/api codex resume <id>" in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments, terminal",
    [(("claude", "-p", "hi"), False), (("--quiet", "claude"), True), (("--dry-run", "claude"), True)],
    ids=["from-a-script", "quiet", "dry-run"],
)
def test_no_resume_line(arguments, terminal, tmp_path, monkeypatch, capsys):
    _run_the_stand_in(monkeypatch, tmp_path, *arguments, terminal=terminal)

    captured = capsys.readouterr()
    assert "to resume" not in captured.out + captured.err
