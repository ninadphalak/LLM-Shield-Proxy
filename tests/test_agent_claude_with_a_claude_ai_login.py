"""`llm-shield-proxy agent claude` for a person who signed in to Claude Code and has no API key.

The login is Claude Code's own. It must reach https://api.anthropic.com in the `Authorization`
header it came in, and nothing else may get it: another host, another route, a failover, a log
line, the audit log. The key of the run travels in X-Shield-Virtual-Key instead.

The login in these tests is invented. The run tests start the real proxy, with a stub in the place
of api.anthropic.com. A small script takes Claude Code's place, except in the last test: it runs the
real `claude` where RUN_TOOL_RECIPES=true (the `tool-recipes` workflow), with an empty config folder.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy import coding_agent
from llm_shield_proxy.api.main import app
from llm_shield_proxy.coding_agent import LaunchError, build_plan, describe
from llm_shield_proxy.core.config import request_policy_ctx, settings
from tests.recipe_harness import EMAIL, PROMPT, REPO_ROOT, clean_env, running_anthropic_stub

LOGIN = "sk-ant-" + "oat01-" + "Zx9k" * 20 + "-invented"
RUN_KEY = "sk-shield-agent-run-key-0001"
PROVIDER_KEY = "sk-ant-api03-the-proxys-own"
ENCRYPTION_KEY = "ab" * 32
BETA = "claude-code-20250219,oauth-2025-04-20"
ANTHROPIC = "https://api.anthropic.com"
BODY = {"model": "claude-sonnet-4-5", "max_tokens": 5, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}

client = TestClient(app)


# ---- The proxy ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def login_run(monkeypatch):
    """The settings of a login run: one client key, no provider key."""
    values = {
        "_valid_virtual_keys_set": frozenset({RUN_KEY}),
        "ANTHROPIC_LOGIN_PASSTHROUGH": True,
        "UPSTREAM_BASE_URL": ANTHROPIC,
        "UPSTREAM_API_KEY": None,
        "ANTHROPIC_API_KEY": None,
        "OVERRIDE_CLIENT_AUTH": False,
        "ENABLE_OPEN_BYOK_PASSTHROUGH": False,
        "_flattened_policies": {},
        "_policies_loaded": False,
    }
    for name, value in values.items():
        monkeypatch.setattr(settings, name, value)
    yield
    request_policy_ctx.set({})


@pytest.fixture
def provider(httpx_mock):
    reply = {"id": "msg_01", "type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]}
    httpx_mock.add_response(json=reply, is_reusable=True, is_optional=True)
    return httpx_mock


def _headers(**changes):
    headers = {
        "Authorization": f"Bearer {LOGIN}",
        "X-Shield-Virtual-Key": RUN_KEY,
        "anthropic-beta": BETA,
        "anthropic-version": "2023-06-01",
        **{name.replace("_", "-"): value for name, value in changes.items()},
    }
    return {name: value for name, value in headers.items() if value is not None}


def _send(path="/v1/messages?beta=true", body=BODY, **changes):
    return client.post(path, json=body, headers=_headers(**changes))


def _everything(request):
    return f"{request.url} {request.headers.raw}".encode() + request.content


@pytest.mark.parametrize("path", ["/v1/messages?beta=true", "/v1/messages/count_tokens?beta=true"])
@pytest.mark.parametrize("all_routes", [False, True])
def test_the_login_reaches_anthropic_as_it_was_sent(path, all_routes, provider, monkeypatch, caplog):
    monkeypatch.setattr(settings, "ANTHROPIC_ADAPTER_ALL_ROUTES", all_routes)
    with caplog.at_level(logging.DEBUG):
        response = _send(path)
    assert response.status_code == 200, response.text
    (sent,) = provider.get_requests()
    assert sent.url.scheme == "https" and sent.url.host == "api.anthropic.com"
    assert sent.headers["authorization"] == f"Bearer {LOGIN}"
    assert sent.headers["anthropic-beta"] == BETA
    assert sent.headers["anthropic-version"]
    assert "x-api-key" not in sent.headers
    assert RUN_KEY.encode() not in _everything(sent) and EMAIL.encode() not in sent.content
    assert LOGIN not in caplog.text and RUN_KEY not in caplog.text


@pytest.mark.parametrize("key", [None, "", "sk-shield-agent-wrong"])
def test_a_program_without_the_key_of_the_run_is_refused(key, provider, caplog):
    with caplog.at_level(logging.DEBUG):
        response = _send(X_Shield_Virtual_Key=key)
    assert response.status_code == 401
    assert provider.get_requests() == []
    assert LOGIN not in caplog.text and LOGIN not in response.text


OTHER_CASES = {
    "the setting is off": ({"ANTHROPIC_LOGIN_PASSTHROUGH": False}, {}),
    "another host": ({"UPSTREAM_BASE_URL": "https://gateway.example"}, {}),
    "a name that looks like Anthropic's": ({"UPSTREAM_BASE_URL": "https://api.anthropic.com.example"}, {}),
    "another Anthropic host": ({"UPSTREAM_BASE_URL": "https://eu.anthropic.com"}, {}),
    "plain http": ({"UPSTREAM_BASE_URL": "http://api.anthropic.com"}, {}),
    "another port": ({"UPSTREAM_BASE_URL": "https://api.anthropic.com:8443"}, {}),
    "another route": ({}, {"path": "/v1/chat/completions"}),
    "a batch": ({}, {"path": "/v1/messages/batches", "body": {"requests": []}}),
    "air-gapped mode": ({"AIR_GAPPED_MODE": True}, {}),
    "no login entry in anthropic-beta": ({}, {"anthropic_beta": "claude-code-20250219"}),
}


@pytest.mark.parametrize("held_key", [None, PROVIDER_KEY])
@pytest.mark.parametrize("case", OTHER_CASES)
def test_nothing_else_gets_the_login(case, held_key, provider, monkeypatch):
    changed, request = OTHER_CASES[case]
    for name, value in {**changed, "UPSTREAM_API_KEY": held_key}.items():
        monkeypatch.setattr(settings, name, value)
    response = _send(**request)
    assert LOGIN not in response.text
    sent = provider.get_requests()
    assert not any(LOGIN.encode() in _everything(one) for one in sent)
    if held_key is None:
        # 500 without the setting, as before it. With it, a 400 that says why: Claude Code retries a 500.
        assert response.status_code == (500 if case == "the setting is off" else 400) and sent == []
        message = response.json()["error"]["message"]
        assert "set " in message.lower()
        assert case == "the setting is off" or f"request to {request.get('path', '/v1/messages')}" in message
    else:
        # As before the setting existed: the proxy's own key replaces what the caller sent.
        assert len(sent) == 1
        if case != "air-gapped mode":
            assert PROVIDER_KEY.encode() in _everything(sent[0])


def test_a_host_the_caller_names_never_gets_the_login(provider, monkeypatch):
    from llm_shield_proxy.api import main

    async def public(_name):
        return True, "93.184.216.34"

    monkeypatch.setattr(main, "_resolve_and_validate_hostname", public)
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)
    for host in ("evil.example", "api.anthropic.com"):
        assert _send(X_Upstream_Base_Url=f"https://{host}").status_code in (400, 403)
    assert provider.get_requests() == []
    # The caller's own host with the proxy's key: the key goes there, the login does not.
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)
    assert _send(X_Upstream_Base_Url=ANTHROPIC).status_code == 200
    (sent,) = provider.get_requests()
    assert sent.headers["x-api-key"] == PROVIDER_KEY and LOGIN.encode() not in _everything(sent)


def test_a_host_the_caller_names_is_refused_the_login_by_that_alone(provider, monkeypatch):
    """The address check normally gives an IP address. Here it gives the name, so only the rule itself is left."""
    from llm_shield_proxy.api import main

    async def by_name(name):
        return True, name

    monkeypatch.setattr(main, "_resolve_and_validate_hostname", by_name)
    monkeypatch.setattr(settings, "ALLOW_CLIENT_UPSTREAM_OVERRIDE", True)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", PROVIDER_KEY)
    assert _send(X_Upstream_Base_Url=ANTHROPIC).status_code == 200
    (sent,) = provider.get_requests()
    assert sent.headers["x-api-key"] == PROVIDER_KEY and LOGIN.encode() not in _everything(sent)


def test_a_caller_let_in_without_a_proxy_key_is_treated_as_before(provider, monkeypatch):
    """ENABLE_OPEN_BYOK_PASSTHROUGH takes the caller's credential for an API key, with the new setting or not."""
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", True)
    for on in (False, True):
        monkeypatch.setattr(settings, "ANTHROPIC_LOGIN_PASSTHROUGH", on)
        assert _send(X_Shield_Virtual_Key=None).status_code == 200
    for sent in provider.get_requests():
        assert sent.headers["x-api-key"] == LOGIN and "authorization" not in sent.headers


@pytest.mark.parametrize(
    ("sent", "said"),
    [
        ({"Authorization": None, "x_api_key": PROVIDER_KEY, "anthropic_beta": None}, "received an API key"),
        ({"x_api_key": "sk-helper", "Authorization": "Bearer sk-helper", "anthropic_beta": None}, "received an API key"),
        ({"Authorization": None}, "received no claude.ai login"),
        ({"Authorization": f"Basic {LOGIN}"}, "received no claude.ai login"),
    ],
)
def test_a_console_account_or_a_key_helper_is_told_what_to_do(sent, said, provider):
    response = _send(**sent)
    assert response.status_code == 400 and provider.get_requests() == []
    message = response.json()["error"]["message"]
    assert said in message and "claude.ai account" in message and "ANTHROPIC_API_KEY" in message
    assert not any(value in message for value in (PROVIDER_KEY, "sk-helper", LOGIN))


@pytest.mark.parametrize("held_key", [None, PROVIDER_KEY])
@pytest.mark.parametrize("form", ["Bearer {}", "Bearer  {} "])
@pytest.mark.parametrize("shield_key", [RUN_KEY, None])
def test_the_key_of_the_run_never_reaches_anthropic(shield_key, form, held_key, provider, monkeypatch):
    """Also when it stands in Authorization, beside the header for it or in its place."""
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", held_key)
    response = _send(Authorization=form.format(RUN_KEY), X_Shield_Virtual_Key=shield_key)
    assert response.status_code == (200 if held_key else 400)
    sent = provider.get_requests()
    assert len(sent) == bool(held_key) and RUN_KEY not in response.text
    assert not any(RUN_KEY.encode() in _everything(one) for one in sent)


def test_another_key_beside_the_login_is_not_sent_on(provider):
    others = {"x_api_key": "sk-other-1", "api_key": "sk-other-2", "x_goog_api_key": "sk-other-3"}
    assert _send(**others).status_code == 200
    (sent,) = provider.get_requests()
    assert sent.headers["authorization"] == f"Bearer {LOGIN}" and b"sk-other" not in _everything(sent)


def test_a_role_with_its_own_provider_key_uses_that_key(provider, monkeypatch):
    role = {"upstream_api_key": "sk-ant-api03-role"}
    monkeypatch.setattr(settings, "_flattened_policies", types.MappingProxyType({RUN_KEY: role}))
    monkeypatch.setattr(settings, "_policies_loaded", True)
    assert _send().status_code == 200
    (sent,) = provider.get_requests()
    assert sent.headers["x-api-key"] == "sk-ant-api03-role" and LOGIN.encode() not in _everything(sent)


@pytest.mark.parametrize("fallback_key", [None, "sk-fallback"])
@pytest.mark.parametrize("stream", [False, True])
def test_a_failover_does_not_carry_the_login(stream, fallback_key, httpx_mock, monkeypatch):
    for name, value in {
        "ENABLE_RETRY_FAILOVER": True,
        "MAX_RETRIES": 0,
        "FALLBACK_BASE_URL": "https://backup.example",
        "FALLBACK_API_KEY": fallback_key,
    }.items():
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(status_code=503, url=f"{ANTHROPIC}/v1/messages?beta=true", is_reusable=True)
    httpx_mock.add_response(status_code=503, is_reusable=True)
    response = _send(body={**BODY, "stream": stream})
    assert LOGIN not in response.text
    sent = httpx_mock.get_requests()
    assert {one.url.host for one in sent} == {"api.anthropic.com", "backup.example"}
    assert all((LOGIN.encode() in _everything(one)) == (one.url.host == "api.anthropic.com") for one in sent)


def test_an_error_that_repeats_the_login_is_shown_without_it(httpx_mock, caplog):
    message = f"invalid bearer {LOGIN}"
    httpx_mock.add_response(status_code=401, json={"type": "error", "error": {"type": "authentication_error", "message": message}})
    with caplog.at_level(logging.DEBUG):
        response = _send()
    assert response.status_code == 401
    assert LOGIN not in response.text and LOGIN not in caplog.text


# ---- The command -------------------------------------------------------------------------


def _plan(agent="claude", upstream=None, args=(), **environ):
    return build_plan(agent, list(args), {"PATH": "/bin", **environ}, port=4321, encryption_key=ENCRYPTION_KEY, upstream=upstream)


def test_without_an_api_key_claude_code_keeps_its_own_login():
    plan = _plan(CLAUDE_CODE_OAUTH_TOKEN=LOGIN, ANTHROPIC_AUTH_TOKEN="other")
    headers = f"X-Session-ID: {plan.session_id}\nX-Shield-Virtual-Key: {plan.client_key}"

    assert plan.agent_env["ANTHROPIC_CUSTOM_HEADERS"] == headers
    assert plan.agent_env["CLAUDE_CODE_OAUTH_TOKEN"] == LOGIN
    assert not {"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"} & set(plan.agent_env)
    env = plan.claude_settings["env"]  # type: ignore[index]
    assert env["ANTHROPIC_AUTH_TOKEN"] == env["ANTHROPIC_API_KEY"] == ""
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == headers
    assert plan.claude_settings["apiKeyHelper"] == ""  # type: ignore[index]

    assert plan.proxy_env["ANTHROPIC_LOGIN_PASSTHROUGH"] == "true"
    assert plan.proxy_env["VALID_VIRTUAL_KEYS"] == plan.client_key
    assert LOGIN not in json.dumps(plan.proxy_env)
    assert coding_agent.LOGIN_NOTE in plan.notes

    shown = describe(plan)
    assert LOGIN not in shown and plan.client_key not in shown


@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY", "UPSTREAM_API_KEY"])
def test_with_a_key_the_run_is_as_before(name):
    plan = _plan(**{name: PROVIDER_KEY})
    assert "ANTHROPIC_LOGIN_PASSTHROUGH" not in plan.proxy_env
    assert plan.agent_env["ANTHROPIC_AUTH_TOKEN"] == plan.client_key
    assert plan.agent_env["ANTHROPIC_CUSTOM_HEADERS"] == f"X-Session-ID: {plan.session_id}"
    assert set(plan.claude_settings) == {"env"}  # type: ignore[arg-type]
    assert "ANTHROPIC_API_KEY" not in plan.claude_settings["env"]  # type: ignore[index]
    assert plan.notes == [] and plan.client_key not in describe(plan)


@pytest.mark.parametrize(
    ("agent", "upstream"),
    [("codex", None), ("codex", ANTHROPIC), ("claude", "https://gateway.example"), ("claude", "http://api.anthropic.com"),
     ("claude", f"{ANTHROPIC}/other")],
)
def test_every_other_run_still_needs_a_provider_key(agent, upstream):
    with pytest.raises(LaunchError, match="Set "):
        _plan(agent, upstream)


def test_an_air_gapped_run_still_needs_a_provider_key():
    with pytest.raises(LaunchError, match="Set ANTHROPIC_API_KEY.*air-gapped"):
        _plan(AIR_GAPPED_MODE="true")


def test_a_key_from_vault_is_a_provider_key():
    plan = _plan(ENABLE_VAULT_SECRETS="true")
    assert "ANTHROPIC_LOGIN_PASSTHROUGH" not in plan.proxy_env
    assert plan.agent_env["ANTHROPIC_AUTH_TOKEN"] == plan.client_key


def _run(command: str, arguments: list[str], tmp_path: Path, stub_settings: dict[str, str], other_copy: Path | None = None, **extra: str):
    """The whole command as a person runs it, signed in with the invented login, and its output."""
    login = {"CLAUDE_CODE_OAUTH_TOKEN": LOGIN, "CLAUDE_CONFIG_DIR": str(tmp_path / "claude-config")}
    env = clean_env(tmp_path / "home", **login, **stub_settings, **extra, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    # With `other_copy`, this checkout is found only through the folder the command starts in.
    env["PYTHONPATH"] = os.pathsep.join([str(other_copy or REPO_ROOT), *filter(None, sys.path)])
    for name in ("VALID_VIRTUAL_KEYS", "SHIELD_ENCRYPTION_KEY"):
        env.pop(name, None)
    (tmp_path / "audit").mkdir(exist_ok=True)
    work = tmp_path / "empty-project"
    work.mkdir(exist_ok=True)
    start = "from llm_shield_proxy.cli import main; main()"
    log = tmp_path / "proxy.log"
    done = subprocess.run(
        [sys.executable, "-c", start, "agent", "--agent-command", command, "--proxy-log", str(log), "claude", *arguments],
        cwd=REPO_ROOT if other_copy else work, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=240,
    )
    written = log.read_text(encoding="utf-8", errors="replace")
    assert done.returncode == 0, f"{done.stdout}\n{done.stderr}\n{written[-3000:]}".replace(LOGIN, "<login>")
    return done, written


def _check(stub, done, written, tmp_path):
    messages = [sent for (path, _), sent in zip(stub.requests, stub.headers) if path == "/v1/messages"]
    assert messages
    for sent in messages:
        assert sent["host"] == "api.anthropic.com"
        assert sent["authorization"] == f"Bearer {LOGIN}"
        assert "oauth-" in sent["anthropic-beta"] and sent["anthropic-version"]
        assert not [name for name in sent if name.startswith("x-shield-") or name == "x-api-key"]
    stub.assert_only_stand_ins()
    assert EMAIL in done.stdout
    assert coding_agent.LOGIN_NOTE in done.stderr
    audit = (tmp_path / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    assert "/v1/messages" in audit or "v1/messages" in audit
    for text in (done.stdout, done.stderr, written, audit):
        assert LOGIN not in text


AGENT = """\
import json, os, sys, urllib.request as u
env = json.load(open(sys.argv[sys.argv.index("--settings") + 1], encoding="utf-8"))["env"]
assert not env["ANTHROPIC_AUTH_TOKEN"] and "ANTHROPIC_AUTH_TOKEN" not in os.environ
headers = dict(line.split(": ", 1) for line in env["ANTHROPIC_CUSTOM_HEADERS"].splitlines())
headers.update({"Authorization": "Bearer " + os.environ["CLAUDE_CODE_OAUTH_TOKEN"], "Content-Type": "application/json",
                "anthropic-beta": "oauth-2025-04-20", "anthropic-version": "2023-06-01"})
body = {"model": "claude-sonnet-4-5", "max_tokens": 5, "messages": [{"role": "user", "content": sys.argv[-1]}]}
request = u.Request(env["ANTHROPIC_BASE_URL"] + "/v1/messages?beta=true", data=json.dumps(body).encode(), headers=headers)
with u.build_opener(u.ProxyHandler({})).open(request, timeout=60) as reply:
    print(json.load(reply)["content"][0]["text"])
"""


def _script_agent(tmp_path: Path) -> str:
    script = tmp_path / "agent.py"
    script.write_text(AGENT, encoding="utf-8")
    program = tmp_path / ("agent.cmd" if os.name == "nt" else "agent")
    program.write_text(
        f'@"{sys.executable}" "{script}" %*\n' if os.name == "nt" else f"#!/bin/sh\nexec '{sys.executable}' '{script}' \"$@\"\n"
    )
    program.chmod(0o755)
    return str(program)


def _stub_settings(tmp_path: Path, settings_for_stub: dict[str, str]) -> dict[str, str]:
    return {**settings_for_stub, "AUDIT_DURABLE_PATH": str(tmp_path / "audit" / "audit.jsonl")}


@pytest.mark.parametrize("profile", ["balanced", "strict", "permissive"])
def test_the_command_runs_with_the_login(profile, tmp_path):
    with running_anthropic_stub(tmp_path) as (stub, reach):
        done, written = _run(_script_agent(tmp_path), ["-p", PROMPT], tmp_path, _stub_settings(tmp_path, reach), SHIELD_PROFILE=profile)
        _check(stub, done, written, tmp_path)


def test_the_proxy_runs_the_code_of_the_command_not_another_installed_copy(tmp_path):
    """From a checkout, with another copy installed: the proxy starts in a temporary folder, where Python finds that copy."""
    other = tmp_path / "installed"
    (other / "llm_shield_proxy").mkdir(parents=True)
    (other / "llm_shield_proxy" / "__init__.py").write_text("raise SystemExit('the other installed copy')\n", encoding="utf-8")
    with running_anthropic_stub(tmp_path) as (stub, reach):
        done, written = _run(_script_agent(tmp_path), ["-p", PROMPT], tmp_path, _stub_settings(tmp_path, reach), other_copy=other)
        _check(stub, done, written, tmp_path)


@pytest.mark.parametrize("folder", ["site-packages", "dist-packages"])
def test_an_installed_package_does_not_go_before_the_standard_library(folder, tmp_path, monkeypatch):
    monkeypatch.setattr(coding_agent, "__file__", str(tmp_path / folder / "llm_shield_proxy" / "coding_agent.py"))
    assert coding_agent._with_this_package({"PYTHONPATH": "mine"}) == {"PYTHONPATH": "mine"}
    assert coding_agent._with_this_package({}) == {}


@pytest.mark.skipif(os.environ.get("RUN_TOOL_RECIPES") != "true", reason="runs the real claude: set RUN_TOOL_RECIPES=true")
def test_the_real_claude_code_runs_with_the_login(tmp_path):
    command = shutil.which("claude")
    assert command, "claude is not installed"
    with running_anthropic_stub(tmp_path) as (stub, reach):
        done, written = _run(command, ["-p", PROMPT], tmp_path, _stub_settings(tmp_path, reach))
        _check(stub, done, written, tmp_path)
