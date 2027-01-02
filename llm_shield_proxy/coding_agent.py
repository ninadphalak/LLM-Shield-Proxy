"""`llm-shield-proxy agent claude|codex|gemini`: run a coding agent with the proxy in front of it.

One command does what the coding-agents page used to ask a person to do by hand:

1. Start the proxy on 127.0.0.1, on a free port, with a client key made for this run only,
   the provider key from the environment, a kept encryption key, `SYNTAX_HASHES=keep` and
   the scan cache on.
2. Wait until the proxy answers.
3. Start Claude Code, Codex CLI or Gemini CLI with its base URL and key pointed at the proxy, in the
   same terminal, with the arguments given after the agent's name.
4. Stop the proxy when the agent exits, and exit with the agent's exit code.

What it guarantees:

* The agent's requests reach the provider only through the proxy. Claude Code gets its
  base URL and token both in its environment and in a settings file passed with
  `--settings`, which wins over the user's own settings files, and any `CLAUDE_CODE_USE_*`
  provider switch (Bedrock, Vertex, Foundry) is cleared. Codex gets a model provider of its
  own, given on the command line with `-c`, so a ChatGPT login is not used. Gemini CLI gets its
  base URL and key in its environment. The addresses it would use with a Google login or Vertex
  AI are replaced by one that does not exist, so a saved login cannot take a request past the proxy.
* With no API key set, Claude Code uses its own claude.ai login. The proxy sends that login to
  https://api.anthropic.com only, in the header Claude Code put it in, and the key of this run
  travels in `X-Shield-Virtual-Key`, which the proxy checks and removes.
* The agent's environment holds none of the proxy's settings: no provider key, no encryption
  key, no session store or other service address, no file path, and no key that EXTRA_PROVIDERS
  names. The agent runs shell
  commands, and those get its environment. The agent still runs as this user.
* The proxy reads its settings from the environment and this command's options only. It
  runs in a private temporary folder, so a `.env`, `config.yaml` or `policies.yaml` in the
  project the agent works on is not read. Its inbound TLS settings are left out: the agent
  reaches it on 127.0.0.1 over http.
* When the proxy stops, the agent's requests fail. Nothing goes to the provider without it.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess  # nosec B404
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from llm_shield_proxy.adapters.provider_factory import is_anthropic_api
from llm_shield_proxy.core.config import Settings
from llm_shield_proxy.core.extra_providers import key_names

EXIT_COULD_NOT_RUN = 2
STARTUP_TIMEOUT_SECONDS = 90.0
STOP_TIMEOUT_SECONDS = 10.0
REMOVE_TIMEOUT_SECONDS = 5.0
LOG_TAIL_LINES = 30

PROXY_HOST = "127.0.0.1"
# The id of the model provider this command gives Codex. Not a built-in Codex id.
CODEX_PROVIDER_ID = "llm_shield_proxy"
# The environment variable Codex reads the client key from (the provider's env_key).
CODEX_KEY_VARIABLE = "LLM_SHIELD_PROXY_KEY"
SESSION_HEADER = "X-Session-ID"
# Carries the client key when Claude Code's own login takes the Authorization header.
CLIENT_KEY_HEADER = "X-Shield-Virtual-Key"
LOGIN_NOTE = (
    "No ANTHROPIC_API_KEY is set. A Claude Console account needs one, "
    "so this run uses Claude Code's own claude.ai sign-in."
)

# The proxy's settings with a name other programs use too. Each holds no key, address or path,
# so the agent keeps them for the project it works on.
_SHARED_SETTINGS = frozenset({"HOST", "PORT", "WORKERS", "LOG_LEVEL", "AWS_REGION"})

# The names the agent never gets, compared in any letter case, as the proxy reads them: every
# other setting of the proxy. A key is not always named like one (a store or service URL can
# hold a password, a path can lead to a key), and a new setting is covered without a change here.
PROXY_SECRETS = tuple(
    sorted(({*Settings.model_fields} - _SHARED_SETTINGS) | {"ANTHROPIC_AUTH_TOKEN", "UPSTREAM_MCP_BASE_URL"})
)
# The keys the proxy signs Bedrock requests with under BEDROCK_AUTH=sigv4.
_AWS_SIGNING_KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


def _kept_from_agent(environ: Mapping[str, str]) -> List[str]:
    """The names set in `environ` that the agent does not get."""
    names = set(PROXY_SECRETS)
    if any(name.upper() == "BEDROCK_AUTH" and value.strip().lower() == "sigv4" for name, value in environ.items()):
        names.update(_AWS_SIGNING_KEYS)
    for name, value in environ.items():
        if name.upper() == "EXTRA_PROVIDERS":
            names.update(key.upper() for key in key_names(value))
    return sorted(name for name in environ if name.upper() in names)


# Claude Code provider switches that send its traffic to a cloud provider, past
# ANTHROPIC_BASE_URL. Cleared for the agent; an empty value counts as unset.
CLAUDE_PROVIDER_SWITCHES = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")

# Gemini CLI switches that pick a Google login or Vertex AI, and a key it could use past the proxy.
GEMINI_PROVIDER_SWITCHES = (
    "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_GCA", "GOOGLE_GENAI_USE_VERTEXAI", "GEMINI_CLI_USE_COMPUTE_ADC",
)
# Where Gemini CLI would send a prompt with a Google login or Vertex AI. `.invalid` never resolves
# (RFC 2606), and the CLI shows the name in its error.
GEMINI_CLOSED_ADDRESS = "https://not-used-this-run-needs-a-gemini-api-key.invalid"
GEMINI_API_KEY_ONLY = {
    # Wins over the sign-in saved in the person's settings. The CLI drops it when it restarts itself,
    # and a trusted project's settings win over it. The two addresses below hold in those cases too.
    "GEMINI_CLI_AUTH_OVERRIDE": "gemini-api-key",
    "CODE_ASSIST_ENDPOINT": GEMINI_CLOSED_ADDRESS,
    "GOOGLE_VERTEX_BASE_URL": GEMINI_CLOSED_ADDRESS,
}

# The key the proxy sends to each provider host, as PROVIDER_KEY_MAP in api/main.py has it.
# Any other host takes UPSTREAM_API_KEY. A test checks the two tables agree.
PROVIDER_KEY_FOR_HOST = {
    "api.anthropic.com": "ANTHROPIC_API_KEY",
    "api.openai.com": "OPENAI_API_KEY",
    "generativelanguage.googleapis.com": "GEMINI_API_KEY",
}


@dataclass(frozen=True)
class AgentSpec:
    name: str
    command: str
    default_upstream: str
    resume_args: str  # what goes after the agent's name to resume a session


AGENTS: Dict[str, AgentSpec] = {
    "claude": AgentSpec(
        name="Claude Code", command="claude", default_upstream="https://api.anthropic.com", resume_args="--resume <id>"
    ),
    "codex": AgentSpec(name="Codex CLI", command="codex", default_upstream="https://api.openai.com", resume_args="resume <id>"),
    "gemini": AgentSpec(
        name="Gemini CLI",
        command="gemini",
        default_upstream="https://generativelanguage.googleapis.com",
        resume_args="--resume <id>",
    ),
}


class LaunchError(Exception):
    """A problem the person can fix; the message says how. Nothing was started."""


@dataclass
class LaunchPlan:
    """Everything needed to start the proxy and the agent. Built without side effects."""

    agent: str
    upstream: str
    port: int
    client_key: str
    session_id: str
    proxy_env: Dict[str, str]
    agent_env: Dict[str, str]
    agent_argv: List[str]
    claude_settings: Optional[Dict[str, Any]] = None
    notes: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)  # names set here that the agent does not get

    @property
    def proxy_url(self) -> str:
        return f"http://{PROXY_HOST}:{self.port}"


# ---- The encryption key ------------------------------------------------------------------


def default_key_file(environ: Mapping[str, str]) -> Path:
    """Where the kept encryption key lives: the per-user config folder."""
    if sys.platform == "win32" and environ.get("APPDATA"):
        base = Path(environ["APPDATA"])
    elif environ.get("XDG_CONFIG_HOME"):
        base = Path(environ["XDG_CONFIG_HOME"])
    else:
        base = Path.home() / ".config"
    return base / "llm-shield-proxy" / "agent-encryption-key"


_HEX_KEY = re.compile(r"[0-9a-fA-F]{64}")


def load_or_create_key(path: Path) -> Tuple[str, bool]:
    """The encryption key kept in `path`, made (readable by this user only) when missing.

    The same key on every run keeps the made-up values that stand in for a value the same
    after a restart, so a resumed agent session sends the provider the same prompt and its
    prompt cache still matches.
    """
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if not _HEX_KEY.fullmatch(value):
            raise LaunchError(
                f"{path} does not hold a 64-character hex key. Delete it to have a new one made, "
                "or set SHIELD_ENCRYPTION_KEY."
            )
        return value, False
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_hex(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(value + "\n")
    return value, True


def kept_ids(encryption_key: str, agent: str, folder: str) -> Tuple[str, str]:
    """The client key and the session id for `agent` in `folder`, the same on every run.

    Both are part of every stand-in. An agent that continues a session sends the whole conversation
    again, and with other stand-ins it would be another one: the prompt cache does not match, and
    Claude's newer models refuse their earlier thinking. Which session an agent continues is not known
    before it starts, but it is one of the same folder. Neither can be computed without the key, which
    only this user can read."""

    def derived(use: str) -> bytes:
        text = "\x00".join(("agent", use, agent, folder))
        return hmac.new(encryption_key.encode("utf-8"), text.encode("utf-8", "surrogateescape"), hashlib.sha256).digest()

    return "sk-shield-agent-" + derived("client key").hex()[:48], "agent-" + derived("session").hex()[:32]


# ---- Building the plan -------------------------------------------------------------------


def _provider_key_name(upstream: str) -> str:
    host = (urlsplit(upstream).hostname or "").lower()
    return PROVIDER_KEY_FOR_HOST.get(host, "UPSTREAM_API_KEY")


def _is_on(name: str, environ: Mapping[str, str]) -> bool:
    return str(environ.get(name, "")).strip().lower() in ("1", "true", "yes", "on")


def _has_provider_key(upstream: str, environ: Mapping[str, str]) -> bool:
    if environ.get(_provider_key_name(upstream)) or environ.get("UPSTREAM_API_KEY"):
        return True
    return _is_on("ENABLE_VAULT_SECRETS", environ)


def uses_own_login(agent: str, upstream: str, environ: Mapping[str, str]) -> bool:
    """Claude Code signs in by itself: the proxy has no provider key and sends to Anthropic."""
    return (
        agent == "claude"
        and is_anthropic_api(upstream)
        and urlsplit(upstream).path in ("", "/", "/v1")
        and not _is_on("AIR_GAPPED_MODE", environ)
        and not _has_provider_key(upstream, environ)
    )


def provider_key_problem(agent: str, upstream: str, environ: Mapping[str, str]) -> Optional[str]:
    """What to set when the proxy would have no provider key for `upstream`; None when it needs none."""
    if _has_provider_key(upstream, environ) or uses_own_login(agent, upstream, environ):
        return None
    key_name = _provider_key_name(upstream)
    hint = ""
    if agent == "claude":
        hint = " A claude.ai login is used with https://api.anthropic.com only, not in air-gapped mode."
    elif agent == "gemini":
        hint = " This command needs an API key. It does not use a Google login."
    return f"Set {key_name} to your provider key for {upstream}.{hint}"


def _check_upstream(upstream: str) -> str:
    parsed = urlsplit(upstream)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise LaunchError(f"--upstream must be an http or https URL with a host, such as https://api.openai.com: {upstream!r}")
    if parsed.username or parsed.password:
        raise LaunchError("--upstream must not carry a user or password. Put the provider key in its environment variable.")
    return upstream.rstrip("/")


def _with_local_no_proxy(env: Dict[str, str]) -> None:
    """Requests to the proxy on 127.0.0.1 must not go through an HTTP proxy from the environment."""
    for name in ("NO_PROXY", "no_proxy"):
        current = env.get(name, "")
        parts = [part for part in current.split(",") if part.strip()]
        for host in (PROXY_HOST, "localhost"):
            if host not in parts:
                parts.append(host)
        env[name] = ",".join(parts)


def _toml_string(value: str) -> str:
    return json.dumps(value)  # a JSON string is a valid TOML basic string


# File settings the proxy reads. A relative one means the folder the command is run in, and the
# proxy runs in another. `policies.yaml` with no such file stays: it means no per-key policy.
_PROXY_FILE_SETTINGS = (
    "POLICIES_FILE_PATH", "AUDIT_SIGNING_KEY_FILE", "AUDIT_DURABLE_PATH", "CUSTOM_REGEX_PATH", "ONNX_MODEL_PATH",
    "CA_BUNDLE_FILE", "SSL_CA_BUNDLE_PATH", "SSL_CLIENT_CERT_PATH", "SSL_CLIENT_KEY_PATH",
    "OUTBOUND_CLIENT_CERT", "OUTBOUND_CLIENT_KEY",
)


# The settings that make the proxy serve https. The agent's proxy listens on 127.0.0.1 only and the
# agent reaches it over http, so it gets none of them.
_INBOUND_TLS_SETTINGS = ("TLS_CERT_FILE", "TLS_KEY_FILE", "CLIENT_CA_FILE")


def build_plan(
    agent: str,
    agent_args: Sequence[str],
    environ: Mapping[str, str],
    *,
    port: int,
    encryption_key: str,
    upstream: Optional[str] = None,
    agent_command: Optional[str] = None,
    client_key: Optional[str] = None,
    session_id: Optional[str] = None,
) -> LaunchPlan:
    """The proxy's and the agent's environments and the agent's command line."""
    if agent not in AGENTS:
        raise LaunchError(f"Unknown agent {agent!r}. Choose one of: {', '.join(AGENTS)}.")
    spec = AGENTS[agent]
    upstream_url = _check_upstream(upstream or spec.default_upstream)

    problem = provider_key_problem(agent, upstream_url, environ)
    if problem:
        raise LaunchError(problem)

    client_key = client_key or "sk-shield-agent-" + secrets.token_urlsafe(24)
    session_id = session_id or "agent-" + secrets.token_hex(16)
    proxy_url = f"http://{PROXY_HOST}:{port}"
    notes: List[str] = []

    proxy_env = dict(environ)
    proxy_env.update(
        {
            "VALID_VIRTUAL_KEYS": client_key,
            "UPSTREAM_BASE_URL": upstream_url,
            "SHIELD_ENCRYPTION_KEY": encryption_key,
        }
    )
    proxy_env.update(
        {
            name: os.path.abspath(value)
            for name, value in proxy_env.items()
            if name.upper() in _PROXY_FILE_SETTINGS
            and value
            and (value != "policies.yaml" or os.path.lexists(value))
        }
    )
    inbound_tls = sorted(name.upper() for name, value in environ.items() if value and name.upper() in _INBOUND_TLS_SETTINGS)
    if inbound_tls:
        notes.append(f"Not used for this run: {', '.join(inbound_tls)}. The agent reaches the proxy on {PROXY_HOST} over http.")
    for name in [name for name in proxy_env if name.upper() in _INBOUND_TLS_SETTINGS]:
        del proxy_env[name]
    # Empty, not only absent: an empty value also wins over a .env file above the proxy's folder.
    proxy_env.update(dict.fromkeys(_INBOUND_TLS_SETTINGS, ""))
    # Defaults for an agent's traffic. A value the person set in the environment wins.
    proxy_env.setdefault("SYNTAX_HASHES", "keep")
    proxy_env.setdefault("SCAN_CACHE_ENABLED", "true")

    own_login = uses_own_login(agent, upstream_url, environ)
    if own_login:
        proxy_env["ANTHROPIC_LOGIN_PASSTHROUGH"] = "true"
        for name in [name for name in proxy_env if name.upper().startswith("CLAUDE_CODE_OAUTH_")]:
            del proxy_env[name]
        notes.append(LOGIN_NOTE)

    removed = _kept_from_agent(environ)
    agent_env = {name: value for name, value in environ.items() if name not in removed}
    _with_local_no_proxy(agent_env)
    argv: List[str] = [agent_command or spec.command]
    claude_settings: Optional[Dict[str, Any]] = None

    if agent == "claude":
        switches = sorted({*CLAUDE_PROVIDER_SWITCHES, *(n for n in environ if n.startswith("CLAUDE_CODE_USE_"))})
        for name in switches:
            if environ.get(name):
                notes.append(f"{name} is cleared for this run, so Claude Code sends its requests to the proxy.")
            agent_env.pop(name, None)
        settings_env: Dict[str, str] = {
            "ANTHROPIC_BASE_URL": proxy_url,
            "ANTHROPIC_AUTH_TOKEN": client_key,
            "ANTHROPIC_CUSTOM_HEADERS": f"{SESSION_HEADER}: {session_id}",
        }
        if own_login:
            # Empty counts as unset, and wins over a key in the person's own settings files.
            settings_env.update(dict.fromkeys(("ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"), ""))
            settings_env["ANTHROPIC_CUSTOM_HEADERS"] += f"\n{CLIENT_KEY_HEADER}: {client_key}"
        settings_env.update({name: "" for name in switches})
        agent_env.update({k: v for k, v in settings_env.items() if v})
        if "--settings" in agent_args or any(a.startswith("--settings=") for a in agent_args):
            notes.append(
                "You passed --settings, so this command does not add its own. Claude Code reaches the "
                "proxy through its environment only, and an env block in your settings files can override it."
            )
        else:
            claude_settings = {"env": settings_env}
            if own_login:
                claude_settings["apiKeyHelper"] = ""  # it would go before the login
        argv += list(agent_args)
    elif agent == "gemini":
        for name in GEMINI_PROVIDER_SWITCHES:
            if agent_env.pop(name, None):
                notes.append(f"{name} is cleared for this run, so Gemini CLI sends its requests to the proxy.")
        agent_env.update(GEMINI_API_KEY_ONLY)
        # A Docker or Podman sandbox gets only the variables the CLI lists, and these.
        sandbox = [environ.get("SANDBOX_ENV", ""), *(f"{name}={value}" for name, value in GEMINI_API_KEY_ONLY.items())]
        agent_env["SANDBOX_ENV"] = ",".join(filter(None, sandbox))
        agent_env["GOOGLE_GEMINI_BASE_URL"] = proxy_url
        agent_env["GEMINI_API_KEY"] = client_key
        agent_env["GEMINI_CLI_CUSTOM_HEADERS"] = f"{SESSION_HEADER}: {session_id}"
        argv += list(agent_args)
    else:
        agent_env[CODEX_KEY_VARIABLE] = client_key
        provider = f"model_providers.{CODEX_PROVIDER_ID}"
        overrides = [
            f"model_provider={_toml_string(CODEX_PROVIDER_ID)}",
            f"{provider}.name={_toml_string('LLM-Shield-Proxy')}",
            f"{provider}.base_url={_toml_string(proxy_url + '/v1')}",
            f"{provider}.env_key={_toml_string(CODEX_KEY_VARIABLE)}",
            f"{provider}.wire_api={_toml_string('responses')}",
            f"{provider}.http_headers={{{_toml_string(SESSION_HEADER)}={_toml_string(session_id)}}}",
        ]
        for override in overrides:
            argv += ["-c", override]
        argv += list(agent_args)

    return LaunchPlan(
        agent=agent,
        upstream=upstream_url,
        port=port,
        client_key=client_key,
        session_id=session_id,
        proxy_env=proxy_env,
        agent_env=agent_env,
        agent_argv=argv,
        claude_settings=claude_settings,
        notes=notes,
        removed=removed,
    )


def _with_this_package(env: Mapping[str, str]) -> Dict[str, str]:
    """`env` for a proxy that runs the same code as this command.

    The proxy starts in a temporary folder. Python finds a source checkout through the folder it
    starts in, so from there it would find another installed copy, or none. An installed package is
    found from every folder, and its folder must not go before the standard library.
    """
    folder = Path(__file__).resolve().parents[1]
    if folder.name in ("site-packages", "dist-packages"):
        return dict(env)
    return {**env, "PYTHONPATH": os.pathsep.join(filter(None, (str(folder), env.get("PYTHONPATH"))))}


def proxy_argv(port: int) -> List[str]:
    """The proxy's command line: this Python, one worker, bound to 127.0.0.1 only."""
    return [
        sys.executable,
        "-m",
        "llm_shield_proxy.cli",
        "--host",
        PROXY_HOST,
        "--port",
        str(port),
        "--workers",
        "1",
        "--log-level",
        "warning",
    ]


# ---- Running -----------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((PROXY_HOST, 0))
        return int(sock.getsockname()[1])


def _new_group_kwargs() -> Dict[str, object]:
    """Start the proxy outside the terminal's process group, so Ctrl-C reaches the agent only."""
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


def wait_until_ready(url: str, proxy: "subprocess.Popen[bytes]", timeout: float) -> bool:
    """True once GET /livez answers 200; False if the proxy exits or the time runs out."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proxy.poll() is not None:
            return False
        try:
            with opener.open(url + "/livez", timeout=2) as response:  # nosec B310
                if response.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.2)
    return False


def stop(process: "subprocess.Popen[bytes]") -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=STOP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _remove_folder(folder: str) -> None:
    """Delete the folder and what is in it. A failure is one line on stderr, never an exception.

    On Windows a folder that is a running process's working folder cannot be removed. In a venv,
    `python.exe` is a launcher: the proxy itself is its child, and ends a moment after the
    launcher that stop() waited for. So the removal is tried again for a few seconds. Each try
    deletes every file it can, also when another file or the folder is still in use.
    """
    deadline = time.monotonic() + REMOVE_TIMEOUT_SECONDS
    while True:
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.lexists(folder):
            return
        if time.monotonic() >= deadline:
            print(f"llm-shield-proxy: could not remove the temporary folder {folder}", file=sys.stderr)
            return
        time.sleep(0.1)


@contextmanager
def _private_folder() -> Iterator[str]:
    folder = tempfile.mkdtemp(prefix="llm-shield-agent-")
    try:
        yield folder
    finally:
        _remove_folder(folder)


def _tail(path: Path, lines: int = LOG_TAIL_LINES) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def _exit_code(returncode: int) -> int:
    # A negative code means the agent was stopped by a signal; a shell reports 128 + signal.
    return 128 - returncode if returncode < 0 else returncode


def _mask(value: str) -> str:
    return value[:16] + "..." if len(value) > 16 else "..."


def describe(plan: LaunchPlan, settings_path: Optional[str] = None) -> str:
    """What `--dry-run` prints. Keys are shortened; no provider key is printed."""
    spec = AGENTS[plan.agent]
    argv = list(plan.agent_argv)
    if plan.claude_settings is not None:
        argv[1:1] = ["--settings", settings_path or "<settings file>"]
    lines = [
        f"Proxy:    {' '.join(proxy_argv(plan.port)[1:])}",
        f"          listening on {plan.proxy_url}, forwarding to {plan.upstream}",
        f"Agent:    {spec.name}: {' '.join(argv).replace(plan.client_key, _mask(plan.client_key))}",
        f"Client key for this run: {_mask(plan.client_key)}",
        f"Session id sent as {SESSION_HEADER}: {plan.session_id}",
        "Removed from the agent's environment: " + (", ".join(plan.removed) or "(none was set)"),
    ]
    if plan.claude_settings is not None:
        masked = _mask(plan.client_key)
        env = {name: value.replace(plan.client_key, masked) for name, value in plan.claude_settings["env"].items()}
        lines.append("Claude Code settings: " + json.dumps({**plan.claude_settings, "env": env}))
    if plan.agent == "gemini":
        names = ("GOOGLE_GEMINI_BASE_URL", "GEMINI_API_KEY", "GEMINI_CLI_CUSTOM_HEADERS", *GEMINI_API_KEY_ONLY)
        env = {name: plan.agent_env[name].replace(plan.client_key, _mask(plan.client_key)) for name in names}
        lines.append("Gemini CLI environment: " + json.dumps(env))
    lines += [f"Note:     {note}" for note in plan.notes]
    return "\n".join(lines)


def resume_hint(plan: LaunchPlan) -> str:
    """How to resume through the proxy. The agent's own resume line leaves the launcher out."""
    spec = AGENTS[plan.agent]
    # Another provider must be named again, or the resumed session goes to the default one.
    upstream = "" if plan.upstream == spec.default_upstream else f"--upstream {plan.upstream} "
    return (
        f"llm-shield-proxy: to resume through the proxy, run: llm-shield-proxy agent {upstream}{plan.agent} "
        f"{spec.resume_args} (<id> is the one {spec.name} printed)"
    )


def run(plan: LaunchPlan, *, proxy_log: Optional[str] = None, quiet: bool = False) -> int:
    """Start the proxy, run the agent in this terminal, stop the proxy. Returns the agent's code."""
    spec = AGENTS[plan.agent]
    resolved = shutil.which(plan.agent_argv[0])
    if resolved is None:
        raise LaunchError(
            f"{plan.agent_argv[0]!r} was not found. Install {spec.name}, or give its path with --agent-command."
        )
    with _private_folder() as workdir:
        log_path = Path(proxy_log).resolve() if proxy_log else Path(workdir) / "proxy.log"
        argv = [resolved, *plan.agent_argv[1:]]
        if plan.claude_settings is not None:
            settings_path = Path(workdir) / "claude-settings.json"
            descriptor = os.open(settings_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(plan.claude_settings, handle)
            argv[1:1] = ["--settings", str(settings_path)]

        with open(log_path, "ab") as log:
            proxy = subprocess.Popen(  # nosec B603
                proxy_argv(plan.port),
                cwd=workdir,
                env=_with_this_package(plan.proxy_env),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                **_new_group_kwargs(),  # type: ignore[arg-type]
            )
        try:
            if not wait_until_ready(plan.proxy_url, proxy, STARTUP_TIMEOUT_SECONDS):
                reason = "exited" if proxy.poll() is not None else "did not answer in time"
                print(f"The proxy {reason}, so {spec.name} was not started. Its last output:", file=sys.stderr)
                print(_tail(log_path) or "(none)", file=sys.stderr)
                return EXIT_COULD_NOT_RUN
            if not quiet:
                print(
                    f"llm-shield-proxy: {spec.name} -> {plan.proxy_url} -> {plan.upstream}",
                    file=sys.stderr,
                )
                for note in plan.notes:
                    print(f"llm-shield-proxy: {note}", file=sys.stderr)
            code = _run_agent(argv, plan, proxy, log_path)
        finally:
            stop(proxy)
    # Last, after the agent's own lines. Not for a run from a script, which has no terminal as input.
    if not quiet and sys.stdin is not None and sys.stdin.isatty():
        print(resume_hint(plan), file=sys.stderr)
    return code


def _run_agent(argv: List[str], plan: LaunchPlan, proxy: "subprocess.Popen[bytes]", log_path: Path) -> int:
    agent = subprocess.Popen(argv, env=plan.agent_env)  # nosec B603
    previous: Dict[int, object] = {}

    def forward(signum: int, _frame: object) -> None:
        if agent.poll() is None:
            agent.send_signal(signum)

    # Ctrl-C reaches the agent from the terminal; this process waits for it to finish.
    # A stop sent to this process alone (SIGTERM, a closed terminal) is passed on.
    handled = [signal.SIGINT] + [getattr(signal, n) for n in ("SIGTERM", "SIGHUP") if hasattr(signal, n)]
    for signum in handled:
        previous[signum] = signal.signal(signum, forward if signum != signal.SIGINT else signal.SIG_IGN)
    try:
        returncode = agent.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)  # type: ignore[arg-type]
    if proxy.poll() is not None:
        print(
            f"The proxy stopped while {AGENTS[plan.agent].name} was running, so requests after that "
            "failed and none reached the provider. Its last output:",
            file=sys.stderr,
        )
        print(_tail(log_path) or "(none)", file=sys.stderr)
    return _exit_code(returncode)


# ---- Command line ------------------------------------------------------------------------


def build_agent_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy agent",
        description=(
            "Start the proxy on 127.0.0.1 and run Claude Code, Codex CLI or Gemini CLI through it, in this "
            "terminal. The proxy stops when the agent exits. Put the provider key in "
            "ANTHROPIC_API_KEY (claude), OPENAI_API_KEY (codex) or GEMINI_API_KEY (gemini). Without a key, "
            "Claude Code uses its own claude.ai login. A Google login is not used. Arguments after the agent's "
            "name go to the agent."
        ),
        epilog=(
            "examples:\n"
            "  llm-shield-proxy agent claude\n"
            "  llm-shield-proxy agent claude -p \"explain this repo\"\n"
            "  llm-shield-proxy agent codex exec \"fix the failing test\"\n"
            "  llm-shield-proxy agent gemini -p \"explain this repo\"\n"
            "  llm-shield-proxy agent --dry-run codex"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("agent", choices=sorted(AGENTS), help="The coding agent to run.")
    parser.add_argument("agent_args", nargs=argparse.REMAINDER, help="Arguments passed to the agent unchanged.")
    parser.add_argument(
        "--upstream",
        default=None,
        help="Provider base URL (default: https://api.anthropic.com for claude, https://api.openai.com for codex, "
        "https://generativelanguage.googleapis.com for gemini). "
        "For another host, the proxy sends UPSTREAM_API_KEY.",
    )
    parser.add_argument("--port", type=int, default=0, help="Port for the proxy on 127.0.0.1 (default: a free port).")
    parser.add_argument("--agent-command", default=None, help="Path of the agent's program (default: found on PATH).")
    parser.add_argument(
        "--key-file",
        default=None,
        help="File that keeps the encryption key between runs, made on first use (default: "
        "llm-shield-proxy/agent-encryption-key in your config folder). SHIELD_ENCRYPTION_KEY wins when set.",
    )
    parser.add_argument("--proxy-log", default=None, help="Also keep the proxy's output in this file.")
    parser.add_argument("--dry-run", action="store_true", help="Print what would run, start nothing.")
    parser.add_argument("--quiet", action="store_true", help="Do not print the start line.")
    return parser


def agent_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_agent_parser()
    args = parser.parse_args(argv)
    agent_args = list(args.agent_args)
    if agent_args and agent_args[0] == "--":
        agent_args = agent_args[1:]
    environ = dict(os.environ)
    if args.port and not 0 < args.port < 65536:
        print("--port must be between 1 and 65535.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN

    try:
        # Checked before anything is written, so a run that cannot start leaves no key file.
        spec = AGENTS[args.agent]
        problem = provider_key_problem(args.agent, _check_upstream(args.upstream or spec.default_upstream), environ)
        if problem:
            raise LaunchError(problem)
        key = environ.get("SHIELD_ENCRYPTION_KEY")
        if not key:
            key_file = Path(args.key_file) if args.key_file else default_key_file(environ)
            if args.dry_run:
                key = "0" * 64
            else:
                key, created = load_or_create_key(key_file)
                if created and not args.quiet:
                    print(f"llm-shield-proxy: kept a new encryption key in {key_file}", file=sys.stderr)
        client_key, session_id = kept_ids(key, args.agent, os.path.realpath(os.getcwd()))
        plan = build_plan(
            args.agent,
            agent_args,
            environ,
            port=args.port or free_port(),
            encryption_key=key,
            upstream=args.upstream,
            agent_command=args.agent_command,
            client_key=client_key,
            session_id=session_id,
        )
        if args.dry_run:
            print(describe(plan))
            return 0
        return run(plan, proxy_log=args.proxy_log, quiet=args.quiet)
    except LaunchError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    except OSError as exc:
        print(f"Could not start: {exc}", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
