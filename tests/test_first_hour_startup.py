"""Start-up of the proxy process: settings files, refusals, custom patterns.

Each test starts the proxy as its own process, from a folder the test prepares, with a
localhost stub provider behind it. No outside network is used.

* A config.yaml or a parent-folder .env with a value the proxy rejects stops start-up with
  one line naming the file and the setting, never the value. On 1.8.0 the file was skipped
  and the accepted client keys were left empty, so every request was answered 401.
* Every start-up refusal is one line and a non-zero exit, not a traceback.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

import httpx
import pytest

from llm_shield_proxy.core.config import Settings
from tests.fault_harness import StubConnection, StubProvider, chat_reply, free_port, wait_until

REPO = Path(__file__).resolve().parent.parent
# Built at run time: a client key and a weak encryption key are never one literal here.
CLIENT_KEY = "first-hour-" + "client-key"
WEAK_KEY = "a" * 64
MARKER = "VALUE" + "MUSTNOTPRINT"
# Passed as a setting's value: leave that setting out of the environment altogether.
UNSET = "<unset>"


def _env(**extra: str) -> Dict[str, str]:
    """The parent environment minus every proxy setting, plus what the test sets."""
    names = set(Settings.model_fields)
    env = {k: v for k, v in os.environ.items() if k.upper() not in names}
    env.update(
        PYTHONPATH=str(REPO),
        ENABLE_EXT_PROC="false",
        TELEMETRY_ENABLED="false",
        ANONYMOUS_USAGE_TRACKING="false",
        MAX_RETRIES="0",
    )
    env.update(extra)
    return {k: v for k, v in env.items() if v != UNSET}


def _start(cwd: Path, port: int, argv: Optional[List[str]] = None, **extra: str) -> subprocess.Popen:
    command = argv or [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(port)]
    return subprocess.Popen(
        command, cwd=cwd, env=_env(**extra), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def _refused(cwd: Path, argv: Optional[List[str]] = None, **extra: str) -> Tuple[int, str]:
    proc = _start(cwd, free_port(), argv, **extra)
    try:
        out, err = proc.communicate(timeout=90)
    finally:
        proc.kill()
    return proc.returncode, out + err


def _serving(proc: subprocess.Popen, port: int) -> bool:
    def up() -> bool:
        if proc.poll() is not None:
            return True
        try:
            return httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2).status_code == 200
        except httpx.HTTPError:
            return False

    return wait_until(up, 90, 0.2) and proc.poll() is None


def _stop(proc: subprocess.Popen) -> str:
    proc.terminate()
    try:
        out, err = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    return out + err


def _chat(port: int, key: str) -> int:
    return httpx.post(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json={"model": "stub", "messages": [{"role": "user", "content": "hello"}]},
        timeout=30,
    ).status_code


def _lines_naming(output: str, *needles: str) -> List[str]:
    return [line for line in output.splitlines() if all(n.lower() in line.lower() for n in needles)]


@pytest.fixture
def stub() -> Iterator[StubProvider]:
    server = StubProvider()

    async def answer(conn: StubConnection) -> None:
        await conn.json_reply(chat_reply("hi"))

    server.reset(answer)
    yield server
    server.close()


@pytest.fixture
def app_dir(tmp_path: Path) -> Path:
    """The folder the proxy starts from, one level below tmp_path."""
    folder = tmp_path / "app"
    folder.mkdir()
    return folder


# --- item 1: a settings file the proxy rejects --------------------------------------


def test_the_key_set_is_built_with_the_settings_object():
    settings = Settings(VALID_VIRTUAL_KEYS=" k1, k2 ,,")
    assert settings.valid_virtual_keys_set == frozenset({"k1", "k2"})


def test_a_bad_value_in_config_yaml_stops_start_up_naming_file_and_setting(app_dir):
    (app_dir / "config.yaml").write_text(f"port: eighty-{MARKER}\n", encoding="utf-8")
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS=CLIENT_KEY)
    assert code == 2, output[-2000:]
    assert "Traceback" not in output
    naming = _lines_naming(output, str(app_dir / "config.yaml"), "PORT")
    assert len(naming) == 1, output[-2000:]
    assert "STARTUP_SETTINGS_FILE_CHECK=warn" in naming[0]
    assert MARKER not in output


def test_a_weak_key_in_a_parent_env_stops_start_up_naming_file_and_setting(app_dir):
    parent_env = app_dir.parent / ".env"
    parent_env.write_text(f"SHIELD_ENCRYPTION_KEY={WEAK_KEY}\n", encoding="utf-8")
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS=CLIENT_KEY)
    assert code == 2, output[-2000:]
    assert "Traceback" not in output
    naming = _lines_naming(output, str(parent_env), "SHIELD_ENCRYPTION_KEY")
    assert len(naming) == 1, output[-2000:]
    assert WEAK_KEY not in output


def test_the_same_refusal_under_plain_uvicorn_is_one_line(app_dir):
    """Starting the app with uvicorn directly: the app's own start-up check refuses."""
    (app_dir / "config.yaml").write_text(f"port: eighty-{MARKER}\n", encoding="utf-8")
    port = free_port()
    argv = [sys.executable, "-m", "uvicorn", "llm_shield_proxy.api.main:app", "--port", str(port)]
    code, output = _refused(app_dir, argv, VALID_VIRTUAL_KEYS=CLIENT_KEY)
    assert code != 0
    assert "Traceback" not in output, output[-3000:]
    assert len(_lines_naming(output, "config.yaml", "PORT")) == 1, output[-2000:]
    assert MARKER not in output


def test_a_good_config_yaml_starts_and_lets_the_key_through(app_dir, stub):
    (app_dir / "config.yaml").write_text("max_retries: 0\n", encoding="utf-8")
    port = free_port()
    proc = _start(app_dir, port, VALID_VIRTUAL_KEYS=CLIENT_KEY, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="unused")
    try:
        assert _serving(proc, port)
        assert _chat(port, CLIENT_KEY) == 200
        assert _chat(port, CLIENT_KEY + "-wrong") == 401
    finally:
        output = _stop(proc)
    assert "VALID_VIRTUAL_KEYS is empty" not in output


def test_warn_starts_without_the_file_and_the_key_still_works(app_dir, stub):
    """STARTUP_SETTINGS_FILE_CHECK=warn is the 1.8.0 behaviour (start, skip the file),
    without its bug: on 1.8.0 this request was answered 401."""
    parent_env = app_dir.parent / ".env"
    parent_env.write_text(f"SHIELD_ENCRYPTION_KEY={WEAK_KEY}\n", encoding="utf-8")
    port = free_port()
    proc = _start(
        app_dir,
        port,
        VALID_VIRTUAL_KEYS=CLIENT_KEY,
        UPSTREAM_BASE_URL=stub.url,
        UPSTREAM_API_KEY="unused",
        STARTUP_SETTINGS_FILE_CHECK="warn",
    )
    try:
        assert _serving(proc, port)
        assert _chat(port, CLIENT_KEY) == 200
        # The guard API (what a gateway's guardrail calls) reads the same key set.
        guard = httpx.post(
            f"http://127.0.0.1:{port}/v1/guard/redact",
            headers={"Authorization": f"Bearer {CLIENT_KEY}", "X-Session-ID": "first-hour"},
            json={"texts": ["hello"]},
            timeout=30,
        )
        assert guard.status_code == 200, guard.text
    finally:
        output = _stop(proc)
    assert len(_lines_naming(output, str(parent_env), "SHIELD_ENCRYPTION_KEY")) == 1, output[-2000:]
    assert WEAK_KEY not in output


# --- item 2: which settings files were read ------------------------------------------


def _start_and_stop(cwd: Path, stub: StubProvider, **extra: str) -> str:
    port = free_port()
    proc = _start(cwd, port, VALID_VIRTUAL_KEYS=CLIENT_KEY, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="unused", **extra)
    try:
        assert _serving(proc, port)
        assert _chat(port, CLIENT_KEY) == 200
    finally:
        output = _stop(proc)
    return output


def test_start_up_names_the_settings_files_it_read_never_their_values(app_dir, stub):
    (app_dir / "config.yaml").write_text("max_retries: 0\n", encoding="utf-8")
    (app_dir / ".env").write_text(f"SOME_APP_SETTING={MARKER}\nMAX_RETRIES=0\n", encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    lines = _lines_naming(output, "Settings files read:")
    assert len(lines) == 1, output[-2000:]
    assert str(app_dir / "config.yaml") in lines[0] and str(app_dir / ".env") in lines[0]
    assert MARKER not in output


def test_a_parent_folder_env_is_still_read_and_named(app_dir, stub):
    """1.8.0 read the nearest .env above the working folder when there is no config.yaml.
    It still does; the start-up line now says so."""
    parent_env = app_dir.parent / ".env"
    parent_env.write_text("MAX_RETRIES=0\n", encoding="utf-8")
    output = _start_and_stop(app_dir, stub)
    lines = _lines_naming(output, "Settings files read:")
    assert len(lines) == 1 and str(parent_env) in lines[0], output[-2000:]


def test_no_settings_file_says_so(app_dir, stub):
    output = _start_and_stop(app_dir, stub)
    assert len(_lines_naming(output, "Settings files read: none")) == 1, output[-2000:]


# --- item 4: every start-up refusal is one line and a non-zero exit -----------------------
#
# The refusals, by where they happen:
#   before the server starts (llm-shield-proxy command): a setting that is not valid and a URL
#     setting without scheme and host (tests/test_upstream_failures.py), a rejected settings
#     file (above);
#   while the app module loads: AUDIT_SIGNING_KEY_FILE unreadable or not a key, the audit log
#     settings;
#   in the app's start-up: ext_proc wanted without its libraries, ext_proc wanted but its
#     socket cannot be made, the FIPS self-test, Vault, a weak SHIELD_ENCRYPTION_KEY, custom
#     patterns that do not load (item 5 below).


def _launcher(port: int, patch: str) -> List[str]:
    """Runs the llm-shield-proxy command after `patch`, Python run in the same process."""
    code = (
        "import sys\n"
        f"{patch}\n"
        "from llm_shield_proxy.cli import main\n"
        f"sys.argv = ['llm-shield-proxy', '--host', '127.0.0.1', '--port', '{port}']\n"
        "sys.exit(main())\n"
    )
    return [sys.executable, "-c", code]


_NO_GRPC = "sys.modules['grpclib'] = None\nsys.modules['betterproto'] = None"
_SOCKET_REFUSED = (
    "import llm_shield_proxy.api.main as m\n"
    "async def _refused(serve, path):\n"
    "    raise PermissionError(13, 'Permission denied')\n"
    "m._start_ext_proc = _refused"
)
_FIPS_FAILS = "import llm_shield_proxy.security.fips_kat as f\nf.run_fips_kat_self_test = lambda: False"


def _refusal_cases(tmp: Path) -> Dict[str, Tuple[str, Dict[str, str], str]]:
    not_a_key = tmp / "not-a-key.pem"
    not_a_key.write_text("not a key\n", encoding="utf-8")
    return {
        "weak encryption key": ("", {"SHIELD_ENCRYPTION_KEY": "0" * 64}, "SHIELD_ENCRYPTION_KEY"),
        "weak key with the removed override": (
            "",
            {"SHIELD_ENCRYPTION_KEY": "0" * 64, "ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY": "true"},
            "ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY was removed in 1.9.0",
        ),
        "vault unreachable": (
            "",
            {
                "ENABLE_VAULT_SECRETS": "true",
                "VAULT_ADDR": f"http://127.0.0.1:{free_port()}",
                "VAULT_SECRET_PATH": "secret/data/shield",
                "VAULT_TOKEN": "vault-" + "test-token",
            },
            "ENABLE_VAULT_SECRETS=false",
        ),
        "fips self-test": (_FIPS_FAILS, {}, "FIPS_STRICT_MODE is on"),
        "ext_proc without libraries": (_NO_GRPC, {"ENABLE_EXT_PROC": "true"}, "llm-shield-proxy[ext-proc]"),
        "ext_proc socket": (_SOCKET_REFUSED, {"ENABLE_EXT_PROC": "true"}, "EXT_PROC_SOCK_PATH"),
        "audit key file missing": ("", {"AUDIT_SIGNING_KEY_FILE": str(tmp / "missing.pem")}, "AUDIT_SIGNING_KEY_FILE"),
        "audit key file not a key": ("", {"AUDIT_SIGNING_KEY_FILE": str(not_a_key)}, "AUDIT_SIGNING_KEY_FILE"),
        "audit log settings": ("", {"AUDIT_DURABILITY": "durable"}, "AUDIT_DURABLE_PATH"),
    }


@pytest.mark.parametrize(
    "case",
    [
        "weak encryption key",
        "weak key with the removed override",
        "vault unreachable",
        "fips self-test",
        "ext_proc without libraries",
        "ext_proc socket",
        "audit key file missing",
        "audit key file not a key",
        "audit log settings",
    ],
)
def test_each_refusal_is_one_line_and_exit_2(app_dir, case):
    patch, extra, names = _refusal_cases(app_dir)[case]
    code, output = _refused(app_dir, _launcher(free_port(), patch), **extra)
    assert code == 2, output[-3000:]
    assert "Traceback" not in output, output[-3000:]
    assert len(_lines_naming(output, names)) == 1, output[-3000:]


REMOVED = "ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY"


@pytest.mark.parametrize(
    "case", ["leftover in .env", "key and leftover in config.yaml", "key and leftover in a parent .env",
             "key in config.yaml, leftover in the environment"]
)
def test_the_removed_override_is_named_in_the_refusal_wherever_the_key_is(app_dir, case):
    """ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY (removed in 1.9.0) still set: the weak key is refused,
    and the one line names the setting, where it is set, and how to make a key. A weak key in
    config.yaml or a parent .env is refused by the settings-file check, before the key check."""
    weak = "0" * 64
    yaml_lines = f"shield_encryption_key: '{weak}'\n{REMOVED.lower()}: true\n"
    env_lines = f"SHIELD_ENCRYPTION_KEY={weak}\n{REMOVED}=true\n"
    extra = {"SHIELD_ENCRYPTION_KEY": UNSET}
    if case == "leftover in .env":
        (app_dir / ".env").write_text(f"{REMOVED}=true\n", encoding="utf-8")
        extra, place = {"SHIELD_ENCRYPTION_KEY": weak}, str(app_dir / ".env")
    elif case == "key and leftover in config.yaml":
        (app_dir / "config.yaml").write_text(yaml_lines, encoding="utf-8")
        place = str(app_dir / "config.yaml")
    elif case == "key and leftover in a parent .env":
        (app_dir.parent / ".env").write_text(env_lines, encoding="utf-8")
        place = str(app_dir.parent / ".env")
    else:
        (app_dir / "config.yaml").write_text(f"shield_encryption_key: '{weak}'\n", encoding="utf-8")
        extra[REMOVED], place = "true", "the environment"
    code, output = _refused(app_dir, _launcher(free_port(), ""), **extra)
    assert code == 2, output[-3000:]
    assert "Traceback" not in output, output[-3000:]
    naming = _lines_naming(output, f"{REMOVED} was removed in 1.9.0", f"remove it from {place}", "secrets.token_hex(32)")
    assert len(naming) == 1, output[-3000:]
    assert weak not in output


def _ask_for_ext_proc(app_dir: Path, where: str) -> None:
    if where == "config.yaml":
        (app_dir / "config.yaml").write_text("enable_ext_proc: true\n", encoding="utf-8")
    elif where == "working-folder .env":
        (app_dir / ".env").write_text("ENABLE_EXT_PROC=true\n", encoding="utf-8")
    else:
        (app_dir.parent / ".env").write_text("ENABLE_EXT_PROC=true\n", encoding="utf-8")


@pytest.mark.parametrize("where", ["config.yaml", "working-folder .env", "parent-folder .env"])
def test_ext_proc_asked_for_in_a_settings_file_still_refuses_without_its_libraries(app_dir, where):
    """ENABLE_EXT_PROC=true in any settings file is a setting, as in the environment.
    A settings file used to count only when the first load read it, so config.yaml and a
    parent-folder .env got the "on by default" warning and the proxy served without the
    listener."""
    _ask_for_ext_proc(app_dir, where)
    code, output = _refused(app_dir, _launcher(free_port(), _NO_GRPC), ENABLE_EXT_PROC=UNSET, VALID_VIRTUAL_KEYS=CLIENT_KEY)
    assert code == 2, output[-3000:]
    assert "Traceback" not in output, output[-3000:]
    assert len(_lines_naming(output, "is configured", "llm-shield-proxy[ext-proc]")) == 1, output[-3000:]
    assert "on by default" not in output


def test_a_reload_records_which_settings_its_files_set(tmp_path, monkeypatch):
    """The live settings say which settings were set, from every source the last load read."""
    monkeypatch.chdir(tmp_path)
    for name in ("ENABLE_EXT_PROC", "EXT_PROC_SOCK_PATH"):
        monkeypatch.delenv(name, raising=False)
    live = Settings()
    (tmp_path / "config.yaml").write_text("enable_ext_proc: true\n", encoding="utf-8")
    live.reload()
    assert "ENABLE_EXT_PROC" in live.model_fields_set
    (tmp_path / "config.yaml").write_text("max_retries: 0\n", encoding="utf-8")
    live.reload()
    assert "ENABLE_EXT_PROC" not in live.model_fields_set
    assert "MAX_RETRIES" in live.model_fields_set


def test_the_traceback_is_kept_at_debug_level(app_dir):
    code, output = _refused(app_dir, LOG_LEVEL="debug", SHIELD_ENCRYPTION_KEY="0" * 64)
    assert code == 2
    assert "Traceback" in output and "SHIELD_ENCRYPTION_KEY" in output


# --- item 5: custom patterns that do not load ------------------------------------------------

# Built at run time: the codename the custom pattern protects.
CODENAME = "PROJECT-" + "APOLLO-42"
GOOD_ENTRY = "  - name: PROJECT_CODE\n    pattern: 'PROJECT-[A-Z]+-[0-9]+'\n"


def _patterns_file(folder: Path, body: str) -> Path:
    path = folder / "custom_regex.yaml"
    path.write_text("custom_patterns:\n" + body, encoding="utf-8")
    return path


def _chat_text(port: int, text: str) -> int:
    return httpx.post(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        headers={"Authorization": f"Bearer {CLIENT_KEY}"},
        json={"model": "stub", "messages": [{"role": "user", "content": f"status of {text}"}]},
        timeout=30,
    ).status_code


def _serve_one_request(app_dir: Path, stub: StubProvider, **extra: str) -> str:
    port = free_port()
    proc = _start(app_dir, port, VALID_VIRTUAL_KEYS=CLIENT_KEY, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="unused", **extra)
    try:
        assert _serving(proc, port)
        assert _chat_text(port, CODENAME) == 200
    finally:
        output = _stop(proc)
    return output


def test_a_good_patterns_file_is_named_at_start_up_and_used(app_dir, stub):
    path = _patterns_file(app_dir, GOOD_ENTRY)
    output = _serve_one_request(app_dir, stub, CUSTOM_REGEX_PATH=str(path))
    assert len(_lines_naming(output, "Loaded 1 custom patterns: PROJECT_CODE")) == 1, output[-2000:]
    assert "status of" in stub.all_received()
    assert CODENAME not in stub.all_received()


def test_a_missing_patterns_file_stops_start_up(app_dir):
    path = app_dir / "absent.yaml"
    code, output = _refused(app_dir, CUSTOM_REGEX_PATH=str(path))
    assert code == 2 and "Traceback" not in output, output[-2000:]
    lines = _lines_naming(output, str(path), "CUSTOM_REGEX_ON_ERROR=warn")
    assert len(lines) == 1, output[-2000:]


def test_a_patterns_file_that_is_not_yaml_stops_start_up_without_quoting_it(app_dir):
    """1.8.0 started without the rules and sent the codename to the provider."""
    path = app_dir / "custom_regex.yaml"
    # A backslash and d inside double quotes is an unknown escape: YAML rejects the file.
    escape = chr(92) + "d+"
    path.write_text(f'custom_patterns:\n  - name: PROJECT_CODE\n    pattern: "{MARKER}-{escape}"\n', encoding="utf-8")
    code, output = _refused(app_dir, CUSTOM_REGEX_PATH=str(path))
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert len(_lines_naming(output, str(path), "line 3")) == 1, output[-2000:]
    assert MARKER not in output


def test_a_pattern_that_does_not_compile_is_named_by_entry_never_by_its_text(app_dir):
    path = _patterns_file(app_dir, GOOD_ENTRY + f'  - name: SECRET_CODES\n    pattern: "({MARKER}"\n')
    code, output = _refused(app_dir, CUSTOM_REGEX_PATH=str(path))
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert len(_lines_naming(output, str(path), "entry 2", "SECRET_CODES")) == 1, output[-2000:]
    assert MARKER not in output


def test_warn_starts_with_the_patterns_that_did_load(app_dir, stub):
    """CUSTOM_REGEX_ON_ERROR=warn is the 1.8.0 behaviour: start anyway, with a warning."""
    path = _patterns_file(app_dir, GOOD_ENTRY + f'  - name: SECRET_CODES\n    pattern: "({MARKER}"\n')
    output = _serve_one_request(app_dir, stub, CUSTOM_REGEX_PATH=str(path), CUSTOM_REGEX_ON_ERROR="warn")
    assert len(_lines_naming(output, str(path), "entry 2", "SECRET_CODES")) == 1, output[-2000:]
    assert MARKER not in output
    assert CODENAME not in stub.all_received()


@pytest.mark.parametrize(
    "body, names",
    [
        ("", "is empty"),
        ("# nothing here yet\n", "is empty"),
        ("custom_pattern:\n" + GOOD_ENTRY, "did you mean custom_patterns?"),
        ("{}\n", "custom_patterns"),
    ],
    ids=["empty", "comments only", "misspelt top-level key", "empty mapping"],
)
def test_a_patterns_file_with_no_patterns_section_stops_start_up(app_dir, body, names):
    """1.8.0 and the first 1.9.0 code started with no custom patterns and no line at all, and
    the codename reached the provider."""
    path = app_dir / "custom_regex.yaml"
    path.write_text(body, encoding="utf-8")
    code, output = _refused(app_dir, CUSTOM_REGEX_PATH=str(path))
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert len(_lines_naming(output, str(path), names, "CUSTOM_REGEX_ON_ERROR=warn")) == 1, output[-2000:]


def test_a_patterns_file_with_only_profiles_starts_and_says_zero_patterns(app_dir, stub):
    path = app_dir / "custom_regex.yaml"
    path.write_text("profiles:\n  - name: strict\n    tier1_regex: [EMAIL]\n", encoding="utf-8")
    output = _serve_one_request(app_dir, stub, CUSTOM_REGEX_PATH=str(path))
    assert len(_lines_naming(output, "Loaded 0 custom patterns")) == 1, output[-2000:]


def test_warn_keeps_the_patterns_next_to_an_unknown_top_level_key(app_dir, stub):
    path = _patterns_file(app_dir, GOOD_ENTRY)
    path.write_text(path.read_text(encoding="utf-8") + "tenant_mapping:\n  k1: strict\n", encoding="utf-8")
    output = _serve_one_request(app_dir, stub, CUSTOM_REGEX_PATH=str(path), CUSTOM_REGEX_ON_ERROR="warn")
    assert len(_lines_naming(output, str(path), "did you mean tenant_mappings?")) == 1, output[-2000:]
    assert len(_lines_naming(output, "Loaded 1 custom patterns: PROJECT_CODE")) == 1, output[-2000:]
    assert CODENAME not in stub.all_received()


# --- a client key in the custom patterns file never reaches a line -------------------------
#
# tenant_mappings maps a virtual key (a client credential) to a profile. A refusal or a
# warning about the file names the file and the kind of entry, never a mapping key or a value.

# Built at run time: a virtual key id, and one YAML reads as a number.
MAPPED_KEY = "vk-tenant-" + "a1b2c3d4e5f6"
NUMERIC_KEY = "4" * 6 + "1" * 6


def _never_written(app_dir: Path, output: str, patterns: Path, *values: str) -> None:
    """None of `values` is in the output, nor in any file the run left, except the patterns file."""
    for value in values:
        assert value not in output, output[-2000:]
        for left in app_dir.parent.rglob("*"):
            if left.is_file() and left != patterns:
                assert value not in left.read_text(encoding="utf-8", errors="replace"), left


_KEY_CASES = {
    "mapping value not text": (f"tenant_mappings:\n  {MAPPED_KEY}: 123\n", "a tenant_mappings entry"),
    "mapping value a mapping": (f"tenant_mappings:\n  {MAPPED_KEY}:\n    {MARKER}: strict\n", "a tenant_mappings entry"),
    "mapping key not text": (f"tenant_mappings:\n  {NUMERIC_KEY}: strict\n", "a tenant_mappings key"),
    "mappings given as a list": (f"tenant_mappings:\n  - {MAPPED_KEY}\n", "tenant_mappings: Input should be a valid dictionary"),
    "client key at the top level": ("custom_patterns:\n" + GOOD_ENTRY + f"{MAPPED_KEY}: strict\n", "top-level key number 2"),
    "client key in a profile list": (
        f"profiles:\n  - name: strict\n    tier1_regex:\n      - {MAPPED_KEY}: {MARKER}\n",
        "profiles entry 1 tier1_regex item 1",
    ),
    "pattern given as a mapping": (
        f"custom_patterns:\n  - name: PROJECT_CODE\n    pattern:\n      {MARKER}: 1\n",
        "custom_patterns entry 1 pattern",
    ),
    "yaml error on the key's line": (f'tenant_mappings:\n  {MAPPED_KEY}: "strict{chr(92)}q"\n', "line 2"),
}


@pytest.mark.parametrize("case", list(_KEY_CASES))
def test_a_bad_patterns_file_never_names_a_mapping_key_or_a_value(app_dir, case):
    body, names = _KEY_CASES[case]
    path = app_dir / "custom_regex.yaml"
    path.write_text(body, encoding="utf-8")
    code, output = _refused(app_dir, CUSTOM_REGEX_PATH=str(path), VALID_VIRTUAL_KEYS=f"{CLIENT_KEY},{MAPPED_KEY}")
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert len(_lines_naming(output, str(path), names, "CUSTOM_REGEX_ON_ERROR=warn")) == 1, output[-2000:]
    _never_written(app_dir, output, path, MAPPED_KEY, NUMERIC_KEY, MARKER)


@pytest.mark.parametrize("case", ["mapping value not text", "client key at the top level"])
def test_warn_never_names_a_mapping_key_either(app_dir, stub, case):
    body, names = _KEY_CASES[case]
    path = app_dir / "custom_regex.yaml"
    path.write_text(body, encoding="utf-8")
    output = _serve_one_request(app_dir, stub, CUSTOM_REGEX_PATH=str(path), CUSTOM_REGEX_ON_ERROR="warn")
    assert len(_lines_naming(output, str(path), names, "CUSTOM_REGEX_ON_ERROR=warn")) == 1, output[-2000:]
    _never_written(app_dir, output, path, MAPPED_KEY, MARKER)


@pytest.mark.parametrize(
    "body",
    [
        f"allowed_issuers:\n  {MAPPED_KEY}: {MARKER}\n",
        f"allowed_issuers:\n  - {MAPPED_KEY}\n  - {{{MARKER}: 1}}\n",
    ],
    ids=["setting given as a mapping", "list setting with a mapping item"],
)
def test_a_settings_file_line_never_names_a_key_or_value_inside_a_setting(app_dir, body):
    config = app_dir / "config.yaml"
    config.write_text(body, encoding="utf-8")
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS=CLIENT_KEY)
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert len(_lines_naming(output, str(config), "setting ALLOWED_ISSUERS is not valid")) == 1, output[-2000:]
    _never_written(app_dir, output, config, MAPPED_KEY, MARKER)


def test_a_settings_file_that_is_not_yaml_is_named_without_quoting_it(app_dir):
    config = app_dir / "config.yaml"
    config.write_text(f'virtual_keys:\n  {MAPPED_KEY}: "x{chr(92)}q"\n', encoding="utf-8")
    code, output = _refused(app_dir, VALID_VIRTUAL_KEYS=CLIENT_KEY)
    assert code == 2 and "Traceback" not in output, output[-2000:]
    assert len(_lines_naming(output, str(config), "could not be read")) == 1, output[-2000:]
    _never_written(app_dir, output, config, MAPPED_KEY)


# --- commands that serve no traffic still say what they skipped --------------------------


def _assess(app_dir: Path, **extra: str) -> Tuple[int, str]:
    records = app_dir / "records.jsonl"
    records.write_text('{"messages": [{"role": "user", "content": "hello"}]}\n', encoding="utf-8")
    argv = [sys.executable, "-m", "llm_shield_proxy.cli", "assess", "--input", str(records), "--out", str(app_dir / "out")]
    proc = subprocess.run(argv, cwd=app_dir, env=_env(**extra), capture_output=True, text=True, timeout=180)
    return proc.returncode, proc.stdout + proc.stderr


def test_assess_names_a_settings_file_it_did_not_apply(app_dir):
    (app_dir / "config.yaml").write_text(f"port: eighty-{MARKER}\n", encoding="utf-8")
    code, output = _assess(app_dir)
    assert code == 0, output[-2000:]
    assert len(_lines_naming(output, str(app_dir / "config.yaml"), "PORT")) == 1, output[-2000:]
    assert MARKER not in output


def test_assess_names_custom_patterns_it_could_not_load(app_dir):
    path = _patterns_file(app_dir, GOOD_ENTRY + f'  - name: SECRET_CODES\n    pattern: "({MARKER}"\n')
    code, output = _assess(app_dir, CUSTOM_REGEX_PATH=str(path))
    assert code == 0, output[-2000:]
    assert len(_lines_naming(output, str(path), "entry 2", "SECRET_CODES")) == 1, output[-2000:]
    assert MARKER not in output
