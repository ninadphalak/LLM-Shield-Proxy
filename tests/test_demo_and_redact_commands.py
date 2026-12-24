"""`llm-shield-proxy demo` and `llm-shield-proxy redact`, run as the user runs them.

Up to 1.8.0 neither command existed: `llm-shield-proxy demo` was passed to the server's
option parser and stopped with a usage error, and seeing a redaction needed a provider key.

`demo` starts the proxy and a stub provider on 127.0.0.1 inside its own process. Each test
here runs the command as a subprocess and reads only what it prints. No outside network.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Dict, List

import pytest

from llm_shield_proxy.core.config import Settings

REPO = Path(__file__).resolve().parent.parent
# Built at run time, never one literal: the demo's own sample key is built the same way.
SAMPLE_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"
SAMPLE_VALUES = ["jane.doe@example.com", "+1 415 555 0123", "4111 1111 1111 1111", SAMPLE_KEY]


def _env(tmp_path: Path, **extra: str) -> Dict[str, str]:
    """The parent environment minus every proxy setting, with a private temp folder."""
    names = set(Settings.model_fields)
    env = {k: v for k, v in os.environ.items() if k.upper() not in names}
    temp = tmp_path / "temp"
    temp.mkdir(exist_ok=True)
    env.update(PYTHONPATH=str(REPO), TMP=str(temp), TEMP=str(temp), TMPDIR=str(temp))
    env.update(extra)
    return env


def _run(tmp_path: Path, args: List[str], stdin: str = "", **extra: str) -> subprocess.CompletedProcess:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return subprocess.run(
        [sys.executable, "-m", "llm_shield_proxy.cli", *args],
        cwd=work,
        env=_env(tmp_path, **extra),
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


# --- demo ---------------------------------------------------------------------------------


def test_demo_replaces_every_sample_value_and_restores_it(tmp_path):
    result = _run(tmp_path, ["demo", "--json"])
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert report["passed"] is True
    assert {check["type"] for check in report["values"]} == {"EMAIL", "PHONE", "CREDIT_CARD", "AWS_API_KEY"}
    for value in SAMPLE_VALUES:
        assert value in report["app_sent"]
        assert value not in report["provider_received"]
        assert value in report["app_got"]
    assert report["added_ms_median"] >= 0 and report["timed_requests"] == 5
    assert report["names_detected"] is False


def test_demo_streamed_reply_is_restored(tmp_path):
    result = _run(tmp_path, ["demo", "--stream", "--json"])
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert report["stream"] is True and report["passed"] is True
    for value in SAMPLE_VALUES:
        assert value not in report["provider_received"] and value in report["app_got"]


def test_demo_prints_the_three_blocks_the_time_and_the_next_step(tmp_path):
    result = _run(tmp_path, ["demo"])
    assert result.returncode == 0, result.stderr[-2000:]
    out = result.stdout
    for heading in ("Your app sent:", "The provider received:", "Your app got back:", "Time the proxy added:"):
        assert heading in out
    assert "https://llmshieldproxy.com/docs/proxy" in out
    received = out.split("The provider received:")[1].split("Your app got back:")[0]
    assert not any(value in received for value in SAMPLE_VALUES)
    # The app's start-up block and audit records stay out of the command's output.
    assert "Start-up summary" not in out + result.stderr and "PII_REDACTION_EVENT" not in out + result.stderr


def test_demo_says_names_pass_instead_of_pretending(tmp_path):
    name = "Maria " + "Garcia"
    ssn = "123-45-" + "6789"
    result = _run(tmp_path, ["demo", "--json", "--text", f"I am {name}, SSN {ssn}."])
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert name in report["provider_received"], "the default does not catch names, and the demo shows that"
    assert ssn not in report["provider_received"] and ssn in report["app_got"]
    plain = _run(tmp_path, ["demo", "--text", f"I am {name}."])
    assert plain.returncode == 0
    assert "Not caught: people's names" in plain.stdout
    assert "caught nothing in this text" in plain.stdout


def test_demo_uses_the_defaults_not_this_environment(tmp_path):
    """A user's own settings, even broken ones, do not change what the demo shows."""
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text("VALID_VIRTUAL_KEYS=someone-elses-key\n", encoding="utf-8")
    result = _run(
        tmp_path,
        ["demo", "--json"],
        UPSTREAM_BASE_URL="http://127.0.0.1:9",
        ENABLE_SYNTHETIC_SWAPPING="false",
        CUSTOM_REGEX_PATH=str(tmp_path / "missing.yaml"),
    )
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert report["passed"] is True
    assert "[EMAIL_" not in report["provider_received"], "default synthetic stand-ins, not tags"


def test_demo_leaves_no_file_behind(tmp_path):
    result = _run(tmp_path, ["demo", "--json"])
    assert result.returncode == 0, result.stderr[-2000:]
    assert list((tmp_path / "work").iterdir()) == []
    assert list((tmp_path / "temp").iterdir()) == []


def test_demo_rejects_an_empty_text(tmp_path):
    result = _run(tmp_path, ["demo", "--text", "  "])
    assert result.returncode == 2
    assert "--text" in result.stderr


# Loaded first by the demo's interpreter (via PYTHONPATH). When the demo imports the detector
# the proxy and the demo share, it drops the spans of one type, or all of them, as a broken
# default pattern would. The import order of the command is unchanged.
_BROKEN_DETECTOR = '''
import importlib.abc
import os
import sys

_drop = os.environ["DEMO_TEST_DROP_TYPE"]


class _Breaker(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name != "llm_shield_proxy.engines.pii_engine":
            return None
        sys.meta_path.remove(self)
        from importlib.util import find_spec

        spec = find_spec(name)
        run = spec.loader.exec_module

        def exec_module(module):
            run(module)
            detect = module.PIIEngine.detect_spans

            def broken(self, *args, **kwargs):
                return [s for s in detect(self, *args, **kwargs) if _drop != "*" and s[2] != _drop]

            module.PIIEngine.detect_spans = broken

        spec.loader.exec_module = exec_module
        return spec


sys.meta_path.insert(0, _Breaker())
'''


@pytest.mark.parametrize("drop", ["EMAIL", "*"])
def test_demo_exits_1_when_a_default_pattern_is_broken(tmp_path, drop):
    """Up to this fix the check was built from what the detector found. With a broken pattern
    the value went to the provider, the check list was short or empty, and the demo exited 0.
    The sample's values are now checked by themselves."""
    hook = tmp_path / "hook"
    hook.mkdir()
    (hook / "sitecustomize.py").write_text(_BROKEN_DETECTOR, encoding="utf-8")
    result = _run(
        tmp_path, ["demo", "--json"], PYTHONPATH=os.pathsep.join([str(hook), str(REPO)]), DEMO_TEST_DROP_TYPE=drop
    )
    assert result.returncode == 1, result.stdout[-2000:] + result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert report["passed"] is False
    failed = {check["type"] for check in report["values"] if not check["absent_at_provider"]}
    assert failed == ({"EMAIL"} if drop == "EMAIL" else {"EMAIL", "PHONE", "CREDIT_CARD", "AWS_API_KEY"})
    text = _run(
        tmp_path, ["demo"], PYTHONPATH=os.pathsep.join([str(hook), str(REPO)]), DEMO_TEST_DROP_TYPE=drop
    )
    assert text.returncode == 1
    assert "EMAIL          CHECK FAILED: reached the provider" in text.stdout
    assert "caught nothing" not in text.stdout


def test_demo_traffic_never_goes_through_a_proxy_set_in_the_environment(tmp_path):
    """The proxy's own client to the provider follows HTTP_PROXY and the like. The demo's
    traffic must stay on 127.0.0.1 even when they are set: a listener standing in for an
    HTTP proxy counts every connection it gets."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    listener.settimeout(0.2)
    connections: List[int] = []
    stop = threading.Event()

    def accept() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            connections.append(1)
            conn.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    proxy_url = "http://127.0.0.1:%d" % listener.getsockname()[1]
    try:
        for args in (["demo", "--json"], ["demo", "--stream", "--json"]):
            result = _run(
                tmp_path, args, HTTP_PROXY=proxy_url, HTTPS_PROXY=proxy_url, ALL_PROXY=proxy_url, NO_PROXY=""
            )
            assert result.returncode == 0, result.stderr[-2000:]
    finally:
        stop.set()
        thread.join(5)
        listener.close()
    assert connections == []


@pytest.mark.parametrize(
    "setting, value",
    [("PAYLOAD_MAX_SCAN_CHARS", "abc"), ("ENABLE_WATERMARKING", "true"), ("AUDIT_LOG_FORMAT", "bogus")],
)
def test_demo_is_not_stopped_by_a_setting_it_does_not_use(tmp_path, setting, value):
    """The demo runs on the built-in defaults. A setting in the environment that is not valid
    used to stop it, because the settings were read before the demo set them aside."""
    result = _run(tmp_path, ["demo", "--json"], **{setting: value})
    assert result.returncode == 0, result.stderr[-2000:]
    assert json.loads(result.stdout)["passed"] is True


def test_demo_sets_aside_every_setting_of_the_settings_model():
    """The demo reads the setting names from the settings model's source, so it can set them
    aside before the model reads the environment. The two lists must not drift apart."""
    from llm_shield_proxy import demo

    assert demo._setting_names() == {name.upper() for name in Settings.model_fields}


def test_demo_exits_1_when_a_value_reaches_the_provider(monkeypatch, capsys):
    """The exit status is a smoke test: a value the provider received fails it."""
    from llm_shield_proxy import demo

    sent = demo.sample_text()

    async def leaky_run(text, stream, client_key, received, proxy_sock, stub_sock):
        body = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
        return {"provider_received": text, "app_got": text, "provider_bodies": [body], "added_ms": 1.0}

    monkeypatch.setattr(demo, "_run", leaky_run)
    monkeypatch.setattr(demo, "_use_default_settings", lambda overrides, removed: None)
    monkeypatch.setattr(demo, "_quiet_logging", lambda: None)
    monkeypatch.setenv("NO_PROXY", "")
    assert demo.demo_main([]) == 1
    out = capsys.readouterr().out
    assert "CHECK FAILED: reached the provider" in out
    assert sent in out


# --- redact -------------------------------------------------------------------------------


def test_redact_prints_the_text_the_provider_would_get_and_a_count_per_type(tmp_path):
    email = "jane.doe" + "@example.com"
    text = f"Mail {email} or {email}, card 4111 1111 1111 1111."
    result = _run(tmp_path, ["redact", text])
    assert result.returncode == 0, result.stderr[-2000:]
    first_line = result.stdout.splitlines()[0]
    assert email not in first_line and "4111 1111 1111 1111" not in first_line
    rows = {line.split()[0]: line.split()[1] for line in result.stdout.splitlines() if line[:1].isupper() and len(line.split()) == 2}
    assert rows.get("EMAIL") == "2" and rows.get("CREDIT_CARD") == "1"
    assert "Not caught: people's names" in result.stdout
    assert email not in result.stderr


def test_redact_reads_standard_input_and_prints_json(tmp_path):
    result = _run(tmp_path, ["redact", "--json"], stdin=f"key {SAMPLE_KEY} here\n")
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert SAMPLE_KEY not in report["text"] and report["text"].startswith("key ")
    assert report["found"] == {"AWS_API_KEY": 1}
    assert result.stderr == ""


def test_redact_uses_this_folders_custom_patterns(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "patterns.yaml").write_text(
        "custom_patterns:\n  - name: PROJECT_CODE\n    pattern: 'PROJECT-[A-Z]+-[0-9]+'\n", encoding="utf-8"
    )
    (work / ".env").write_text("CUSTOM_REGEX_PATH=patterns.yaml\n", encoding="utf-8")
    code = "PROJECT-" + "APOLLO-42"
    result = _run(tmp_path, ["redact", "--json", f"see {code}"])
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert code not in report["text"] and report["found"] == {"PROJECT_CODE": 1}


@pytest.mark.parametrize("on_error, expected", [("refuse", 2), ("warn", 0)])
def test_redact_stops_like_the_proxy_when_custom_patterns_do_not_load(tmp_path, on_error, expected):
    result = _run(
        tmp_path, ["redact", "text"], CUSTOM_REGEX_PATH=str(tmp_path / "missing.yaml"), CUSTOM_REGEX_ON_ERROR=on_error
    )
    assert result.returncode == expected, result.stderr[-2000:]
    assert "missing.yaml" in result.stderr


@pytest.mark.parametrize("command", [["redact"], ["demo", "--text"]])
def test_text_the_terminal_cannot_show_does_not_crash_the_command(tmp_path, command):
    """A terminal or pipe whose encoding lacks a character (cp1252 on Windows) used to stop
    the command with UnicodeEncodeError. The character is now shown as `?`; values are still
    replaced."""
    text = "Zo\u00eb \u2603 zoe@example.com"
    result = _run(tmp_path, [*command, text], PYTHONIOENCODING="ascii")
    assert result.returncode == 0, result.stderr[-2000:]
    assert "Traceback" not in result.stderr
    provider_view = result.stdout.split("The provider received:")[-1].split("Your app got back")[0]
    assert "zoe@example.com" not in provider_view and "?" in provider_view


@pytest.mark.parametrize(
    "setting, value, named",
    [("ENABLE_WATERMARKING", "true", "SHIELD_WATERMARK_SECRET"), ("PAYLOAD_MAX_SCAN_CHARS", "abc", "PAYLOAD_MAX_SCAN_CHARS")],
)
def test_redact_names_a_setting_that_is_not_valid_without_a_traceback(tmp_path, setting, value, named):
    """redact used to stop with a pydantic traceback whose last line showed the first
    characters of the settings in the environment. It now prints one line per setting, as the
    proxy does, and exits 2."""
    seeded = "SEED" + "VALUEMUSTNOTPRINT"
    result = _run(tmp_path, ["redact", "mail a@example.com"], UPSTREAM_API_KEY=seeded, **{setting: value})
    assert result.returncode == 2, result.stderr[-2000:]
    assert "Traceback" not in result.stderr
    assert named in result.stderr
    assert "SEED" not in result.stdout + result.stderr


def test_redact_text_over_the_scan_budget_is_one_line_not_a_traceback(tmp_path):
    """redact charges its text to PAYLOAD_MAX_SCAN_CHARS as the proxy charges a request."""
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text("PAYLOAD_MAX_SCAN_CHARS=100\n", encoding="utf-8")
    result = _run(tmp_path, ["redact", "mail me at zoe@example.com " + "x" * 200])
    assert result.returncode == 2
    assert "Traceback" not in result.stderr and "zoe@example.com" not in result.stderr + result.stdout
    assert "PAYLOAD_MAX_SCAN_CHARS" in result.stderr
