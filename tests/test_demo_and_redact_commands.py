"""`llm-shield-proxy demo` and `llm-shield-proxy redact`, run as the user runs them.

Up to 1.8.0 neither command existed: `llm-shield-proxy demo` was passed to the server's
option parser and stopped with a usage error, and seeing a redaction needed a provider key.

`demo` starts the proxy and a stub provider on 127.0.0.1 inside its own process. Each test
here runs the command as a subprocess and reads only what it prints. No outside network.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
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
    assert "Startup Diagnostics" not in out and "PII_REDACTION_EVENT" not in out + result.stderr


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


def test_demo_exits_1_when_a_value_reaches_the_provider(monkeypatch, capsys):
    """The exit status is a smoke test: a value the provider received fails it."""
    from llm_shield_proxy import demo

    sent = demo.sample_text()

    async def leaky_run(text, stream, client_key, received, proxy_sock, stub_sock):
        body = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
        return {"provider_received": text, "app_got": text, "provider_bodies": [body], "added_ms": 1.0}

    monkeypatch.setattr(demo, "_run", leaky_run)
    monkeypatch.setattr(demo, "_use_default_settings", lambda overrides: {})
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


def test_redact_text_over_the_scan_budget_is_one_line_not_a_traceback(tmp_path):
    """redact charges its text to PAYLOAD_MAX_SCAN_CHARS as the proxy charges a request."""
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text("PAYLOAD_MAX_SCAN_CHARS=100\n", encoding="utf-8")
    result = _run(tmp_path, ["redact", "mail me at zoe@example.com " + "x" * 200])
    assert result.returncode == 2
    assert "Traceback" not in result.stderr and "zoe@example.com" not in result.stderr + result.stdout
    assert "PAYLOAD_MAX_SCAN_CHARS" in result.stderr
