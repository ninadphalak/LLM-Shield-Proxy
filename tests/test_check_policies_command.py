"""`llm-shield-proxy check-policies [FILE]`, run as an operator runs it.

It reads the file with the function the start uses, so each refusal here is compared with the
line the start itself gives. No output carries a value of the file.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
import yaml

from tests.test_demo_and_redact_commands import REPO, _env, _run
from tests.test_policy_file_at_start_up import KEY_ONE, KEY_TWO, SOUND, UNUSABLE, _refusal, policies  # noqa: F401
from tests.test_role_values_are_checked import MARKER, OFF_WARNING, REFERENCE, _write


def _check(tmp_path, *args, **extra):
    result = _run(tmp_path, ["check-policies", *map(str, args)], **extra)
    output = result.stdout + result.stderr
    assert "Traceback" not in output, output[-3000:]
    assert not [text for text in (KEY_ONE, KEY_TWO, MARKER, REFERENCE) if text in output]
    return result.returncode, result.stdout.splitlines(), result.stderr.splitlines()


def test_a_sound_file_is_ok(tmp_path):
    path = tmp_path / "team.yaml"
    path.write_text(SOUND, encoding="utf-8")
    assert _check(tmp_path, path) == (0, [f"OK: {path}"], [])


WRONG_ROLES = {
    "a value of another kind": {"MAX_PAYLOAD_SIZE_BYTES": MARKER},
    "a number outside the limits": {"RESPONSE_PII_SCAN_WINDOW": 1},
    "a setting without a value": {"MAX_PAYLOAD_SIZE_BYTES": None},
    "a list for one text": {"UPSTREAM_BASE_URL": [MARKER]},
    "a number for a text": {"UPSTREAM_API_KEY": 4155552671},
    "a list setting with a mapping": {"allowed_issuers": {MARKER: 1}},
    "a reference": {"upstream_api_key": REFERENCE},
    "a word that is not one of the set": {"DOCUMENT_SCAN": MARKER},
    "an unknown name": {MARKER: 1},
    "a name in the wrong case": {"rate_limit_rpm": 60},
    "HMAC without its secret": {"enforced_masking_mode": "HMAC"},
}


@pytest.mark.parametrize("case", [*WRONG_ROLES, *UNUSABLE])
def test_a_file_that_stops_the_start_gives_the_line_of_the_start(policies, tmp_path, case):  # noqa: F811
    if case in WRONG_ROLES:
        _write(policies, WRONG_ROLES[case])
    else:
        policies.write_text(UNUSABLE[case][0], encoding="utf-8")
    code, out, err = _check(tmp_path, policies)
    assert (code, out, err) == (2, [], [_refusal()])
    assert "4155552671" not in err[0]


def test_a_file_with_a_warning_only_is_ok_and_shows_it(tmp_path):
    path = tmp_path / "team.yaml"
    _write(path, {"DETECT_DATES_OF_BIRTH": "false"})
    warning = f"Policies file {path}: {OFF_WARNING.format('DETECT_DATES_OF_BIRTH')}"
    assert _check(tmp_path, path) == (0, [f"OK: {path}", warning], [])


def test_a_missing_pdf_reader_is_a_line_and_not_a_failure(tmp_path):
    (tmp_path / "pypdf.py").write_text("raise ImportError\n", encoding="utf-8")
    path = tmp_path / "team.yaml"
    _write(path, {"DOCUMENT_SCAN": "redact"})
    code, (ok, line), err = _check(tmp_path, path, PYTHONPATH=os.pathsep.join([str(tmp_path), str(REPO)]))
    assert (code, ok, err) == (0, f"OK: {path}", []) and "needs the PDF reader" in line


def test_the_failure_mode_and_the_hmac_secret_come_from_the_settings(tmp_path):
    path = tmp_path / "team.yaml"
    path.write_text(f"roles:\n  big: {{}}\nvirtual_keys:\n  {KEY_ONE}: gone\n", encoding="utf-8")
    assert _check(tmp_path, path)[0] == 0
    assert _check(tmp_path, path, SHIELD_FAILURE_MODE="FAIL_OPEN")[0] == 2
    _write(path, {"enforced_masking_mode": "HMAC"})
    assert _check(tmp_path, path, SHIELD_WATERMARK_SECRET=MARKER)[0] == 0


def test_a_missing_or_unreadable_file_is_said_so(tmp_path):
    missing, folder = tmp_path / "gone.yaml", tmp_path / "folder.yaml"
    folder.mkdir()
    code, out, (line,) = _check(tmp_path, missing)
    assert (code, out) == (2, []) and line.startswith(f"No policies file at {missing}, so nothing was checked.")
    code, out, (line,) = _check(tmp_path, folder)
    assert (code, out) == (2, []) and str(folder) in line and "could not be read" in line


def test_without_an_argument_it_reads_the_file_of_the_setting(tmp_path):
    work = tmp_path / "work"
    assert _check(tmp_path)[0] == 2  # no file at the default path
    (work / "policies.yaml").write_text(SOUND, encoding="utf-8")
    assert _check(tmp_path) == (0, [f"OK: {work / 'policies.yaml'}"], [])
    chosen = tmp_path / "chosen.yaml"
    chosen.write_text("roles: []\n", encoding="utf-8")
    code, _, (line,) = _check(tmp_path, POLICIES_FILE_PATH=str(chosen))
    assert code == 2 and str(chosen) in line
    # The argument wins over the setting.
    assert _check(tmp_path, "policies.yaml", POLICIES_FILE_PATH=str(chosen))[0] == 0


def test_a_rejected_settings_file_ends_the_check(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "config.yaml").write_text(yaml.safe_dump({"port": MARKER}), encoding="utf-8")
    (tmp_path / "work" / "policies.yaml").write_text(SOUND, encoding="utf-8")
    code, out, err = _check(tmp_path)
    assert (code, out) == (2, []) and "PORT" in err[-1]


def test_it_does_not_import_the_server_or_open_a_connection(tmp_path):
    path = tmp_path / "team.yaml"
    path.write_text(SOUND, encoding="utf-8")
    script = (
        "import socket, sys\n"
        "def refuse(*a, **k): raise AssertionError('a connection')\n"
        "socket.socket.connect = socket.create_connection = socket.getaddrinfo = refuse\n"
        "from llm_shield_proxy.cli import operator_main\n"
        "assert operator_main(['check-policies', sys.argv[1]]) == 0\n"
        "print([m for m in sys.modules if m == 'uvicorn' or m.startswith('llm_shield_proxy.api')])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(path)], cwd=tmp_path, env=_env(tmp_path), capture_output=True, text=True, timeout=120
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.splitlines()[-1] == "[]"
