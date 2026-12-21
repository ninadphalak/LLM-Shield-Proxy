"""AUDIT_SIGNING_PRIVATE_KEY and AUDIT_SIGNING_KEY_FILE at start-up.

A key that is set is the key the records are signed with, or the proxy does not start. The
refusal is one line and never shows the value. With no key set the proxy signs with a key it
makes at start, as before.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from tests.fault_harness import free_port
from tests.test_first_hour_startup import (  # noqa: F401 (fixtures)
    MARKER,
    _env,
    _lines_naming,
    _refused,
    _serving,
    _start,
    _stop,
    app_dir,
)

NAME = "AUDIT_SIGNING_PRIVATE_KEY"
UNSET_WARNING = f"{NAME} is unset"


def _pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _bad_values() -> dict:
    return {
        "not a key": MARKER,
        "a short seed": base64.b64encode(MARKER.encode()[:16]).decode(),
        "another key type": _pem(ec.generate_private_key(ec.SECP256R1())),
        "a PEM without its line breaks": _pem(ed25519.Ed25519PrivateKey.generate()).replace("\n", "\\n"),
        "blanks": "   ",
    }


@pytest.mark.parametrize("case", list(_bad_values()))
def test_a_value_that_is_not_an_ed25519_key_stops_the_start(app_dir, case):  # noqa: F811
    value = _bad_values()[case]
    code, output = _refused(app_dir, **{NAME: value})
    assert code == 2, output[-3000:]
    assert "Traceback" not in output and "PROXY_STARTUP" not in output, output[-3000:]
    assert len(_lines_naming(output, NAME)) == 1 and len(_lines_naming(output, NAME, "is set but")) == 1, output[-3000:]
    for part in value.split():
        if len(part) > 8:  # "BEGIN" and "PRIVATE" are words of the PEM header, not key material
            assert part not in output


def test_an_empty_key_file_stops_the_start(app_dir):  # noqa: F811
    path = app_dir / "audit.pem"
    path.write_text("", encoding="utf-8")
    code, output = _refused(app_dir, AUDIT_SIGNING_KEY_FILE=str(path))
    assert code == 2, output[-3000:]
    assert len(_lines_naming(output, "AUDIT_SIGNING_KEY_FILE", str(path))) == 1, output[-3000:]


def test_several_workers_are_refused_before_they_start(app_dir):  # noqa: F811
    code, output = _refused(app_dir, **{NAME: MARKER, "WORKERS": "2"})
    assert code == 2, output[-3000:]
    assert "Traceback" not in output and MARKER not in output, output[-3000:]
    assert len(_lines_naming(output, NAME)) == 1, output[-3000:]


def _public_key(app_dir, **extra):  # noqa: F811
    port = free_port()
    proc = _start(app_dir, port, **extra)
    try:
        assert _serving(proc, port)
        pem = httpx.get(f"http://127.0.0.1:{port}/api/v1/audit/pubkey", timeout=30).json()["public_key_pem"]
    finally:
        output = _stop(proc)
    return pem, output


@pytest.mark.parametrize("form", ["pem", "base64", "hex"])
def test_a_sound_key_starts_and_is_the_key_that_signs(app_dir, form):  # noqa: F811
    key = ed25519.Ed25519PrivateKey.generate()
    seed = key.private_bytes_raw()
    value = {"pem": _pem(key), "base64": base64.b64encode(seed).decode(), "hex": seed.hex()}[form]
    pem, output = _public_key(app_dir, **{NAME: value})
    expected = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert pem == expected.decode()
    assert not _lines_naming(output, NAME)


@pytest.mark.parametrize("extra", [{}, {NAME: ""}])
def test_with_no_key_the_proxy_starts_and_says_the_key_is_its_own(app_dir, extra):  # noqa: F811
    pem, output = _public_key(app_dir, **extra)
    assert "BEGIN PUBLIC KEY" in pem
    assert len(_lines_naming(output, UNSET_WARNING)) == 1, output[-3000:]


@pytest.mark.parametrize("command", ["assess", "benchmark", "redact"])
def test_a_command_that_serves_no_traffic_reports_it_in_one_line(app_dir, command):  # noqa: F811
    records = app_dir / "records.jsonl"
    records.write_text(json.dumps({"text": "hello"}) + "\n", encoding="utf-8")
    args = {"assess": ["--input", str(records)], "benchmark": [], "redact": ["hello"]}[command]
    done = subprocess.run(
        [sys.executable, "-m", "llm_shield_proxy.cli", command, *args],
        cwd=app_dir, env=_env(**{NAME: MARKER}), capture_output=True, text=True, timeout=120,
    )
    output = done.stdout + done.stderr
    assert done.returncode == 2, output[-3000:]
    assert "Traceback" not in output and MARKER not in output
    assert len(_lines_naming(output, NAME, "is set but")) == 1
