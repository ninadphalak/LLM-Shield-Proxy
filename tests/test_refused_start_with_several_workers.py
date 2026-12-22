"""A refusal the settings and the local files decide exits with status 2 with several workers.

With one worker the app refuses in the command's own process. With several, uvicorn runs the
app in worker processes, and its parent ended with status 0 (or restarted the worker without
end) when they refused. The command now checks what it can before it starts the workers, without
the detection engine, a model or a service. What only a worker can tell stays as it was.

Each test starts the real command. No outside network is used.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from llm_shield_proxy.core import startup_checks
from llm_shield_proxy.core.config import settings
from tests.fault_harness import free_port
from tests.test_first_hour_startup import (  # noqa: F401 (fixtures)
    CLIENT_KEY,
    WEAK_KEY,
    _chat,
    _env,
    _lines_naming,
    _refused,
    _serving,
    _start,
    app_dir,
    stub,
)

MARKER = "VALUE" + "MUSTNOTPRINT"

# Files a case names, written into the folder the command starts from.
FILES = {
    "bad.yaml": "roles: [\n",
    "audit.jsonl": f"{MARKER} is not json\n",
    "no-hash.jsonl": '{"sequence": 4}\n',
}
# Read by every Python process a case starts: hides a library.
SITECUSTOMIZE = "import os, sys\nfor name in os.environ.get('HIDE', '').split():\n    sys.modules[name] = None\n"

# case: (settings, what the one refusal line names)
REFUSED: Dict[str, Any] = {
    "custom patterns file missing": ({"CUSTOM_REGEX_PATH": "none.yaml"}, "CUSTOM_REGEX_PATH"),
    "name model missing": ({"ENABLE_TIER3_ONNX_NER": "true", "ONNX_MODEL_PATH": "none.onnx"}, "ONNX_MODEL_PATH"),
    "name service URL not http": ({"NER_PLUGIN_URL": f"ftp://{MARKER}/x"}, "NER_PLUGIN_URL"),
    "query name that is a credential": ({"QUERY_FORWARD_ALLOW": "api_key"}, "QUERY_FORWARD_ALLOW"),
    "documents without the reader": ({"DOCUMENT_SCAN": "block", "HIDE": "pypdf"}, "pypdf"),
    "Bedrock signing without botocore": ({"BEDROCK_AUTH": "sigv4", "HIDE": "botocore"}, "botocore"),
    "audit log without a path": ({"AUDIT_DURABILITY": "required"}, "AUDIT_DURABLE_PATH"),
    "audit log that is not JSON": (
        {"AUDIT_DURABILITY": "required", "AUDIT_DURABLE_PATH": "audit.jsonl"}, "The audit log could not be set up"),
    "audit log with no hash": (
        {"AUDIT_DURABILITY": "durable", "AUDIT_DURABLE_PATH": "no-hash.jsonl"}, "The audit log could not be set up"),
    "folder of one audit log per worker cannot be made": (
        {"AUDIT_DURABILITY": "required", "AUDIT_DURABLE_PATH": "audit.jsonl/logs/audit-{instance_id}-{pid}.jsonl"},
        "The audit log could not be set up"),
    "certificate of the server missing": ({"TLS_CERT_FILE": "none.pem", "TLS_KEY_FILE": "none.pem"}, "TLS_CERT_FILE"),
    "certificate of the server not PEM": ({"TLS_CERT_FILE": "bad.yaml", "TLS_KEY_FILE": "bad.yaml"}, "TLS_CERT_FILE"),
    "CA file missing": ({"CA_BUNDLE_FILE": "none.pem"}, "CA_BUNDLE_FILE"),
    "client certificate missing": ({"OUTBOUND_CLIENT_CERT": "none.pem", "OUTBOUND_CLIENT_KEY": "none.pem"}, "OUTBOUND_CLIENT_CERT"),
    "weak encryption key": ({"SHIELD_ENCRYPTION_KEY": WEAK_KEY}, "SHIELD_ENCRYPTION_KEY"),
}
# The file and TLS checks have a line of their own. Every other line is the one-worker line.
OWN_LINE = ("missing", "not PEM")


def _site(folder: Path) -> str:
    """PYTHONPATH with the sitecustomize above in front."""
    site = folder / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(SITECUSTOMIZE, encoding="utf-8")
    return str(site) + os.pathsep + _env()["PYTHONPATH"]


@pytest.mark.parametrize("case", REFUSED)
def test_a_refused_start_with_two_workers_exits_with_status_2(case, app_dir, tmp_path):  # noqa: F811
    extra, named = REFUSED[case]
    for name, text in FILES.items():
        (app_dir / name).write_text(text, encoding="utf-8")
    extra = {**extra, "PYTHONPATH": _site(tmp_path), "VALID_VIRTUAL_KEYS": CLIENT_KEY}

    code, output = _refused(app_dir, WORKERS="2", **extra)

    assert code == 2, output[-3000:]
    assert "Started parent process" not in output and "Traceback" not in output, output[-3000:]
    refusal = _lines_naming(output, named)
    assert len(refusal) == 1, output[-3000:]
    for value in (MARKER, WEAK_KEY, CLIENT_KEY):
        assert value not in output
    if not case.endswith(OWN_LINE):
        one_worker, output = _refused(app_dir, **extra)
        assert one_worker == 2 and any(refusal[0] in line for line in output.splitlines()), output[-3000:]


# Settings only a worker can judge. Each reaches for the engine, a model or a service.
WORKERS_DECIDE = {
    "default": {},
    "model that does not load": {"ENABLE_TIER3_ONNX_NER": "true", "ONNX_MODEL_PATH": "model.onnx"},
    "custom patterns": {"CUSTOM_REGEX_PATH": "sound.yaml", "REDACTION_DISABLED_TYPES": "ACME"},
    "services that do not answer": {
        "ENABLE_VAULT_SECRETS": "true", "VAULT_ADDR": "http://127.0.0.1:1", "VAULT_SECRET_PATH": "x", "VAULT_TOKEN": "made-up",
        "REDIS_URL": "redis://127.0.0.1:1/0", "NER_PLUGIN_URL": "http://names.invalid/x", "OPA_URL": "http://127.0.0.1:1",
    },
}


@pytest.mark.parametrize("case", WORKERS_DECIDE)
def test_the_check_opens_no_connection_and_loads_no_engine(case, app_dir):  # noqa: F811
    """It runs before every start with several workers, so it must cost next to nothing."""
    (app_dir / "model.onnx").write_text("not a model", encoding="utf-8")
    (app_dir / "tokenizer.json").write_text("{}", encoding="utf-8")
    (app_dir / "sound.yaml").write_text("custom_patterns:\n  - {name: ACME, pattern: 'ACME-[0-9]{6}'}\n", encoding="utf-8")
    script = (
        "import socket, sys\n"
        "from llm_shield_proxy.core.config import settings\n"
        "from llm_shield_proxy.core.startup_checks import refusal_before_workers\n"
        "def network(*args, **kwargs): raise SystemExit('used the network')\n"
        "socket.getaddrinfo = socket.create_connection = socket.socket.connect = network\n"
        "assert refusal_before_workers(settings) == ''\n"
        "heavy = ('llm_shield_proxy.engines.pii_engine', 'llm_shield_proxy.api.main', 'onnxruntime', 'redis', 'httpx')\n"
        "print([n for n in heavy if n in sys.modules])\n"
    )
    env = _env(ENABLE_EXT_PROC="<unset>", **WORKERS_DECIDE[case])
    done = subprocess.run([sys.executable, "-c", script], cwd=app_dir, env=env, capture_output=True, text=True, timeout=90)
    assert (done.stdout.strip(), done.stderr) == ("[]", "")


def test_two_workers_with_sound_settings_serve_and_say_nothing_twice(app_dir, stub):  # noqa: F811
    (app_dir / "custom.yaml").write_text("custom_patterns:\n  - name: ACME\n    pattern: 'ACME-[0-9]{6}'\n", encoding="utf-8")
    port = free_port()
    proc = _start(
        app_dir, port, WORKERS="2", VALID_VIRTUAL_KEYS=CLIENT_KEY, UPSTREAM_BASE_URL=stub.url, UPSTREAM_API_KEY="unused",
        CUSTOM_REGEX_PATH="custom.yaml", REDACTION_DISABLED_TYPES="SECRET_KEY", FIPS_STRICT_MODE="true",
        AUDIT_DURABILITY="durable", AUDIT_DURABLE_PATH=str(app_dir / "audit-{pid}.jsonl"), QUERY_FORWARD_ALLOW="trace",
    )
    try:
        assert _serving(proc, port)
        assert _chat(port, CLIENT_KEY) == 200
    finally:
        _stop_workers(proc)
        out, err = proc.communicate(timeout=30)
    before_workers = err[: err.index("Started parent process")]
    assert "REDACTION_DISABLED_TYPES" not in before_workers and "AUDIT_SIGNING" not in before_workers, before_workers


def _stop_workers(proc: subprocess.Popen) -> None:
    """Stop the command and the workers it started, and nothing else."""
    import psutil

    parent = psutil.Process(proc.pid)
    started = [*parent.children(recursive=True), parent]
    for process in started:
        try:
            process.kill()
        except psutil.NoSuchProcess:
            pass


# --- Checks made in this process ----------------------------------------------------------


def test_the_app_and_the_check_give_the_same_line_byte_for_byte(monkeypatch):
    """The lines as they were before both sides took them from one function."""
    from llm_shield_proxy.engines import crypto_vault
    from llm_shield_proxy.observability.audit_sink import sink_refusal

    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", WEAK_KEY)
    with pytest.raises(startup_checks.StartupRefusal) as refused:
        crypto_vault.enforce_encryption_key_policy()
    assert str(refused.value) == startup_checks.refusal_before_workers(settings) == (
        "SHIELD_ENCRYPTION_KEY is one byte repeated, so anyone could read the values it protects. Generate a key with: "
        'python -c "import secrets; print(secrets.token_hex(32))" and set SHIELD_ENCRYPTION_KEY to its output on every '
        "replica at once. Tokens made with the old key stop decrypting."
    )
    assert sink_refusal(ValueError("AUDIT_DURABLE_PATH is required\n when AUDIT_DURABILITY=required")) == (
        "The audit log could not be set up: AUDIT_DURABLE_PATH is required when AUDIT_DURABILITY=required. "
        "Fix AUDIT_DURABILITY and AUDIT_DURABLE_PATH."
    )


def test_a_tls_file_the_app_does_not_use_or_must_ask_about_is_no_refusal(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    # With INSECURE_SKIP_VERIFY the CA file is not read, so a missing one never stopped the start.
    monkeypatch.setattr(settings, "INSECURE_SKIP_VERIFY", True)
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(tmp_path / "none.pem"))
    assert startup_checks.refusal_before_workers(settings) == ""
    # A key with a password: the server asks for it. The check neither asks nor refuses.
    key = tmp_path / "key.pem"
    key.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"made-up")))
    import certifi

    assert startup_checks.refusal_before_workers(settings, (certifi.where(), str(key), None)) == ""


def test_logging_is_as_before_after_the_check():
    before = logging.root.manager.disable
    startup_checks.refusal_before_workers(settings)
    assert logging.root.manager.disable == before


def test_an_audit_path_with_placeholders_makes_its_folder_and_opens_no_file(tmp_path, monkeypatch):
    """A file left by an old process with this process id must not stop a sound start."""
    import socket

    names = (f"{socket.gethostname()}-{os.getpid()}", f"x-{os.getpid()}")
    logs = tmp_path / "made" / "logs"
    monkeypatch.setattr(settings, "AUDIT_DURABILITY", "required")
    monkeypatch.setattr(settings, "AUDIT_DURABLE_PATH", str(logs / "audit-{instance_id}-{pid}.jsonl"))
    assert startup_checks.refusal_before_workers(settings) == ""
    assert logs.is_dir() and list(logs.iterdir()) == []
    for name in names:
        (logs / f"audit-{name}.jsonl").write_text("not json", encoding="utf-8")
    assert startup_checks.refusal_before_workers(settings) == ""
