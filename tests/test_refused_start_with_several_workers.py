"""A start the proxy refuses exits with status 2 with any number of workers.

With one worker the app refuses in the command's own process. With several, uvicorn runs the
app in worker processes, and its parent ended with status 0 (or restarted the worker without
end) when they refused. The command now makes the same checks before it starts the workers.

Each test starts the real command. No outside network is used.
"""

from __future__ import annotations

import ast
import logging
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List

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
    "bad-regex.yaml": f"custom_patterns:\n  - name: ACME\n    pattern: '([{MARKER}'\n",
    "colon.yaml": "custom_patterns:\n  - name: 'ACME:ID'\n    pattern: 'ACME-[0-9]{6}'\n",
    "model.onnx": "not a model\n",
    "audit.jsonl": f"{MARKER} is not json\n",
}
# Read by every Python process a case starts: hides a library, or breaks the crypto self-test.
SITECUSTOMIZE = """
import importlib.machinery, os, sys
for name in os.environ.get("HIDE", "").split():
    sys.modules[name] = None
class BrokenSelfTest:
    def find_spec(self, name, path=None, target=None):
        if name != "llm_shield_proxy.security.fips_kat":
            return None
        spec = importlib.machinery.PathFinder.find_spec(name, path)
        load = spec.loader.exec_module
        def exec_module(module):
            load(module)
            module.test_sha256_kat = lambda: False
        spec.loader.exec_module = exec_module
        return spec
if os.environ.get("BREAK_FIPS"):
    sys.meta_path.insert(0, BrokenSelfTest())
"""

# case: (settings, what the one refusal line names)
REFUSED: Dict[str, Any] = {
    "custom patterns file missing": ({"CUSTOM_REGEX_PATH": "none.yaml"}, "CUSTOM_REGEX_PATH"),
    "custom pattern RE2 does not take": ({"CUSTOM_REGEX_PATH": "bad-regex.yaml"}, "entry 1 (ACME)"),
    "custom pattern name Redis cannot hold": (
        {"CUSTOM_REGEX_PATH": "colon.yaml", "REDIS_URL": "redis://127.0.0.1:1/0"}, "has a ':' in its name"),
    "name model missing": ({"ENABLE_TIER3_ONNX_NER": "true", "ONNX_MODEL_PATH": "none.onnx"}, "ONNX_MODEL_PATH"),
    "name model that does not load": ({"ENABLE_TIER3_ONNX_NER": "true", "ONNX_MODEL_PATH": "model.onnx"}, "ONNX_MODEL_PATH"),
    "name service URL not http": ({"NER_PLUGIN_URL": f"ftp://{MARKER}/x"}, "NER_PLUGIN_URL"),
    "name service outside the network": ({"NER_PLUGIN_URL": "http://8.8.8.8/x"}, "NER_PLUGIN_URL"),
    "query name that is a credential": ({"QUERY_FORWARD_ALLOW": "api_key"}, "QUERY_FORWARD_ALLOW"),
    "allow list holds a key": ({"REDACTION_ALLOW_VALUES": "sk-proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1w"}, "REDACTION_ALLOW_VALUES entry 1"),
    "unknown type turned off": ({"REDACTION_DISABLED_TYPES": MARKER}, "REDACTION_DISABLED_TYPES"),
    "documents without the reader": ({"DOCUMENT_SCAN": "block", "HIDE": "pypdf"}, "pypdf"),
    "Bedrock signing without botocore": ({"BEDROCK_AUTH": "sigv4", "HIDE": "botocore"}, "botocore"),
    "audit log without a path": ({"AUDIT_DURABILITY": "required"}, "AUDIT_DURABLE_PATH"),
    "audit log that cannot be continued": (
        {"AUDIT_DURABILITY": "required", "AUDIT_DURABLE_PATH": "audit.jsonl"}, "The audit log could not be set up"),
    "ext_proc without its library": ({"ENABLE_EXT_PROC": "true", "HIDE": "grpclib"}, "library grpclib is not installed"),
    "crypto self-test": ({"FIPS_STRICT_MODE": "true", "BREAK_FIPS": "1"}, "FIPS_STRICT_MODE"),
    "Vault settings": (
        {"ENABLE_VAULT_SECRETS": "true", "VAULT_ADDR": "http://127.0.0.1:1", "VAULT_SECRET_PATH": MARKER, "VAULT_AUTH_METHOD": "TOKEN"},
        "VAULT_TOKEN is required"),
    "Vault does not answer": (
        {"ENABLE_VAULT_SECRETS": "true", "VAULT_ADDR": "http://127.0.0.1:1", "VAULT_SECRET_PATH": MARKER,
         "VAULT_AUTH_METHOD": "TOKEN", "VAULT_TOKEN": MARKER},
        "Could not load the secrets from Vault"),
    "certificate of the server missing": ({"TLS_CERT_FILE": "none.pem", "TLS_KEY_FILE": "none.pem"}, "TLS_CERT_FILE"),
    "CA file missing": ({"CA_BUNDLE_FILE": "none.pem"}, "CA_BUNDLE_FILE"),
    "client certificate not PEM": (
        {"OUTBOUND_CLIENT_CERT": "model.onnx", "OUTBOUND_CLIENT_KEY": "model.onnx"}, "OUTBOUND_CLIENT_CERT"),
    "weak encryption key": ({"SHIELD_ENCRYPTION_KEY": WEAK_KEY}, "SHIELD_ENCRYPTION_KEY"),
}
# api/main.py has these lines of its own, so the two must say the same.
SAME_LINE = {"ext_proc without its library", "crypto self-test", "Vault settings", "Vault does not answer", "weak encryption key"}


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
    for value in (MARKER, WEAK_KEY, CLIENT_KEY, "sk-proj-Ab3d"):
        assert value not in output
    if case in SAME_LINE:
        one_worker, output = _refused(app_dir, **extra)
        assert one_worker == 2 and any(refusal[0] in line for line in output.splitlines()), output[-3000:]


def test_every_refusal_in_the_code_is_known_here():
    """A new `raise StartupRefusal` needs a row above, or it exits 0 with several workers."""
    package = Path(startup_checks.__file__).resolve().parent.parent
    found: Dict[str, int] = {}
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and ast.unparse(node.exc.func) == "StartupRefusal":
                name = path.relative_to(package).as_posix()
                found[name] = found.get(name, 0) + 1
    assert found == {"core/startup_checks.py": 21, "api/main.py": 4, "engines/crypto_vault.py": 1, "observability/audit.py": 1}


def test_a_default_configuration_does_not_load_the_engine_before_the_workers(app_dir):  # noqa: F811
    """The engine takes seconds to import, so a plain start must not load it in the parent too."""
    script = (
        "import sys\n"
        "from llm_shield_proxy.core.config import settings\n"
        "from llm_shield_proxy.core.startup_checks import refusal_before_workers\n"
        "assert refusal_before_workers(settings, 2) == ''\n"
        "print([n for n in ('llm_shield_proxy.engines.pii_engine', 'llm_shield_proxy.api.main') if n in sys.modules])\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], cwd=app_dir, env=_env(ENABLE_EXT_PROC="<unset>"), capture_output=True, text=True, timeout=90
    )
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


@pytest.fixture
def vault(monkeypatch):
    """A local Vault that answers with `secrets` and counts the reads."""
    state: Dict[str, Any] = {"secrets": "{}", "reads": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            state["reads"] += 1
            body = ('{"data": {"data": %s}}' % state["secrets"]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", True)
    monkeypatch.setattr(settings, "VAULT_ADDR", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(settings, "VAULT_SECRET_PATH", "secret/data/shield")
    monkeypatch.setattr(settings, "VAULT_AUTH_METHOD", "TOKEN")
    monkeypatch.setattr(settings, "VAULT_TOKEN", "made-up")
    yield state
    server.shutdown()
    server.server_close()


def test_a_key_from_vault_is_checked_and_not_kept(vault):
    from llm_shield_proxy.security.vault_client import vault_provider

    vault["secrets"] = '{"SHIELD_ENCRYPTION_KEY": "%s"}' % WEAK_KEY
    line = startup_checks.refusal_before_workers(settings, 2)
    assert line.startswith("SHIELD_ENCRYPTION_KEY is one byte repeated") and WEAK_KEY not in line
    assert vault_provider.get_secret("SHIELD_ENCRYPTION_KEY") is None

    vault["secrets"] = '{"SHIELD_ENCRYPTION_KEY": "%s"}' % ("0123456789abcdef" * 4)
    assert startup_checks.refusal_before_workers(settings, 2) == ""
    assert vault["reads"] == 2


def test_the_ext_proc_listener_is_opened_once_per_worker_and_closed(tmp_path, monkeypatch):
    opened: List[Any] = []
    if os.name == "nt":
        import socket

        real = socket.socket

        class OnAFreePort(real):  # type: ignore[misc, valid-type]
            """The listener's fixed port may be in use on this machine; the first free one stands for it."""

            def bind(self, address: Any) -> None:
                super().bind((address[0], opened[0].getsockname()[1] if opened else 0))
                opened.append(self)

        monkeypatch.setattr(socket, "socket", OnAFreePort)
        startup_checks._check_ext_proc_listener("unused", 1)
        opened.clear()
        with pytest.raises(startup_checks.StartupRefusal, match="ENABLE_EXT_PROC=false"):
            startup_checks._check_ext_proc_listener("unused", 2)  # Windows: one port for all workers
        return
    monkeypatch.chdir(tmp_path)  # a socket path has room for about 100 characters
    startup_checks._check_ext_proc_listener("sockets/ext_proc.sock", 2)
    assert list((tmp_path / "sockets").iterdir()) == []
    (tmp_path / "file").write_text("", encoding="utf-8")
    with pytest.raises(startup_checks.StartupRefusal, match="EXT_PROC_SOCK_PATH"):
        startup_checks._check_ext_proc_listener("file/ext_proc.sock", 2)


def test_a_tls_file_the_app_does_not_use_or_must_ask_about_is_no_refusal(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    # With INSECURE_SKIP_VERIFY the CA file is not read, so a missing one never stopped the start.
    monkeypatch.setattr(settings, "INSECURE_SKIP_VERIFY", True)
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(tmp_path / "none.pem"))
    assert startup_checks.refusal_before_workers(settings, 2) == ""
    # A key with a password: the server asks for it. The check neither asks nor refuses.
    key = tmp_path / "key.pem"
    key.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"made-up")))
    import certifi

    assert startup_checks.refusal_before_workers(settings, 2, (certifi.where(), str(key), None)) == ""


def test_logging_is_as_before_after_the_check():
    before = logging.root.manager.disable
    startup_checks.refusal_before_workers(settings, 2)
    assert logging.root.manager.disable == before
