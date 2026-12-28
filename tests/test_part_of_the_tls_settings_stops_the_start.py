"""A part of the inbound TLS settings, or a file that cannot be read, stops the start with one line.

Before, the proxy served plain http without a word when only the certificate, only the key or only
the client CA file was given, and one worker printed a traceback for a missing file.

Each test starts the real command. No outside network is used.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import ssl
import sys
import threading
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from llm_shield_proxy.core.startup_checks import inbound_tls_refusal
from tests.fault_harness import free_port, wait_until
from tests.test_first_hour_startup import _refused, _serving, _start, _stop, app_dir  # noqa: F401

CERT, KEY, CLIENT_CA = "TLS_CERT_FILE", "TLS_KEY_FILE", "CLIENT_CA_FILE"
PASTED = "PASTED" + "IN-PLACE-OF-A-PATH"

KEY_ABSENT = (
    "TLS_CERT_FILE is set but TLS_KEY_FILE is not, so the proxy cannot serve https. "
    "Set both (--tls-cert-file, --tls-key-file), or unset both to serve plain http."
)
CERT_ABSENT = (
    "TLS_KEY_FILE is set but TLS_CERT_FILE is not, so the proxy cannot serve https. "
    "Set both (--tls-cert-file, --tls-key-file), or unset both to serve plain http."
)
CA_ALONE = (
    "CLIENT_CA_FILE is set but TLS_CERT_FILE and TLS_KEY_FILE are not, so the proxy cannot ask clients for a "
    "certificate. Set TLS_CERT_FILE and TLS_KEY_FILE too (--tls-cert-file, --tls-key-file), or unset CLIENT_CA_FILE."
)


def _unreadable(name: str) -> str:
    return f"The file {name} names cannot be read (FileNotFoundError). Fix the path or the file's permissions."


REFUSED = {
    "certificate only": ({CERT: "cert.pem"}, KEY_ABSENT),
    "key only": ({KEY: "key.pem"}, CERT_ABSENT),
    "client CA only": ({CLIENT_CA: "cert.pem"}, CA_ALONE),
    "certificate and client CA": ({CERT: "cert.pem", CLIENT_CA: "cert.pem"}, KEY_ABSENT),
    "certificate file missing": ({CERT: PASTED, KEY: "key.pem"}, _unreadable(CERT)),
    "key file missing": ({CERT: "cert.pem", KEY: PASTED}, _unreadable(KEY)),
    "client CA file missing": ({CERT: "cert.pem", KEY: "key.pem", CLIENT_CA: PASTED}, _unreadable(CLIENT_CA)),
    "certificate missing, key with a passphrase": ({CERT: PASTED, KEY: "locked.pem"}, _unreadable(CERT)),
}


@pytest.fixture
def folder(app_dir: Path) -> Path:  # noqa: F811
    """The start folder with a self-made certificate for 127.0.0.1, its key, and the key with a passphrase."""
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(private, hashes.SHA256())
    )  # fmt: skip
    (app_dir / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    for file, lock in (
        ("key.pem", serialization.NoEncryption()),
        ("locked.pem", serialization.BestAvailableEncryption(b"made-up")),
    ):
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, lock)
        (app_dir / file).write_bytes(pem)
    return app_dir


@pytest.mark.parametrize("workers", ["1", "2"])
@pytest.mark.parametrize("case", REFUSED)
def test_the_start_stops_with_status_2_and_one_line(case, workers, folder):
    extra, line = REFUSED[case]
    code, output = _refused(folder, WORKERS=workers, **extra)
    assert code == 2 and output.splitlines() == [line], output[-3000:]


@pytest.mark.parametrize("workers", ["1", "2"])
@pytest.mark.parametrize("named", [CERT, CLIENT_CA])
def test_a_file_that_is_no_certificate_is_one_line(named, workers, folder):
    (folder / "bad.pem").write_text(PASTED, encoding="utf-8")
    code, output = _refused(folder, WORKERS=workers, **{CERT: "cert.pem", KEY: "key.pem", named: "bad.pem"})
    assert code == 2 and len(output.splitlines()) == 1, output[-3000:]
    assert named in output and PASTED not in output


@pytest.mark.parametrize(
    "option, line", [("--tls-cert-file", KEY_ABSENT), ("--tls-key-file", CERT_ABSENT), ("--client-ca-file", CA_ALONE)]
)
def test_the_options_and_a_dotenv_file_are_checked_the_same_way(option, line, folder):
    code, output = _refused(folder, [sys.executable, "-m", "llm_shield_proxy.cli", option, "cert.pem"])
    assert (code, output.splitlines()) == (2, [line])
    name = {"--tls-cert-file": CERT, "--tls-key-file": KEY, "--client-ca-file": CLIENT_CA}[option]
    (folder / ".env").write_text(f"{name}=cert.pem\n", encoding="utf-8")
    code, output = _refused(folder)
    assert (code, output.splitlines()) == (2, [line])


def _serves_https(folder: Path, key: str) -> None:
    port = free_port()
    proc = _start(folder, port, **{CERT: "cert.pem", KEY: key})
    trust = ssl.create_default_context(cafile=str(folder / "cert.pem"))

    def up() -> bool:
        try:
            return httpx.get(f"https://127.0.0.1:{port}/healthz", verify=trust, timeout=2).status_code == 200
        except httpx.HTTPError:
            return proc.poll() is not None

    try:
        assert wait_until(up, 90, 0.2) and proc.poll() is None
    finally:
        output = _stop(proc)
    assert f"Listen address: https://127.0.0.1:{port}" in output


def test_both_files_serve_https_as_before(folder):
    _serves_https(folder, "key.pem")


@pytest.fixture
def key_pipe(folder: Path) -> str:
    """The key as a named pipe that gives it once, as `<(command)` in a shell does."""
    if sys.platform == "win32":
        pytest.skip("Windows has no named pipe in a folder")
    os.mkfifo(folder / "pipe")
    content = (folder / "key.pem").read_bytes()
    threading.Thread(target=lambda: (folder / "pipe").write_bytes(content), daemon=True).start()
    return "pipe"


def test_a_key_from_a_pipe_is_left_to_the_server(folder, key_pipe):
    """The check read the pipe empty, so the server found no key or waited without a word."""
    _serves_https(folder, key_pipe)


def test_a_missing_certificate_beside_a_pipe_is_one_line(folder, key_pipe):
    code, output = _refused(folder, **{CERT: PASTED, KEY: key_pipe})
    assert (code, output.splitlines()) == (2, [_unreadable(CERT)])


def test_no_tls_setting_serves_http_as_before(folder):
    port = free_port()
    proc = _start(folder, port, **{CERT: "", KEY: "", CLIENT_CA: ""})
    try:
        assert _serving(proc, port)
    finally:
        output = _stop(proc)
    assert f"Listen address: http://127.0.0.1:{port}" in output


def test_all_three_files_are_accepted(folder):
    cert, key = str(folder / "cert.pem"), str(folder / "key.pem")
    assert inbound_tls_refusal(cert, key, cert) == ""
