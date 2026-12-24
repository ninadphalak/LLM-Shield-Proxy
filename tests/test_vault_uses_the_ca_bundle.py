"""The Vault client trusts CA_BUNDLE_FILE on top of the default trust. The provider client trusts only the bundle.

A real HTTPS server stands in for Vault and for the provider. Its certificate is signed by
nobody the machine knows, so a connection works only when the setting reaches the client.
"""

from __future__ import annotations

import datetime
import http.server
import ipaddress
import json
import shutil
import ssl
import subprocess
import threading

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app, build_upstream_client
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import StartupRefusal
from llm_shield_proxy.security import vault_client

VAULT_TOKEN = "-".join(("made", "up", "vault", "token"))
PROVIDER_KEY = "-".join(("made", "up", "provider", "key"))
CLIENT_KEY = "-".join(("made", "up", "client", "key"))


def _write_certificate(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "private test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "ca.pem", folder / "server-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return cert_path, key_path


class _VaultAndProvider(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def _answer(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.seen.append((self.path, self.headers.get("X-Vault-Token")))
        self._answer({"data": {"data": {"UPSTREAM_API_KEY": PROVIDER_KEY}}})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.seen.append((self.path, self.headers.get("Authorization")))
        self._answer({"id": "x", "choices": [{"message": {"role": "assistant", "content": "ok"}}]})

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    cert, key = _write_certificate(tmp_path_factory.mktemp("tls"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _VaultAndProvider)
    server.daemon_threads = True
    # The handshake runs in the thread of the connection, so a refused one cannot stop the loop.
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}", cert
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def vault(tls_server, monkeypatch):
    """Vault settings for the server, no CA setting, and a provider object of the test's own."""
    url, cert = tls_server
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    for name, value in {
        "ENABLE_VAULT_SECRETS": True,
        "VAULT_ADDR": url,
        "VAULT_AUTH_METHOD": "TOKEN",
        "VAULT_TOKEN": VAULT_TOKEN,
        "VAULT_SECRET_PATH": "secret/data/keys",
        "CA_BUNDLE_FILE": None,
        "INSECURE_SKIP_VERIFY": False,
        "UPSTREAM_BASE_URL": url,
        "ENABLE_CANARY_TRIPWIRE": False,
    }.items():
        monkeypatch.setattr(settings, name, value)
    monkeypatch.setattr(vault_client, "vault_provider", vault_client.AsyncVaultSecretProvider())
    monkeypatch.setattr(_VaultAndProvider, "seen", [])
    return cert


async def _fetch():
    provider = vault_client.AsyncVaultSecretProvider()
    try:
        await provider.fetch_secrets()
        return provider.get_secret("UPSTREAM_API_KEY")
    finally:
        await provider.aclose()


def test_the_provider_gets_the_key_from_a_vault_behind_a_private_ca(vault, monkeypatch):
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(vault))
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", CLIENT_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({CLIENT_KEY}))

    with TestClient(app) as client:
        reply = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {CLIENT_KEY}"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hello"}]},
        )

    assert reply.status_code == 200, reply.text
    # The start may also ask Vault for the tool policy of a key, so the list can be longer.
    assert _VaultAndProvider.seen[0] == ("/v1/secret/data/keys", VAULT_TOKEN)
    assert _VaultAndProvider.seen[-1] == ("/v1/chat/completions", f"Bearer {PROVIDER_KEY}")


@pytest.mark.asyncio
async def test_a_folder_of_authorities_works(vault, monkeypatch, tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl names the files of a CA folder")
    digest = subprocess.run(
        [openssl, "x509", "-hash", "-noout", "-in", str(vault)], capture_output=True, text=True, check=True
    ).stdout.strip()
    shutil.copy(vault, tmp_path / f"{digest}.0")
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(tmp_path))
    assert await _fetch() == PROVIDER_KEY


def test_a_bundle_for_the_provider_only_does_not_cut_off_vault(vault, monkeypatch, tmp_path):
    """SSL_CERT_FILE stands for the default trust, which accepts the certificate of this Vault."""
    other, _ = _write_certificate(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", str(vault))
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(other))
    with TestClient(app):
        assert vault_client.vault_provider.get_secret("UPSTREAM_API_KEY") == PROVIDER_KEY


@pytest.mark.asyncio
async def test_the_provider_client_trusts_the_bundle_and_nothing_else(vault, monkeypatch, tmp_path):
    other, _ = _write_certificate(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", str(other))
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(vault))
    expected = ssl.create_default_context(cafile=str(vault))
    async with build_upstream_client() as client:
        context = client._transport._pool._ssl_context
        assert context.get_ca_certs() == expected.get_ca_certs() and len(expected.get_ca_certs()) == 1
        assert (context.verify_mode, context.check_hostname) == (ssl.CERT_REQUIRED, True)
        assert (await client.get(settings.VAULT_ADDR)).status_code == 200
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(other))
    monkeypatch.setenv("SSL_CERT_FILE", str(vault))
    async with build_upstream_client() as client:
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            await client.get(settings.VAULT_ADDR)


@pytest.mark.asyncio
async def test_ssl_cert_file_still_works(vault, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(vault))
    assert await _fetch() == PROVIDER_KEY


@pytest.mark.asyncio
@pytest.mark.parametrize("skip_verify", [False, True])
async def test_without_a_ca_setting_the_private_ca_is_refused(vault, monkeypatch, skip_verify):
    """INSECURE_SKIP_VERIFY is for the provider. It never turned off the check of Vault."""
    monkeypatch.setattr(settings, "INSECURE_SKIP_VERIFY", skip_verify)
    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        await _fetch()
    assert _VaultAndProvider.seen == []


@pytest.mark.asyncio
async def test_a_bundle_without_the_authority_of_vault_is_refused(vault, monkeypatch, tmp_path):
    other, _ = _write_certificate(tmp_path)
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(other))
    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        await _fetch()
    assert _VaultAndProvider.seen == []


@pytest.mark.parametrize("content", [None, "not a certificate"], ids=["missing", "not PEM"])
@pytest.mark.parametrize("skip_verify", [False, True])
def test_a_wrong_path_stops_the_start_and_names_the_setting(vault, monkeypatch, tmp_path, caplog, content, skip_verify):
    path = tmp_path / "folder-name-to-hide.pem"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    monkeypatch.setattr(settings, "CA_BUNDLE_FILE", str(path))
    monkeypatch.setattr(settings, "INSECURE_SKIP_VERIFY", skip_verify)

    with pytest.raises(StartupRefusal, match="CA_BUNDLE_FILE") as refused, TestClient(app):
        pass

    for text in (str(refused.value), caplog.text):
        assert VAULT_TOKEN not in text and path.name not in text
    assert _VaultAndProvider.seen == []
