"""scripts/verify_pypi_release.py against a local stand-in for the PyPI JSON and simple APIs.

The workflow trusts this checker to say that the index serves the files the release built.
Each test runs it end to end, including the real `pip download`, against a server on
127.0.0.1. No network.
"""

import hashlib
import importlib.util
import io
import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_pypi_release.py"
VERSION = "1.2.3"
WHEEL = f"llm_shield_proxy-{VERSION}-py3-none-any.whl"
SDIST = f"llm_shield_proxy-{VERSION}.tar.gz"


def _load_script():
    spec = importlib.util.spec_from_file_location("verify_pypi_release", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wheel_bytes(marker: str) -> bytes:
    """A minimal valid wheel; `marker` changes its bytes without changing its name."""
    info = f"llm_shield_proxy-{VERSION}.dist-info"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("llm_shield_proxy/__init__.py", f"# {marker}\n")
        archive.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: llm-shield-proxy\nVersion: {VERSION}\n")
        archive.writestr(
            f"{info}/WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        )
        archive.writestr(f"{info}/RECORD", "")
    return buffer.getvalue()


class FakeIndex:
    """Serves /pypi/<project>/<version>/json, /simple/<project>/ and /files/<name>."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.json_requests = 0
        index = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body=b"", content_type="application/octet-stream"):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == f"/pypi/llm-shield-proxy/{VERSION}/json":
                    index.json_requests += 1
                    if not index.files:
                        return self._send(404)
                    urls = [
                        {"filename": name, "digests": {"sha256": hashlib.sha256(data).hexdigest()}}
                        for name, data in index.files.items()
                    ]
                    return self._send(200, json.dumps({"urls": urls}).encode(), "application/json")
                if self.path == "/simple/llm-shield-proxy/":
                    links = "".join(
                        f'<a href="/files/{name}#sha256={hashlib.sha256(data).hexdigest()}">{name}</a>'
                        for name, data in index.files.items()
                    )
                    return self._send(200, f"<html><body>{links}</body></html>".encode(), "text/html")
                if self.path.startswith("/files/") and self.path[7:] in index.files:
                    return self._send(200, index.files[self.path[7:]])
                return self._send(404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def index(monkeypatch):
    fake = FakeIndex()
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"):
        monkeypatch.delenv(name, raising=False)
    yield fake
    fake.close()


@pytest.fixture
def checker(index, monkeypatch):
    module = _load_script()
    monkeypatch.setattr(module, "INDEXES", {"pypi": {"json": f"{index.base}/pypi", "simple": f"{index.base}/simple/"}})
    return module


@pytest.fixture
def dist(tmp_path):
    folder = tmp_path / "dist"
    folder.mkdir()
    (folder / WHEEL).write_bytes(_wheel_bytes("built"))
    (folder / SDIST).write_bytes(b"sdist built by this release")
    return folder


def _verify(checker, dist, attempts=3):
    return checker.main(
        ["--index", "pypi", "--version", VERSION, "--dist", str(dist), "--attempts", str(attempts), "--delay", "0"]
    )


def test_passes_when_the_index_serves_the_built_files(checker, index, dist, capsys):
    index.files = {path.name: path.read_bytes() for path in dist.iterdir()}

    assert _verify(checker, dist) == 0
    out = capsys.readouterr().out
    assert f"pip download from pypi returned {WHEEL}" in out
    assert "llm-shield-proxy 1.2.3 on pypi: verified" in out


def test_fails_at_once_when_a_file_of_the_same_name_has_other_bytes(checker, index, dist, capsys):
    index.files = {WHEEL: _wheel_bytes("uploaded by hand"), SDIST: (dist / SDIST).read_bytes()}

    assert _verify(checker, dist, attempts=5) == 1
    out = capsys.readouterr().out
    assert f"::error::llm-shield-proxy 1.2.3 on pypi: the index serves {WHEEL} with SHA-256" in out
    assert "uploaded from a different build" in out
    assert index.json_requests == 1


def test_fails_after_bounded_attempts_when_the_version_never_appears(checker, index, dist, capsys):
    assert _verify(checker, dist, attempts=3) == 1
    out = capsys.readouterr().out
    assert "the version was not listed with both files after 3 attempts" in out
    assert index.json_requests == 3


def test_fails_when_the_index_lists_a_file_this_release_did_not_build(checker, index, dist, capsys):
    index.files = {path.name: path.read_bytes() for path in dist.iterdir()}
    index.files[f"llm_shield_proxy-{VERSION}-py3-none-win_amd64.whl"] = b"other"

    assert _verify(checker, dist) == 1
    assert "which this release did not build" in capsys.readouterr().out


def test_refuses_a_dist_folder_with_other_files(checker, dist, capsys):
    (dist / "mcp_ssrf_check-1.2.3-py3-none-any.whl").write_bytes(b"other package")

    assert _verify(checker, dist) == 1
    assert "must hold exactly" in capsys.readouterr().out
