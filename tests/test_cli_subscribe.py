"""`llm-shield-proxy subscribe` and `llm-shield-proxy adopters`, tested at the console entry point.

The list is a local HTTP stub on 127.0.0.1. Nothing here reaches the network.
"""

from __future__ import annotations

import http.client
import re
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

from llm_shield_proxy import cli

REPO_ROOT = Path(__file__).resolve().parents[1]
ADDRESS = "person@example.org"


class _Stub:
    """A signup endpoint that records every request it gets."""

    def __init__(self, status: int = 200) -> None:
        self.requests: list[dict] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                stub.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": self.rfile.read(length).decode("ascii"),
                    }
                )
                self.send_response(status)
                if 300 <= status < 400:
                    self.send_header("Location", "/confirm-page")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = _record
            do_GET = _record

            def log_message(self, *args) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/subscribe/example"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_Stub":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


class _Stdin:
    def __init__(self, lines: list[str], tty: bool) -> None:
        self._lines = list(lines)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty

    def readline(self) -> str:
        return self._lines.pop(0) + "\n" if self._lines else ""


def run(monkeypatch, capsys, *args: str, url: str = "", stdin: _Stdin | None = None):
    monkeypatch.setattr(sys, "argv", ["llm-shield-proxy", *args])
    monkeypatch.setattr(sys, "stdin", stdin or _Stdin([], tty=False))
    monkeypatch.setattr(cli, "SECURITY_LIST_SIGNUP_URL", url)
    monkeypatch.delenv("AIR_GAPPED_MODE", raising=False)
    # The stub is local: keep a proxy set on the machine running the tests out of the way.
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    code = cli.main()
    out = capsys.readouterr()
    return code, out.out, out.err


def test_sends_only_the_address_after_showing_it(monkeypatch, capsys):
    with _Stub() as stub:
        code, out, _ = run(monkeypatch, capsys, "subscribe", ADDRESS, "--yes", url=stub.url)

    assert code == 0
    assert f"POST {stub.url}" in out
    assert "body: email=person%40example.org" in out
    assert len(stub.requests) == 1
    request = stub.requests[0]
    assert request["method"] == "POST"
    assert parse_qs(request["body"], strict_parsing=True) == {"email": [ADDRESS]}
    # Only transport headers, and a User-Agent without a version: urllib's default names Python's.
    assert set(request["headers"]) == {
        "Accept-Encoding",
        "Connection",
        "Content-Length",
        "Content-Type",
        "Host",
        "User-Agent",
    }
    assert request["headers"]["User-Agent"] == "llm-shield-proxy"


def test_asks_first_and_sends_nothing_on_no(monkeypatch, capsys):
    with _Stub() as stub:
        code, out, _ = run(monkeypatch, capsys, "subscribe", ADDRESS, url=stub.url, stdin=_Stdin(["n"], tty=True))

    assert code == 1
    assert "Not sent." in out
    assert stub.requests == []


def test_asks_for_the_address_and_sends_on_yes(monkeypatch, capsys):
    with _Stub() as stub:
        code, _, _ = run(monkeypatch, capsys, "subscribe", url=stub.url, stdin=_Stdin([ADDRESS, "y"], tty=True))

    assert code == 0
    assert [parse_qs(r["body"]) for r in stub.requests] == [{"email": [ADDRESS]}]


def test_without_a_terminal_nothing_is_sent_unless_yes(monkeypatch, capsys):
    with _Stub() as stub:
        code, _, err = run(monkeypatch, capsys, "subscribe", ADDRESS, url=stub.url)

    assert code == 1
    assert "--yes" in err
    assert stub.requests == []


def test_a_redirect_counts_as_accepted_and_is_not_followed(monkeypatch, capsys):
    with _Stub(status=303) as stub:
        code, out, _ = run(monkeypatch, capsys, "subscribe", ADDRESS, "--yes", url=stub.url)

    assert code == 0
    assert "confirm" in out
    assert [r["method"] for r in stub.requests] == ["POST"]


def test_a_refusal_from_the_list_is_reported_with_the_other_routes(monkeypatch, capsys):
    with _Stub(status=400) as stub:
        code, _, err = run(monkeypatch, capsys, "subscribe", ADDRESS, "--yes", url=stub.url)

    assert code == 1
    assert "HTTP 400" in err
    assert cli.RELEASES_FEED in err


@pytest.mark.parametrize(
    "error",
    [urllib.error.URLError("no route"), TimeoutError(), http.client.BadStatusLine("nonsense")],
)
def test_the_shipped_list_gets_only_the_address_and_a_network_error_is_a_message(monkeypatch, capsys, error):
    sent: list[urllib.request.Request] = []

    class Opener:
        def open(self, request, timeout):
            sent.append(request)
            raise error

    shipped = cli.SECURITY_LIST_SIGNUP_URL
    assert shipped.startswith("https://buttondown.com/api/emails/embed-subscribe/")
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())

    code, _, err = run(monkeypatch, capsys, "subscribe", ADDRESS, "--yes", url=shipped)

    assert code == 1
    assert "Could not reach the list" in err
    assert "Traceback" not in err
    assert [(r.full_url, r.get_method(), r.data) for r in sent] == [(shipped, "POST", b"email=person%40example.org")]


def test_no_list_configured_prints_the_routes_and_succeeds(monkeypatch, capsys):
    code, out, _ = run(monkeypatch, capsys, "subscribe", ADDRESS, "--yes", url="")

    assert code == 0
    assert cli.SECURITY_ANNOUNCEMENTS_PAGE in out
    assert cli.RELEASES_FEED in out
    assert "Watch, then Custom" in out


def test_air_gapped_mode_sends_nothing(monkeypatch, capsys):
    with _Stub() as stub:
        monkeypatch.setattr(sys, "argv", ["llm-shield-proxy", "subscribe", ADDRESS, "--yes"])
        monkeypatch.setattr(cli, "SECURITY_LIST_SIGNUP_URL", stub.url)
        monkeypatch.setenv("AIR_GAPPED_MODE", "true")
        code = cli.main()
        out = capsys.readouterr().out

    assert code == 0
    assert "AIR_GAPPED_MODE is on" in out
    assert cli.SECURITY_ANNOUNCEMENTS_PAGE in out
    assert stub.requests == []


@pytest.mark.parametrize("address", ["not-an-address", "a@b", "two@@example.org", "a b@example.org", ""])
def test_an_invalid_address_is_refused_before_anything_is_sent(monkeypatch, capsys, address):
    with _Stub() as stub:
        code, _, err = run(monkeypatch, capsys, "subscribe", address, "--yes", url=stub.url)

    assert code == 2
    assert "Nothing was sent" in err
    assert stub.requests == []


@pytest.mark.parametrize(
    "url",
    ["http://example.org/subscribe", "ftp://example.org/x", "https://user:pw@example.org/x", "file:///etc/passwd"],
)
def test_a_signup_url_that_is_not_https_is_never_used(monkeypatch, capsys, url):
    code, _, err = run(monkeypatch, capsys, "subscribe", ADDRESS, "--yes", url=url)

    assert code == 2
    assert "Nothing was sent" in err


def test_the_cli_and_the_site_use_the_same_signup_url():
    config = (REPO_ROOT / "website" / "docusaurus.config.ts").read_text(encoding="utf-8")
    match = re.search(r"^const SECURITY_LIST_FORM_URL = '([^']*)';$", config, re.MULTILINE)
    assert match, "SECURITY_LIST_FORM_URL not found in website/docusaurus.config.ts"
    assert cli.SECURITY_LIST_SIGNUP_URL == match.group(1), (
        "Set the same URL in llm_shield_proxy/cli.py (SECURITY_LIST_SIGNUP_URL) and "
        "website/docusaurus.config.ts (SECURITY_LIST_FORM_URL)."
    )


def test_adopters_prints_where_to_add_yourself(monkeypatch, capsys):
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) or True)

    code, out, _ = run(monkeypatch, capsys, "adopters")
    assert code == 0
    assert cli.ADOPTERS_FORM_URL in out and cli.ADOPTERS_FILE_URL in out
    assert opened == []

    code, _, _ = run(monkeypatch, capsys, "adopters", "--open")
    assert code == 0
    assert opened == [cli.ADOPTERS_FORM_URL]
