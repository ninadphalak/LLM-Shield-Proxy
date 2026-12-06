"""`selfcheck --wait SECONDS`: wait for the gateway to answer, then run; or stop with one line.

The documented trial started the gateway in the background and then waited with a shell
loop on curl. When the gateway failed to start, or curl was missing, that loop never ended.
"""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator, List

import pytest
from pii_leak_benchmark import http_profile, selfcheck


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _NotFound(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
        self.send_response(404)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def late_gateway() -> Iterator[tuple[int, List[float]]]:
    """A gateway that starts listening 1.5 seconds from now; yields (port, [start time])."""
    port = _free_port()
    started: List[float] = []
    servers: List[ThreadingHTTPServer] = []

    def start() -> None:
        time.sleep(1.5)
        server = ThreadingHTTPServer(("127.0.0.1", port), _NotFound)
        servers.append(server)
        started.append(time.monotonic())
        server.serve_forever()

    threading.Thread(target=start, daemon=True).start()
    yield port, started
    for server in servers:
        server.shutdown()
        server.server_close()


def test_a_gateway_that_comes_up_late_is_waited_for_then_checked(late_gateway, monkeypatch, capsys):
    port, started = late_gateway
    calls: List[float] = []

    def run(*args: Any, **kwargs: Any) -> Any:
        calls.append(time.monotonic())
        raise ValueError("stopped by the test after the wait")

    monkeypatch.setattr(http_profile, "run_http_conformance", run)
    code = selfcheck.main(["--wait", "30", "--target-base-url", f"http://127.0.0.1:{port}/v1"])

    assert started and calls and calls[0] >= started[0]
    assert code == selfcheck.EXIT_NOT_MEASURED
    assert "stopped by the test after the wait" in capsys.readouterr().err


def test_a_gateway_that_never_comes_up_stops_with_one_line(monkeypatch, capsys):
    port = _free_port()

    def run(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the check must not run")

    monkeypatch.setattr(http_profile, "run_http_conformance", run)
    began = time.monotonic()
    code = selfcheck.main(["--wait", "1.5", "--target-base-url", f"http://127.0.0.1:{port}/v1"])

    assert code == selfcheck.EXIT_NOT_MEASURED
    assert 1.4 <= time.monotonic() - began < 15
    lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert len(lines) == 1, lines
    assert f"127.0.0.1:{port}" in lines[0] and "1.5 seconds" in lines[0]


def test_without_wait_the_check_starts_at_once(monkeypatch):
    """The default is unchanged: no waiting, the check runs straight away."""
    port = _free_port()
    calls: List[float] = []

    def run(*args: Any, **kwargs: Any) -> Any:
        calls.append(time.monotonic())
        raise ValueError("stopped by the test")

    monkeypatch.setattr(http_profile, "run_http_conformance", run)
    began = time.monotonic()
    assert selfcheck.main(["--target-base-url", f"http://127.0.0.1:{port}/v1"]) == selfcheck.EXIT_NOT_MEASURED
    assert calls and calls[0] - began < 1.0


def test_a_url_without_a_scheme_is_not_waited_for(monkeypatch):
    """Waiting cannot make such a URL work: the check runs at once and names the problem.
    It used to be retried until --wait ran out, then reported as no answer."""
    calls: List[float] = []

    def run(*args: Any, **kwargs: Any) -> Any:
        calls.append(time.monotonic())
        raise ValueError("stopped by the test")

    monkeypatch.setattr(http_profile, "run_http_conformance", run)
    began = time.monotonic()
    url = f"127.0.0.1:{_free_port()}/v1"
    assert selfcheck.main(["--wait", "20", "--target-base-url", url]) == selfcheck.EXIT_NOT_MEASURED
    assert calls and calls[0] - began < 5.0
