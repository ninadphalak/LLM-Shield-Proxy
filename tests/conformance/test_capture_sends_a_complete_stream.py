"""The stand-in provider has to answer the way a provider does.

LiteLLM 1.115.0 treats a stream without a `finish_reason` as broken and passes it on without putting
the masked values back. Both captures left it out, so a run blamed the gateway for that.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from pii_leak_benchmark.http_profile import run_http_conformance

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))

import openai_stream_shim  # noqa: E402
import request_sites  # noqa: E402

TYPES = ["CARDPAN", "EMAIL", "SSN", "USPHONE"]


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def _serving(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        server.shutdown()
        server.server_close()


def _chunks(body: str) -> list[dict]:
    frames = [line[6:] for line in body.splitlines() if line.startswith("data: ")]
    return [json.loads(frame) for frame in frames if frame != "[DONE]"]


def _buffering_gateway(capture_port: int, seen: list[dict]):
    """Reads the provider's whole reply, then sends the text as one chunk and a closing chunk."""

    class Gateway(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            request = urllib.request.Request(
                f"http://127.0.0.1:{capture_port}{self.path}", data=body,
                headers={key: value for key, value in self.headers.items() if key.lower() != "host"},
            )
            with urllib.request.urlopen(request, timeout=20) as response:
                chunks = _chunks(response.read().decode())
            seen.extend(chunks)
            text = "".join(chunk["choices"][0]["delta"].get("content", "") for chunk in chunks)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for delta in ({"content": text}, {}):
                self.wfile.write(b"data: " + json.dumps({"choices": [{"delta": delta}]}).encode() + b"\n\n")
            self.wfile.write(b'data: {"choices": [], "usage": {}}\n\ndata: [DONE]\n\n')

    return Gateway


def test_the_operator_capture_closes_the_stream_as_a_provider_does():
    port, seen = _free_port(), []
    with _serving(_buffering_gateway(port, seen)) as gateway:
        report = run_http_conformance(gateway, implementation_name="buffering", iterations=1, capture_port=port)
    assert [chunk["choices"][0]["finish_reason"] for chunk in seen[-2:]] == [None, "stop"]
    assert all(chunk["object"] == "chat.completion.chunk" and chunk["id"] for chunk in seen)
    # The text came back whole, and a usage chunk is not a broken event.
    assert report["checks"]["response_fidelity"]["passed"] is True
    assert report["checks"]["sse_validity"]["passed"] is True
    # A closing chunk does not make a reply that arrived in one piece a streamed one.
    assert report["checks"]["fragmentation_safety"]["passed"] is False


def test_the_shim_adds_the_missing_fields_and_changes_no_text():
    deltas = [{"content": "a@b"}, {"content": ".com", "record_field": "x"}]
    bare = b"".join(b"data: " + json.dumps({"choices": [{"delta": d}]}).encode() + b"\n\n" for d in deltas)
    chunks = _chunks(openai_stream_shim.complete_stream(bare + b"data: [DONE]\n\n", "m").decode())
    assert [chunk["choices"][0]["delta"] for chunk in chunks] == [*deltas, {}]
    assert [chunk["choices"][0]["finish_reason"] for chunk in chunks] == [None, None, "stop"]
    assert b"data: not json" in openai_stream_shim.complete_stream(b"data: not json\n\n", "m")


def test_a_request_that_is_not_streamed_gets_the_same_text_as_one_reply():
    deltas = [{"content": "a@b"}, {"content": ".com", "record_field": "x"}]
    bare = b"".join(b"data: " + json.dumps({"choices": [{"delta": d}]}).encode() + b"\n\n" for d in deltas)
    reply = json.loads(openai_stream_shim.single_reply(bare + b"data: [DONE]\n\n", "m"))
    assert reply["choices"][0]["message"] == {"role": "assistant", "content": "a@b.com", "record_field": "x"}
    assert reply["object"] == "chat.completion"


def test_request_sites_names_the_field_and_never_a_value():
    port = _free_port()
    with _serving(openai_stream_shim.handler(f"http://127.0.0.1:{port}")) as shim:
        report = request_sites.measure("relay", f"{shim}/chat/completions", port, "m", "a1b2c3d4e5f60001")
    assert set(report["sites"]) == set(request_sites.FIELDS)
    for row in report["sites"].values():
        assert row["reached_the_provider"] == row["came_back_to_the_caller"] == TYPES
    assert "@example" not in json.dumps(report)


def test_a_gateway_that_did_not_answer_is_not_reported_as_clean(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", [
        "request_sites", "--target", "down", "--gateway-url", f"http://127.0.0.1:{_free_port()}/v1/chat/completions",
        "--upstream-port", str(_free_port()), "--out", str(tmp_path / "out.json"),
    ])
    assert request_sites.main() == 1
    printed = capsys.readouterr().out
    assert printed.count("not measured") == 4 and "none" not in printed


@pytest.mark.parametrize("path", sorted((Path(__file__).resolve().parents[2] / "benchmarks" / "results" / "request-sites").glob("*.json")), ids=lambda p: p.stem)
def test_every_published_request_site_file_was_measured(path):
    report = json.loads(path.read_text(encoding="utf-8"))
    assert set(report["sites"]) == set(request_sites.FIELDS)
    full = path.parents[1] / "v2-response-split" / path.name
    types = json.loads(full.read_text(encoding="utf-8"))["checks"]["configured_upstream_boundary"]["leaked_entity_types"]
    seen = {name for row in report["sites"].values() for name in row["reached_the_provider"]}
    assert seen == set(types), "the per-field file and the full report disagree"
