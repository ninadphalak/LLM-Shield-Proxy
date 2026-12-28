"""A stub model provider and a real proxy process, for running real tools end to end.

The stub speaks just enough of three APIs (OpenAI chat completions, OpenAI Responses and
Anthropic Messages, streamed and not) for a real client to accept the reply. It records every
request body. When a request holds `The contact is <e-mail> today`, it answers with the e-mail
it received, cut into pieces of three characters. So a test can check both halves: the stub got
a stand-in, and the tool showed the real value.

When the request offers tools and its text holds `Use every tool in turn`, the stub plays a model
that works through them: one call per tool, in order, with the last e-mail it read as the argument,
and then the answer.

It also runs by itself, to try a recipe by hand:

    python tests/recipe_harness.py --port 9100 --log requests.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[1]
EMAIL = "maria.lopez@example.org"
PROMPT = f"The contact is {EMAIL} today. Repeat the address."
# A tool in a test answers with this second address, so it reaches the provider in a tool result.
TOOL_EMAIL = "omar.haddad@example.net"
TOOL_ANSWER = f"The contact is {TOOL_EMAIL} today."
TOOLS_PROMPT = f"The contact is {EMAIL} today. Use every tool in turn, then repeat the address."
MODEL = "stub-model"
CLIENT_KEY = "sk-recipe-" + secrets.token_hex(8)


def _contacts(body: str) -> list[str]:
    """Each e-mail that stands in `The contact is <e-mail> today`. Two splits, so it takes linear time."""
    values = [rest.split(" today", 1) for rest in body.split("The contact is ")[1:]]
    return [
        value[0]
        for value in values
        if len(value) == 2 and "@" in value[0][1:-1] and not any(map(str.isspace, value[0]))
    ]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_http(url: str, process: subprocess.Popen[Any] | None = None, timeout: float = 120.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise AssertionError(f"the process for {url} stopped with exit code {process.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=2):
                return
        except OSError:
            time.sleep(0.3)
    raise AssertionError(f"no answer from {url}")


class Stub(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        log: str | None = None,
        handler: type[BaseHTTPRequestHandler] | None = None,
    ) -> None:
        super().__init__((host, port), handler or StubHandler)
        self.requests: list[tuple[str, str]] = []
        self.headers: list[dict[str, str]] = []
        self.log_path = log

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def record(self, path: str, body: str) -> None:
        self.requests.append((path, body))
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"path": path, "body": body}) + "\n")

    def assert_only_stand_ins(self) -> None:
        """The provider got the prompt, with another e-mail in the place of the real one."""
        assert self.requests, "nothing reached the stub"
        contacts = [found for _, body in self.requests for found in _contacts(body)]
        assert contacts, f"no request held the prompt: {[path for path, _ in self.requests]}"
        for real in (EMAIL, TOOL_EMAIL):
            assert not [path for path, body in self.requests if real in body], f"{real} reached the stub"


def _next_tool_call(request: dict[str, Any], value: str) -> tuple[str, str, str] | None:
    """(id, name, arguments as JSON) for the tool after the last one that was used, or None."""
    done = 0
    for message in request.get("messages") or request.get("input") or []:
        parts = message.get("content") if isinstance(message.get("content"), list) else []
        done += message.get("role") == "tool" or message.get("type") == "function_call_output"
        done += sum(part.get("type") == "tool_result" for part in parts)
    tools = request.get("tools") or []
    if done >= len(tools):
        return None
    tool = tools[done].get("function") or tools[done]
    schema = tool.get("parameters") or tool.get("input_schema") or {}
    arguments = {name: value for name in list(schema.get("properties") or {})[:1]}
    return f"call_{done + 1}", tool["name"], json.dumps(arguments)


def _cut(text: str) -> list[str]:
    return [text[i : i + 3] for i in range(0, len(text), 3)]


class StubHandler(BaseHTTPRequestHandler):
    server: Stub

    def log_message(self, *args: Any) -> None:
        pass

    def _json(self, value: Any, status: int = 200) -> None:
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _sse(self, events: list[Any], named: bool = False) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        for event in events:
            name = f"event: {event['type']}\n" if named else ""
            data = event if isinstance(event, str) else json.dumps(event)
            self.wfile.write(f"{name}data: {data}\n\n".encode())
            self.wfile.flush()

    def do_HEAD(self) -> None:
        self._json({})

    def do_GET(self) -> None:
        self._json({"object": "list", "data": [{"id": MODEL, "object": "model", "created": 1, "owned_by": "stub"}]})

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        path = self.path.split("?")[0]
        self.server.record(path, body)
        self.server.headers.append({name.lower(): value for name, value in self.headers.items()})
        found = _contacts(body)
        text = f"Send it to {found[-1]} and wait." if found else "Nothing to repeat."
        pieces = _cut(text)
        request = json.loads(body or "{}")
        stream = bool(request.get("stream"))
        call = _next_tool_call(request, found[-1]) if found and "Use every tool in turn" in body else None
        if path.endswith("/count_tokens"):
            self._json({"input_tokens": 10})
        elif path.endswith("/messages"):
            self._messages(text, pieces, stream, call)
        elif path.endswith("/responses"):
            self._responses(text, pieces, stream, call)
        elif path.endswith("/chat/completions"):
            self._chat(text, pieces, stream, call)
        else:
            self._json({"error": {"message": f"the stub has no {path}", "type": "not_found"}}, 404)

    def _chat(self, text: str, pieces: list[str], stream: bool, call: tuple[str, str, str] | None) -> None:
        base = {"id": "chatcmpl-stub", "created": 1, "model": MODEL}
        reason = "tool_calls" if call else "stop"
        if not stream:
            message: dict[str, Any] = {"role": "assistant", "content": text}
            if call:
                function = {"name": call[1], "arguments": call[2]}
                message = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{"id": call[0], "type": "function", "function": function}],
                }
            choice = {"index": 0, "message": message, "finish_reason": reason}
            usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
            self._json({**base, "object": "chat.completion", "choices": [choice], "usage": usage})
            return
        deltas: list[dict[str, Any]] = [{"role": "assistant", "content": ""}]
        if call:
            opened = {"index": 0, "id": call[0], "type": "function", "function": {"name": call[1], "arguments": ""}}
            deltas.append({"tool_calls": [opened]})
            deltas += [{"tool_calls": [{"index": 0, "function": {"arguments": piece}}]} for piece in _cut(call[2])]
        else:
            deltas += [{"content": piece} for piece in pieces]
        choices = [{"index": 0, "delta": delta, "finish_reason": None} for delta in deltas]
        choices.append({"index": 0, "delta": {}, "finish_reason": reason})
        self._sse([{**base, "object": "chat.completion.chunk", "choices": [c]} for c in choices] + ["[DONE]"])

    def _messages(self, text: str, pieces: list[str], stream: bool, call: tuple[str, str, str] | None) -> None:
        reason = "tool_use" if call else "end_turn"
        block: dict[str, Any] = {"type": "text", "text": text}
        opened: dict[str, Any] = {"type": "text", "text": ""}
        deltas: list[dict[str, Any]] = [{"type": "text_delta", "text": piece} for piece in pieces]
        if call:
            block = {"type": "tool_use", "id": call[0], "name": call[1], "input": json.loads(call[2])}
            opened = {**block, "input": {}}
            deltas = [{"type": "input_json_delta", "partial_json": piece} for piece in _cut(call[2])]
        message = {
            "id": "msg_stub",
            "type": "message",
            "role": "assistant",
            "model": MODEL,
            "content": [block],
            "stop_reason": reason,
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
        if not stream:
            self._json(message)
            return
        self._sse(
            [
                {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                {"type": "content_block_start", "index": 0, "content_block": opened},
                *({"type": "content_block_delta", "index": 0, "delta": delta} for delta in deltas),
                {"type": "content_block_stop", "index": 0},
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": reason, "stop_sequence": None},
                    "usage": {"output_tokens": 1},
                },
                {"type": "message_stop"},
            ],
            named=True,
        )

    def _responses(self, text: str, pieces: list[str], stream: bool, call: tuple[str, str, str] | None) -> None:
        part = {"type": "output_text", "text": text, "annotations": []}
        item = {"id": "msg_1", "type": "message", "role": "assistant", "status": "completed", "content": [part]}
        if call:
            item = {
                "id": f"fc_{call[0]}",
                "type": "function_call",
                "call_id": call[0],
                "name": call[1],
                "arguments": call[2],
                "status": "completed",
            }
        done = {
            "id": "resp_stub",
            "object": "response",
            "created_at": 1,
            "status": "completed",
            "model": MODEL,
            "output": [item],
            "parallel_tool_calls": True,
            "tool_choice": "auto",
            "tools": [],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
        }
        if not stream:
            self._json(done)
            return
        where: dict[str, Any] = {"item_id": item["id"], "output_index": 0}
        if call:
            opened = {**item, "status": "in_progress", "arguments": ""}
            middle: list[dict[str, Any]] = [
                *({"type": "response.function_call_arguments.delta", **where, "delta": p} for p in _cut(call[2])),
                {"type": "response.function_call_arguments.done", **where, "name": call[1], "arguments": call[2]},
            ]
        else:
            opened = {**item, "status": "in_progress", "content": []}
            where["content_index"] = 0
            middle = [
                {"type": "response.content_part.added", **where, "part": {**part, "text": ""}},
                *({"type": "response.output_text.delta", **where, "delta": piece} for piece in pieces),
                {"type": "response.output_text.done", **where, "text": text},
                {"type": "response.content_part.done", **where, "part": part},
            ]
        events: list[dict[str, Any]] = [
            {"type": "response.created", "response": {**done, "status": "in_progress", "output": []}},
            {"type": "response.output_item.added", "output_index": 0, "item": opened},
            *middle,
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": done},
        ]
        self._sse([{**event, "sequence_number": n} for n, event in enumerate(events)], named=True)


@contextmanager
def running_stub(handler: type[BaseHTTPRequestHandler] | None = None) -> Iterator[Stub]:
    stub = Stub(handler=handler)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    try:
        yield stub
    finally:
        stub.shutdown()
        stub.server_close()


@contextmanager
def running_anthropic_stub(folder: Path) -> Iterator[tuple[Stub, dict[str, str]]]:
    """A stub in the place of https://api.anthropic.com, and the settings that lead a proxy to it.

    The stub serves https with a certificate made here for that name. HTTPS_PROXY names a small
    tunnel that connects this one host to the stub and refuses every other, so nothing that runs
    with these settings reaches the internet through it.
    """
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    host = "api.anthropic.com"
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    made = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
    made = made.serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
    made = made.not_valid_after(now + datetime.timedelta(days=1))
    made = made.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
    made = made.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    made = made.add_extension(ski, critical=False)
    pem = folder / "anthropic-stub.pem"
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    certificate = made.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    pem.write_bytes(private + certificate)
    authority = folder / "anthropic-stub-ca.pem"
    authority.write_bytes(certificate)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pem)
    stub = Stub()
    # The handshake runs in the thread of the connection, so a refused one does not stop the stub.
    stub.socket = context.wrap_socket(stub.socket, server_side=True, do_handshake_on_connect=False)

    class Tunnel(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_CONNECT(self) -> None:
            if self.path != f"{host}:443":
                self.send_error(502)
                return
            with socket.create_connection(stub.server_address[:2]) as upstream:
                self.send_response(200)
                self.end_headers()
                back = threading.Thread(target=self._copy, args=(upstream, self.connection), daemon=True)
                back.start()
                self._copy(self.connection, upstream)
                back.join(timeout=30)
            self.close_connection = True

        @staticmethod
        def _copy(source: socket.socket, target: socket.socket) -> None:
            try:
                while data := source.recv(65536):
                    target.sendall(data)
                target.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    tunnel = ThreadingHTTPServer(("127.0.0.1", 0), Tunnel)
    tunnel.daemon_threads = True
    for server in (stub, tunnel):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield stub, {
            "HTTPS_PROXY": f"http://127.0.0.1:{tunnel.server_address[1]}",
            "NO_PROXY": "127.0.0.1,localhost",
            "CA_BUNDLE_FILE": str(authority),
        }
    finally:
        for server in (tunnel, stub):
            server.shutdown()
            server.server_close()


def clean_env(home: Path, **extra: str) -> dict[str, str]:
    """This machine's environment without any provider key, login or proxy, and with an empty home."""
    dropped = ("ANTHROPIC", "OPENAI", "CLAUDE", "AWS", "AZURE", "GOOGLE", "GEMINI", "CONTINUE", "LITELLM", "UPSTREAM")
    kept = {
        name: value
        for name, value in os.environ.items()
        if not name.upper().startswith(dropped) and not name.upper().endswith(("_API_KEY", "_TOKEN", "_PROXY"))
    }
    home.mkdir(parents=True, exist_ok=True)
    places = dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"), str(home))
    return {**kept, **places, "PYTHONUTF8": "1", **extra}


@contextmanager
def running(command: list[str], ready_url: str, log: Path, **popen: Any) -> Iterator[subprocess.Popen[Any]]:
    with log.open("wb") as output:
        process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT, **popen)
        try:
            try:
                wait_for_http(ready_url, process)
            except AssertionError as error:
                raise AssertionError(f"{error}\n{log.read_text(encoding='utf-8', errors='replace')[-4000:]}") from None
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextmanager
def running_proxy(upstream: str | dict[str, str], folder: Path, **settings: str) -> Iterator[str]:
    """The proxy of this checkout, started as a user starts it, with these extra settings. Yields its root URL.

    `upstream` is the value of UPSTREAM_BASE_URL. Or it is the address of a stand-in for each of several
    providers: UPSTREAM_BASE_URL is then not set, and the start line puts the stand-ins in the place of
    the real addresses. Any other address is out of reach: HTTPS_PROXY names a closed port.
    """
    port = free_port()
    start = "from llm_shield_proxy.cli import main; main()"
    if isinstance(upstream, str):
        settings = {"UPSTREAM_BASE_URL": upstream, "UPSTREAM_API_KEY": "unused", **settings}
    else:
        start = f"from llm_shield_proxy.api import provider_routes as r; r.ADDRESSES.update({upstream!r}); {start}"
        settings = {"HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1", **settings}
    env = clean_env(
        folder / "proxy-home",
        VALID_VIRTUAL_KEYS=CLIENT_KEY,
        SHIELD_ENCRYPTION_KEY=secrets.token_hex(32),
        TELEMETRY_ENABLED="false",
        # This process's import path: packages in the user's own site folder are not found
        # through the empty home.
        PYTHONPATH=os.pathsep.join([str(REPO_ROOT), *filter(None, sys.path)]),
        **settings,
    )
    command = [sys.executable, "-c", start, "--host", "127.0.0.1", "--port", str(port)]
    url = f"http://127.0.0.1:{port}"
    with running(command, f"{url}/healthz", folder / "proxy.log", env=env, cwd=folder):
        yield url


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Stub provider that records what it receives.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--log", default="requests.jsonl")
    options = parser.parse_args()
    server = Stub(options.host, options.port, options.log)
    print(f"stub provider on {options.host}:{options.port}, requests go to {options.log}", flush=True)
    server.serve_forever()
