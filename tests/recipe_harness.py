"""A stub model provider and a real proxy process, for running real tools end to end.

The stub speaks just enough of three APIs (OpenAI chat completions, OpenAI Responses and
Anthropic Messages, streamed and not) for a real client to accept the reply. It records every
request body. When a request holds `The contact is <e-mail> today`, it answers with the e-mail
it received, cut into pieces of three characters. So a test can check both halves: the stub got
a stand-in, and the tool showed the real value.

It also runs by itself, to try a recipe by hand:

    python tests/recipe_harness.py --port 9100 --log requests.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import socket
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
MODEL = "stub-model"
CLIENT_KEY = "sk-recipe-" + secrets.token_hex(8)
_CONTACT = re.compile(r"The contact is (\S+@\S+) today")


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

    def __init__(self, host: str = "127.0.0.1", port: int = 0, log: str | None = None) -> None:
        super().__init__((host, port), _Handler)
        self.requests: list[tuple[str, str]] = []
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
        contacts = [found for _, body in self.requests for found in _CONTACT.findall(body)]
        assert contacts, f"no request held the prompt: {[path for path, _ in self.requests]}"
        assert EMAIL not in contacts
        assert not [path for path, body in self.requests if EMAIL in body], "the real value reached the stub"


class _Handler(BaseHTTPRequestHandler):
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
        found = _CONTACT.findall(body)
        text = f"Send it to {found[-1]} and wait." if found else "Nothing to repeat."
        pieces = [text[i : i + 3] for i in range(0, len(text), 3)]
        stream = bool(json.loads(body or "{}").get("stream"))
        if path.endswith("/count_tokens"):
            self._json({"input_tokens": 10})
        elif path.endswith("/messages"):
            self._messages(text, pieces, stream)
        elif path.endswith("/responses"):
            self._responses(text, pieces, stream)
        elif path.endswith("/chat/completions"):
            self._chat(text, pieces, stream)
        else:
            self._json({"error": {"message": f"the stub has no {path}", "type": "not_found"}}, 404)

    def _chat(self, text: str, pieces: list[str], stream: bool) -> None:
        base = {"id": "chatcmpl-stub", "created": 1, "model": MODEL}
        if not stream:
            message = {"role": "assistant", "content": text}
            choice = {"index": 0, "message": message, "finish_reason": "stop"}
            usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
            self._json({**base, "object": "chat.completion", "choices": [choice], "usage": usage})
            return
        deltas = [{"role": "assistant", "content": ""}, *({"content": piece} for piece in pieces)]
        choices = [{"index": 0, "delta": delta, "finish_reason": None} for delta in deltas]
        choices.append({"index": 0, "delta": {}, "finish_reason": "stop"})
        self._sse([{**base, "object": "chat.completion.chunk", "choices": [c]} for c in choices] + ["[DONE]"])

    def _messages(self, text: str, pieces: list[str], stream: bool) -> None:
        message = {
            "id": "msg_stub",
            "type": "message",
            "role": "assistant",
            "model": MODEL,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
        if not stream:
            self._json(message)
            return
        self._sse(
            [
                {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                *(
                    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": piece}}
                    for piece in pieces
                ),
                {"type": "content_block_stop", "index": 0},
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                    "usage": {"output_tokens": 1},
                },
                {"type": "message_stop"},
            ],
            named=True,
        )

    def _responses(self, text: str, pieces: list[str], stream: bool) -> None:
        part = {"type": "output_text", "text": text, "annotations": []}
        item = {"id": "msg_1", "type": "message", "role": "assistant", "status": "completed", "content": [part]}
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
        where = {"item_id": "msg_1", "output_index": 0, "content_index": 0}
        opened = {**item, "status": "in_progress", "content": []}
        events: list[dict[str, Any]] = [
            {"type": "response.created", "response": {**done, "status": "in_progress", "output": []}},
            {"type": "response.output_item.added", "output_index": 0, "item": opened},
            {"type": "response.content_part.added", **where, "part": {**part, "text": ""}},
            *({"type": "response.output_text.delta", **where, "delta": piece} for piece in pieces),
            {"type": "response.output_text.done", **where, "text": text},
            {"type": "response.content_part.done", **where, "part": part},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": done},
        ]
        self._sse([{**event, "sequence_number": n} for n, event in enumerate(events)], named=True)


@contextmanager
def running_stub() -> Iterator[Stub]:
    stub = Stub()
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    try:
        yield stub
    finally:
        stub.shutdown()
        stub.server_close()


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
def running_proxy(upstream: str, folder: Path) -> Iterator[str]:
    """The proxy of this checkout, started as a user starts it. Yields its root URL."""
    port = free_port()
    env = clean_env(
        folder / "proxy-home",
        VALID_VIRTUAL_KEYS=CLIENT_KEY,
        UPSTREAM_BASE_URL=upstream,
        UPSTREAM_API_KEY="unused",
        SHIELD_ENCRYPTION_KEY=secrets.token_hex(32),
        TELEMETRY_ENABLED="false",
        # This process's import path: packages in the user's own site folder are not found
        # through the empty home.
        PYTHONPATH=os.pathsep.join([str(REPO_ROOT), *filter(None, sys.path)]),
    )
    start = "from llm_shield_proxy.cli import main; main()"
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
