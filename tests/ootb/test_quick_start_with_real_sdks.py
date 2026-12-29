"""The quick start of the README, in a real container, with the real OpenAI and Anthropic SDKs.

The `docker run` command and the Python are read out of the README and run as written: one container
for both SDKs. Three things differ from a reader's machine: the image is the one built from this
checkout, the host port is a free one, and OpenAI and Anthropic are two stand-ins that listen on this
machine. A mounted `sitecustomize.py` puts their addresses in the proxy's route table, so the image's
entry point and the README's settings stay as they are. Each stand-in keeps every body it gets, repeats
the user's message in its reply, and cuts a streamed reply into pieces of a few characters.

SHIELD_REQUIRE_SDKS=1 (set by CI) turns a missing SDK from a skip into a failure.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator

import pytest

from tests.ootb.docker_helpers import container_logs, free_port, wait_for_http
from tests.test_documented_quickstart import PROXY_PAGE, README, _code_blocks, _commands

IMAGE = "ghcr.io/ninadphalak/llm-shield-proxy:latest"
EMAIL = "sarah@example.com"
CLIENT_KEY = "sk-my-client-key"
PROVIDER_KEYS = {"openai": "stand-in-openai-key", "anthropic": "stand-in-anthropic-key"}
KEY_NAMES = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}
_STAND_IN_ADDRESSES = """import os
from llm_shield_proxy.api import provider_routes

for name in ("openai", "anthropic"):
    provider_routes.ADDRESSES[name] = os.environ["STAND_IN_" + name.upper()]
"""


def _sdk(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        if os.environ.get("SHIELD_REQUIRE_SDKS") == "1":
            raise
        pytest.skip(f"the {name} package is not installed")


class _StandIn(ThreadingHTTPServer):
    def __init__(self) -> None:
        # All interfaces: the container reaches this machine through its gateway address.
        super().__init__(("0.0.0.0", 0), _Provider)
        self.seen: list[dict[str, Any]] = []


class _Provider(BaseHTTPRequestHandler):
    """Answers in the OpenAI Chat Completions or the Anthropic Messages format."""

    protocol_version = "HTTP/1.1"
    server: _StandIn

    def log_message(self, *_args: Any) -> None:
        pass

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers["content-length"])).decode("utf-8")
        body = json.loads(raw)
        self.server.seen.append({"path": self.path.partition("?")[0], "body": raw, "headers": dict(self.headers)})
        text = "You wrote: " + body["messages"][-1]["content"]
        openai = self.path.startswith("/v1/chat/completions")
        if not body.get("stream"):
            answer = _openai_reply(text) if openai else _anthropic_reply(text)
            self._send("application/json", json.dumps(answer))
            return
        pieces = [text[i : i + 5] for i in range(0, len(text), 5)]
        self._send("text/event-stream", _openai_stream(pieces) if openai else _anthropic_stream(pieces))

    def _send(self, content_type: str, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _openai_reply(text: str) -> dict[str, Any]:
    choice = {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}
    return {"id": "c1", "object": "chat.completion", "created": 1, "model": "stub", "choices": [choice]}


def _openai_stream(pieces: list[str]) -> str:
    def chunk(delta: dict[str, str], finish: str | None = None) -> str:
        choice = {"index": 0, "delta": delta, "finish_reason": finish}
        return "data: " + json.dumps(
            {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "stub", "choices": [choice]}
        )

    events = [chunk({"role": "assistant", "content": ""}), *(chunk({"content": p}) for p in pieces), chunk({}, "stop")]
    return "\n\n".join([*events, "data: [DONE]"]) + "\n\n"


def _anthropic_reply(text: str) -> dict[str, Any]:
    return {
        "id": "msg_1", "type": "message", "role": "assistant", "model": "stub", "stop_sequence": None,
        "content": [{"type": "text", "text": text}] if text else [], "stop_reason": "end_turn" if text else None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }  # fmt: skip


def _anthropic_stream(pieces: list[str]) -> str:
    events = [
        {"type": "message_start", "message": _anthropic_reply("")},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        *({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}} for p in pieces),
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 1}},
        {"type": "message_stop"},
    ]
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)


@pytest.fixture(scope="module")
def providers() -> Iterator[dict[str, _StandIn]]:
    servers = {name: _StandIn() for name in PROVIDER_KEYS}
    for server in servers.values():
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield servers
    for server in servers.values():
        server.shutdown()
        server.server_close()


def _documented_run() -> list[str]:
    """The words of the README's one `docker run` command that passes on both provider keys."""
    runs = [words for block in _code_blocks(README, "bash") for words in _commands(block)]
    (run,) = [words for words in runs if words[:2] == ["docker", "run"] and set(KEY_NAMES.values()) <= set(words)]
    return run


def _documented_python(package: str) -> str:
    (block,) = [b for b in _code_blocks(README, "python") if f"from {package} import" in b]
    return block


@pytest.fixture
def start(providers, run_container, shield_image, monkeypatch, tmp_path):
    """Start the README's container, with these providers' keys in the shell, and return its port."""
    (tmp_path / "sitecustomize.py").write_text(_STAND_IN_ADDRESSES, encoding="utf-8")
    # The container's user is not the one that runs the test.
    tmp_path.chmod(0o755)
    (tmp_path / "sitecustomize.py").chmod(0o644)

    def _start(*with_keys: str) -> int:
        words = _documented_run()
        assert words[-1] == IMAGE and f"VALID_VIRTUAL_KEYS={CLIENT_KEY}" in words, words
        # `-e NAME` takes the value from the shell, and passes nothing for a variable that is not set.
        for name, setting in KEY_NAMES.items():
            if name in (with_keys or KEY_NAMES):
                monkeypatch.setenv(setting, PROVIDER_KEYS[name])
            else:
                monkeypatch.delenv(setting, raising=False)
        port = free_port()
        args: list[str] = []
        for flag, value in zip(words[3:-1:2], words[4:-1:2]):
            if flag == "-p":
                assert value == "127.0.0.1:8000:8000", words
                value = f"127.0.0.1:{port}:8000"
            else:
                assert flag in ("-e", "--name"), words
            if flag != "--name":
                args += [flag, value]
        args += ["--add-host", "host.docker.internal:host-gateway"]
        args += ["-v", f"{tmp_path}:/stand-ins:ro", "-e", "PYTHONPATH=/stand-ins"]
        for name, server in providers.items():
            args += ["-e", f"STAND_IN_{name.upper()}=http://host.docker.internal:{server.server_address[1]}"]
        container = "shield-quick-start"
        run_container(container, [*args, shield_image])
        try:
            wait_for_http(f"http://127.0.0.1:{port}/healthz")
        except AssertionError as exc:
            raise AssertionError(f"{exc}\n{container_logs(container)}") from exc
        for server in providers.values():
            server.seen.clear()
        return port

    return _start


def _run_python(package: str, port: int) -> dict[str, Any]:
    code = _documented_python(package)
    assert "http://localhost:8000" in code and EMAIL in code, code
    names: dict[str, Any] = {}
    exec(compile(code.replace("http://localhost:8000", f"http://127.0.0.1:{port}"), str(README), "exec"), names)
    return names


def _assert_only_a_stand_in_went_out(providers: dict[str, _StandIn], to: str, path: str) -> None:
    """This provider alone got one request on this path, without the address and with its own key."""
    (request,) = providers[to].seen
    assert [name for name, server in providers.items() if server.seen] == [to]
    assert request["path"] == path
    assert EMAIL not in request["body"] and re.search(r"Email the refund to \S+@\S+", request["body"])
    headers = json.dumps(request["headers"])
    assert PROVIDER_KEYS[to] in headers and CLIENT_KEY not in headers
    assert not [key for name, key in PROVIDER_KEYS.items() if name != to and key in headers]
    providers[to].seen.clear()


def test_one_container_serves_both_quick_starts(start, providers, capsys):
    _sdk("openai")
    _sdk("anthropic")
    port = start()
    messages = [{"role": "user", "content": f"Email the refund to {EMAIL}"}]

    names = _run_python("openai", port)
    assert f"Email the refund to {EMAIL}" in capsys.readouterr().out
    _assert_only_a_stand_in_went_out(providers, "openai", "/v1/chat/completions")
    stream = names["client"].chat.completions.create(model="gpt-4o-mini", messages=messages, stream=True)
    text = "".join(chunk.choices[0].delta.content or "" for chunk in stream if chunk.choices)
    assert text == f"You wrote: Email the refund to {EMAIL}"
    _assert_only_a_stand_in_went_out(providers, "openai", "/v1/chat/completions")

    names = _run_python("anthropic", port)
    assert f"Email the refund to {EMAIL}" in capsys.readouterr().out
    _assert_only_a_stand_in_went_out(providers, "anthropic", "/v1/messages")
    with names["client"].messages.stream(model="claude-opus-5-6", max_tokens=100, messages=messages) as stream:
        text = "".join(stream.text_stream)
    assert text == f"You wrote: Email the refund to {EMAIL}"
    _assert_only_a_stand_in_went_out(providers, "anthropic", "/v1/messages")


def test_with_only_an_anthropic_key_an_openai_request_is_refused(start, providers):
    openai = _sdk("openai")
    client = openai.OpenAI(api_key=CLIENT_KEY, base_url=f"http://127.0.0.1:{start('anthropic')}/v1", max_retries=0)
    with pytest.raises(openai.BadRequestError) as refused:
        client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "hello"}])
    assert refused.value.code == "provider_key_missing" and "Set OPENAI_API_KEY" in refused.value.message
    assert not [server for server in providers.values() if server.seen]


def test_with_only_an_openai_key_a_claude_request_is_refused(start, providers):
    anthropic = _sdk("anthropic")
    client = anthropic.Anthropic(api_key=CLIENT_KEY, base_url=f"http://127.0.0.1:{start('openai')}", max_retries=0)
    with pytest.raises(anthropic.BadRequestError) as refused:
        client.messages.create(model="claude-opus-5-6", max_tokens=10, messages=[{"role": "user", "content": "hello"}])
    assert "provider_key_missing" in str(refused.value.body) and "Set ANTHROPIC_API_KEY" in str(refused.value.body)
    assert not [server for server in providers.values() if server.seen]


def test_a_key_that_is_not_listed_gets_a_401(start, providers):
    openai = _sdk("openai")
    client = openai.OpenAI(api_key="sk-not-listed", base_url=f"http://127.0.0.1:{start()}/v1", max_retries=0)
    with pytest.raises(openai.AuthenticationError):
        client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "hello"}])
    assert not [server for server in providers.values() if server.seen]


def test_the_docs_page_has_the_same_quick_start():
    page = PROXY_PAGE.read_text(encoding="utf-8")
    for package in ("openai", "anthropic"):
        assert _documented_python(package) in page
    assert _documented_run() in [w for b in _code_blocks(PROXY_PAGE, "bash") for w in _commands(b)]
