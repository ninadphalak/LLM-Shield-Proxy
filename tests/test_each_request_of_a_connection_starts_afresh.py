"""Many requests on one kept-open connection, as every SDK and coding agent sends them.

The limit on the text that one request may hold (PAYLOAD_MAX_SCAN_CHARS) added up over all of them. Claude Code was
refused with a 413 from its 60th request on, with a chat of 345 KB, and only a restart helped. The server is a
real uvicorn: a test client starts each request in a context of its own, and uvicorn does not.
"""

from __future__ import annotations

import contextvars
import importlib
import pkgutil
import re
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

import llm_shield_proxy
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.middleware import fresh_request

LINE = "def handler(x): return x + 1  # an ordinary line of code\n"
# Names of the package's context variables that hold nothing of one request.
NOT_OF_A_REQUEST = {
    "_faker_ctx",  # a generator that is seeded before each use
    "_env_file_contents",  # while the settings are read
    "only_defaults",  # while the settings are read
}


@pytest.fixture()
def server(monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    one = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="off"))
    thread = threading.Thread(target=one.run, daemon=True)
    thread.start()
    until = time.monotonic() + 20
    while not one.started:
        assert time.monotonic() < until and thread.is_alive()
        time.sleep(0.02)
    yield f"http://127.0.0.1:{one.servers[0].sockets[0].getsockname()[1]}"
    one.should_exit = True
    thread.join(10)


def _redact(client, url, characters):
    text = LINE * (characters // len(LINE)) + "mail ana@example.com"
    return client.post(f"{url}/v1/guard/redact", json={"texts": [text]}, headers={"Authorization": "Bearer dev-key"})


def test_the_scan_limit_of_a_request_does_not_add_up(server, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 1_000_000)
    with httpx.Client(trust_env=False, timeout=60) as client:
        for _ in range(8):
            response = _redact(client, server, 300_000)
            assert response.status_code == 200, response.text[:200]
        assert _redact(client, server, 1_100_000).status_code == 413  # one request is still bounded
        assert _redact(client, server, 300_000).status_code == 200


def test_every_variable_of_a_request_is_listed():
    for module in pkgutil.walk_packages(llm_shield_proxy.__path__, "llm_shield_proxy."):
        source = Path(module.module_finder.path) / (module.name.rpartition(".")[2] + ".py")  # type: ignore[union-attr]
        if not source.exists():
            continue
        for name in re.findall(r"^(\w+): (?:contextvars\.)?ContextVar\[", source.read_text(encoding="utf-8"), re.M):
            variable = getattr(importlib.import_module(module.name), name)
            listed = any(variable is one for one in fresh_request.OF_ONE_REQUEST)
            assert listed != (name in NOT_OF_A_REQUEST), f"{module.name}.{name}"


def test_what_the_last_request_left_is_gone():
    seen = []

    async def inner(_scope, _receive, _send):
        seen.extend(variable.get() for variable in fresh_request.OF_ONE_REQUEST)

    def run():
        for variable in fresh_request.OF_ONE_REQUEST:
            variable.set("left over")
        with pytest.raises(StopIteration):
            fresh_request.FreshRequest(inner)({"type": "http"}, None, None).send(None)

    contextvars.copy_context().run(run)

    assert seen == [contextvars.Context().run(variable.get) for variable in fresh_request.OF_ONE_REQUEST]
