"""redis is imported when the session store is Redis, and only then.

Importing redis costs about 10 MB of memory, which a proxy without REDIS_URL never uses.
Each test runs the app in its own process: this one has redis loaded already.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys

import pytest

from tests.fault_harness import FakeRedis
from tests.test_first_hour_startup import _env, app_dir, stub  # noqa: F401  # pytest fixtures

CLIENT_KEY = "client-" + "key-for-redis-import"
NO_STORE = "redis://127.0.0.1:1/0"

# `chat` sends one request through the whole app; `use_store` swaps in a Redis store the way
# create_vault_store builds one, for a process that started without it.
PRELUDE = f"""
import json, sys
from fastapi.testclient import TestClient
from llm_shield_proxy.api import guard_router, main
from llm_shield_proxy.engines import vault
from llm_shield_proxy.security import circuit_breaker, rate_limit

def answer(value):  # the audit log also writes JSON lines to stdout
    print("ANSWER " + json.dumps(value), flush=True)

def loaded():
    return sorted(name for name in sys.modules if name.partition(".")[0] == "redis")

def chat(client, path="/v1/chat/completions"):
    reply = client.post(
        path,
        headers={{"Authorization": "Bearer {CLIENT_KEY}", "X-Session-ID": "s1"}},
        json={{"model": "m", "max_tokens": 10, "messages": [{{"role": "user", "content": "mail jane.doe@example.com"}}]}},
    )
    return [reply.status_code, reply.text, dict(reply.headers)]

def use_store(url):
    main.settings.REDIS_URL = url
    store = vault.create_vault_store()
    for module in (main, guard_router, circuit_breaker, rate_limit, vault):
        module.vault_store = store
"""


def _run(folder, script: str, **extra: str):
    done = subprocess.run(
        [sys.executable, "-c", PRELUDE + script],
        cwd=folder,
        env=_env(VALID_VIRTUAL_KEYS=CLIENT_KEY, UPSTREAM_API_KEY="unused", **extra),
        capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, done.stderr[-3000:]
    answers = [line for line in done.stdout.splitlines() if line.startswith("ANSWER ")]
    return json.loads(answers[-1].removeprefix("ANSWER ")), done.stdout + done.stderr


def test_without_redis_url_a_request_is_served_and_redis_is_never_loaded(app_dir, stub):  # noqa: F811
    script = """
with TestClient(main.app) as client:
    status = chat(client)[0]
    client.get("/readyz")
    answer([status, loaded()])
"""
    (status, redis_modules), _ = _run(app_dir, script, UPSTREAM_BASE_URL=stub.url)
    assert status == 200
    assert redis_modules == []


def test_with_redis_url_it_is_loaded_at_the_start_and_holds_the_session(app_dir, stub):  # noqa: F811
    """At the start, so that no request waits for the import."""
    script = """
at_start = "redis.asyncio" in loaded()
with TestClient(main.app) as client:
    answer([at_start, chat(client)[0]])
"""
    fake = FakeRedis()
    try:
        (at_start, status), _ = _run(app_dir, script, UPSTREAM_BASE_URL=stub.url, REDIS_URL=fake.url)
    finally:
        fake.close()
    assert at_start
    assert status == 200


@pytest.mark.parametrize(
    "late, path",
    [(False, "/v1/chat/completions"), (True, "/v1/messages")],
    ids=["store from the start", "store after the first request"],
)
def test_a_store_error_is_answered_503_whenever_the_store_appeared(app_dir, stub, late, path):  # noqa: F811
    """FAIL_OPEN, so the vault load goes on and the error is the agent breaker's, which only
    the app's own handling of a store error turns into a 503."""
    script = f"""
with TestClient(main.app, raise_server_exceptions=False) as client:
    if {late}:
        first = chat(client, {path!r})
        assert first[0] == 200 and not loaded(), (first, loaded())
        use_store({NO_STORE!r})
    answer(chat(client, {path!r}))
"""
    extra = {} if late else {"REDIS_URL": NO_STORE}
    stub_before = len(stub.requests)
    (status, body, headers), output = _run(
        app_dir, script, UPSTREAM_BASE_URL=stub.url, SHIELD_FAILURE_MODE="FAIL_OPEN", **extra
    )
    assert status == 503, body
    assert "session store" in json.loads(body)["error"]["message"]
    assert (json.loads(body).get("type") == "error") is (path == "/v1/messages")
    assert headers["x-request-id"] and headers["x-content-type-options"] == "nosniff"
    assert "Session store failure on" in output and "Traceback" not in output
    assert len(stub.requests) - stub_before == int(late)


def test_redis_url_without_the_package_stops_the_start(app_dir):  # noqa: F811
    script = "import sys\nsys.modules['redis'] = None\nimport llm_shield_proxy.api.main"
    done = subprocess.run(
        [sys.executable, "-c", script], cwd=app_dir, env=_env(REDIS_URL=NO_STORE), capture_output=True, text=True, timeout=120
    )
    assert done.returncode != 0
    assert "Redis is required when REDIS_URL is set. Run `pip install redis`." in done.stderr


def test_a_store_error_after_the_response_started_sends_no_second_response():
    from redis.exceptions import RedisError

    from llm_shield_proxy.api.main import StoreErrorResponder

    sent = []

    async def broken(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        raise RedisError("lost")

    async def send(message):
        sent.append(message["type"])

    with pytest.raises(RuntimeError):
        asyncio.run(StoreErrorResponder(broken)({"type": "http"}, None, send))
    assert sent == ["http.response.start"]
