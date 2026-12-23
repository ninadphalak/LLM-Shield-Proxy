"""What /v1/mcp does when OPA or Vault is slow, or does not answer for a while.

The policy source is a real HTTP server on this machine, so the time limit is the real one.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security import tool_rbac

UPSTREAM_URL = "http://93.184.216.34/mcp"  # a literal IP: the egress check resolves names
KEY = "vk-slow-policy-dummy-0001"
FORBIDDEN = -32003
POLICY = {"allowed_tools": ["search_docs"]}

pytestmark = pytest.mark.httpx_mock(should_mock=lambda request: request.url.host != "127.0.0.1")


class _Source:
    """A policy server. `delay` in seconds, `status`, and `policy` can change between calls."""

    def __init__(self, kind: str) -> None:
        self.kind, self.delay, self.status, self.asked = kind, 0.0, 200, 0
        self.policy: dict | None = POLICY
        source = self

        class _Handler(BaseHTTPRequestHandler):
            def _answer(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                source.asked += 1
                body = json.dumps(source.body()).encode()
                status = source.status
                time.sleep(source.delay)
                try:
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:  # the proxy stopped waiting
                    self.close_connection = True

            do_GET = do_POST = _answer

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def body(self) -> dict:
        if self.kind == "OPA":
            return {} if self.policy is None else {"result": self.policy}
        return {"data": {"data": {} if self.policy is None else {"policy": self.policy}}}

    def remove_the_key(self) -> None:
        """OPA leaves `result` out. Vault answers 404."""
        self.policy = None
        self.status = 200 if self.kind == "OPA" else 404


@pytest.fixture(params=["OPA", "Vault"])
def source(request, monkeypatch):
    made = _Source(request.param)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "OPA_URL", made.url if request.param == "OPA" else None)
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", request.param == "Vault")
    monkeypatch.setattr(settings, "VAULT_ADDR", made.url)
    monkeypatch.setattr(settings, "VAULT_TOKEN", "dummy-token")
    monkeypatch.setattr(settings, "RBAC_CACHE_TTL_SECONDS", 0)  # every later call asks again
    monkeypatch.delattr(app.state, "mcp_rbac_state", raising=False)
    yield made
    made.server.shutdown()
    made.server.server_close()
    if hasattr(app.state, "mcp_rbac_state"):
        del app.state.mcp_rbac_state


@pytest.fixture
def failures(monkeypatch):
    events: list[dict] = []
    monkeypatch.setattr(AuditLogger, "log_security_event", staticmethod(lambda **event: events.append(event)))
    return lambda: [e for e in events if e["event_type"] == "rbac_fetch_failure"]


@pytest.fixture
def allowed(httpx_mock):
    """Call one tool over HTTP and wait for the refresh it started. True when the call was forwarded."""
    httpx_mock.add_response(
        url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}}, is_reusable=True, is_optional=True
    )

    async def _call(tool: str = "search_docs") -> bool:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://proxy.test") as client:
            response = await client.post(
                "/v1/mcp",
                headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": UPSTREAM_URL},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}},
            )
        body = response.json()
        assert "result" in body or body["error"]["code"] == FORBIDDEN, body
        await asyncio.gather(*app.state.mcp_rbac_state["background_tasks"])
        return "result" in body

    return _call


@pytest.mark.asyncio
async def test_an_answer_after_80_ms_does_not_take_the_tools_away(source, failures, allowed):
    assert await allowed()
    source.delay = 0.08
    assert [await allowed() for _ in range(4)] == [True] * 4
    assert not await allowed("delete_all")
    assert failures() == []


@pytest.mark.asyncio
async def test_the_first_answer_after_80_ms_is_used(source, failures, allowed):
    source.delay = 0.08
    assert await allowed()
    assert failures() == []


def _go_silent(source, how, monkeypatch) -> str:
    """Make the source fail as `how` says. Returns the error type the audit event names."""
    if how == "timeout":
        source.delay = 0.3
        monkeypatch.setattr(settings, "RBAC_FETCH_TIMEOUT_SECONDS", 0.05)
        return "ReadTimeout"
    if how == "status":
        source.status = 503
        return "HTTPStatusError"
    source.server.shutdown()
    source.server.server_close()
    monkeypatch.setattr(settings, "RBAC_FETCH_TIMEOUT_SECONDS", 5.0)  # Windows takes 2 s to refuse a connection
    return "ConnectError"


class _Clock:
    """The time the resolver reads. `ahead` moves it."""

    ahead = 0.0

    def time(self) -> float:
        return time.time() + self.ahead


@pytest.fixture
def clock(monkeypatch):
    made = _Clock()
    monkeypatch.setattr(tool_rbac, "time", made)
    return made


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["timeout", "status", "refused"])
async def test_an_outage_keeps_the_last_policy_up_to_the_maximum_age(
    source, failures, allowed, clock, monkeypatch, how
):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")  # opens nothing here
    assert await allowed()
    error_type = _go_silent(source, how, monkeypatch)
    # Failed tries do not make the policy younger: its age counts from the last answer.
    for clock.ahead in (300, 600, 890):
        assert await allowed()
        assert not await allowed("delete_all")
    assert len(failures()) == 3  # after a failed try the next one waits 5 seconds
    details = {"reason": f"{source.kind} fetch failed", "error_type": error_type}
    assert [(e["severity"], e["details"]) for e in failures()] == [("WARNING", {**details, "last_policy_kept": True})] * 3
    assert KEY not in str(failures())

    clock.ahead = 910
    assert not await allowed()
    assert failures()[3:] and failures()[3]["details"] == details
    clock.ahead = 920
    assert [await allowed(), await allowed()] == [False, False]


@pytest.mark.asyncio
async def test_the_tools_are_back_after_an_outage(source, failures, allowed, clock):
    assert await allowed()
    source.status = 503
    clock.ahead = 910
    assert not await allowed()
    source.status = 200
    clock.ahead = 920
    assert [await allowed(), await allowed()] == [False, True]  # a denial is refreshed in the background


@pytest.mark.asyncio
@pytest.mark.parametrize("outage_before", [False, True])
async def test_a_removed_key_is_denied_by_the_first_answer_and_stays_denied_in_an_outage(
    source, failures, allowed, clock, outage_before
):
    assert await allowed()
    if outage_before:
        source.status = 503
        clock.ahead = 300
        assert await allowed()
    source.remove_the_key()
    clock.ahead = 310
    await allowed()  # this call starts the refresh that brings the answer
    assert not await allowed()
    assert "last_policy_kept" not in failures()[-1]["details"]
    source.status = 503
    for clock.ahead in (320, 330, 340):
        assert not await allowed()
    assert "last_policy_kept" not in failures()[-1]["details"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 404, 429])
async def test_an_error_status_below_500_denies(source, failures, allowed, status):
    assert await allowed()
    source.status = status
    await allowed()
    assert not await allowed()
    assert failures()[0]["details"] == {"reason": f"{source.kind} fetch failed", "error_type": "HTTPStatusError"}


@pytest.mark.asyncio
async def test_a_changed_policy_replaces_the_kept_one(source, failures, allowed, clock):
    assert await allowed()
    source.status = 503
    clock.ahead = 300
    assert await allowed()
    source.status, source.policy = 200, {"allowed_tools": ["delete_all"]}
    clock.ahead = 310
    await allowed()
    assert [await allowed(), await allowed("delete_all")] == [False, True]


@pytest.mark.asyncio
async def test_a_policy_past_the_maximum_age_is_asked_for_before_the_call(source, failures, allowed, clock):
    """A key that was idle for longer than that: the call waits for the answer and follows it."""
    assert await allowed()
    clock.ahead = 1000
    assert await allowed()
    source.remove_the_key()
    clock.ahead = 2000
    assert not await allowed()


@pytest.mark.asyncio
async def test_a_maximum_age_of_zero_denies_when_the_policy_expires_and_nobody_answers(
    source, failures, allowed, clock, monkeypatch
):
    monkeypatch.setattr(settings, "RBAC_MAX_POLICY_AGE_SECONDS", 0)
    monkeypatch.setattr(settings, "RBAC_CACHE_TTL_SECONDS", 300)
    assert await allowed()
    source.status = 503
    clock.ahead = 290
    assert await allowed()
    clock.ahead = 310
    assert not await allowed()


@pytest.mark.asyncio
async def test_calls_at_the_same_time_ask_a_slow_source_once(source, failures, allowed, monkeypatch):
    monkeypatch.setattr(settings, "RBAC_CACHE_TTL_SECONDS", 300)
    assert await allowed()
    state = app.state.mcp_rbac_state["cache"]
    state[KEY] = (state[KEY][0], 0.0, state[KEY][2])  # due for a refresh
    source.delay = 0.08
    assert await asyncio.gather(*(allowed() for _ in range(10))) == [True] * 10
    assert source.asked == 2
