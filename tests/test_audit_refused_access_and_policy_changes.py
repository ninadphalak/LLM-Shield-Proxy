"""Audit records for a refused key, a key without a role, a changed policies file and an allowed
tool call. HTTP in, stub server out; the records are read from the durable audit file or, in the
default mode, from the audit log stream."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.observability import audit
from llm_shield_proxy.observability.audit import AuditLogger, get_audit_public_key_info
from llm_shield_proxy.observability.audit_sink import AuditPersistenceError
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

KEY, NO_ROLE, WRONG = "vk-with-role", "vk-without-role", "vk-removed-last-week"
SERVER = "https://93.184.216.34/mcp"
POLICY = "roles:\n  readers: {allowed_tools: [search]}\nvirtual_keys:\n  %s: readers\n"
CHAT = {"model": "m", "messages": [{"role": "user", "content": "hello"}]}
client = TestClient(app, raise_server_exceptions=False)


class _Resolver:
    async def resolve_policy(self, _key: str) -> Dict[str, Any]:
        return {"allowed_tools": ["search"]}


async def _allows(tools: List[str]) -> Dict[str, Any]:
    return {"allowed_tools": tools}


class Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())

    def of(self, event: str) -> List[Dict[str, Any]]:
        AuditLogger.wait_for_pending_output(10)
        return [row for row in map(json.loads, list(self.lines)) if row.get("event") == event]


@pytest.fixture(params=["best_effort", "required"])
def mode(request) -> str:
    return request.param


@pytest.fixture
def records(mode, tmp_path, monkeypatch):
    AuditLogger.wait_for_pending_output(5)
    names = ("_durability", "_durable_sink", "_last_hash", "_sequence", "_chain_id", "_recovered")
    saved = {name: getattr(AuditLogger, name) for name in names}
    AuditLogger._sequence, AuditLogger._chain_id = 0, str(uuid.uuid4())
    AuditLogger.configure_durability(mode, None if mode == "best_effort" else str(tmp_path / "audit.jsonl"), fsync=False)
    monkeypatch.setattr(AuditLogger, "_access_refused", audit._AccessRefusedLimit())
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY, NO_ROLE}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-key")
    for name in ("_flattened_policies", "_policy_role_names", "_policies_loaded", "_policies_mtime", "_policies_path",
                 "_policies_digest", "_policies_problem"):
        monkeypatch.setattr(settings, name, getattr(settings, name))
    settings._policies_digest = ""
    path = tmp_path / "policies.yaml"
    path.write_text(POLICY % KEY, encoding="utf-8")
    monkeypatch.setattr(settings, "POLICIES_FILE_PATH", str(path))
    monkeypatch.setenv("UPSTREAM_MCP_BASE_URL", SERVER)
    app.dependency_overrides[get_mcp_policy_resolver] = _Resolver
    handler = Records()
    stream = logging.getLogger("llm_shield.audit")
    stream.addHandler(handler)
    AuditLogger.log_startup_event()
    settings.reload_policies(force=True)
    try:
        yield handler
    finally:
        AuditLogger.wait_for_pending_output(5)
        stream.removeHandler(handler)
        app.dependency_overrides.pop(get_mcp_policy_resolver, None)
        for name, value in saved.items():
            setattr(AuditLogger, name, value)
        request_policy_ctx.set({})


def _call(tool: str = "search", arguments: Any = None) -> Dict[str, Any]:
    params = {"name": tool, "arguments": arguments or {"q": "weather"}}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


ROUTES = [("/v1/chat/completions", "/{path:path}", CHAT), ("/v1/guard/redact", "/v1/guard/redact", {"texts": ["x"]}),
          ("/v1/mcp", "/v1/mcp", _call())]


def _refused(route: str, reason: str) -> float:
    return REGISTRY.get_sample_value("llm_shield_access_refused_total", {"route": route, "reason": reason}) or 0.0


@pytest.mark.parametrize("path, route, body", ROUTES, ids=["provider", "guard", "mcp"])
@pytest.mark.parametrize("key, status, reason", [(WRONG, 401, "unknown_key"), (None, 401, "no_key"),
                                                 (NO_ROLE, 403, "key_without_role")])
def test_a_refused_request_leaves_one_record(records, path, route, body, key, status, reason):
    before = _refused(route, reason)
    headers = {"X-Request-ID": "refused-1", **({"Authorization": f"Bearer {key}"} if key else {})}
    assert client.post(path, headers=headers, json=body).status_code == status
    (record,) = records.of("ACCESS_REFUSED")
    assert (record["route"], record["reason"], record["status_code"]) == (route, reason, status)
    assert record["virtual_key_id"] == (get_virtual_key_id(key) if key else "anonymous")
    assert record["request_id"] == "refused-1"
    assert record["not_recorded"] == 0
    assert _refused(route, reason) - before == 1
    assert not key or key not in "\n".join(records.lines)


@pytest.mark.parametrize("path, body", [(path, body) for path, _, body in ROUTES], ids=["provider", "guard", "mcp"])
@pytest.mark.parametrize("header, value", [("Authorization", f"bearer {WRONG}"), ("Authorization", f"BEARER  {WRONG} "),
                                           ("x-api-key", WRONG), ("Authorization", WRONG),
                                           ("X-Shield-Virtual-Key", WRONG)])
def test_the_fingerprint_is_of_the_key_the_route_read(records, path, body, header, value):
    """A key has one fingerprint, however it is sent. `no_key` means that the route read none."""
    # Every route reads X-Shield-Virtual-Key and Authorization: Bearer; /v1/mcp reads nothing else.
    read = path != "/v1/mcp" or header == "X-Shield-Virtual-Key" or value.lower().startswith("bearer")
    assert client.post(path, headers={header: value}, json=body).status_code == 401
    (record,) = records.of("ACCESS_REFUSED")
    expected = (get_virtual_key_id(WRONG), "unknown_key") if read else ("anonymous", "no_key")
    assert (record["virtual_key_id"], record["reason"]) == expected


def test_the_path_and_the_address_of_a_refused_request_are_not_recorded(records):
    client.post("/v1/files/ana.lopez@example.com", headers={"Authorization": f"Bearer {WRONG}"}, json=CHAT)
    assert len(records.of("ACCESS_REFUSED")) == 1
    text = "\n".join(records.lines)
    assert "ana.lopez" not in text and "testclient" not in text


def test_an_accepted_request_leaves_no_refusal(records, httpx_mock):
    httpx_mock.add_response(method="POST", json={"choices": []})
    assert client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"}, json=CHAT).status_code == 200
    assert records.of("ACCESS_REFUSED") == []


def test_a_flood_is_capped_and_the_next_record_has_the_number_left_out(records, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(audit.time, "monotonic", lambda: clock[0])
    before = _refused("/{path:path}", "unknown_key")

    def refuse(number: int) -> None:
        for i in range(number):
            headers = {"Authorization": f"Bearer vk-guess-{i}"}
            assert client.post("/v1/chat/completions", headers=headers, json=CHAT).status_code == 401

    refuse(200)
    clock[0] += 59
    refuse(5)
    clock[0] += 1
    refuse(3)
    monkeypatch.undo()  # the clock, before the records are waited for
    counts = [r["not_recorded"] for r in map(json.loads, records.lines) if r.get("event") == "ACCESS_REFUSED"]
    for _ in range(100):
        if len(counts) == 63:
            break
        time.sleep(0.05)
        counts = [r["not_recorded"] for r in map(json.loads, list(records.lines)) if r.get("event") == "ACCESS_REFUSED"]
    assert counts == [0] * 60 + [145, 0, 0]
    assert _refused("/{path:path}", "unknown_key") - before == 208


def test_a_client_that_retries_one_key_does_not_hide_another_refused_key(records):
    for key in [WRONG] * 80 + [None] * 80 + ["vk-other-removed-key"]:
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        assert client.post("/v1/chat/completions", headers=headers, json=CHAT).status_code == 401
    written = records.of("ACCESS_REFUSED")
    assert [r["virtual_key_id"] for r in written] == (
        [get_virtual_key_id(WRONG)] * 5 + ["anonymous"] * 5 + [get_virtual_key_id("vk-other-removed-key")])
    assert sum(r["not_recorded"] for r in written) == 150
    assert len(AuditLogger._access_refused._written) == 3


def test_a_changed_policies_file_is_recorded_with_both_digests(records, tmp_path):
    path = tmp_path / "policies.yaml"

    def digest() -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    first = digest()
    settings.reload_policies()  # no change
    settings.reload_policies(force=True)
    path.write_text(POLICY % NO_ROLE, encoding="utf-8")
    settings.reload_policies()
    second = digest()
    path.write_text("roles: [not, a, mapping]\n", encoding="utf-8")
    settings.reload_policies()  # not put in force
    assert [(r["old_digest"], r["new_digest"]) for r in records.of("POLICY_CHANGED")] == [(None, first), (first, second)]
    assert KEY not in "\n".join(records.lines) and NO_ROLE not in "\n".join(records.lines)


def test_the_start_record_has_the_digest_in_force(records, tmp_path):
    AuditLogger.log_startup_event()
    before, record = records.of("PROXY_STARTUP")
    assert before["policies_digest"] is None
    assert record["policies_digest"] == hashlib.sha256((tmp_path / "policies.yaml").read_bytes()).hexdigest()


def test_an_allowed_tool_call_is_recorded_without_its_arguments(records, httpx_mock):
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"text": "a private result"}}
    httpx_mock.add_response(url=SERVER, json=reply, is_reusable=True)
    headers = {"Authorization": f"Bearer {KEY}", "X-Request-ID": "tool-1"}
    answer = client.post("/v1/mcp", headers=headers, json=_call(arguments={"q": "a private question"}))
    assert answer.json() == reply
    batch = [_call(), _call("shell"), {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}]
    assert client.post("/v1/mcp", headers=headers, json=batch).status_code == 200
    allowed = records.of("mcp_tool_allowed")
    assert len(allowed) == 2
    assert len(records.of("mcp_tool_forbidden")) == 1
    for record in allowed:
        assert record["virtual_key_id"] == get_virtual_key_id(KEY)
        assert record["severity"] == "INFO"
        assert record["details"] == {
            "tool_name": "search", "method": "tools/call", "applied_role_name": "readers", "request_id": "tool-1"}
    text = "\n".join(records.lines)
    assert "private" not in text and KEY not in text


def test_a_tool_name_too_long_to_write_is_recorded_by_its_fingerprint(records, httpx_mock, monkeypatch):
    name = "report_" + "x" * 250
    monkeypatch.setattr(_Resolver, "resolve_policy", lambda self, key: _allows([name]))
    httpx_mock.add_response(url=SERVER, json={"result": {}})
    client.post("/v1/mcp", headers={"Authorization": f"Bearer {KEY}"}, json=_call(name))
    (record,) = records.of("mcp_tool_allowed")
    assert record["details"]["tool_name"] is None
    assert record["details"]["tool_name_fingerprint"] == get_virtual_key_id(name)
    assert record["details"]["tool_name_length"] == 257
    assert name not in "\n".join(records.lines)


def test_a_known_tool_name_is_checked_once(records, httpx_mock, monkeypatch):
    from llm_shield_proxy.api import mcp_router
    from llm_shield_proxy.engines import request_scan

    httpx_mock.add_response(url=SERVER, json={"result": {}}, is_reusable=True)
    real, checked, failing = request_scan.tool_name_for_audit, [], [True]

    def check(name: Any) -> Any:
        checked.append(name)
        return (None, []) if failing[0] else real(name)

    monkeypatch.setattr(request_scan, "tool_name_for_audit", check)
    mcp_router._checked_tool_names.clear()
    for _ in range(4):
        client.post("/v1/mcp", headers={"Authorization": f"Bearer {KEY}"}, json=_call())
        failing[0] = False
    # A check that failed is not kept; the next one is.
    assert [r["details"]["tool_name"] for r in records.of("mcp_tool_allowed")] == [None, "search", "search", "search"]
    assert checked == ["search", "search"]
    assert mcp_router._checked_tool_names.maxsize == 1024


@pytest.mark.parametrize("mode", ["required", "durable"], indirect=True)
def test_a_record_that_cannot_be_written_refuses_the_request(records, httpx_mock, monkeypatch):
    """As for every record of a durable mode: HTTP 500, and nothing is sent."""
    AuditLogger.wait_for_pending_output(5)
    sink = AuditLogger._durable_sink
    real_append = sink.append

    def full(_line: str) -> None:
        raise AuditPersistenceError("disk full")

    monkeypatch.setattr(sink, "append", full)
    wrong = {"Authorization": f"Bearer {WRONG}"}
    for path, _, body in ROUTES:
        assert client.post(path, headers=wrong, json=body).status_code == 500
    assert client.post("/v1/mcp", headers={"Authorization": f"Bearer {KEY}"}, json=_call()).status_code == 500
    assert httpx_mock.get_requests() == []
    monkeypatch.setattr(sink, "append", real_append)
    assert client.post("/v1/chat/completions", headers=wrong, json=CHAT).status_code == 401
    assert [r["not_recorded"] for r in records.of("ACCESS_REFUSED")] == [3]


@pytest.mark.parametrize("mode", ["required"], indirect=True)
@pytest.mark.parametrize("second", ["search", "shell"])
def test_in_a_batch_only_the_call_without_a_record_fails(records, httpx_mock, monkeypatch, second):
    """The disk is full for the second record only."""
    httpx_mock.add_response(url=SERVER, json={"result": {"ran": True}}, is_reusable=True)
    AuditLogger.wait_for_pending_output(5)
    sink = AuditLogger._durable_sink
    real_append, calls = sink.append, []

    def append(line: str) -> None:
        calls.append(line)
        if len(calls) == 2:
            raise AuditPersistenceError("disk full")
        real_append(line)

    monkeypatch.setattr(sink, "append", append)
    batch = [{**_call(tool), "id": number} for number, tool in enumerate(("search", second, "search"), 1)]
    answer = client.post("/v1/mcp", headers={"Authorization": f"Bearer {KEY}"}, json=batch)
    assert answer.status_code == 200
    message = "The audit record of this call could not be written. The call was not sent."
    assert answer.json() == [
        {"id": 1, "result": {"ran": True}},
        {"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": message}},
        {"id": 3, "result": {"ran": True}},
    ]
    assert len(httpx_mock.get_requests()) == 2


@pytest.mark.parametrize("mode", ["required"], indirect=True)
def test_a_batch_says_when_a_call_without_a_record_was_sent(records, httpx_mock, monkeypatch):
    """The server fails, and the disk is full for the record of that failure."""
    httpx_mock.add_response(url=SERVER, status_code=500)
    AuditLogger.wait_for_pending_output(5)
    sink = AuditLogger._durable_sink
    real_append = sink.append

    def append(line: str) -> None:
        if '"mcp_upstream_failure"' in line:
            raise AuditPersistenceError("disk full")
        real_append(line)

    monkeypatch.setattr(sink, "append", append)
    (answer,) = client.post("/v1/mcp", headers={"Authorization": f"Bearer {KEY}"}, json=[_call()]).json()
    message = "The audit record of this call could not be written. The call was sent and may have run."
    assert answer == {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}}
    assert len(httpx_mock.get_requests()) == 1


def test_a_first_policies_file_loaded_during_a_request_does_not_refuse_it(records, httpx_mock, monkeypatch):
    """The reload runs in a thread, so it can fall between two reads of a request. Here the first
    file comes into force right after the request asked whether a policy is active."""
    from llm_shield_proxy.api import main

    httpx_mock.add_response(method="POST", json={"choices": []}, is_reusable=True)
    ask = main._policies_active
    for loads_first in (True, False):
        monkeypatch.setattr(settings, "_flattened_policies", {})
        monkeypatch.setattr(settings, "_policies_loaded", False)

        def interleaved() -> bool:
            if loads_first:
                settings.reload_policies(force=True)
            active = ask()
            settings.reload_policies(force=True)
            return active

        monkeypatch.setattr(main, "_policies_active", interleaved)
        assert client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"}, json=CHAT).status_code == 200
    assert records.of("ACCESS_REFUSED") == []


@pytest.mark.parametrize("mode", ["required"], indirect=True)
def test_a_policy_change_that_cannot_be_recorded_still_applies(records, tmp_path, monkeypatch, caplog):
    def full(_line: str) -> None:
        raise AuditPersistenceError("disk full")

    monkeypatch.setattr(AuditLogger._durable_sink, "append", full)
    (tmp_path / "policies.yaml").write_text(POLICY % NO_ROLE, encoding="utf-8")
    with caplog.at_level(logging.ERROR):
        settings.reload_policies()
    assert set(settings._flattened_policies) == {NO_ROLE}
    assert "its audit record was not written (AuditPersistenceError)" in caplog.text


@pytest.mark.parametrize("mode", ["required"], indirect=True)
def test_the_running_proxy_records_a_policy_change_off_the_event_loop(records, tmp_path, monkeypatch):
    """The record waits for the disk, so the thread that writes it must not be the event loop's."""
    import threading

    threads: List[int] = []
    write = AuditLogger.log_policy_changed

    def noted(*arguments: Any) -> None:
        threads.append(threading.get_ident())
        write(*arguments)

    async def loop_thread() -> int:
        return threading.get_ident()

    monkeypatch.setattr(AuditLogger, "log_policy_changed", noted)
    monkeypatch.setattr(settings, "POLICIES_RELOAD_INTERVAL_SECONDS", 0.05)
    with TestClient(app) as running:
        assert running.portal is not None
        loop = running.portal.call(loop_thread)
        (tmp_path / "policies.yaml").write_text(POLICY % NO_ROLE, encoding="utf-8")
        deadline = time.monotonic() + 10
        while not threads and time.monotonic() < deadline:
            time.sleep(0.02)
    assert len(threads) == 1 and threads[0] != loop


def _tools(tool: str = "search", method: str = "tools/call", **params: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {"name": tool, "arguments": {"q": "x"}}}


LINK_LOCAL = "http://169.254.169.254/x"
OFF_LOOP = {
    "provider 401": ("ACCESS_REFUSED", WRONG, "/v1/chat/completions", CHAT, {}),
    "provider 403": ("ACCESS_REFUSED", NO_ROLE, "/v1/chat/completions", CHAT, {}),
    "guard 401": ("ACCESS_REFUSED", WRONG, "/v1/guard/redact", {"texts": ["x"]}, {}),
    "guard 403": ("ACCESS_REFUSED", NO_ROLE, "/v1/guard/redact", {"texts": ["x"]}, {}),
    "mcp 401": ("ACCESS_REFUSED", WRONG, "/v1/mcp", _tools(), {}),
    "mcp 403": ("ACCESS_REFUSED", NO_ROLE, "/v1/mcp", _tools(), {}),
    "allowed": ("mcp_tool_allowed", KEY, "/v1/mcp", _tools(), {}),
    "server failed": ("mcp_upstream_failure", KEY, "/v1/mcp", _tools(), {"fails": True}),
    "tool forbidden": ("mcp_tool_forbidden", KEY, "/v1/mcp", _tools("shell"), {}),
    "method forbidden": ("mcp_method_forbidden", KEY, "/v1/mcp", _tools(method="tools/list"), {"policy": {}}),
    "resource forbidden": ("mcp_resource_forbidden", KEY, "/v1/mcp", _tools(method="resources/read", uri="file:///x"), {}),
    "url forbidden": ("mcp_egress_policy_violation", KEY, "/v1/mcp", _tools(name="search", arguments={"u": LINK_LOCAL}), {}),
    "scanned url forbidden": ("mcp_egress_policy_violation", KEY, "/v1/mcp",
                              _tools(name="search", arguments={"q": "ana.lopez@example.com"}), {"second_check": True}),
    "server address forbidden": ("mcp_egress_policy_violation", KEY, "/v1/mcp", _tools(), {"server": LINK_LOCAL}),
    "server header refused": ("mcp_egress_policy_violation", KEY, "/v1/mcp", _tools(), {"air_gapped": True}),
    "too many values": ("BLAST_RADIUS_EXCEEDED", KEY, "/v1/mcp", _tools(), {"over_limit": True}),
    "unhandled error": ("UNHANDLED_EXCEPTION", KEY, "/v1/mcp", _tools(), {"crashes": True}),
}


@pytest.mark.parametrize("mode", ["required", "durable"], indirect=True)
@pytest.mark.parametrize("case, batch", [(case, batch) for case in OFF_LOOP for batch in (False, True)
                                         if not batch or OFF_LOOP[case][2] == "/v1/mcp"])  # only it takes a batch
async def test_no_record_is_written_on_the_event_loop(records, httpx_mock, monkeypatch, case, batch):
    """A durable mode waits for the disk. On the event loop that wait would hold up every request."""
    import threading

    from llm_shield_proxy.api import mcp_router
    from llm_shield_proxy.security.egress_guard import EgressPolicyViolationError

    event, key, path, body, setup = OFF_LOOP[case]
    httpx_mock.add_response(url=SERVER, status_code=500 if setup.get("fails") else 200, json={"result": {}}, is_optional=True)
    headers = {"Authorization": f"Bearer {key}"}
    if "server" in setup or "air_gapped" in setup:
        headers["X-Shield-Upstream-URL"] = setup.get("server", SERVER)
    if "air_gapped" in setup:
        monkeypatch.setattr(settings, "AIR_GAPPED_MODE", True)
    if "policy" in setup:
        monkeypatch.setattr(_Resolver, "resolve_policy", lambda self, key: _allows([]))
    if "over_limit" in setup:
        from llm_shield_proxy.security.rate_limit import blast_radius_limiter

        async def refuse(*_arguments: Any) -> bool:
            return False

        monkeypatch.setattr(blast_radius_limiter, "check_blast_radius", refuse)
        monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", True)
        body = _call(arguments={"q": "ana.lopez@example.com"})
    if "crashes" in setup:
        monkeypatch.setattr(mcp_router, "_check_depth", lambda _params: 1 / 0)
    if "second_check" in setup:
        async def scan(_arguments: Any, _policy: Any, checked: Any = None) -> Any:
            if checked is not None:
                raise EgressPolicyViolationError(url=LINK_LOCAL, host="169.254.169.254", reason="test")
            return {}

        monkeypatch.setattr(mcp_router, "scan_arguments", scan)

    written = []
    enqueue = AuditLogger._enqueue_log

    def noted(severity: str, entry: Dict[str, Any]) -> None:
        written.append((entry["event"], threading.get_ident()))
        enqueue(severity, entry)

    monkeypatch.setattr(AuditLogger, "_enqueue_log", noted)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://shield.test") as http:
        await http.post(path, headers=headers, json=[body] if batch else body)
    assert event in [name for name, _ in written]
    assert [name for name, thread in written if thread == threading.get_ident()] == []


@pytest.mark.parametrize("mode", ["required"], indirect=True)
def test_the_chain_with_the_new_records_verifies(records, httpx_mock, tmp_path):
    from llm_shield_proxy.cli import audit_verify_main

    httpx_mock.add_response(url=SERVER, json=httpx.Response(200, json={"result": {}}).json())
    client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {WRONG}"}, json=CHAT)
    client.post("/v1/mcp", headers={"Authorization": f"Bearer {KEY}"}, json=_call())
    (tmp_path / "policies.yaml").write_text(POLICY % NO_ROLE, encoding="utf-8")
    settings.reload_policies()
    written = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["event"] for line in written] == [
        "PROXY_STARTUP", "POLICY_CHANGED", "ACCESS_REFUSED", "mcp_tool_allowed", "POLICY_CHANGED"]
    (tmp_path / "key.pem").write_text(get_audit_public_key_info()["public_key_pem"], encoding="utf-8")
    arguments = ["--audit-log", str(tmp_path / "audit.jsonl"), "--pubkey-file", str(tmp_path / "key.pem")]
    assert audit_verify_main(arguments) == 0
