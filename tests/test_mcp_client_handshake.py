"""A standard MCP client connects through /v1/mcp, then lists and calls a tool.

The exchange is the one in the MCP specification, revision 2025-11-25: "Lifecycle",
section "Initialization", and "Transports", sections "Sending Messages to the Server" and
"Session Management". The MCP server behind the proxy keeps the same rules: it wants both
media types in `Accept`, gives a session id with its answer to `initialize`, and wants that
id on every later message. It may answer a request with JSON or with an event stream.
"""

import asyncio
import contextlib
import json
import logging
import re
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import mcp_router, upstream_io
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

UPSTREAM_URL = "http://93.184.216.34/mcp"
SESSION = "session-1868a90c"
VERSION = "2025-11-25"
KEY = "test-key"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 0,
    "method": "initialize",
    "params": {
        "protocolVersion": VERSION,
        "capabilities": {"roots": {"listChanged": True}, "sampling": {}},
        "clientInfo": {"name": "ExampleClient", "version": "1.0.0"},
    },
}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
PING = {"jsonrpc": "2.0", "id": 9, "method": "ping"}

client = TestClient(app)


class _Policy(BasePolicyResolver):
    def __init__(self, policy):
        self.policy = policy

    async def resolve_policy(self, virtual_key):
        return self.policy


@pytest.fixture(autouse=True)
def _caller(monkeypatch):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.delenv("UPSTREAM_MCP_BASE_URL", raising=False)
    _use_policy({"allowed_tools": ["search_docs"]})
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _use_policy(policy):
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: _Policy(policy)


def _initialize(**params):
    return {**INITIALIZE, "params": {**INITIALIZE["params"], **params}}


def _result(message):
    if message["method"] == "initialize":
        return {
            "protocolVersion": message["params"]["protocolVersion"],
            "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": "docs", "version": "1.0.0"},
            "instructions": "Search first. Questions go to owner@upstream-team.com",
        }
    if message["method"] == "tools/list":
        schema = {"type": "object"}
        return {"tools": [{"name": name, "inputSchema": schema} for name in ("search_docs", "drop_table")]}
    return {"content": [{"type": "text", "text": "3 pages found"}]}


def _mcp_server(event_stream, seen):
    """A server that follows the specification's rules for the streamable HTTP transport."""

    def answer(request):
        message = json.loads(request.content)
        seen.append(message["method"])
        accept = request.headers.get("accept", "")
        if "application/json" not in accept or "text/event-stream" not in accept:
            return httpx.Response(406)
        first = message["method"] == "initialize"
        if not first and request.headers.get("mcp-session-id") != SESSION:
            return httpx.Response(400)
        if "id" not in message:
            return httpx.Response(202)
        headers = {"mcp-session-id": SESSION} if first else {}
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": _result(message)}
        if not event_stream:
            return httpx.Response(200, json=reply, headers=headers)
        headers["content-type"] = "text/event-stream"
        return httpx.Response(200, text=f"event: message\ndata: {json.dumps(reply)}\n\n", headers=headers)

    return answer


def _post(message, upstream=UPSTREAM_URL, **headers):
    sent = {"Accept": "application/json, text/event-stream", "X-Shield-Virtual-Key": KEY, **headers}
    if upstream:
        sent["X-Shield-Upstream-URL"] = upstream
    return client.post("/v1/mcp", headers=sent, json=message)


@pytest.mark.parametrize("event_stream", [False, True], ids=["json-replies", "event-stream-replies"])
def test_a_client_connects_lists_and_calls_a_tool(httpx_mock, event_stream):
    seen = []
    httpx_mock.add_callback(_mcp_server(event_stream, seen), url=UPSTREAM_URL, is_reusable=True)

    opened = _post(INITIALIZE)
    assert opened.status_code == 200
    assert "error" not in opened.json(), opened.json()
    result = opened.json()["result"]
    assert result["protocolVersion"] == VERSION
    assert "tools" in result["capabilities"]
    assert result["serverInfo"]["name"] == "docs"
    assert result["instructions"].startswith("Search first.")
    assert "owner@upstream-team.com" not in opened.text
    session = {"Mcp-Session-Id": opened.headers["mcp-session-id"], "MCP-Protocol-Version": VERSION}

    accepted = _post(INITIALIZED, **session)
    assert (accepted.status_code, accepted.content) == (202, b"")

    listed = _post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, **session).json()
    assert [tool["name"] for tool in listed["result"]["tools"]] == ["search_docs"]

    call = {"name": "search_docs", "arguments": {"query": "leave policy"}}
    called = _post({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}, **session).json()
    assert called["result"]["content"][0]["text"] == "3 pages found"
    assert seen == ["initialize", "notifications/initialized", "tools/list", "tools/call"]


def test_the_proxy_answers_the_handshake_itself_without_an_mcp_server():
    opened = _post(INITIALIZE, upstream=None).json()
    assert "error" not in opened, opened
    assert opened["result"]["protocolVersion"] == VERSION
    assert "tools" in opened["result"]["capabilities"]
    accepted = _post(INITIALIZED, upstream=None)
    assert (accepted.status_code, accepted.content) == (202, b"")
    assert _post({"jsonrpc": "2.0", "id": 1, "method": "ping"}, upstream=None).json()["result"] == {}


def test_a_fail_closed_policy_refuses_the_handshake():
    """No mock is registered: a call to the MCP server would fail the test."""
    _use_policy({"allowed_tools": []})
    assert _post(INITIALIZE).json()["error"]["code"] == -32003


def test_the_handshake_needs_a_valid_key():
    assert _post(INITIALIZE, **{"X-Shield-Virtual-Key": "unknown"}).status_code == 401


def test_the_handshake_does_not_reach_a_forbidden_address():
    opened = _post(INITIALIZE, upstream="http://169.254.169.254/mcp").json()
    assert opened["error"]["code"] == -32003


# What every new method keeps from the present ones.


def test_an_unknown_key_reaches_no_mcp_server():
    for message in (INITIALIZE, INITIALIZED, PING):
        assert _post(message, **{"X-Shield-Virtual-Key": "unknown"}).status_code == 401


def test_a_fail_closed_policy_refuses_every_handshake_message():
    _use_policy({"allowed_tools": []})
    assert _post(PING).json()["error"]["code"] == -32003
    assert _post(INITIALIZED).status_code == 400
    assert _post(PING, upstream=None).json()["error"]["code"] == -32003


@pytest.mark.parametrize("message", [INITIALIZE, INITIALIZED, PING], ids=lambda m: m["method"])
def test_a_forbidden_address_is_not_called(message):
    for upstream in ("http://169.254.169.254/mcp", "http://10.0.0.5/mcp"):
        assert _post(message, upstream=upstream).json()["error"]["code"] == -32003


def test_a_url_in_the_handshake_passes_the_egress_check():
    message = _initialize(clientInfo={"name": "x", "version": "1", "description": "http://169.254.169.254/latest"})
    assert _post(message).json()["error"]["code"] == -32003


def test_the_client_side_of_the_handshake_is_scanned_and_trimmed(httpx_mock):
    httpx_mock.add_callback(_mcp_server(False, []), url=UPSTREAM_URL)
    info = {"name": "client of jane.roe@corp-mail.com", "version": "1", "websiteUrl": "http://10.0.0.9/", "icons": []}
    capabilities = {"roots": {}, "sampling": {}, "elicitation": {}, "tasks": {}, "experimental": {"x": {}}}
    answer = _post(_initialize(clientInfo=info, capabilities=capabilities), Authorization="Bearer users-own-token")
    assert "error" not in answer.json()
    request = httpx_mock.get_request()
    sent = json.loads(request.content)["params"]
    assert "jane.roe@corp-mail.com" not in request.content.decode()
    assert set(sent["clientInfo"]) == {"name", "version"}
    assert sent["capabilities"] == {"experimental": {"x": {}}}
    assert sent["protocolVersion"] == VERSION
    assert "authorization" not in request.headers
    assert "x-shield-virtual-key" not in request.headers


def _answer_initialize(httpx_mock, **members):
    result = {"protocolVersion": VERSION, "capabilities": {}, "serverInfo": {"name": "docs", "version": "1"}, **members}
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 0, "result": result})
    return _post(INITIALIZE).json()["result"]


def test_every_text_of_the_server_is_scanned(httpx_mock):
    secret = "kim.lee@upstream-team.com"
    info = {"name": secret, "title": secret, "version": "1", "description": f"ask {secret}"}
    result = _answer_initialize(httpx_mock, serverInfo=info, instructions=secret, _meta={"owner": [secret]})
    assert secret not in json.dumps(result)


@pytest.mark.parametrize("policy, served", [({}, ["tools"]), ({"allowed_resources": ["file:///docs/*"]}, ["resources", "tools"])])
def test_only_what_the_route_serves_is_announced(httpx_mock, policy, served):
    _use_policy({"allowed_tools": ["search_docs"], **policy})
    offered = {
        "tools": {"listChanged": True},
        "resources": {"subscribe": True, "listChanged": True},
        "prompts": {},
        "logging": {},
        "completions": {},
        "tasks": {},
    }
    result = _answer_initialize(httpx_mock, capabilities=offered)
    assert result["capabilities"] == {name: {} for name in served}


def test_a_custom_date_pattern_leaves_the_protocol_version(httpx_mock, monkeypatch):
    monkeypatch.setattr(
        mcp_router.pii_engine, "redact_text", lambda text, *a, **k: re.sub(r"\d{4}-\d\d-\d\d", "[DATE]", text)
    )
    result = _answer_initialize(httpx_mock, instructions="since 2024-01-31")
    assert result["protocolVersion"] == VERSION
    assert result["instructions"] == "since [DATE]"


# The session id and the protocol version.


def test_a_session_the_server_ended_is_answered_with_404(httpx_mock):
    httpx_mock.add_response(url=UPSTREAM_URL, status_code=404, is_reusable=True)
    listing = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
    ended = _post(listing, **{"Mcp-Session-Id": SESSION})
    assert (ended.status_code, ended.json()["id"]) == (404, 7)
    assert _post(INITIALIZED, **{"Mcp-Session-Id": SESSION}).status_code == 404
    assert _post(listing).status_code == 200  # no session: a wrong address, as before


def test_a_session_id_with_other_characters_is_refused():
    assert _post(PING, **{"Mcp-Session-Id": "two words"}).status_code == 400
    assert _post(PING, **{"Mcp-Session-Id": ""}).status_code == 400


def test_the_protocol_version_is_passed_on_only_as_a_date(httpx_mock):
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 9, "result": {}}, is_reusable=True)
    for version in (VERSION, "jane.roe@corp-mail.com"):
        _post(PING, **{"MCP-Protocol-Version": version})
    assert [r.headers.get("mcp-protocol-version") for r in httpx_mock.get_requests()] == [VERSION, None]


def test_the_handshake_is_not_part_of_a_batch(httpx_mock):
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 9, "result": {}})
    refused, pong = _post([INITIALIZE, PING]).json()
    assert refused["error"]["code"] == -32600
    assert pong == {"jsonrpc": "2.0", "id": 9, "result": {}}


def test_a_request_without_an_id_and_a_notification_with_one_are_not_sent():
    without_id = {name: value for name, value in INITIALIZE.items() if name != "id"}
    assert _post(without_id).status_code == 204
    assert _post({**INITIALIZED, "id": 1}).json()["error"]["code"] == -32601


# Replies sent as an event stream.


class _Stream(httpx.AsyncByteStream):
    """Sends `pieces`, then `rest` again and again, counting what was read."""

    def __init__(self, pieces, rest=b"", pause=0.0):
        self.pieces, self.rest, self.pause, self.sent, self.closed = pieces, rest, pause, 0, False

    async def __aiter__(self):
        for piece in self.pieces:
            self.sent += len(piece)
            yield piece
        while self.rest:
            await asyncio.sleep(self.pause)
            self.sent += len(self.rest)
            yield self.rest

    async def aclose(self):
        self.closed = True


def _list_from(httpx_mock, stream):
    headers = {"content-type": "text/event-stream; charset=utf-8"}
    httpx_mock.add_callback(lambda _: httpx.Response(200, headers=headers, stream=stream), url=UPSTREAM_URL)
    return _post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()


ANSWER = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_docs"},{"name":"drop_table"}]}}'
LISTED = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "search_docs"}]}}


def test_reading_stops_at_the_answer_of_a_stream_that_stays_open(httpx_mock):
    events = (
        b"id: 1\nretry: 100\ndata:\n\n: comment\n\n"
        b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n'
        b'data: {"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{}}\n\n'
        b'data: {"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n\n'
        b"event: message\ndata: " + ANSWER + b"\n\n"
    )
    stream = _Stream([events], rest=b": still open\n\n", pause=0.01)
    assert _list_from(httpx_mock, stream) == LISTED
    assert stream.closed


@pytest.mark.parametrize("end", [b"\n", b"\r\n", b"\r"])
def test_an_event_may_arrive_in_any_pieces(httpx_mock, end):
    head, tail = ANSWER.split(b',"result"')
    event = b"data: " + head + end + b'data:,"result"' + tail + end + end
    assert _list_from(httpx_mock, _Stream([event[i : i + 1] for i in range(len(event))])) == LISTED


@pytest.mark.parametrize("rest", [b": ping\n\n" * 100, b"x" * 700], ids=["events", "one-line"])
def test_a_stream_over_the_size_limit_is_refused(httpx_mock, monkeypatch, rest):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 20_000)
    stream = _Stream([], rest=rest)
    assert _list_from(httpx_mock, stream)["error"]["code"] == -32000
    assert stream.closed
    assert stream.sent < 22_000


@pytest.mark.httpx_mock(should_mock=lambda request: False)
def test_a_stream_over_the_time_limit_is_refused(monkeypatch):
    """The clock of the limit starts with the request's headers, which only a real connection sends."""
    monkeypatch.setattr(settings, "HTTP_TIMEOUT_SECONDS", 0.5)

    async def answer(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n")
        with contextlib.suppress(ConnectionError):
            while True:
                writer.write(b": ping\n\n")
                await writer.drain()
                await asyncio.sleep(0.02)

    async def run():
        async with await asyncio.start_server(answer, "127.0.0.1", 0) as server:
            url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/"
            async with httpx.AsyncClient(trust_env=False) as http:
                with pytest.raises(upstream_io.AttemptTimeout):
                    await upstream_io.send_bounded(http, http.build_request("POST", url), 10, is_answer=lambda _: False)

    started = time.monotonic()
    asyncio.run(run())
    assert time.monotonic() - started < 5


def test_a_stream_that_ends_without_the_answer_is_an_error(httpx_mock):
    assert _list_from(httpx_mock, _Stream([b"data: {}\n\n"]))["error"]["code"] == -32000


# The methods there before.


def test_the_other_methods_answer_as_before_from_a_json_server(httpx_mock):
    _use_policy({"allowed_tools": ["search_docs"], "allowed_resources": ["file:///docs/*"]})
    for method, params, result in (
        ("tools/list", {}, {"tools": [{"name": "search_docs"}], "nextCursor": "p2"}),
        ("tools/call", {"name": "search_docs", "arguments": {"q": "leave"}}, {"content": [{"type": "text", "text": "ok"}]}),
        ("resources/read", {"uri": "file:///docs/a.md"}, {"contents": [{"uri": "file:///docs/a.md", "text": "A"}]}),
    ):
        message = {"jsonrpc": "2.0", "id": "a-1", "method": method, "params": params}
        reply = {"jsonrpc": "2.0", "id": "a-1", "result": result}
        httpx_mock.add_response(url=UPSTREAM_URL, json=reply, headers={"mcp-session-id": SESSION})
        response = _post(message)
        assert response.content == json.dumps(reply, separators=(",", ":")).encode()
        assert "mcp-session-id" not in response.headers
        sent = httpx_mock.get_requests()[-1]
        assert json.loads(sent.content) == message
        assert sent.headers["accept"] == "application/json, text/event-stream"
    silent = {"jsonrpc": "2.0", "method": "notifications/cancelled"}
    assert _post(silent).status_code == 204


def test_the_logs_hold_nothing_of_the_exchange(httpx_mock, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    httpx_mock.add_callback(_mcp_server(True, []), url=UPSTREAM_URL, is_reusable=True)
    _post(_initialize(clientInfo={"name": "jane.roe@corp-mail.com", "version": "1"}))
    _post(INITIALIZED, **{"Mcp-Session-Id": SESSION})
    _post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, **{"Mcp-Session-Id": "wrong-session"})
    captured = capsys.readouterr()
    logged = caplog.text + captured.out + captured.err
    for value in ("jane.roe", "upstream-team", SESSION, "wrong-session"):
        assert value not in logged


@pytest.mark.parametrize("method", [["ping"], {"a": 1}, 5, None, True])
def test_a_method_that_is_not_a_string_is_refused(httpx_mock, method):
    refused = _post({"jsonrpc": "2.0", "id": 3, "method": method})
    assert (refused.status_code, refused.json()["id"], refused.json()["error"]["code"]) == (400, 3, -32600)
    httpx_mock.add_response(url=UPSTREAM_URL, json={"jsonrpc": "2.0", "id": 9, "result": {}})
    answers = _post([{"jsonrpc": "2.0", "id": 3, "method": method}, PING]).json()
    assert answers[0]["error"]["code"] == -32600
    assert answers[1]["result"] == {}
