"""The provider route serves no path under the proxy's own routes, and /v1/mcp/ is the MCP route."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
from llm_shield_proxy.api.webhook import webhook_router
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

KEY = "test-key"
HEADERS = {"X-Shield-Virtual-Key": KEY, "Accept": "text/event-stream", "Mcp-Session-Id": "session-1868a90c"}
UPSTREAM_URL = "http://93.184.216.34/mcp"
MCP_PATHS = ["/v1/mcp", "/v1/mcp/"]
OTHER_METHODS = ["GET", "DELETE", "PUT", "PATCH", "HEAD"]
OWN_PATHS = [
    "/v1/mcp",
    "/v1/guard",
    "/v1/guard/redact",
    "/v1/guard/rehydrate",
    "/v1/guard/rehydrate/stream",
    "/v1/k8s/mutate",
    "/api/v1/audit/pubkey",
    "/health",
    "/healthz",
    "/livez",
    "/readyz",
    "/metrics",
    "/docs",
    "/docs/oauth2-redirect",
    "/redoc",
    "/openapi.json",
]

client = TestClient(app)


class _Policy(BasePolicyResolver):
    async def resolve_policy(self, virtual_key):
        return {"allowed_tools": ["search_docs"]}


@pytest.fixture
def provider(monkeypatch):
    """A stub provider with a provider key; it records every request it gets."""
    seen = []

    def handle(request):
        seen.append(request.url.raw_path.decode())
        return httpx.Response(200, json={"choices": []})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    monkeypatch.setattr(main, "get_http_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "stub-" + "provider-key")
    return seen


@pytest.fixture(autouse=True)
def _caller(monkeypatch):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    app.dependency_overrides[get_mcp_policy_resolver] = _Policy
    yield
    app.dependency_overrides.pop(get_mcp_policy_resolver, None)


def _send(method, path, **kwargs):
    return client.request(method, "http://testserver" + path, headers=HEADERS, **kwargs)


@pytest.mark.parametrize("path", MCP_PATHS)
@pytest.mark.parametrize("method", OTHER_METHODS)
def test_another_method_is_not_allowed(provider, method, path):
    """The MCP specification (Transports, "Listening for Messages from the Server" and "Session
    Management") lets a server without event streams and sessions answer GET and DELETE with 405."""
    response = _send(method, path)
    assert (response.status_code, response.headers["allow"]) == (405, "POST")
    assert provider == []


@pytest.mark.parametrize("path", MCP_PATHS)
@pytest.mark.parametrize("method", ["POST", *OTHER_METHODS])
def test_the_key_is_checked_first(provider, method, path):
    assert client.request(method, path, headers={**HEADERS, "X-Shield-Virtual-Key": "unknown"}).status_code == 401
    assert client.request(method, path).status_code == 401
    assert provider == []


def test_a_trailing_slash_is_the_same_mcp_route(provider, httpx_mock):
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ask kim.lee@upstream-team.com"}]}}
    httpx_mock.add_response(url=UPSTREAM_URL, json=reply, is_reusable=True)

    def call(path, tool):
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {"q": "leave"}}}
        return client.post(path, headers={**HEADERS, "X-Shield-Upstream-URL": UPSTREAM_URL}, json=message)

    plain, slash = (call(path, "search_docs") for path in MCP_PATHS)
    assert plain.status_code == slash.status_code == 200
    assert plain.content == slash.content
    assert b"kim.lee" not in slash.content
    assert len({request.content for request in httpx_mock.get_requests()}) == 1
    assert json.loads(call("/v1/mcp/", "drop_table").content)["error"]["code"] == -32003
    assert len(httpx_mock.get_requests()) == 2
    assert provider == []


def test_a_trailing_slash_keeps_the_cors_headers(provider, monkeypatch):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", "https://app.example.com")
    answers = [client.get(path, headers={**HEADERS, "Origin": "https://app.example.com"}) for path in MCP_PATHS]
    assert [a.headers.get("access-control-allow-origin") for a in answers] == ["https://app.example.com"] * 2


@pytest.mark.parametrize("own", OWN_PATHS)
def test_no_spelling_of_an_own_path_reaches_the_provider(provider, own):
    encoded = own[1:].replace("/", "%2F")
    spellings = [
        own,
        own + "/",
        own + "//",
        own + "/anything",
        own + "?x=1",
        own + ";x",
        own + ";x/anything",
        own + "%2F",
        own + "%252F",
        own + "%20",
        own.upper(),
        "/" + own,
        "/" + encoded,
        "/" + encoded.replace("%", "%25"),
    ]
    if own.startswith("/v1/"):
        spellings += ["/v1" + own, "/api" + own, own.replace("/v1/", "/v1//")]
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "drop_table"}}
    for path in spellings:
        for method in ["POST", *OTHER_METHODS]:
            status = _send(method, path, json=message if method == "POST" else None).status_code
            assert provider == [], (method, path)
            assert status in (200, 400, 404, 405, 503), (method, path, status)


def _paths(routes):
    for route in routes:
        included = getattr(route, "original_router", None)
        yield from _paths(included.routes) if included is not None else [route.path]


def test_every_route_of_the_app_is_covered():
    """A route added later has to be put under one of the families, or name a new one."""
    paths = {path for path in _paths([*app.routes, *webhook_router.routes]) if "{" not in path}
    assert {"/v1/mcp", "/metrics", "/v1/k8s/mutate"} <= paths
    assert [path for path in paths if not main._is_own_path(path)] == []


@pytest.mark.parametrize(
    "path",
    [
        "/v1/chat/completions",
        "/v1/mcp_servers",
        "/v1/mcpx",
        "/v1/guardrails",
        "/v1/files/docs/content",
        "/v1/models/health",
        "/v1/models/mcp",
        "/api/v1/chat/completions",
        "/api/v1/models",
        "/api/tags",
        "/healthcare/v1/models",
        "/mcp",
    ],
)
def test_a_provider_path_still_reaches_the_provider(provider, path):
    assert _send("GET", path).status_code == 200
    assert provider == [path]
