"""With CORS_ALLOWED_ORIGINS set, every API reply to an allowed origin says so, not only the preflight.

A browser asks first (the preflight) and then checks the real reply again: a reply without
`Access-Control-Allow-Origin` is hidden from the page, an error reply too. Covered: each
client API, a whole reply, a stream, each kind of refusal and the last-resort 500. An origin
that is not on the list gets no such header anywhere, also when the provider sends one.
The proxy's own pages, such as /metrics, never name an origin.
"""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from tests.fault_harness import chat_chunk, chat_reply

GOOD = "https://app.example.com"
SECOND = "https://admin.example.com"
BAD = "https://other.example.net"
KEY = "sk-" + "proj-" + "cors-test-key-000001"
VIRTUAL_KEY = "vk-cors-test"
UPSTREAM = "https://api.openai.com/v1/chat/completions"
CHAT = "/v1/chat/completions"
ALLOW = "access-control-allow-origin"

client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", f"{GOOD}, {SECOND}")
    monkeypatch.setattr(settings, "MAX_RETRIES", 0)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None)


def _post(origin: str = GOOD, stream: bool = False, key: str = KEY, path: str = CHAT, **kwargs) -> httpx.Response:
    headers = {"Authorization": f"Bearer {key}", **({"Origin": origin} if origin else {})}
    kwargs.setdefault("json", {"model": "m", "stream": stream, "messages": [{"role": "user", "content": "hello"}]})
    return client.post(path, headers=headers, **kwargs)


def _preflight(origin: str, path: str = CHAT) -> httpx.Response:
    return client.options(path, headers={"Origin": origin, "Access-Control-Request-Method": "POST"})


def _allows(response: httpx.Response, origin: str) -> bool:
    values = response.headers.get_list(ALLOW)
    assert values in ([], [origin]), values
    assert [v.lower() for v in response.headers.get_list("vary", split_commas=True)].count("origin") == 1
    assert "access-control-allow-credentials" not in response.headers
    return bool(values)


def _answer(httpx_mock, stream: bool, **headers: str) -> None:
    if stream:
        httpx_mock.add_response(
            url=UPSTREAM, headers={"content-type": "text/event-stream", **headers},
            content=chat_chunk("ok") + b"data: [DONE]\n\n",
        )
    else:
        httpx_mock.add_response(url=UPSTREAM, json=chat_reply("ok"), headers=headers)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize("origin", [GOOD, SECOND, BAD, "null", GOOD + ".evil.net", GOOD.upper()])
def test_a_provider_reply_names_an_allowed_origin_only(httpx_mock, stream, origin):
    _answer(httpx_mock, stream)
    response = _post(origin, stream)

    assert response.status_code == 200 and "ok" in response.text
    assert _allows(response, origin) is (origin in (GOOD, SECOND))


@pytest.mark.parametrize("path", [CHAT, "/v1/guard/redact", "/v1/guard/rehydrate", "/v1/mcp"])
def test_the_preflight_answers_the_same(path):
    assert _preflight(GOOD, path).status_code == 204
    assert _allows(_preflight(GOOD, path), GOOD) is True
    assert _allows(_preflight(BAD, path), BAD) is False


@pytest.mark.parametrize("path", [CHAT, "/v1/guard/redact"])
def test_an_allowed_page_may_send_the_headers_it_asks_for(path):
    asked = "authorization, X-Stainless-Lang,anthropic-version, bad name, x\u00e9".encode("latin-1")

    def answer(origin: str) -> list:
        response = client.options(path, headers={
            "Origin": origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": asked})
        return response.headers["access-control-allow-headers"].lower().split(", ")

    base = answer(BAD)
    assert answer(GOOD) == [*base, "x-stainless-lang", "anthropic-version"]


def test_a_reply_without_an_origin_still_varies_by_it(httpx_mock):
    """A shared cache must not hand this copy to a browser."""
    _answer(httpx_mock, False)
    assert _allows(_post(""), "") is False


PROVIDER_CORS = {
    "Access-Control-Allow-Origin": "*",
    "access-control-allow-credentials": "true",
    "access-control-allow-methods": "GET, POST",
    "access-control-allow-headers": "*",
    "access-control-expose-headers": "x-request-id",
    "access-control-max-age": "600",
}


def _cors_names(response: httpx.Response) -> list:
    return [name for name in response.headers if name.startswith("access-control-")]


@pytest.mark.parametrize("listed", ["", GOOD, "*"])
@pytest.mark.parametrize("kind", ["json", "stream", "text", "error", "stream error", "get"])
def test_the_providers_cors_answer_is_never_passed_on(httpx_mock, monkeypatch, listed, kind):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", listed)
    headers = {**PROVIDER_CORS, "x-provider": "kept"}
    if kind in ("json", "stream"):
        _answer(httpx_mock, kind == "stream", **headers)
    elif kind == "text":
        httpx_mock.add_response(url=UPSTREAM, text="not json", headers=headers)
    elif kind == "get":
        httpx_mock.add_response(url="https://api.openai.com/v1/models", json={"data": []}, headers=headers)
    else:
        httpx_mock.add_response(url=UPSTREAM, status_code=404, json={"error": {"message": "no"}}, headers=headers)
    if kind == "get":
        response = client.get("/v1/models", headers={"Authorization": f"Bearer {KEY}", "Origin": GOOD})
    else:
        response = _post(GOOD, kind.startswith("stream"))

    assert response.status_code == (404 if "error" in kind else 200)
    assert ("x-provider" in response.headers) is ("error" not in kind)
    assert _cors_names(response) == ([ALLOW] if listed else [])
    assert response.headers.get(ALLOW) == (listed or None)
    assert ("vary" in response.headers) is bool(listed)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
def test_the_providers_own_cors_headers_do_not_decide(httpx_mock, stream):
    own = {**PROVIDER_CORS, "vary": "Accept-Encoding"}
    _answer(httpx_mock, stream, **own)
    _answer(httpx_mock, stream, **own)

    good = _post(GOOD, stream)
    assert _allows(good, GOOD) is True
    assert "Accept-Encoding" in good.headers["vary"]
    assert _allows(_post(BAD, stream), BAD) is False


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream"])
@pytest.mark.parametrize("status", [400, 401, 403, 404, 413, 429, 500, 503])
def test_a_provider_error_can_be_read(httpx_mock, status, stream):
    httpx_mock.add_response(url=UPSTREAM, status_code=status, json={"error": {"message": "no"}}, is_reusable=True)
    for origin in (GOOD, BAD):
        response = _post(origin, stream)
        assert response.status_code == status
        assert _allows(response, origin) is (origin == GOOD)


def _refused_key(monkeypatch):
    return 401, {"key": "not-a-key"}


def _path_not_allowed(monkeypatch):
    return 400, {"path": "/v1/files/%2e%2e/%2e%2e/x"}


def _too_much_text(monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", 3)
    return 413, {}


def _draining(monkeypatch):
    monkeypatch.setattr(proxy_main.app_state, "is_draining", True)
    return 429, {}


def _unexpected_error(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("x")

    monkeypatch.setattr(proxy_main, "provider_key_header", broken)
    return 500, {}


def _guard_without_key(monkeypatch):
    return 401, {"path": "/v1/guard/redact", "key": "wrong", "json": {"texts": ["x"]}}


def _mcp_without_key(monkeypatch):
    return 401, {"path": "/v1/mcp", "key": "wrong", "json": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}}


@pytest.mark.parametrize("origin", [GOOD, BAD])
@pytest.mark.parametrize(
    "refusal",
    [_refused_key, _path_not_allowed, _too_much_text, _draining, _unexpected_error, _guard_without_key,
     _mcp_without_key],
)
def test_the_proxys_own_refusal_can_be_read(monkeypatch, refusal, origin):
    status, call = refusal(monkeypatch)
    response = _post(origin, **call)

    assert response.status_code == status, response.text
    assert _allows(response, origin) is (origin == GOOD)


def test_other_routes_answer_the_same(monkeypatch):
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({VIRTUAL_KEY}))
    for origin in (GOOD, BAD):
        guard = _post(origin, key=VIRTUAL_KEY, path="/v1/guard/redact", json={"texts": ["mail a.b@acme-corp.com"]})
        assert guard.status_code == 200, guard.text
        assert _allows(guard, origin) is (origin == GOOD)


@pytest.mark.parametrize("listed", [f"{GOOD},{SECOND}", "*", f"*,{GOOD}"])
@pytest.mark.parametrize("root", ["", "/gateway"])
@pytest.mark.parametrize("path", ["/metrics", "/livez", "/healthz", "/readyz", "/docs", "/openapi.json"])
def test_the_proxys_own_pages_name_no_origin(monkeypatch, listed, root, path):
    """/metrics shows token use per key id and needs no key by default."""
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", listed)
    behind = TestClient(app, root_path=root, raise_server_exceptions=False)
    reply = behind.get(root + path, headers={"Origin": GOOD})
    preflight = behind.options(root + path, headers={"Origin": GOOD, "Access-Control-Request-Method": "GET"})

    assert reply.status_code in (200, 503), reply.text
    assert "x-content-type-options" in reply.headers
    for response in (reply, preflight):
        assert ALLOW not in response.headers


def test_the_proxys_own_pages_are_the_ones_outside_the_client_apis():
    assert {"/metrics", "/livez", "/readyz", "/docs", "/openapi.json"} <= proxy_main._own_pages()
    assert not [p for p in proxy_main._own_pages() if p.startswith(("/v1/guard", "/v1/mcp"))]


@pytest.mark.parametrize("names", [50, 51, 6000])
def test_a_page_that_asks_for_too_many_headers_is_allowed_none(names):
    asked = ",".join(f"x-h{number}" for number in range(names))
    response = client.options(CHAT, headers={
        "Origin": GOOD, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": asked})

    assert response.status_code == 204
    assert ("x-h49" in response.headers.get("access-control-allow-headers", "")) is (names == 50)
    assert ("access-control-allow-headers" in response.headers) is (names == 50)


def test_long_header_names_count_too():
    asked = ",".join("x-" + "a" * 60 for _ in range(40))
    response = client.options(CHAT, headers={
        "Origin": GOOD, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": asked})
    assert "access-control-allow-headers" not in response.headers


def test_a_listed_origin_may_end_in_a_slash(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", f"{GOOD}/, {SECOND}//")
    httpx_mock.add_response(url=UPSTREAM, json=chat_reply("ok"), is_reusable=True)
    assert _allows(_post(GOOD), GOOD) is True
    assert _allows(_post(SECOND), SECOND) is False


def test_a_star_allows_every_origin_without_credentials(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", "*")
    _answer(httpx_mock, False)
    response = _post(BAD)

    assert response.headers.get_list(ALLOW) == ["*"]
    assert "access-control-allow-credentials" not in response.headers


@pytest.mark.parametrize("origin", ["null", GOOD, ""])
def test_with_the_setting_unset_no_page_is_allowed(httpx_mock, monkeypatch, origin):
    """`Origin: null` is a sandboxed frame or a page opened from a file."""
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", "")
    _answer(httpx_mock, False)
    preflight = client.options(CHAT, headers={"Access-Control-Request-Method": "POST", **({"Origin": origin} if origin else {})})

    assert preflight.status_code == 204
    assert _cors_names(preflight) == ["access-control-allow-methods", "access-control-max-age"]
    assert _cors_names(_post(origin)) == []


@pytest.mark.parametrize("root", ["", "/gateway"])
@pytest.mark.parametrize("route", ["/v1/guard/redact", "/v1/guard/rehydrate", "/v1/guard/rehydrate/stream"])
def test_the_guard_preflight_is_answered_behind_a_root_path(root, route):
    behind = TestClient(app, root_path=root)
    response = behind.options(root + route, headers={"Origin": GOOD, "Access-Control-Request-Method": "POST"})

    assert response.status_code == 204
    assert _allows(response, GOOD) is True


def test_with_the_setting_unset_a_reply_has_no_cors_header(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "CORS_ALLOWED_ORIGINS", "")
    _answer(httpx_mock, False)
    response = _post(GOOD)

    assert ALLOW not in response.headers and "vary" not in response.headers
