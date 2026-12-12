"""A 401 says why in the proxy's log, and only there (since 1.11.0).

LiteLLM shows its user only "returned 401". Up to 1.10 the proxy logged nothing but the
access line, so an operator could not tell a missing key (LLM_SHIELD_PROXY_API_KEY not
exported where LiteLLM runs) from a wrong one. Now one WARNING names the reason: no key
header, or the header name that carried an unknown key. The HTTP answer is the same for
both reasons, the key never reaches a log record, and a flood of refusals writes a bounded
number of lines. HTTP in, no provider called.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Dict, List, Tuple

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import guard_router
from llm_shield_proxy.api.main import app
from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import settings

# Built at run time: a key-shaped value is never one literal here.
GOOD_KEY = "sk-" + "shield-" + "listed-one"
PLANTED = "sk-" + "PLANTED" + "9f3c1e7a5b"
GUARD_ROUTES = {
    "/v1/guard/redact": {"texts": ["a"]},
    "/v1/guard/rehydrate": {"texts": ["a"]},
    "/v1/guard/rehydrate/stream": {"text": "a", "carry": ""},
}
NO_KEY = "no key was sent"


@pytest.fixture
def listed_key(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", GOOD_KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({GOOD_KEY}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False, raising=False)
    monkeypatch.setattr(guard_router, "_limit_log_last", {})
    monkeypatch.setattr(guard_router, "_limit_log_suppressed", {})


def _refusal_lines(caplog) -> List[logging.LogRecord]:
    return [r for r in caplog.records if "refused a request with 401" in r.getMessage()]


def _answer(response) -> Tuple[int, bytes, Dict[str, str]]:
    headers = {k: v for k, v in response.headers.items() if k != "x-request-id"}
    return response.status_code, response.content, headers


@pytest.mark.parametrize("route", sorted(GUARD_ROUTES))
def test_guard_401_is_the_same_answer_and_the_log_names_the_reason(listed_key, caplog, route):
    client = TestClient(app)
    body = GUARD_ROUTES[route]
    with caplog.at_level(logging.DEBUG):
        none = client.post(route, json=body)
        unknown = client.post(route, headers={"x-api-key": PLANTED}, json=body)
    assert none.status_code == 401
    assert _answer(none) == _answer(unknown)
    assert json.loads(none.content) == {
        "error": {
            "message": "Invalid Proxy API Key. Send a key listed in the proxy's VALID_VIRTUAL_KEYS setting.",
            "type": "authentication_error",
        }
    }
    lines = [r.getMessage() for r in _refusal_lines(caplog)]
    assert len(lines) == 2, lines
    assert lines[0].startswith(f"{route} refused a request with 401: {NO_KEY}")
    assert "LLM_SHIELD_PROXY_API_KEY" in lines[0]
    assert lines[1].startswith(f"{route} refused a request with 401: the key sent in header x-api-key")
    assert "is not in VALID_VIRTUAL_KEYS" in lines[1]
    assert all(r.levelno == logging.WARNING for r in _refusal_lines(caplog))


@pytest.mark.parametrize("header", KEY_HEADERS)
def test_no_part_of_a_refused_key_reaches_any_log_record(listed_key, caplog, header):
    client = TestClient(app)
    value = f"Bearer {PLANTED}" if header == "authorization" else PLANTED
    with caplog.at_level(logging.DEBUG):
        for route, body in GUARD_ROUTES.items():
            assert client.post(route, headers={header: value}, json=body).status_code == 401
        assert client.post("/v1/chat/completions", headers={header: value}, json={}).status_code == 401
    lines = [r.getMessage() for r in _refusal_lines(caplog)]
    assert len(lines) == 4 and all(f"header {header} " in line for line in lines), lines
    for record in caplog.records:
        text = record.getMessage() + repr(record.args) + repr(record.__dict__)
        for part in (PLANTED, PLANTED[3:], PLANTED[-8:]):
            assert part not in text, (part, record.getMessage())
    assert not any(str(len(PLANTED)) in line for line in lines)


def test_a_listed_key_writes_no_refusal_line(listed_key, caplog):
    client = TestClient(app)
    with caplog.at_level(logging.DEBUG):
        reply = client.post("/v1/guard/redact", headers={"x-api-key": GOOD_KEY}, json={"texts": ["hi"]})
    assert reply.status_code == 200
    assert _refusal_lines(caplog) == []


def test_two_thousand_refusals_write_a_bounded_number_of_lines(listed_key, caplog):
    """One line per (route, reason) per minute. 2,000 requests over 3 routes and 5 reasons
    (no key, or an unknown key in each of the 4 key headers) write 15 lines."""
    client = TestClient(app)
    reasons = [{}] + [{name: PLANTED} for name in KEY_HEADERS]
    routes = sorted(GUARD_ROUTES)
    with caplog.at_level(logging.WARNING):
        for i in range(2000):
            route = routes[i % 3]
            headers = reasons[(i // 3) % len(reasons)]
            assert client.post(route, headers=headers, json=GUARD_ROUTES[route]).status_code == 401
    assert len(_refusal_lines(caplog)) == 15
    # The next interval says how many were not logged.
    guard_router._limit_log_last.update({k: 0.0 for k in guard_router._limit_log_last})
    with caplog.at_level(logging.WARNING):
        client.post(routes[0], json=GUARD_ROUTES[routes[0]])
    assert "more like this were not logged" in _refusal_lines(caplog)[-1].getMessage()


def _raw_post(path: str, headers: List[Tuple[bytes, bytes]]) -> int:
    """One request straight to the ASGI app: an HTTP client refuses CR and LF in a header."""
    sent: List[dict] = []
    body = b'{"texts": ["a"]}'
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
        "root_path": "", "client": ("127.0.0.1", 5000), "server": ("127.0.0.1", 8000),
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *headers],
    }
    messages = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive() -> dict:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent[0]["status"]


@pytest.mark.parametrize("bad", [b"x\r\nFORGED line", b"x\nFORGED", b"x\x1b[31mFORGED", b"x\x00FORGED"])
def test_control_characters_in_a_key_header_never_reach_a_log_line(listed_key, caplog, bad):
    with caplog.at_level(logging.DEBUG):
        assert _raw_post("/v1/guard/rehydrate", [(b"x-api-key", bad), (b"x-forged\r\nname", bad)]) == 401
    lines = [r.getMessage() for r in _refusal_lines(caplog)]
    assert len(lines) == 1 and "header x-api-key " in lines[0]
    assert not any(c in lines[0] for c in "\r\n\x1b\x00")
    assert not any("FORGED" in r.getMessage() + repr(r.args) for r in caplog.records)


@pytest.mark.parametrize("value", [b"Bearer", b"bearer", b"Basic"])
@pytest.mark.parametrize("path, label", [("/v1/guard/redact", "/v1/guard/redact"), ("/v1/chat/completions", "The proxy route")])
def test_an_auth_scheme_with_no_key_is_logged_as_no_key(listed_key, caplog, value, path, label):
    """`Authorization: Bearer $KEY` with KEY unset reaches the app as `Bearer`: the server
    strips trailing spaces. That is the unset-key case, so the line says no key was sent."""
    with caplog.at_level(logging.DEBUG):
        assert _raw_post(path, [(b"authorization", value)]) == 401
    lines = [r.getMessage() for r in _refusal_lines(caplog)]
    assert len(lines) == 1 and lines[0].startswith(f"{label} refused a request with 401: {NO_KEY}"), lines


def test_proxy_401_is_the_same_answer_and_the_log_names_the_reason(listed_key, caplog):
    client = TestClient(app)
    body = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}
    with caplog.at_level(logging.DEBUG):
        none = client.post("/v1/chat/completions", json=body)
        unknown = client.post("/v1/chat/completions", headers={"x-api-key": PLANTED}, json=body)
    assert none.status_code == 401
    assert _answer(none) == _answer(unknown)
    lines = [r.getMessage() for r in _refusal_lines(caplog)]
    assert len(lines) == 2, lines
    assert lines[0].startswith(f"The proxy route refused a request with 401: {NO_KEY}")
    assert lines[1].startswith("The proxy route refused a request with 401: the key sent in header x-api-key")


def test_an_empty_valid_virtual_keys_is_named_in_the_line(listed_key, caplog, monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset())
    with caplog.at_level(logging.DEBUG):
        assert TestClient(app).post("/v1/guard/redact", headers={"x-api-key": PLANTED}, json={"texts": ["a"]}).status_code == 401
    lines = [r.getMessage() for r in _refusal_lines(caplog)]
    assert len(lines) == 1 and lines[0].endswith("is not in VALID_VIRTUAL_KEYS (VALID_VIRTUAL_KEYS is empty)."), lines
