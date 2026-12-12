"""A provider's rate-limit answer reaches the client as the provider gave it.

Before, a provider 429 (or Anthropic 529) lost `retry-after`, `x-should-retry` and the
rate-limit headers, its error type and code were replaced by `upstream_error` and the HTTP
status, and the proxy retried the same provider three times itself. SDKs and coding agents
that do their own backoff got neither the signal nor the error type, and the provider got
four requests for one. The stub provider here is pytest-httpx; the client is the ASGI app.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)
UPSTREAM = "https://api.openai.com/v1/chat/completions"
ANTHROPIC = "https://api.anthropic.com/v1/messages"
CLIENT_KEY = "sk-proj-mock-key-0123456789abcdef"

RATE_LIMIT_HEADERS = {
    "retry-after": "7",
    "retry-after-ms": "7000",
    "x-should-retry": "true",
    "x-ratelimit-limit-requests": "500",
    "x-ratelimit-remaining-requests": "0",
    "x-ratelimit-reset-requests": "6m0s",
    "x-request-id": "req_provider_0001",
}
OPENAI_429 = {
    "error": {
        "message": "Rate limit reached for gpt-test on requests per min.",
        "type": "requests",
        "param": None,
        "code": "rate_limit_exceeded",
    }
}


@pytest.fixture
def sleeps(monkeypatch):
    """Records the proxy's backoff waits without waiting."""
    seen: list = []
    real_sleep = asyncio.sleep

    async def _sleep(delay, *args, **kwargs):
        seen.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    return seen


@pytest.fixture(autouse=True)
def _retries_on(monkeypatch):
    # The defaults, stated: the old behaviour retried 429 with these.
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True, raising=False)
    monkeypatch.setattr(settings, "MAX_RETRIES", 3, raising=False)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None, raising=False)


def _chat(stream: bool = False, headers: dict | None = None):
    return client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {CLIENT_KEY}", "X-Request-ID": "client-corr-1", **(headers or {})},
        json={"model": "gpt-test", "stream": stream, "messages": [{"role": "user", "content": "hello"}]},
    )


def _messages(stream: bool = False):
    return client.post(
        "/v1/messages",
        headers={"x-api-key": "sk-ant-api03-callers-own-key", "anthropic-version": "2023-06-01"},
        json={"model": "claude-x", "max_tokens": 10, "stream": stream, "messages": [{"role": "user", "content": "hi"}]},
    )


def _ok(httpx_mock, url: str, stream: bool) -> None:
    if stream:
        httpx_mock.add_response(
            method="POST", url=url, headers={"content-type": "text/event-stream"},
            content=b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n',
        )
    else:
        httpx_mock.add_response(
            method="POST", url=url, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]}
        )


@pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])
def test_rate_limit_headers_and_error_type_reach_an_openai_client(httpx_mock, sleeps, stream):
    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM,
        status_code=429,
        headers={**RATE_LIMIT_HEADERS, "set-cookie": "session=abc", "x-internal-route": "pool-7"},
        json=OPENAI_429,
    )
    response = _chat(stream=stream)

    assert response.status_code == 429
    for name, value in RATE_LIMIT_HEADERS.items():
        if name != "x-request-id":
            assert response.headers.get(name) == value, name
    # The proxy's id keeps its header; the provider's id is kept next to it.
    assert response.headers["x-request-id"] == "client-corr-1"
    assert response.headers["x-upstream-request-id"] == "req_provider_0001"
    assert "set-cookie" not in response.headers
    assert "x-internal-route" not in response.headers
    error = response.json()["error"]
    assert error["type"] == "requests"
    assert error["code"] == "rate_limit_exceeded"
    assert error["message"] == "Upstream provider answered HTTP 429: Rate limit reached for gpt-test on requests per min."
    # One request: the client retries, not the proxy.
    assert len(httpx_mock.get_requests()) == 1
    assert sleeps == [] or max(sleeps) == 0


@pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])
def test_an_anthropic_529_keeps_its_shape_and_headers(httpx_mock, monkeypatch, sleeps, stream):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    httpx_mock.add_response(
        method="POST",
        url=ANTHROPIC,
        status_code=529,
        headers={
            "x-should-retry": "true",
            "request-id": "req_011CAnthropic",
            "anthropic-ratelimit-requests-remaining": "0",
            "anthropic-ratelimit-requests-reset": "2026-12-11T10:00:00Z",
        },
        json={"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}},
    )
    response = _messages(stream=stream)

    assert response.status_code == 529
    assert response.headers["x-should-retry"] == "true"
    assert response.headers["request-id"] == "req_011CAnthropic"
    assert response.headers["anthropic-ratelimit-requests-remaining"] == "0"
    assert response.headers["anthropic-ratelimit-requests-reset"] == "2026-12-11T10:00:00Z"
    body = response.json()
    assert body["type"] == "error"
    assert body["error"]["type"] == "overloaded_error"
    assert body["error"]["message"] == "Upstream provider answered HTTP 529: Overloaded"
    assert len(httpx_mock.get_requests()) == 1


def test_a_header_value_with_the_credential_an_at_sign_or_over_128_characters_is_dropped(httpx_mock, sleeps):
    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM,
        status_code=429,
        headers={
            "retry-after": "3",
            "x-ratelimit-key": CLIENT_KEY,
            "x-ratelimit-owner": "jane.doe@example.com",
            "x-ratelimit-note": "x" * 300,
        },
        json=OPENAI_429,
    )
    response = _chat()

    assert response.headers["retry-after"] == "3"
    assert CLIENT_KEY not in str(response.headers)
    assert "jane.doe@example.com" not in str(response.headers)
    assert "x-ratelimit-note" not in response.headers


def test_the_pass_through_routes_forward_them_too(httpx_mock):
    httpx_mock.add_response(
        method="GET", url="https://api.openai.com/v1/models", status_code=429, headers=RATE_LIMIT_HEADERS, json=OPENAI_429
    )
    response = client.get("/v1/models", headers={"Authorization": f"Bearer {CLIENT_KEY}"})

    assert response.status_code == 429
    assert response.headers["retry-after"] == "7"
    assert response.headers["x-should-retry"] == "true"
    assert response.json()["error"]["code"] == "rate_limit_exceeded"


@pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])
def test_a_successful_reply_keeps_the_providers_request_id(httpx_mock, stream):
    sse = b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'
    httpx_mock.add_response(
        method="POST",
        url=UPSTREAM,
        headers={"x-request-id": "req_provider_0002", **({"content-type": "text/event-stream"} if stream else {})},
        content=sse if stream else b'{"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]}',
    )
    response = _chat(stream=stream)

    assert response.status_code == 200
    assert response.headers["x-request-id"] == "client-corr-1"
    assert response.headers["x-upstream-request-id"] == "req_provider_0002"


def test_a_provider_request_id_holding_the_configured_key_is_dropped(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-configured-provider-key-1234", raising=False)
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, headers={"x-request-id": "sk-configured-provider-key-1234"},
        json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]},
    )
    response = _chat()

    assert response.headers["x-request-id"] == "client-corr-1"
    assert "x-upstream-request-id" not in response.headers
    assert "sk-configured-provider-key-1234" not in str(response.headers)


def test_the_1_8_0_reply_can_be_brought_back(httpx_mock, monkeypatch, sleeps):
    monkeypatch.setattr(settings, "HIDE_UPSTREAM_RATE_LIMIT_HEADERS", True, raising=False)
    monkeypatch.setattr(settings, "UPSTREAM_ERROR_GENERIC_TYPE", True, raising=False)
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", True, raising=False)
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=429, is_reusable=True,
        headers={k: v for k, v in RATE_LIMIT_HEADERS.items() if not k.startswith("retry-after")}, json=OPENAI_429,
    )
    response = _chat()

    assert response.status_code == 429
    assert "x-should-retry" not in response.headers
    assert "x-ratelimit-remaining-requests" not in response.headers
    error = response.json()["error"]
    assert error["type"] == "upstream_error"
    assert error["code"] == 429
    assert error["upstream"] == {"type": "requests", "code": "rate_limit_exceeded"}
    assert len(httpx_mock.get_requests()) == 4


@pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])
def test_a_configured_retry_waits_for_retry_after(httpx_mock, monkeypatch, sleeps, stream):
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", True, raising=False)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1, raising=False)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=429, headers={"retry-after": "7"}, json=OPENAI_429)
    _ok(httpx_mock, UPSTREAM, stream)
    response = _chat(stream=stream)

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 2
    assert 7 <= max(sleeps) < 8


@pytest.mark.parametrize(
    "retry_headers, low, high",
    [
        ({"retry-after-ms": "7000"}, 7, 7.01),
        ({"retry-after-ms": "soon", "retry-after": "7"}, 7, 7.01),
        ({"retry-after": "not a time"}, 0, 0.51),
        ({}, 0, 0.51),
    ],
    ids=["ms", "bad-ms-then-seconds", "unreadable", "absent"],
)
def test_the_wait_reads_each_retry_after_form(httpx_mock, monkeypatch, sleeps, retry_headers, low, high):
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", True, raising=False)
    monkeypatch.setattr(settings, "MAX_RETRIES", 1, raising=False)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=429, headers=retry_headers, json=OPENAI_429)
    _ok(httpx_mock, UPSTREAM, False)
    assert _chat().status_code == 200
    assert low <= max(sleeps) < high


def test_a_retry_after_longer_than_the_proxy_waits_goes_back_to_the_client(httpx_mock, monkeypatch, sleeps):
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", True, raising=False)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=429, headers={"retry-after": "600"}, json=OPENAI_429)
    response = _chat()

    assert response.status_code == 429
    assert response.headers["retry-after"] == "600"
    assert len(httpx_mock.get_requests()) == 1


@pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])
def test_failover_on_429_stays_as_configured(httpx_mock, monkeypatch, sleeps, stream):
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", "https://fallback.example", raising=False)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=429, headers=RATE_LIMIT_HEADERS, json=OPENAI_429)
    _ok(httpx_mock, "https://fallback.example/v1/chat/completions", stream)
    response = _chat(stream=stream)

    assert response.status_code == 200
    urls = [str(r.url) for r in httpx_mock.get_requests()]
    assert urls == [UPSTREAM, "https://fallback.example/v1/chat/completions"]


def test_a_server_error_is_still_retried(httpx_mock, sleeps):
    """Normal traffic is unchanged: a 500 is retried as before."""
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=500, json={"error": {"message": "boom", "type": "server_error"}})
    httpx_mock.add_response(method="POST", url=UPSTREAM, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]})
    response = _chat()

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 2
