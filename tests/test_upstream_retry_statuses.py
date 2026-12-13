"""Which provider replies the proxy retries.

Before, every provider 4xx but 400, 401 and 403 was retried three times, so a 404 from a
wrong model name cost four provider calls and seconds of backoff, and a 5xx was retried
even when the provider said x-should-retry: false or asked for a long retry-after. Now a
4xx other than 408 (and 429, which has its own setting) goes back at once; a 408 or 5xx is
retried, following the provider's x-should-retry and retry-after. The stub provider is
pytest-httpx; the client is the ASGI app.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)
UPSTREAM = "https://api.openai.com/v1/chat/completions"
FALLBACK = "https://fallback.example/v1/chat/completions"
CLIENT_KEY = "sk-proj-" + "mock-key-0123456789abcdef"
ERROR = {"error": {"message": "No such model: gpt-test", "type": "invalid_request_error", "code": "model_not_found"}}
STREAMS = pytest.mark.parametrize("stream", [False, True], ids=["non-stream", "stream"])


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
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", True, raising=False)
    monkeypatch.setattr(settings, "MAX_RETRIES", 3, raising=False)
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", None, raising=False)
    monkeypatch.setattr(settings, "RETRY_ON_RATE_LIMIT", False, raising=False)


def _chat(stream: bool, content: str = "hello", **kwargs):
    return client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {CLIENT_KEY}"},
        json={"model": "gpt-test", "stream": stream, "messages": [{"role": "user", "content": content}]},
        **kwargs,
    )


def _ok(httpx_mock, url: str, stream: bool) -> None:
    if stream:
        httpx_mock.add_response(
            method="POST", url=url, headers={"content-type": "text/event-stream"},
            content=b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n',
        )
    else:
        httpx_mock.add_response(method="POST", url=url, json={"id": "c", "choices": [{"message": {"role": "assistant", "content": "ok"}}]})


@STREAMS
@pytest.mark.parametrize("status", [404, 409, 415, 422])
def test_a_client_error_costs_one_provider_call(httpx_mock, sleeps, stream, status):
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=status, is_optional=True, is_reusable=True,
        headers={"x-should-retry": "true", "x-request-id": "req_prov_1"}, json=ERROR,
    )
    response = _chat(stream)

    assert response.status_code == status
    assert response.headers["x-should-retry"] == "true"
    assert response.headers["x-upstream-request-id"] == "req_prov_1"
    error = response.json()["error"]
    assert error["code"] == "model_not_found"
    assert error["message"] == f"Upstream provider answered HTTP {status}: No such model: gpt-test"
    assert len(httpx_mock.get_requests()) == 1
    assert sleeps == [] or max(sleeps) == 0


def test_a_redirect_costs_one_provider_call(httpx_mock, sleeps):
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=301, is_optional=True, is_reusable=True,
        headers={"location": "https://api.openai.com/v2/chat/completions"}, json=ERROR,
    )
    response = _chat(False, follow_redirects=False)

    assert response.status_code == 301
    assert len(httpx_mock.get_requests()) == 1


@STREAMS
def test_a_client_error_that_quotes_the_request_holds_no_caller_value(httpx_mock, monkeypatch, sleeps, stream):
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    email = "jane.doe" + "@example.org"

    def echo(request: httpx.Request) -> httpx.Response:
        quoted = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(404, json={"error": {"message": f"bad input: {quoted}", "code": "c"}})

    httpx_mock.add_callback(echo, method="POST", url=UPSTREAM)
    response = _chat(stream, content=f"mail {email} now")

    assert response.status_code == 404
    assert [email in r.content.decode() for r in httpx_mock.get_requests()] == [False]
    # The relay scrubs the provider's text one way in every mode: no stand-in is restored.
    assert email not in response.text


@STREAMS
@pytest.mark.parametrize("status", [408, 503])
def test_a_408_or_5xx_is_still_retried(httpx_mock, sleeps, stream, status):
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=status, json=ERROR)
    _ok(httpx_mock, UPSTREAM, stream)
    response = _chat(stream)

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 2


@STREAMS
def test_a_5xx_that_keeps_failing_is_retried_max_retries_times(httpx_mock, sleeps, stream):
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=503, is_reusable=True, json=ERROR)
    response = _chat(stream)

    assert response.status_code == 503
    assert len(httpx_mock.get_requests()) == 4


@STREAMS
@pytest.mark.parametrize("status", [408, 503])
def test_x_should_retry_false_is_followed(httpx_mock, sleeps, stream, status):
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=status, is_optional=True, is_reusable=True,
        headers={"x-should-retry": "false"}, json=ERROR,
    )
    response = _chat(stream)

    assert response.status_code == status
    assert response.headers["x-should-retry"] == "false"
    assert len(httpx_mock.get_requests()) == 1


@STREAMS
def test_a_5xx_retry_waits_for_retry_after(httpx_mock, sleeps, stream):
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=503, headers={"retry-after": "10"}, json=ERROR)
    _ok(httpx_mock, UPSTREAM, stream)
    response = _chat(stream)

    assert response.status_code == 200
    assert len(httpx_mock.get_requests()) == 2
    assert max(sleeps) == 10.0


@STREAMS
def test_a_5xx_retry_after_over_the_cap_goes_back_to_the_client(httpx_mock, sleeps, stream):
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=503, is_optional=True, is_reusable=True,
        headers={"retry-after": "30", "retry-after-ms": "30000"}, json=ERROR,
    )
    response = _chat(stream)

    assert response.status_code == 503
    assert response.headers["retry-after"] == "30"
    assert response.headers["retry-after-ms"] == "30000"
    assert response.json()["error"]["code"] == "model_not_found"
    assert len(httpx_mock.get_requests()) == 1
    assert sleeps == [] or max(sleeps) == 0


@STREAMS
def test_the_longest_hold_is_max_retries_waits_of_10_seconds(httpx_mock, sleeps, stream):
    httpx_mock.add_response(
        method="POST", url=UPSTREAM, status_code=503, is_reusable=True, headers={"retry-after": "10"}, json=ERROR,
    )
    response = _chat(stream)

    assert response.status_code == 503
    assert len(httpx_mock.get_requests()) == 4
    assert sleeps == [10.0, 10.0, 10.0]


@STREAMS
def test_a_client_error_still_tries_a_configured_fallback_once(httpx_mock, monkeypatch, sleeps, stream):
    monkeypatch.setattr(settings, "FALLBACK_BASE_URL", "https://fallback.example", raising=False)
    httpx_mock.add_response(method="POST", url=UPSTREAM, status_code=404, json=ERROR)
    _ok(httpx_mock, FALLBACK, stream)
    response = _chat(stream)

    assert response.status_code == 200
    assert [str(r.url) for r in httpx_mock.get_requests()] == [UPSTREAM, FALLBACK]
