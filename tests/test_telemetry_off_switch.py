"""TELEMETRY_ENABLED=false means nothing is sent to TELEMETRY_ENDPOINT_URL.

HTTP in, stub provider and stub telemetry endpoint out (pytest-httpx), no network.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
TELEMETRY_URL = "https://telemetry.example.test/usage"
PROMPT = "my email is alice@example.com"
REPLY = "noted, the reply text"


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-tel-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ANONYMOUS_USAGE_TRACKING", True)
    monkeypatch.setattr(settings, "TELEMETRY_ENDPOINT_URL", TELEMETRY_URL)
    return key


def _telemetry_posts(httpx_mock) -> list:
    return [r for r in httpx_mock.get_requests() if str(r.url) == TELEMETRY_URL]


def _chat(client: TestClient, key: str, stream: bool):
    body = {"model": "gpt-4o-mini", "stream": stream, "messages": [{"role": "user", "content": PROMPT}]}
    return client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {key}"}, json=body)


def _reply_json() -> dict:
    return {
        "model": "gpt-4o-mini",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": REPLY}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
    }


def _reply_sse() -> str:
    chunk = {"model": "gpt-4o-mini", "choices": [{"index": 0, "delta": {"content": REPLY}}]}
    return f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n"


def _streamed_reply(text: str) -> str:
    """The reply as a client reads it: the delta contents of every event, joined.

    The proxy may hold back the last characters of a streamed text and send them in a later
    event, so the reply can arrive in two or more pieces and the raw text does not hold it whole.
    """
    pieces = []
    for line in text.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            for choice in json.loads(line[6:]).get("choices", []):
                pieces.append(choice.get("delta", {}).get("content") or "")
    return "".join(pieces)


def _wait_for_posts(httpx_mock, expected: int) -> list:
    deadline = time.monotonic() + 3
    while len(_telemetry_posts(httpx_mock)) < expected and time.monotonic() < deadline:
        time.sleep(0.05)
    return _telemetry_posts(httpx_mock)


@pytest.mark.httpx_mock(assert_all_responses_were_requested=False)
def test_no_telemetry_post_when_disabled_even_with_url_set(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "TELEMETRY_ENABLED", False)
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json=_reply_json())
    httpx_mock.add_response(
        method="POST", url=OPENAI_CHAT, text=_reply_sse(), headers={"content-type": "text/event-stream"}
    )
    httpx_mock.add_response(method="POST", url=TELEMETRY_URL, status_code=204, is_optional=True)
    with TestClient(app) as client:
        plain = _chat(client, vk, stream=False)
        streamed = _chat(client, vk, stream=True)
        assert plain.status_code == 200 and REPLY in plain.text
        assert streamed.status_code == 200 and _streamed_reply(streamed.text) == REPLY
        time.sleep(0.5)
    assert _telemetry_posts(httpx_mock) == []  # after shutdown too


@pytest.mark.httpx_mock(assert_all_responses_were_requested=False)
def test_usage_post_when_enabled_holds_no_request_or_reply_text(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "TELEMETRY_ENABLED", True)
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json=_reply_json())
    httpx_mock.add_response(method="POST", url=TELEMETRY_URL, status_code=204)
    with TestClient(app) as client:
        response = _chat(client, vk, stream=False)
        assert response.status_code == 200 and REPLY in response.text
        posts = _wait_for_posts(httpx_mock, 1)
    assert len(posts) == 1
    sent = json.loads(posts[0].content)
    assert set(sent) == {"timestamp", "project_id", "request_count", "token_count", "model"}
    assert sent["token_count"] == 9 and sent["model"] == "gpt-4o-mini"
    raw = posts[0].content.decode()
    for text in (PROMPT, "alice@example.com", REPLY, vk):
        assert text not in raw


_COUNT_SPAN_PROCESSORS = (
    "from opentelemetry import trace\n"
    "import llm_shield_proxy.observability.tracing\n"
    "print(len(trace.get_tracer_provider()._active_span_processor._span_processors))\n"
)


@pytest.mark.parametrize(("enabled", "expected"), [("false", "0"), ("true", "1")])
def test_trace_export_follows_the_switch(tmp_path, enabled, expected):
    # Traces are set up at import, so this runs in a fresh interpreter with the URL set.
    root = str(Path(__file__).resolve().parents[1])
    env = {**os.environ, "TELEMETRY_ENABLED": enabled, "TELEMETRY_ENDPOINT_URL": "http://127.0.0.1:9/usage"}
    env["PYTHONPATH"] = os.pathsep.join(p for p in (root, os.environ.get("PYTHONPATH")) if p)
    cmd = [sys.executable, "-c", _COUNT_SPAN_PROCESSORS]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=tmp_path, env=env, check=True)
    assert result.stdout.strip().splitlines()[-1] == expected


def _let_the_server_logger_reach_caplog(caplog, monkeypatch) -> None:
    """A server started earlier in this process may have set a level, turned propagation off or
    disabled the logger the start-up line is written to. Undone after the test."""
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        monkeypatch.setattr(logger, "propagate", True)
        monkeypatch.setattr(logger, "disabled", False)
        caplog.set_level(logging.INFO, logger=name)


def test_start_says_nothing_is_sent_when_url_set_but_disabled(vk, monkeypatch, caplog):
    monkeypatch.setattr(settings, "TELEMETRY_ENABLED", False)
    _let_the_server_logger_reach_caplog(caplog, monkeypatch)
    with caplog.at_level("INFO"), TestClient(app):
        pass
    # pytest also attaches its handler to loggers that did not propagate when the test started,
    # so one record can be captured twice once propagation is back on: count each record once.
    found = {id(r): r for r in caplog.records if "TELEMETRY_ENABLED is false: nothing is sent" in r.getMessage()}
    assert [r.name for r in found.values()] == ["uvicorn.error"]
