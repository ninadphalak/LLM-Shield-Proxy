"""Tools on the OpenAI-to-Claude conversion path are not translated, and the proxy says so.

A chat/completions request bound for an Anthropic host is converted into the Messages
format. The conversion keeps the messages' text and a few settings. It does not translate
`tools`, `tool_choice` or the older `functions` field, so the model never sees them and
cannot call them. The request still goes up and is answered as before. The proxy now logs
one WARNING per process when such a request carries tools, with no request text in it.
A native /v1/messages request keeps its tools and logs nothing.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.adapters import anthropic_adapter
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

ANTHROPIC = "https://api.anthropic.com"
EMAIL = "keanu.akana@example.com"
TOKEN = re.compile(r"\[EMAIL_\d+\]")
# Built at run time: a key-shaped literal is not written into the repository.
CALLER_KEY = "sk-" + "ant-" + "api03-" + "callers-test-key"
HEADERS = {"Authorization": "Bearer " + CALLER_KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
LOGGER = "llm_shield_proxy.adapters.anthropic_adapter"
TOOL_NAME = "lookup_customer_record"
TOOL_DESCRIPTION = "Find the customer record for an e-mail address"


@pytest.fixture(autouse=True)
def _anthropic_upstream(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", ANTHROPIC)
    monkeypatch.setattr(anthropic_adapter, "_tools_warning_logged", False)


def _openai_tools() -> List[Dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": TOOL_NAME,
                "description": TOOL_DESCRIPTION,
                "parameters": {"type": "object", "properties": {"email": {"type": "string"}}},
            },
        }
    ]


def _chat(extra: Dict[str, Any], stream: bool = False) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "model": "claude-sonnet-4-5",
        "messages": [{"role": "user", "content": f"Look up {EMAIL}"}],
        **extra,
    }
    if stream:
        body["stream"] = True
    return body


def _anthropic_reply(request: httpx.Request) -> httpx.Response:
    sent = json.loads(request.content)
    token = TOKEN.search(request.content.decode())
    text = f"Found {token.group(0) if token else 'nobody'}."
    if sent.get("stream"):
        events = [
            {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": [], "usage": {"input_tokens": 3, "output_tokens": 0}}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 4}},
            {"type": "message_stop"},
        ]
        raw = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=raw)
    return httpx.Response(
        200,
        json={
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-5",
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 3, "output_tokens": 4},
        },
    )


def _stub(httpx_mock, sent: List[Dict[str, Any]], url: str = ANTHROPIC + "/v1/messages") -> None:
    def callback(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return _anthropic_reply(request)

    httpx_mock.add_callback(callback, method="POST", url=url, is_reusable=True)


def _tool_warnings(caplog) -> List[logging.LogRecord]:
    return [r for r in caplog.records if r.name == LOGGER and r.levelno == logging.WARNING]


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param({"tools": _openai_tools(), "tool_choice": "auto"}, id="tools"),
        pytest.param({"functions": [_openai_tools()[0]["function"]]}, id="legacy-functions"),
    ],
)
@pytest.mark.parametrize("stream", [False, True], ids=["json", "streamed"])
def test_a_converted_request_with_tools_logs_one_warning_without_request_text(httpx_mock, caplog, extra, stream):
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        first = client.post("/v1/chat/completions", headers=HEADERS, json=_chat(extra, stream))
        second = client.post("/v1/chat/completions", headers=HEADERS, json=_chat(extra, stream))

    # The requests are answered as before: the warning does not change the traffic.
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert EMAIL in first.text and EMAIL in second.text
    assert len(sent) == 2
    for body in sent:
        assert "tools" not in body and "tool_choice" not in body and "functions" not in body
        assert EMAIL not in json.dumps(body)

    warnings = _tool_warnings(caplog)
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    message = warnings[0].getMessage()
    assert "tools" in message and "/v1/messages" in message
    # The advice must not point back at what was just converted: /v1/messages helps only with
    # every-route conversion off, and an OpenAI-compatible endpoint only when not converted.
    assert "ANTHROPIC_ADAPTER_ALL_ROUTES off" in message
    assert "unconverted" in message
    for request_text in (EMAIL, TOOL_NAME, TOOL_DESCRIPTION, "Look up", "[EMAIL_"):
        assert request_text not in message


@pytest.mark.parametrize("stream", [False, True], ids=["json", "streamed"])
def test_a_converted_request_without_tools_logs_nothing_and_goes_up_as_before(httpx_mock, caplog, stream):
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        response = client.post("/v1/chat/completions", headers=HEADERS, json=_chat({"tools": []}, stream))

    assert response.status_code == 200, response.text
    assert EMAIL in response.text
    expected: Dict[str, Any] = {"model": "claude-sonnet-4-5", "max_tokens": 4096}
    if stream:
        expected["stream"] = True
    expected["messages"] = [{"role": "user", "content": "Look up [EMAIL_1]"}]
    assert sent == [expected]
    assert _tool_warnings(caplog) == []


def test_a_native_messages_request_keeps_its_tools_and_logs_nothing(httpx_mock, caplog):
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)
    tools = [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "input_schema": {"type": "object"}}]

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        response = client.post(
            "/v1/messages",
            headers={"x-api-key": CALLER_KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "tools": tools,
                "messages": [{"role": "user", "content": f"Look up {EMAIL}"}],
            },
        )

    assert response.status_code == 200, response.text
    assert sent[0]["tools"] == tools
    assert _tool_warnings(caplog) == []


def test_with_every_route_converted_a_native_request_with_tools_logs_the_warning(httpx_mock, caplog, monkeypatch):
    """ANTHROPIC_ADAPTER_ALL_ROUTES converts /v1/messages too, so its tools are dropped as well."""
    monkeypatch.setattr(settings, "ANTHROPIC_ADAPTER_ALL_ROUTES", True)
    sent: List[Dict[str, Any]] = []
    _stub(httpx_mock, sent)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        response = client.post(
            "/v1/messages",
            headers={"x-api-key": CALLER_KEY, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "tools": [{"name": TOOL_NAME, "description": TOOL_DESCRIPTION, "input_schema": {"type": "object"}}],
                "messages": [{"role": "user", "content": f"Look up {EMAIL}"}],
            },
        )

    assert response.status_code == 200, response.text
    assert "tools" not in sent[0]
    assert len(_tool_warnings(caplog)) == 1


GATEWAY = "https://gateway.example.test"


def _openai_reply(request: httpx.Request) -> httpx.Response:
    token = TOKEN.search(request.content.decode())
    text = f"Found {token.group(0) if token else 'nobody'}."
    return httpx.Response(
        200,
        json={
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 1,
            "model": "m",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        },
    )


@pytest.mark.parametrize(
    ("upstream", "model", "default_provider", "provider_header", "converted"),
    [
        pytest.param(GATEWAY, "claude-sonnet-4-5", "openai", None, False, id="gateway-default-openai"),
        pytest.param(GATEWAY, "claude-sonnet-4-5", "anthropic", None, True, id="gateway-default-anthropic"),
        pytest.param(GATEWAY, "claude-sonnet-4-5", "openai", "anthropic", True, id="gateway-header-anthropic"),
        pytest.param(ANTHROPIC, "gpt-4o", "openai", None, False, id="anthropic-host-non-claude-model"),
        pytest.param(ANTHROPIC, "claude-sonnet-4-5", "openai", "openai", False, id="anthropic-host-header-openai"),
    ],
)
def test_the_documented_rule_for_when_a_request_is_converted(
    httpx_mock, caplog, monkeypatch, upstream, model, default_provider, provider_header, converted
):
    """The adapter page says when a chat/completions request is converted. Hold the proxy to it."""
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
    monkeypatch.setattr(settings, "DEFAULT_UPSTREAM_PROVIDER", default_provider)
    sent: List[Dict[str, Any]] = []
    urls: List[str] = []

    def callback(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        sent.append(json.loads(request.content))
        if request.url.path.endswith("/v1/messages"):
            return _anthropic_reply(request)
        return _openai_reply(request)

    httpx_mock.add_callback(callback, method="POST", is_reusable=True)
    headers = dict(HEADERS)
    if provider_header:
        headers["X-Shield-Provider"] = provider_header
    body = _chat({"tools": _openai_tools()})
    body["model"] = model

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        response = client.post("/v1/chat/completions", headers=headers, json=body)

    assert response.status_code == 200, response.text
    assert EMAIL in response.text
    assert len(sent) == 1 and EMAIL not in json.dumps(sent[0])
    if converted:
        assert urls == [upstream + "/v1/messages"]
        assert "tools" not in sent[0]
        assert len(_tool_warnings(caplog)) == 1
    else:
        assert urls == [upstream + "/v1/chat/completions"]
        assert sent[0]["tools"] == _openai_tools()
        assert _tool_warnings(caplog) == []
