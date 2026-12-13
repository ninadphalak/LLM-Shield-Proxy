"""The generic-guardrail shim and tool calls in the request history.

LiteLLM sends the request's tool calls to the shim. Before, the shim ignored them, so their
arguments reached the provider as written. Now a value to redact in them blocks the request,
unless SHIM_TOOL_CALL_WRITE_BACK=true, which returns the redacted tool calls instead.
The shim is driven over HTTP and calls the real Shield app in process. Dummy values only.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[3]
SHIM_PATH = REPO_ROOT / "examples" / "integrations" / "litellm" / "litellm_guardrail_shim.py"
SHIM_KEY = "dummy-shim-key"
ENDPOINT = "/beta/litellm_basic_guardrail_api"

EMAIL = "jane.doe@" + "example.com"
PHONE = "(415) 555-" + "0132"
SSN = "219-09-" + "9999"
ARGUMENTS = {
    "email in plain text": "write to " + EMAIL,
    "phone in plain text": "call " + PHONE + " today",
    "ssn in plain text": "ssn " + SSN,
    "json text": json.dumps({"to": EMAIL, "phone": PHONE, "ssn": SSN}),
    "json text, value after an escaped newline": json.dumps({"text": "Hi,\n" + EMAIL}),
}
REAL_VALUES = (EMAIL, PHONE, SSN)


def _client(monkeypatch, write_back: bool):
    pytest.importorskip("llm_shield_proxy.api.main")
    monkeypatch.setenv("LITELLM_GUARDRAIL_SHIM_KEY", SHIM_KEY)
    monkeypatch.setenv("SHIELD_API_KEY", "dummy-shield-vk")
    monkeypatch.setenv("SHIELD_BASE_URL", "http://shield.local")
    monkeypatch.setenv("SHIM_STREAMING_REHYDRATION", "false")
    monkeypatch.setenv("SHIM_TOOL_CALL_WRITE_BACK", "true" if write_back else "false")
    name = "litellm_guardrail_shim_tool_calls"
    spec = importlib.util.spec_from_file_location(name, SHIM_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)

    from llm_shield_proxy.api.main import app as shield_app
    from llm_shield_proxy.core.config import settings

    monkeypatch.setattr(settings, "valid_virtual_keys_set", {"dummy-shield-vk"})
    real_client = httpx.AsyncClient

    class ASGIClient(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.ASGITransport(app=shield_app)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(module.httpx, "AsyncClient", ASGIClient)
    return TestClient(module.app)


def _call(arguments, call_id="call_1"):
    return {"id": call_id, "type": "function", "function": {"name": "send", "arguments": arguments}}


def _post(client, texts, tool_calls=None, input_type="request"):
    body = {"texts": texts, "input_type": input_type, "litellm_call_id": "c-1"}
    if tool_calls is not None:
        body["tool_calls"] = tool_calls
    response = client.post(ENDPOINT, headers={"x-api-key": SHIM_KEY}, json=body)
    assert response.status_code == 200
    return response.json()


@pytest.mark.parametrize("arguments", ARGUMENTS.values(), ids=ARGUMENTS.keys())
def test_a_value_in_tool_call_arguments_blocks_by_default(monkeypatch, arguments):
    answer = _post(_client(monkeypatch, write_back=False), ["hello"], [_call(arguments)])
    assert answer["action"] == "BLOCKED"
    assert "built-in llm_shield_proxy guardrail" in answer["blocked_reason"]
    assert "litellm_guardrail.py" in answer["blocked_reason"]
    assert not any(value in json.dumps(answer) for value in REAL_VALUES)


@pytest.mark.parametrize("arguments", ARGUMENTS.values(), ids=ARGUMENTS.keys())
def test_write_back_returns_every_tool_call_redacted(monkeypatch, arguments):
    sent = [_call(arguments), _call(None, "call_2"), _call('{"city": "Paris"}', "call_3")]
    answer = _post(_client(monkeypatch, write_back=True), ["hello"], sent)
    assert answer["action"] == "GUARDRAIL_INTERVENED"
    assert answer["texts"] == ["hello"]
    returned = answer["tool_calls"]
    assert [call["id"] for call in returned] == ["call_1", "call_2", "call_3"]
    assert [call["function"]["name"] for call in returned] == ["send"] * 3
    assert returned[1]["function"]["arguments"] is None
    assert returned[2]["function"]["arguments"] == '{"city": "Paris"}'
    redacted = returned[0]["function"]["arguments"]
    assert redacted != arguments
    assert not any(value in redacted for value in REAL_VALUES)
    if arguments.startswith("{"):
        json.loads(redacted)


def test_tool_calls_with_nothing_to_redact_pass_as_before(monkeypatch):
    client = _client(monkeypatch, write_back=False)
    calls = [_call('{"city": "Paris"}'), _call("tomorrow at 10", "call_2")]
    assert _post(client, ["hello"], calls) == _post(client, ["hello"])
    with_calls = _post(client, ["mail " + EMAIL], calls)
    assert with_calls["action"] == "GUARDRAIL_INTERVENED"
    assert with_calls["tool_calls"] is None
    assert EMAIL not in with_calls["texts"][0]


def test_arguments_that_are_not_a_string_block(monkeypatch):
    call = {"id": "call_1", "type": "function", "function": {"name": "send", "arguments": {"to": EMAIL}}}
    answer = _post(_client(monkeypatch, write_back=True), ["hello"], [call])
    assert answer["action"] == "BLOCKED"


def test_reply_side_leaves_tool_calls_alone(monkeypatch):
    """Reply tool-call arguments are not sent to the Shield and not returned."""
    client = _client(monkeypatch, write_back=True)
    answer = _post(client, ["done"], [_call(json.dumps({"to": EMAIL}))], input_type="response")
    assert answer["action"] == "NONE"
    assert answer["tool_calls"] is None


def test_the_bounds_count_tool_call_arguments(monkeypatch):
    client = _client(monkeypatch, write_back=False)
    module = sys.modules["litellm_guardrail_shim_tool_calls"]
    monkeypatch.setattr(module, "MAX_TOTAL_TEXT_CHARS", 10)
    response = client.post(
        ENDPOINT,
        headers={"x-api-key": SHIM_KEY},
        json={"texts": ["hi"], "input_type": "request", "litellm_call_id": "c-1", "tool_calls": [_call("x" * 20)]},
    )
    assert response.status_code == 413


def _post_raw(client, texts, tool_calls):
    body = {"texts": texts, "input_type": "request", "litellm_call_id": "c-1", "tool_calls": tool_calls}
    return client.post(ENDPOINT, headers={"x-api-key": SHIM_KEY}, json=body)


def _count_shield_calls(monkeypatch, module) -> list:
    calls = []
    real = module._call_shield

    async def counting(path, session_id, payload):
        calls.append(path)
        return await real(path, session_id, payload)

    monkeypatch.setattr(module, "_call_shield", counting)
    return calls


def test_every_tool_call_counts_toward_the_entry_bound(monkeypatch):
    """Tool calls without arguments count too, and the Shield is not called."""
    client = _client(monkeypatch, write_back=True)
    module = sys.modules["litellm_guardrail_shim_tool_calls"]
    calls = _count_shield_calls(monkeypatch, module)
    sent = [_call(None, f"call_{n}") for n in range(module.MAX_TEXTS_PER_REQUEST + 1)]
    response = _post_raw(client, [], sent)
    assert response.status_code == 413
    assert "tool_calls" in response.json()["detail"]
    assert calls == []


def test_texts_and_tool_calls_just_over_the_entry_bound_are_refused(monkeypatch):
    client = _client(monkeypatch, write_back=True)
    module = sys.modules["litellm_guardrail_shim_tool_calls"]
    calls = _count_shield_calls(monkeypatch, module)
    texts = ["hello"] * (module.MAX_TEXTS_PER_REQUEST - 10)
    sent = [_call('{"city": "Paris"}', f"call_{n}") for n in range(6)] + [_call(None, f"none_{n}") for n in range(5)]
    response = _post_raw(client, texts, sent)
    assert response.status_code == 413
    assert "tool_calls" in response.json()["detail"]
    assert calls == []


def test_texts_and_tool_calls_exactly_at_the_entry_bound_pass(monkeypatch):
    client = _client(monkeypatch, write_back=True)
    module = sys.modules["litellm_guardrail_shim_tool_calls"]
    texts = ["hello"] * (module.MAX_TEXTS_PER_REQUEST - 10)
    sent = [_call('{"city": "Paris"}', f"call_{n}") for n in range(5)] + [_call(None, f"none_{n}") for n in range(5)]
    response = _post_raw(client, texts, sent)
    assert response.status_code == 200
    assert response.json()["action"] == "NONE"


def test_the_character_bound_still_counts_tool_call_arguments(monkeypatch):
    client = _client(monkeypatch, write_back=True)
    module = sys.modules["litellm_guardrail_shim_tool_calls"]
    calls = _count_shield_calls(monkeypatch, module)
    monkeypatch.setattr(module, "MAX_TOTAL_TEXT_CHARS", 10)
    response = _post_raw(client, ["hi"], [_call(None), _call("x" * 9, "call_2")])
    assert response.status_code == 413
    assert "characters" in response.json()["detail"]
    assert calls == []
    assert _post_raw(client, ["hi"], [_call(None), _call("x" * 8, "call_2")]).status_code == 200
