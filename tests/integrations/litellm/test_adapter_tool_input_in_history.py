"""The input of an earlier tool call is redacted when the conversation is sent again.

A client that speaks Anthropic's format sends the model's earlier tool calls back as
``tool_use`` blocks, whose ``input`` is a JSON object. The adapter sends that object to the
Shield as JSON text, so a value that only its field name gives away is found as well.

The Shield here is the real one, called in process, so these tests show what the provider
would receive. Only LiteLLM is stood in for, by the harness of the tool-argument tests.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

_spec = importlib.util.spec_from_file_location(
    "litellm_adapter_harness", Path(__file__).with_name("test_adapter_tool_arguments.py")
)
_harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_harness)

EMAIL = "jane.doe@example.com"
NESTED_EMAIL = "omar.haddad@example.com"
LISTED_EMAIL = "li.wei@example.com"
FIELD_VALUE = "maple-Rowboat-51"  # nothing but its field name says what it is
REAL_VALUES = (EMAIL, NESTED_EMAIL, LISTED_EMAIL, FIELD_VALUE)
TOOL_INPUT = {
    "to": EMAIL,
    "password": FIELD_VALUE,
    "account": {"owner": {"contact": NESTED_EMAIL}, "active": True, "note": None},
    "cc": [LISTED_EMAIL, "the \"team\"\nlist"],
    "attempts": 3,
    "ratio": 0.5,
}


@pytest.fixture()
def shielded(monkeypatch):
    """The adapter, with its HTTP calls answered by the real Shield."""
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    module = _harness._load_adapter(monkeypatch)
    guardrail = module.LLMShieldProxyGuardrail(guardrail_name="llm-shield", api_base="http://shield.invalid")
    client = TestClient(app)
    calls: list = []

    async def call_shield(path, session_id, payload):
        calls.append((path, payload))
        headers = {"Authorization": "Bearer dev-key", "X-Session-ID": session_id}
        response = client.post(path, headers=headers, json=payload)
        assert response.status_code == 200, response.text
        return response.json()

    monkeypatch.setattr(guardrail, "_call_shield", call_shield)
    return module, guardrail, calls


def _anthropic_request(block_type: str = "tool_use", tool_input: object = None) -> dict:
    block = {"type": block_type, "id": "toolu_01A09q90qw90lq917835lq9", "name": "send_email"}
    return {
        "messages": [
            {"role": "user", "content": "Write to them."},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Sending it now."},
                    {**block, "input": copy.deepcopy(TOOL_INPUT if tool_input is None else tool_input)},
                ],
            },
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": block["id"], "content": "Sent."}],
            },
        ]
    }


async def _forwarded(guardrail, request: dict) -> dict:
    return await guardrail.async_pre_call_hook(None, None, request, "anthropic_messages")


@pytest.mark.asyncio
@pytest.mark.parametrize("block_type", ["tool_use", "server_tool_use", "mcp_tool_use"])
async def test_the_provider_gets_stand_ins_and_the_reply_gets_the_values_back(shielded, block_type):
    _, guardrail, calls = shielded

    for _turn in range(2):  # the client sends the restored history again on the next turn
        calls.clear()
        data = await _forwarded(guardrail, _anthropic_request(block_type))

        sent = json.dumps(data["messages"], ensure_ascii=False)
        assert [value for value in REAL_VALUES if value in sent] == []
        assert [path for path, _ in calls] == ["/v1/guard/redact"], "one batch for the whole conversation"
        block = data["messages"][1]["content"][1]
        assert (block["type"], block["id"], block["name"]) == (block_type, "toolu_01A09q90qw90lq917835lq9", "send_email")
        assert list(block["input"]) == list(TOOL_INPUT)
        assert block["input"]["account"]["active"] is True
        assert block["input"]["account"]["note"] is None
        assert block["input"]["cc"][1] == "the \"team\"\nlist"
        assert (block["input"]["attempts"], block["input"]["ratio"]) == (3, 0.5)

        reply = {"type": "message", "content": [copy.deepcopy(block)]}
        restored = await guardrail.async_post_call_success_hook(data, None, reply)
        assert restored["content"][0]["input"] == TOOL_INPUT


@pytest.mark.asyncio
async def test_openai_tool_call_arguments_in_the_history_are_redacted_and_restored(shielded):
    _, guardrail, _ = shielded
    call = {"id": "call_1", "type": "function", "function": {"name": "send_email", "arguments": json.dumps(TOOL_INPUT)}}
    data = await _forwarded(guardrail, {"messages": [{"role": "assistant", "content": None, "tool_calls": [call]}]})

    arguments = data["messages"][0]["tool_calls"][0]["function"]["arguments"]
    assert [value for value in REAL_VALUES if value in arguments] == []

    reply = _harness.types.SimpleNamespace(
        choices=[
            _harness.types.SimpleNamespace(
                message=_harness.types.SimpleNamespace(
                    content=None, tool_calls=[_harness._tool_call(arguments, as_object=True)]
                )
            )
        ]
    )
    await guardrail.async_post_call_success_hook(data, None, reply)
    assert json.loads(reply.choices[0].message.tool_calls[0].function.arguments) == TOOL_INPUT


@pytest.mark.asyncio
async def test_an_input_with_nothing_to_replace_goes_on_as_it_is(shielded):
    _, guardrail, _ = shielded
    tool_input = {"query": "naïve café\tmenu", "limit": 10, "filters": [], "deep": {"on": False}}

    for given in (tool_input, {}):
        data = await _forwarded(guardrail, _anthropic_request(tool_input=given))
        assert data["messages"][1]["content"][1]["input"] == given


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        '{"to": "stand-in", "n": 3',  # no JSON
        '["stand-in", 3]',  # another container
        '{"to": "stand-in"}',  # a field short
        '{"to": ["stand-in"], "n": 3}',  # a list where a text was
        '{"to": "stand-in", "n": null}',
    ],
)
async def test_an_answer_that_does_not_fit_the_input_blocks_the_request(shielded, monkeypatch, answer):
    module, guardrail, _ = shielded

    async def call_shield(_path, _session_id, payload):
        return {"texts": [answer if text.startswith("{") else text for text in payload["texts"]]}

    monkeypatch.setattr(guardrail, "_call_shield", call_shield)

    with pytest.raises(module.GuardrailRaisedException) as raised:
        await _forwarded(guardrail, _anthropic_request(tool_input={"to": EMAIL, "n": 3}))

    assert "blocking the request" in str(raised.value)
    assert EMAIL not in str(raised.value)


@pytest.mark.asyncio
async def test_an_input_too_deep_to_write_as_json_blocks_the_request(shielded):
    module, guardrail, _ = shielded
    tool_input: dict = {"to": EMAIL}
    for _ in range(100_000):
        tool_input = {"in": tool_input}
    request = {"messages": [{"role": "assistant", "content": [{"type": "tool_use", "input": tool_input}]}]}

    with pytest.raises(module.GuardrailRaisedException) as raised:
        await _forwarded(guardrail, request)

    assert "blocking the request" in str(raised.value)
