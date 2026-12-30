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
import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.crypto_vault import zeroize_crypto_material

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
        '{}',  # the fields are gone
        '{"to": ["stand-in"], "n": 3}',  # a list where a text was
        '{"to": "stand-in", "n": null}',
    ],
)
async def test_an_answer_that_never_fits_the_input_blocks_the_request(shielded, monkeypatch, answer):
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


PERCENT_ENCODED = "jane.doe%40example.com"


def _breaks_json(monkeypatch, guardrail) -> None:
    """The Shield's answer for a whole tool input comes back cut, so the fallback has to run."""
    call_shield = guardrail._call_shield

    async def cut(path, session_id, payload):
        body = await call_shield(path, session_id, payload)
        if path == "/v1/guard/redact":
            body["texts"] = [text[:-1] if sent.startswith('{"to"') and len(json.loads(sent)) > 1 else text
                             for sent, text in zip(payload["texts"], body["texts"])]
        return body

    monkeypatch.setattr(guardrail, "_call_shield", cut)


async def _reply_with(guardrail, data: dict) -> dict:
    reply = {"type": "message", "content": [copy.deepcopy(data["messages"][1]["content"][1])]}
    return (await guardrail.async_post_call_success_hook(data, None, reply))["content"][0]["input"]


@pytest.mark.asyncio
async def test_a_percent_encoded_address_before_a_quote_goes_out_as_a_stand_in(shielded):
    _, guardrail, _ = shielded
    tool_input = {"new_string": f'see "{PERCENT_ENCODED}" now', "to": EMAIL, "password": FIELD_VALUE}
    data = await _forwarded(guardrail, _anthropic_request(tool_input=tool_input))

    sent = data["messages"][1]["content"][1]["input"]
    assert [value for value in (PERCENT_ENCODED, EMAIL, FIELD_VALUE) if value in json.dumps(sent)] == []
    assert list(sent) == list(tool_input)
    assert sent["new_string"].startswith('see "')
    assert await _reply_with(guardrail, data) == tool_input


@pytest.mark.asyncio
async def test_the_fallback_checks_each_value_with_its_field_name_in_one_more_call(shielded, monkeypatch):
    _, guardrail, calls = shielded
    _breaks_json(monkeypatch, guardrail)
    deep: dict = {"contact": NESTED_EMAIL}
    for _ in range(12):  # deeper than the bound of the reply walk
        deep = {"in": deep}
    tool_input = {**TOOL_INPUT, "account": deep, "id": 5668231464}
    data = await _forwarded(guardrail, _anthropic_request(tool_input=tool_input))

    sent = data["messages"][1]["content"][1]["input"]
    text = json.dumps(sent, ensure_ascii=False)
    assert [value for value in REAL_VALUES if value in text] == []
    assert (sent["attempts"], sent["cc"][1]) == (3, TOOL_INPUT["cc"][1])
    assert isinstance(sent["id"], int)
    assert sent["id"] != 5668231464
    assert [path for path, _ in calls] == ["/v1/guard/redact"] * 2


@pytest.mark.asyncio
async def test_the_fallback_blocks_when_a_key_name_is_itself_a_value(shielded, monkeypatch):
    module, guardrail, _ = shielded
    _breaks_json(monkeypatch, guardrail)

    with pytest.raises(module.GuardrailRaisedException):
        await _forwarded(guardrail, _anthropic_request(tool_input={"to": "all", "seen": {EMAIL: 1}}))


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["HMAC", "STATELESS_CRYPTO"])
async def test_the_input_is_redacted_in_the_modes_that_store_nothing(shielded, monkeypatch, mode):
    _, guardrail, _ = shielded
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", mode)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", secrets.token_hex(32))
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    zeroize_crypto_material()
    try:
        data = await _forwarded(guardrail, _anthropic_request())
        sent = data["messages"][1]["content"][1]["input"]
        assert [value for value in REAL_VALUES if value in json.dumps(sent)] == []
        # HMAC is one way: the reply keeps the marks.
        assert await _reply_with(guardrail, data) == (sent if mode == "HMAC" else TOOL_INPUT)
    finally:
        zeroize_crypto_material()


NUMBERS = {
    "id": 5668231464,
    "ids": [4155550132, 2125550187, 9841867543],
    "file": {"size": 3104558821, "price": 4155.550132, "ratio": 0.4155550132},
    "offset": -4155550132,
    "small": 1e-07,
    "large": 4.155550132e20,
}
REPLACED = {"card": 4111111111111111, "phone": 4155550132, "customer_id": 5550132}
UNTOUCHED = {"attempts": 3, "created": 1767052800, "at_ms": 1767052800123, "lat": 52.520008, "lon": -13.404954}


async def _streamed_input(guardrail, data: dict, sent: dict, cut: int) -> dict:
    """The tool input a client puts together from a streamed reply."""
    text = json.dumps(sent)

    async def source():
        for piece in (text[at : at + cut] for at in range(0, len(text), cut)):
            delta = {"type": "input_json_delta", "partial_json": piece}
            yield _harness._sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": delta})
        yield _harness._sse("content_block_stop", {"type": "content_block_stop", "index": 0})

    frames = "".join([frame async for frame in guardrail.async_post_call_streaming_iterator_hook(None, source(), data)])
    events = [json.loads(line[5:]) for line in frames.splitlines() if line.startswith("data:")]
    return json.loads("".join(event["delta"]["partial_json"] for event in events if "delta" in event))


@pytest.mark.asyncio
@pytest.mark.parametrize("fallback", [False, True], ids=["main", "fallback"])
async def test_numbers_come_back_as_sent(shielded, monkeypatch, fallback):
    _, guardrail, calls = shielded
    if fallback:
        _breaks_json(monkeypatch, guardrail)
    tool_input = {"to": EMAIL, "password": FIELD_VALUE, **NUMBERS, **REPLACED, **UNTOUCHED}
    data = await _forwarded(guardrail, _anthropic_request(tool_input=tool_input))

    sent = data["messages"][1]["content"][1]["input"]
    assert len(calls) == (2 if fallback else 1)
    assert repr({name: sent[name] for name in UNTOUCHED}) == repr(UNTOUCHED)
    for name, number in REPLACED.items():
        assert isinstance(sent[name], int)
        assert sent[name] != number
    assert [value for value in (EMAIL, FIELD_VALUE) if value in json.dumps(sent)] == []
    for cut in (7, 1000):
        assert repr(await _streamed_input(guardrail, data, sent, cut)) == repr(tool_input)
    assert repr(await _reply_with(guardrail, data)) == repr(tool_input)


@pytest.mark.asyncio
@pytest.mark.parametrize("fallback", [False, True], ids=["main", "fallback"])
async def test_a_stand_in_that_would_lose_its_last_zero_is_not_used(shielded, monkeypatch, fallback):
    """The Shield restores by text: `772965.3810` parsed is `772965.381`, which it does not know."""
    _, guardrail, _ = shielded

    async def call_shield(_path, _session_id, payload):
        texts = [text.replace("415555.0132", "772965.3810").replace("212555.0187", "772965.3812") for text in payload["texts"]]
        return {"texts": [text[:-1] if fallback and '"other"' in text and '"price"' in text else text for text in texts]}

    monkeypatch.setattr(guardrail, "_call_shield", call_shield)
    data = await _forwarded(guardrail, _anthropic_request(tool_input={"price": 415555.0132, "other": [212555.0187]}))
    assert data["messages"][1]["content"][1]["input"] == {"price": 415555.0132, "other": [772965.3812]}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["STRUCTURAL_TAG", "SCRUB", "HMAC", "STATELESS_CRYPTO"])
async def test_a_mode_that_writes_marks_never_gives_another_number_back(shielded, monkeypatch, mode):
    """The mark is a text. Where it can be restored, the client gets the digits as a text."""
    _, guardrail, _ = shielded
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", mode)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", secrets.token_hex(32))
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    zeroize_crypto_material()
    try:
        data = await _forwarded(guardrail, _anthropic_request(tool_input={"id": 5668231464, "attempts": 3}))
        sent = data["messages"][1]["content"][1]["input"]
        assert isinstance(sent["id"], str)
        assert "5668231464" not in sent["id"]
        expected = sent["id"] if mode in ("SCRUB", "HMAC") else "5668231464"
        assert await _reply_with(guardrail, data) == {"id": expected, "attempts": 3}
    finally:
        zeroize_crypto_material()


@pytest.mark.asyncio
@pytest.mark.parametrize("character", ['"', chr(92), "\n", "\t", "/", "\u00fc"], ids=ascii)
async def test_a_password_comes_back_with_its_characters(shielded, character):
    _, guardrail, _ = shielded
    tool_input = {"password": f"Row{character}boat-maple51", "note": 'say "hi"'}
    data = await _forwarded(guardrail, _anthropic_request(tool_input=tool_input))

    sent = data["messages"][1]["content"][1]["input"]
    assert "maple51" not in json.dumps(sent)
    assert await _reply_with(guardrail, data) == tool_input


@pytest.mark.asyncio
async def test_a_number_replaced_in_a_text_comes_back_in_the_tool_call(shielded):
    """The user's text holds JSON; the model calls a tool with the stand-in it got, as a number."""
    _, guardrail, _ = shielded
    request = {"messages": [{"role": "user", "content": '{"customer_id": 9841867543, "phone": 4155550132}'}]}
    data = await _forwarded(guardrail, request)
    given = json.loads(data["messages"][0]["content"])
    assert 4155550132 not in given.values()

    reply = {"type": "message", "content": [{"type": "tool_use", "id": "toolu_1", "name": "find", "input": given}]}
    restored = await guardrail.async_post_call_success_hook(data, None, reply)
    assert restored["content"][0]["input"] == {"customer_id": 9841867543, "phone": 4155550132}


@pytest.mark.asyncio
async def test_a_tool_description_is_redacted_and_not_restorable(shielded):
    _, guardrail, _ = shielded
    text = f"Ask {EMAIL} first."
    tools = [
        {"name": "find", "description": text, "input_schema": {"type": "object"}},
        {"type": "function", "function": {"name": "find", "description": text}},
    ]
    data = await _forwarded(
        guardrail, {"messages": [{"role": "user", "content": "hi"}], "tools": tools, "functions": [{"name": "f", "description": text}]}
    )

    assert EMAIL not in json.dumps(data)
    assert data["tools"][0]["name"] == "find"
    reply = {"type": "message", "content": [{"type": "text", "text": data["tools"][0]["description"]}]}
    assert EMAIL not in json.dumps(await guardrail.async_post_call_success_hook(data, None, reply))
