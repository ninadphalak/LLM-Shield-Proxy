"""A number replaced in the JSON text of tool-call arguments leaves JSON, at the HTTP boundary."""

from __future__ import annotations

import json
import random

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

HOST = "https://api.openai.com"
client = TestClient(app)
MODES = ["SYNTHETIC", "STRUCTURAL_TAG", "SCRUB", "STATELESS_CRYPTO"]


def _chat(arguments: str) -> dict:
    call = {"id": "c1", "type": "function", "function": {"name": "find", "arguments": arguments}}
    return {"messages": [
        {"role": "user", "content": "Go on."},
        {"role": "assistant", "content": None, "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"},
    ]}


def _function_call(arguments: str) -> dict:
    return {"messages": [
        {"role": "user", "content": "Go on."},
        {"role": "assistant", "content": None, "function_call": {"name": "find", "arguments": arguments}},
        {"role": "function", "name": "find", "content": "ok"},
    ]}


def _responses(arguments: str) -> dict:
    return {"input": [
        {"role": "user", "content": "Go on."},
        {"type": "function_call", "call_id": "c1", "name": "find", "arguments": arguments},
        {"type": "function_call_output", "call_id": "c1", "output": "ok"},
    ]}


def _tool_result(arguments: str) -> dict:
    body = _chat("{}")
    body["messages"][2]["content"] = arguments
    return body


FORMATS = {
    "chat": ("/v1/chat/completions", _chat, lambda b: b["messages"][1]["tool_calls"][0]["function"]["arguments"]),
    "function_call": ("/v1/chat/completions", _function_call, lambda b: b["messages"][1]["function_call"]["arguments"]),
    "responses": ("/v1/responses", _responses, lambda b: b["input"][1]["arguments"]),
    "tool result": ("/v1/chat/completions", _tool_result, lambda b: b["messages"][2]["content"]),
}


def _provider_gets(name: str, mode: str, arguments: str, httpx_mock) -> str:
    path, body, arguments_of = FORMATS[name]
    httpx_mock.add_response(url=HOST + path, json={"choices": []}, is_reusable=True)
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode}
    response = client.post(path, headers=headers, json={"model": "x", **body(arguments)})
    assert response.status_code == 200, response.text
    return arguments_of(json.loads(httpx_mock.get_requests()[-1].content))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", sorted(FORMATS))
def test_a_labelled_number_is_replaced_and_the_arguments_stay_json(name, mode, httpx_mock):
    sent = {"customer_id": 5550132, "phones": [4155550132, 4155550133], "ssn": 536228147, "limit": 3, "note": "a 1"}
    for indent in (None, 2):
        text = _provider_gets(name, mode, json.dumps(sent, indent=indent), httpx_mock)
        got = json.loads(text)
        assert (got["limit"], got["note"], len(got["phones"])) == (3, "a 1", 2)
        assert not [value for value in ("5550132", "4155550132", "4155550133", "536228147") if value in text], text


def _arguments(rng: random.Random) -> dict:
    names = ["customer_id", "customer_phone", "account", "ssn", "phone", "card", "id", "total", "account_number"]
    numbers = [
        lambda: rng.randint(10**6, 10**7 - 1), lambda: rng.randint(10**7, 10**11), lambda: 4111111111111111,
        lambda: -rng.randint(10**6, 10**8), lambda: rng.randint(10**6, 10**8) + 0.5, lambda: rng.randint(0, 999),
        lambda: 1.5e20, lambda: float(f"{rng.randint(200, 999)}.{rng.randint(1000, 9999)}"),
    ]
    made: dict = {}
    for name in rng.sample(names, rng.randint(1, 5)):
        number = rng.choice(numbers)
        made[name] = rng.choice([number(), [number(), number()], {"value": number()}, str(number()), "Ana, 5550132"])
    return made


@pytest.mark.parametrize("synthetic", [True, False])
def test_generated_arguments_always_parse(synthetic):
    rng = random.Random(5)
    changed = 0
    for _ in range(300):
        text = json.dumps(_arguments(rng), indent=rng.choice([None, 2]))
        sent = pii_engine.redact_text(text, Vault(synthetic=synthetic))
        json.loads(sent)
        changed += sent != text
    assert changed > 200


@pytest.mark.parametrize(
    "text, sent",
    [
        ('{"phone": -5550132}', '{"phone": "-[PHONE_1]"}'),
        ('{"card": 4111111111111111.5}', '{"card": "[CREDIT_CARD_1]"}'),
        ('{"phone": "5550132"}', '{"phone": "[PHONE_1]"}'),
        ('{"note": "phone: 5550132, ok"}', '{"note": "phone: [PHONE_1], ok"}'),
        ('{"note": "say \\"phone\\", 5550132"}', '{"note": "say \\"phone\\", [PHONE_1]"}'),
        ("phone: 5550132", "phone: [PHONE_1]"),
        ("[phone, 5550132]", "[phone, [PHONE_1]]"),
    ],
)
def test_only_a_number_of_a_json_text_is_quoted(text, sent):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == sent


def test_a_made_up_number_is_written_as_a_number():
    sent = json.loads(pii_engine.redact_text('{"customer_id": 5550132}', Vault(synthetic=True)))["customer_id"]
    assert isinstance(sent, int) and sent != 5550132


def test_a_made_up_number_starts_with_no_zero_the_value_does_not_have():
    vault = Vault(synthetic=True)
    for number in range(5550000, 5550300):
        assert vault.get_or_create_token(str(number), "PHONE")[0] != "0"


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_the_model_s_next_call_restores_and_goes_back_as_the_same_stand_in(mode, stream, httpx_mock):
    received: list = []

    def provider(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        received.append(body)
        arguments = body["messages"][1]["tool_calls"][0]["function"]["arguments"]
        call = {"index": 0, "id": "c2", "type": "function", "function": {"name": "find", "arguments": arguments}}
        if not stream:
            message = {"role": "assistant", "content": None, "tool_calls": [call]}
            return httpx.Response(200, json={"choices": [{"index": 0, "message": message}]})
        half = len(arguments) // 2
        deltas = [
            {"tool_calls": [{**call, "function": {"name": "find", "arguments": arguments[:half]}}]},
            {"tool_calls": [{"index": 0, "function": {"arguments": arguments[half:]}}]},
        ]
        events = "".join(f"data: {json.dumps({'choices': [{'index': 0, 'delta': delta}]})}\n\n" for delta in deltas)
        return httpx.Response(200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"})

    httpx_mock.add_callback(provider, url=f"{HOST}/v1/chat/completions", is_reusable=True)
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode}
    body = {"model": "x", "stream": stream, **_chat('{"customer_id": 5550132}')}
    response = client.post("/v1/chat/completions", headers=headers, json=body)
    if stream:
        data = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
        calls = [call for event in data for call in event["choices"][0]["delta"].get("tool_calls") or []]
        arguments = "".join(call["function"].get("arguments") or "" for call in calls)
    else:
        arguments = response.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    # A tag was written as a JSON string, so the number comes back as one.
    assert str(json.loads(arguments)["customer_id"]) == "5550132"

    call = {"id": "c2", "type": "function", "function": {"name": "find", "arguments": arguments}}
    body["messages"] = [*body["messages"], {"role": "assistant", "content": None, "tool_calls": [call]},
                        {"role": "tool", "tool_call_id": "c2", "content": "customer id 5550132"}]
    assert client.post("/v1/chat/completions", headers=headers, json=body).status_code == 200
    messages = received[-1]["messages"]
    first, second = (json.loads(messages[at]["tool_calls"][0]["function"]["arguments"])["customer_id"] for at in (1, 3))
    assert first == second and messages[4]["content"] == f"customer id {first}"
    assert "5550132" not in json.dumps(received)
