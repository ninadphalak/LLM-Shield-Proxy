"""With response redaction on, a number replaced in JSON that the model wrote leaves JSON.

The provider is a stub; every reply is read at the client, whole and streamed in pieces.
"""

from __future__ import annotations

import json
import random

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.json_text import JsonReader
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, redact_model_originated_text

client = TestClient(app)
SIZES = [None, 1, 3, 7, 40, 1000]  # None: the reply is not streamed


@pytest.fixture(autouse=True)
def reply_scan(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "sk-ant-test-1", raising=False)


def _pieces(text: str, size: int) -> list:
    return [text[at : at + size] for at in range(0, len(text), size)]


def _chat(text: str, tool: bool, size):
    def said(value, first=False):
        if not tool:
            return {"content": value}
        call = {"index": 0, "function": {"arguments": value}}
        return {"content": None, "tool_calls": [{**call, "id": "c1", "type": "function"} if first else call]}

    if size is None:
        message = {"role": "assistant", **said(text, True)}
        return {"id": "c", "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]}
    events = [{"choices": [{"index": 0, "delta": said(piece, not at)}]} for at, piece in enumerate(_pieces(text, size))]
    return [*events, {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]


def _chat_text(events, tool: bool) -> list:
    parts = [choice.get("delta") or choice.get("message") or {} for event in events for choice in event.get("choices", [])]
    if tool:
        return ["".join(call["function"]["arguments"] for part in parts for call in part.get("tool_calls") or [])]
    return ["".join(part.get("content") or "" for part in parts)]


def _responses(text: str, tool: bool, size):
    if tool:
        item = {"type": "function_call", "id": "i", "call_id": "c1", "name": "find", "arguments": text}
        channel, field, place = "response.function_call_arguments", "arguments", {"item_id": "i", "output_index": 0}
    else:
        item = {"type": "message", "id": "i", "role": "assistant", "content": [{"type": "output_text", "text": text}]}
        channel, field, place = "response.output_text", "text", {"item_id": "i", "output_index": 0, "content_index": 0}
    response = {"id": "r", "object": "response", "status": "completed", "output": [item]}
    if size is None:
        return response
    return [
        *({"type": f"{channel}.delta", **place, "delta": piece} for piece in _pieces(text, size)),
        {"type": f"{channel}.done", **place, field: text},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": response},
    ]


def _responses_text(events, tool: bool) -> list:
    """Each copy of the text that the client gets."""
    copies = ["".join(event["delta"] for event in events if str(event.get("type")).endswith(".delta"))]
    for event in events:
        if str(event.get("type")).endswith((".delta", ".output_item.done")):
            continue
        for item in [event] if "arguments" in event or "text" in event else (event.get("response") or event)["output"]:
            copies.append(item["arguments"] if tool else item["text"] if "text" in item else item["content"][0]["text"])
    return [copy for copy in copies if copy]


def _messages(text: str, tool: bool, size):
    block = {"type": "tool_use", "id": "t1", "name": "find", "input": {}} if tool else {"type": "text", "text": ""}
    message = {"id": "m", "type": "message", "role": "assistant", "model": "claude", "content": [], "stop_reason": None}
    if size is None:
        whole = {**block, "input": json.loads(text)} if tool else {**block, "text": text}
        return {**message, "content": [whole], "stop_reason": "end_turn"}
    kind, field = ("input_json_delta", "partial_json") if tool else ("text_delta", "text")
    return [
        {"type": "message_start", "message": message},
        {"type": "content_block_start", "index": 0, "content_block": block},
        *(
            {"type": "content_block_delta", "index": 0, "delta": {"type": kind, field: piece}}
            for piece in _pieces(text, size)
        ),
        {"type": "content_block_stop", "index": 0},
        {"type": "message_stop"},
    ]


def _messages_text(events, tool: bool) -> list:
    if "content" in events[0]:
        block = events[0]["content"][0]
        return [json.dumps(block["input"]) if tool else block["text"]]
    deltas = [event["delta"] for event in events if event.get("type") == "content_block_delta"]
    return ["".join(delta.get("partial_json") or delta.get("text") or "" for delta in deltas)]


APIS = {
    "chat": ("/v1/chat/completions", _chat, _chat_text),
    "responses": ("/v1/responses", _responses, _responses_text),
    "messages": ("/v1/messages", _messages, _messages_text),
}


def _at_the_client(api: str, text: str, tool: bool, size, httpx_mock, mode: str = "SYNTHETIC") -> list:
    path, reply, read = APIS[api]
    made = reply(text, tool, size)
    if size is None:
        httpx_mock.add_response(json=made)
    else:
        lines = [(f"event: {event['type']}\n" if "type" in event else "") + f"data: {json.dumps(event)}\n\n" for event in made]
        httpx_mock.add_response(headers={"content-type": "text/event-stream"}, stream=httpx.ByteStream("".join(lines).encode()))
    body = {"model": "m", "max_tokens": 50, "stream": size is not None}
    body["input" if api == "responses" else "messages"] = [{"role": "user", "content": "Go on."}]
    headers = {"Authorization": "Bearer sk-proj-abc123", "X-Shield-Masking-Mode": mode}
    response = client.post(path, headers=headers, json=body)
    assert response.status_code == 200, response.text
    if size is None:
        return read([response.json()], tool)
    data = [line[6:] for line in response.text.splitlines() if line.startswith("data: {")]
    return read([json.loads(line) for line in data], tool)


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("tool", [True, False], ids=["tool call", "answer"])
@pytest.mark.parametrize("api", sorted(APIS))
def test_a_number_replaced_in_json_leaves_json(api, tool, size, httpx_mock):
    written = {
        "phone": 4155550132, "card": 4111111111111111, "phones": [4155550133, -4155550134], "limit": 3,
        "note": "call 4155550135, then stop", "rate": 0.25, "ok": True, "email": "ana@example.com",
    }  # fmt: skip
    for text in (json.dumps(written), json.dumps(written, indent=2), json.dumps(written, separators=(",", ":"))):
        copies = _at_the_client(api, text, tool, size, httpx_mock)
        assert copies
        for copy in copies:
            got = json.loads(copy)
            assert (got["limit"], got["rate"], got["ok"]) == (3, 0.25, True)
            assert got["note"] == "call [PHONE_REDACTED], then stop"
            assert got["email"] == "[EMAIL_REDACTED]"
            if api == "messages" and tool and size is None:
                continue  # an input that is no text: its numbers are numbers, not text to scan
            assert got["phone"] == "[PHONE_REDACTED]"
            assert got["card"] == "[CREDIT_CARD_REDACTED]"
            assert got["phones"] == ["[PHONE_REDACTED]", "-[PHONE_REDACTED]"]


def _made(rng: random.Random) -> dict:
    numbers = [
        lambda: rng.randint(10**6, 10**7), lambda: rng.randint(10**8, 10**11), lambda: 4111111111111111,
        lambda: -rng.randint(10**6, 10**9), lambda: rng.randint(10**6, 10**8) + 0.5, lambda: rng.randint(0, 999),
        lambda: 1.5e20, lambda: round(rng.uniform(-180, 180), 7), lambda: 1749245019362, lambda: 10**30 + 7,
        lambda: rng.random() / 10**9,
    ]  # fmt: skip
    words = ['a "quoted" 4155550132', "back\\slash", "new\nline 4155550133", "[phone, 5550132]", "ana@example.com", "", "é 4155550132"]
    made: dict = {}
    for name in rng.sample(["id", "phone", "total", "ssn", 'a "b', "card", "rows", "note", "4155550136"], rng.randint(1, 7)):
        number = rng.choice(numbers)
        made[name] = rng.choice([number(), [number(), number()], {"value": number(), "of": [number()]}, rng.choice(words), None, True])
    return made


def _streamed(text: str, vault, sizes) -> str:
    window, out, at = SSERehydrationBuffer(vault), [], 0
    while at < len(text):
        size = sizes()
        out.append(window.process_delta_text(text[at : at + size]))
        at += size
    return "".join(out) + window.process_delta_text("", is_final=True)


@pytest.mark.parametrize("ascii_only", [True, False])
def test_generated_json_always_parses_and_a_stream_equals_the_whole_reply(ascii_only):
    rng = random.Random(11)
    changed = 0
    for _ in range(400):
        indent, separators = rng.choice([(None, None), (2, None), (None, (",", ":"))])
        text = json.dumps(_made(rng), indent=indent, separators=separators, ensure_ascii=ascii_only)
        whole = redact_model_originated_text(text, Vault(synthetic=True))
        json.loads(whole)
        longest = rng.choice([1, 6, 30, 200])
        streamed = _streamed(text, Vault(synthetic=True), lambda longest=longest: rng.randint(1, longest))
        assert json.loads(streamed) is not None
        assert streamed == whole, text
        changed += whole != text
    assert changed > 250


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Call 415-555-0132 now.", "Call [PHONE_REDACTED] now."),
        ("[phone, 415-555-0132]", "[phone, [PHONE_REDACTED]]"),
        ("[1] Call 415-555-0132 now.", "[1] Call [PHONE_REDACTED] now."),
        ("{a} is 4155550132", "{a} is [PHONE_REDACTED]"),
        ('{"note": "ok"} and 4155550132', '{"note": "ok"} and [PHONE_REDACTED]'),
        ('{"note": "phone: 4155550132, ok"}', '{"note": "phone: [PHONE_REDACTED], ok"}'),
        ('{"note": "say \\"phone\\", 4155550132"}', '{"note": "say \\"phone\\", [PHONE_REDACTED]"}'),
        ('{"phone": 4155550132, "cut": "sho', '{"phone": "[PHONE_REDACTED]", "cut": "sho'),
    ],
)
def test_only_a_number_of_json_is_quoted(text, expected):
    assert redact_model_originated_text(text, Vault()) == expected
    for size in (1, 5, 500):
        assert _streamed(text, Vault(), lambda size=size: size) == expected


def test_the_reader_finds_every_number_wherever_the_text_is_cut():
    text = ' {"a": -1.5e3, "b\\"1": [0, 22, {"c": "3, 4"}], "d": null, "e": 5}'
    expected = ["-1.5e3", "0", "22", "5"]
    assert [text[start:end] for start, end in JsonReader().read(text)] == expected
    for cut in range(len(text)):
        reader = JsonReader()
        found = reader.read(text[:cut])
        found = [pair for pair in found if pair[1] < cut] + [(start + cut, end + cut) for start, end in reader.read(text[cut:])]
        assert [text[start:end] for start, end in found] == expected, cut


@pytest.mark.parametrize("text", ["5", '"a"', "a", "[01]", "[1 2]", "[1,]", '{"a" 1}', "{1: 2}", "[1}", "[nul]", "[1]2", "]", "[+1]"])
def test_text_that_is_no_json_ends_the_reading(text):
    reader = JsonReader()
    reader.read(text)
    assert reader.read(", 4155550132]") == []


@pytest.mark.parametrize("size", [None, 1, 9])
def test_the_caller_s_number_in_brackets_is_restored(size):
    text = "Ana (5550132) and Bo (415-555-0177) called."
    vault = Vault(synthetic=False)
    vault.token_to_original.update({"7113376": "5550132", "628-555-0199": "415-555-0177"})
    answer = "Ana (7113376) and Bo (628-555-0199) called."
    if size is None:
        assert redact_model_originated_text(answer, vault) == answer
    else:
        assert _streamed(answer, vault, lambda: size) == text
    assert redact_model_originated_text("Cy (212-555-0111) called.", vault) == "Cy [PHONE_REDACTED]) called."
