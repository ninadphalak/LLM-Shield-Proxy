"""A synthetic stand-in for a hash or a number keeps the shape of the original.

A commit hash used to reach the provider as an AWS access key id ("AKIA..."), and a build or
order number as a formatted phone number. Each test sends a request through the proxy to a
stub provider and reads what the provider received and what the client got back.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
client = TestClient(app)

H40 = "4bae2c7d83f1e0a9b6c5d4e3f2a1b0c9d8e7f6a5"
H64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
# (text, the value the detectors replace in it)
FORMS = [
    (f"commit {H40}", H40),
    (f"COMMIT {H40.upper()}", H40.upper()),
    ("git checkout 83f1e0a9b6c5d4e3f2a1b0c9d8e7f6a54bae2c7d", "83f1e0a9b6c5d4e3f2a1b0c9d8e7f6a54bae2c7d"),
    ("tree 0c9d8e7f6a54bae2c7d83f1e0a9b6c5d4e3f2a1b", "0c9d8e7f6a54bae2c7d83f1e0a9b6c5d4e3f2a1b"),
    ("sha1: 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12", "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"),
    (f"sha256 {H64} app.tar", H64),
    ("image@sha256:" + H64[::-1], H64[::-1]),
    ('"traceId": "4bf92f3577b34da6a3ce929d0e0e4736"', "4bf92f3577b34da6a3ce929d0e0e4736"),
    ("X-Request-Id: 9b2c1f0e7d6a4b3c8e5f1a2b3c4d5e6f", "9b2c1f0e7d6a4b3c8e5f1a2b3c4d5e6f"),
    ("Trace id 0af7651916cd43dd8448eb211c80319c", "0af7651916cd43dd8448eb211c80319c"),
    ('ETag: "33a64df551425fcc55e4d42a148795d9f25f89d4"', "33a64df551425fcc55e4d42a148795d9f25f89d4"),
    ("ref 3F2504E04F8911D39A0C0305E82C3301 x", "3F2504E04F8911D39A0C0305E82C3301"),
    ("request 3f2504e04f8911d39a0c0305e82c3301 failed", "3f2504e04f8911d39a0c0305e82c3301"),
    ("ObjectId(507f1f77bcf86cd799439011)", "507f1f77bcf86cd799439011"),
    ("Build 20250304.7 passed", "20250304.7"),
    ("order 20250304123 shipped", "20250304123"),
    ("Order 100045678912 placed", "100045678912"),
    ("build #1234567 green", "1234567"),
    ("ticket 4567890123 open", "4567890123"),
    ("ts 1733990400 ok", "1733990400"),
    ("epoch 1733990400123", "1733990400123"),
    ("version 1.12.20250304", "20250304"),
    ("id 123456789012 done", "123456789012"),
    ("account 000123456789", "000123456789"),
    ("tracking 9400111899223197428490", "9400111899223197428490"),
    ("row 98765432101234567890123 x", "98765432101234567890123"),
    ("serial 7654321.001", "7654321.001"),
    ("user 98765432 joined", "98765432"),
    ("build 2025-0304-1177 ok", "2025-0304-1177"),
    ("invoice INV 2025 0304 1177 paid", "2025 0304 1177"),
]


@pytest.fixture(autouse=True)
def synthetic(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _shape(value: str):
    if re.fullmatch(r"\d[\d._/: -]*", value):
        return re.sub(r"\d", "9", value)
    if re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", value):
        return ("lower" if value.lower() == value else "upper", len(value), value.isdigit(), value.isalpha())
    return None


def _events(pieces) -> bytes:
    lines = "".join("data: " + json.dumps({"choices": [{"index": 0, "delta": piece}]}) + "\n\n" for piece in pieces)
    return (lines + "data: [DONE]\n\n").encode()


def _post(text: str, httpx_mock, session: str, reply=None, stream: bool = False):
    """Sends `text`; the stub answers `reply(received_text)` (JSON) or streams its pieces."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        answer = reply(received) if reply else [{"content": c} for c in received]
        if stream:
            return httpx.Response(200, content=_events(answer), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", **answer}}]})

    httpx_mock.add_callback(callback, method="POST", url=OPENAI_CHAT)
    body: dict = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}], "stream": stream}
    response = client.post("/v1/chat/completions", headers={**BYOK, "X-Session-ID": session}, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    return sent, response


def _streamed_text(response, field: str = "content") -> str:
    out = []
    for line in response.text.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices", []):
                delta = choice.get("delta") or {}
                if field == "content":
                    out.append(delta.get("content") or "")
                else:
                    out.extend((call.get("function") or {}).get("arguments") or "" for call in delta.get("tool_calls") or [])
    return "".join(out)


def _stand_in(text: str, original: str, sent: str) -> str:
    start = text.index(original)
    stand_in = sent[start : start + len(original)]
    assert sent == text[:start] + stand_in + text[start + len(original) :], sent
    return stand_in


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("text,original", FORMS, ids=[text for text, _ in FORMS])
def test_a_hash_or_number_gets_a_stand_in_of_its_own_shape_and_comes_back(text, original, stream, httpx_mock):
    reply = (lambda received: [{"content": c} for c in received]) if stream else (lambda received: {"content": received})
    sent, response = _post(text, httpx_mock, f"shape-{stream}", reply, stream)

    stand_in = _stand_in(text, original, sent)
    assert stand_in != original
    assert _shape(stand_in) == _shape(original) is not None, (original, stand_in)
    assert not stand_in.startswith("AKIA")
    got = _streamed_text(response) if stream else response.json()["choices"][0]["message"]["content"]
    assert got == text


@pytest.mark.parametrize("text,original", [FORMS[0], FORMS[14], FORMS[28]], ids=["hex", "build number", "dashed number"])
def test_a_stand_in_cut_at_every_offset_of_a_stream_comes_back(text, original, httpx_mock):
    start = text.index(original)
    for cut in range(start + 1, start + len(original)):
        def reply(received, cut=cut):
            return [{"content": received[:cut]}, {"content": received[cut:]}]

        sent, response = _post(text, httpx_mock, f"shape-cut-{cut}", reply, True)
        assert _stand_in(text, original, sent) != original
        assert _streamed_text(response) == text, cut


def test_two_hashes_get_two_stand_ins_and_one_hash_twice_gets_one(httpx_mock):
    other = H40[::-1]
    text = f"commit {H40} reverts {other}; see {H40}"
    sent, _ = _post(text, httpx_mock, "shape-pairs", lambda received: {"content": received})

    words = sent.split()
    assert words[1] == words[5] != words[3]
    assert {words[1], words[3]}.isdisjoint({H40, other})
    again, _ = _post(f"show {H40}", httpx_mock, "shape-pairs", lambda received: {"content": received})
    assert again == f"show {words[1]}"


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_a_stand_in_the_model_puts_in_tool_call_arguments_is_restored(stream, httpx_mock):
    text = "Build 20250304.7 failed at commit " + H40

    def reply(received):
        arguments = json.dumps({"commit": received.split()[-1], "build": received.split()[1]})
        if stream:
            first = {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "show", "arguments": ""}}]}
            return [first] + [{"tool_calls": [{"index": 0, "function": {"arguments": c}}]} for c in arguments]
        call = {"id": "c1", "type": "function", "function": {"name": "show", "arguments": arguments}}
        return {"content": None, "tool_calls": [call]}

    sent, response = _post(text, httpx_mock, f"shape-tools-{stream}", reply, stream)
    assert H40 not in sent and "20250304.7" not in sent
    if stream:
        arguments = _streamed_text(response, "tool_calls")
    else:
        arguments = response.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(arguments) == {"commit": H40, "build": "20250304.7"}


def test_other_values_keep_the_stand_in_of_their_type(httpx_mock, monkeypatch):
    """E-mail addresses, SSNs, cards, IP addresses, key formats, numbers written as phone
    numbers, mixed-case tokens and hex longer than 64 digits get the stand-in of their type."""
    monkeypatch.setattr(vault_module, "_synthetic_for", lambda fake, entity_type, seed: f"std{seed % 10**12}")
    values = [
        "jane.doe@example.com", "123-45-6789", "4111 1111 1111 1111", "10.20.30.40",
        "AK" + "IA" + "IOSFODNN7EXAMPLQ", "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5",
        "415-555-0132", "+1 (415) 555-0132", "555-0132", "Zx8Kq2LmP9vR4tW7yB1nC5dF3gH6jJ0s", (H64 * 2)[:128],
    ]
    sent, _ = _post("\n".join(f"{v} ." for v in values), httpx_mock, "shape-unchanged", lambda r: {"content": r})

    parts = [line.rstrip(" .") for line in sent.split("\n")]
    assert len(parts) == len(values)
    for value, part in zip(values, parts):
        assert re.fullmatch(r"std\d+", part), (value, part)


def test_a_drawn_stand_in_is_never_a_card_number_or_an_ssn():
    for seed in range(20000):
        for original in ("4111111111111111", "1234-5678-9012-3456", "123 45 6789", "2025030412345"):
            stand_in = vault_module._same_shape(original, seed)
            assert stand_in is None or stand_in != original
            if stand_in is not None:
                digits = re.sub(r"\D", "", stand_in)
                assert not vault_module._looks_like_card(digits), (original, stand_in)
                assert not re.fullmatch(r"\d{3}[ -]\d{2}[ -]\d{4}", stand_in)


def test_a_value_with_fewer_than_seven_digits_keeps_the_stand_in_of_its_type():
    assert vault_module._same_shape("123456", 1) is None
    assert vault_module._same_shape("12-34.56", 1) is None
    assert vault_module._same_shape("4bae2c", 1) is None
    assert len(vault_module._same_shape("4bae2c7", 1) or "") == 7
