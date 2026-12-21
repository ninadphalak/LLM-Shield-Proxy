"""A value right before an underscore, and an e-mail address right before a digit, is replaced.

An underscore is part of no domain name, address or identity number, so the value ends there. The
stand-in takes the place of the value alone: what follows it reaches the provider as written, and
the reply gets the value back with it.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
client = TestClient(app)

# name -> (type, value, what is glued to it)
GLUED = {
    "an address and a word": ("EMAIL", "alice.smith@example.com", "_backup"),
    "an address and a number after an underscore": ("EMAIL", "alice.smith@example.com", "_1"),
    "an address and a digit": ("EMAIL", "alice.smith@example.com", "1"),
    "an address and a date": ("EMAIL", "alice.smith@mail.example.org", "2024-01-05"),
    "an address with a country domain": ("EMAIL", "alice.smith@example.co.uk", "_old"),
    "an IPv4 address": ("IP_ADDRESS", "10.20.30.40", "_old"),
    "an SSN": ("SSN", "536-22-8147", "_scan.pdf"),
    "an SSN with spaces": ("SSN", "536 22 8147", "_scan.pdf"),
    "an IBAN": ("IBAN", "GB29NWBK60161331926819", "_statement"),
    "a UK national insurance number": ("UK_NINO", "AB123456C", "_p45"),
    "an AWS key id": ("AWS_API_KEY", "AKIA" + "IOSFODNN7EXAMPLE", "_prod"),
    "a GitHub token": ("GITHUB_PAT", "ghp_" + "aB3dE5fG7h" * 3 + "abcdef", "_ci"),
    "a Hugging Face token": ("AWS_API_KEY", "hf_" + "aBcDeFgHiJ" * 3 + "abcd", "_ci"),
}
TEXT = "\n".join(f"copy {value}{suffix} to the share" for _type, value, suffix in GLUED.values())


@pytest.fixture(autouse=True)
def reply_redaction_off(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.mark.parametrize("name", sorted(GLUED))
def test_the_value_alone_is_found(name):
    entity_type, value, suffix = GLUED[name]
    for text in (f"copy {value}{suffix} now", f'{{"file": "{value}{suffix}"}}', f"\\n{value}{suffix}"):
        spans = pii_engine.detect_spans(text)
        assert [(span[2], span[3].removeprefix("\\n")) for span in spans] == [(entity_type, value)], text


@pytest.mark.parametrize(
    "text",
    [
        "loop variable user_name_1 and config.com_port",
        "locale ks_in@devanagari.utf8",
        "ssh deploy@build.k8s and deploy@host.co2",
        "timestamp_ns = 1672533296_123_456_789",
        "migration 20240611093015_add_index_to_orders",
        "release 1.2.3_4 and 1.2_3.4.5",
        "decorated with foo@bar_baz",
    ],
)
def test_identifiers_with_underscores_and_digits_are_unchanged(text):
    assert pii_engine.redact_text(text, Vault()) == text


@pytest.mark.parametrize(
    "text, expected",
    [
        ("mail alice@example.com, bob@example.com.", ["alice@example.com", "bob@example.com"]),
        ("mail alice@mail.com1.example.com", ["alice@mail.com1.example.com"]),
        ("mail alice@example.com.br_x", ["alice@example.com.br"]),
        ("mail alice@example.company", ["alice@example.company"]),
    ],
)
def test_an_address_is_still_read_whole(text, expected):
    assert [span[3] for span in pii_engine.detect_spans(text)] == expected


def _events(text: str) -> bytes:
    events = "".join(
        "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n" for piece in text
    )
    return (events + "data: [DONE]\n\n").encode()


def _exchange(text: str, session: str, stream: bool, httpx_mock, reply: str | None = None) -> tuple[str, str]:
    """What the provider got, and what the client got back when the reply is `reply` or an echo."""

    def provider(request: httpx.Request) -> httpx.Response:
        content = reply or json.loads(request.content)["messages"][0]["content"]
        if stream:
            return httpx.Response(200, content=_events(content), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]})

    httpx_mock.add_callback(provider, method="POST", url=OPENAI_CHAT)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}], "stream": stream}
    response = client.post("/v1/chat/completions", headers={**BYOK, "X-Session-ID": session}, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    if not stream:
        return sent, response.json()["choices"][0]["message"]["content"]
    got = "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )
    return sent, got


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("synthetic", [False, True], ids=["placeholders", "synthetic stand-ins"])
def test_the_provider_gets_a_stand_in_and_the_reply_gets_the_value(synthetic, stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)

    sent, got = _exchange(TEXT, f"glued-{synthetic}-{stream}", stream, httpx_mock)

    for line, (_type, value, suffix) in zip(sent.splitlines(), GLUED.values()):
        assert value not in line, line
        assert line.startswith("copy ") and line.endswith(f"{suffix} to the share"), line
    assert got == TEXT, (sent, got)


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
def test_an_address_before_an_underscore_in_a_reply_is_replaced(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)

    _sent, got = _exchange(
        "which file?", f"glued-reply-{stream}", stream, httpx_mock, reply="Open alice.smith@example.com_backup now."
    )

    assert got == "Open [EMAIL_REDACTED]_backup now."


def test_a_name_stand_in_inside_a_longer_word_is_not_restored():
    vault = Vault()
    vault.token_to_original = {"May": "Jane", "alex@example.net": "alice@example.com"}
    assert vault.rehydrate("May_1 Maybe alex@example.nets") == "May_1 Maybe alex@example.nets"
    assert vault.rehydrate("May, alex@example.net_x alex@example.net2") == "Jane, alice@example.com_x alice@example.com2"
