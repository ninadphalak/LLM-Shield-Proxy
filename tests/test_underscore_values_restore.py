"""Synthetic masking: a value next to an underscore comes back to the client.

With TIER1_UNDERSCORE_IS_SEPARATOR (the default) a value next to "_" is detected
("w2_219-09-1000.pdf"). In synthetic mode it is replaced by a stand-in with no brackets, and
a reply is restored only where a stand-in is not part of a longer word. "_" counted as a
letter there, so "w2_<stand-in>.pdf" in the reply was never restored and the client got
the fake value. With the setting on, "_" is a separator when restoring too. With it off,
detection and restore follow the 1.8.0 rule.

Each test echoes the redacted text back from a stub provider, as JSON and as an event
stream cut one character per event and at every offset.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.security.circuit_breaker import circuit_breaker_cache

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)

SSN = "219" + "-09-" + "1000"
CASES = {
    "SSN in a file name": "Please rename w2_" + SSN + ".pdf to tax.pdf",
    "email between underscores": "Open export_" + "jane.doe" + "@example.com" + "_2024.csv now",
    "IPv4 in a host name": "ssh to srv_" + "10.20.30.40" + "_backup please",
    "phone in a file name": "Play voicemail_+1" + "4155552671" + ".wav",
    "SSN after an underscore and before a phone": "id_" + SSN + "_+1 415 555 2671 done",
}


def _echo(chunks):
    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        if chunks is None:
            return httpx.Response(
                200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": received}}]}
            )
        events = "".join(
            "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n"
            for piece in chunks(received)
        )
        return httpx.Response(
            200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"}
        )

    return callback


def _round_trip(text: str, session: str, httpx_mock, chunks=None) -> tuple[str, str]:
    """(what the provider received, what the client got back)."""
    httpx_mock.add_callback(_echo(chunks), method="POST", url=OPENAI_CHAT)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    if chunks is not None:
        body["stream"] = True
    response = client.post("/v1/chat/completions", headers={**BYOK, "X-Session-ID": session}, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    if chunks is None:
        return sent, response.json()["choices"][0]["message"]["content"]
    got = "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )
    return sent, got


@pytest.fixture(autouse=True)
def synthetic(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


@pytest.mark.parametrize("response_redaction", [False, True], ids=["reply as is", "response redaction on"])
@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("name", sorted(CASES))
def test_a_value_next_to_an_underscore_is_replaced_and_restored(name, stream, response_redaction, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", response_redaction)
    text = CASES[name]

    sent, got = _round_trip(text, f"us-{name}-{stream}-{response_redaction}", httpx_mock, list if stream else None)

    assert sent != text, sent
    assert got == text, (sent, got)


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_value_next_to_an_underscore_is_restored_wherever_the_stream_is_cut(name, httpx_mock):
    text = CASES[name]
    session = f"us-cut-{name}"
    sent, _ = _round_trip(text, session, httpx_mock)

    failures = []
    for cut in range(len(sent) + 1):
        httpx_mock.reset()
        circuit_breaker_cache.clear()  # the same request again and again is not an agent loop here
        _, got = _round_trip(text, session, httpx_mock, lambda received, cut=cut: [received[:cut], received[cut:]])
        if got != text:
            failures.append((cut, got))

    assert not failures, failures[:3]


@pytest.mark.parametrize("name", sorted(CASES))
def test_with_the_setting_off_detection_and_restore_follow_the_1_8_rule(name, httpx_mock, monkeypatch):
    from llm_shield_proxy.engines.pii_engine import pii_engine

    original = settings.TIER1_UNDERSCORE_IS_SEPARATOR
    settings.TIER1_UNDERSCORE_IS_SEPARATOR = False
    pii_engine._init_custom_regex()  # what startup and a policy reload do
    try:
        _sent, got = _round_trip(CASES[name], f"us-off-{name}", httpx_mock)
    finally:
        settings.TIER1_UNDERSCORE_IS_SEPARATOR = original
        pii_engine._init_custom_regex()

    assert got == CASES[name], got


@pytest.mark.parametrize("separator", [True, False], ids=["setting on", "setting off"])
def test_a_stand_in_inside_a_longer_word_is_still_not_restored(separator, monkeypatch):
    monkeypatch.setattr(settings, "TIER1_UNDERSCORE_IS_SEPARATOR", separator)
    vault = Vault(synthetic=True)
    stand_in = vault.get_or_create_token("Alice", "PERSON")

    assert vault.rehydrate(f"{stand_in}s and x{stand_in} and {stand_in}9") == f"{stand_in}s and x{stand_in} and {stand_in}9"
    assert vault.rehydrate(f"hi {stand_in}.") == "hi Alice."
    expected = "Alice_x and y_Alice" if separator else f"{stand_in}_x and y_{stand_in}"
    assert vault.rehydrate(f"{stand_in}_x and y_{stand_in}") == expected


def test_response_redaction_leaves_a_stand_in_whole_and_still_replaces_what_the_model_adds():
    from llm_shield_proxy.streaming.streaming import redact_model_originated_text

    vault = Vault(synthetic=True)
    # A phone stand-in Faker writes with a "001-" prefix and an extension: after "_", the
    # phone pattern matches it only from "275", so the match is part of the stand-in.
    stand_in = "001-275-391-7163x226"
    original = "+1" + "4155552671"
    vault.load_state({"original_to_token": {original: stand_in}, "token_to_original": {stand_in: original}})
    other = "536-22" + "-8147"

    redacted = redact_model_originated_text(f"Play voicemail_{stand_in}.wav, then call about {other}.", vault)

    assert f"voicemail_{stand_in}.wav" in redacted, redacted
    assert other not in redacted and "[SSN_REDACTED]" in redacted, redacted
