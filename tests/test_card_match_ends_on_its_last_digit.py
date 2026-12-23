"""A card match ends on the card's last digit.

It used to take the space after the card too, unless an ASCII letter or digit followed. The
provider got the text without the space, the same card had a second stand-in when no space
followed it, and before a word in another script a synthetic stand-in stood glued to that word,
where the reply does not restore it.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

client = TestClient(app, raise_server_exceptions=False)
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "card-space-test"}
CARDS = ["4111111111111111", "4111 1111 1111 1111", "3782-822463-10005", "4111\u20151111\u20151111\u20151111"]
WORDS = {
    "Russian": ("карта", "договор"),
    "Greek": ("κάρτα", "πελάτης"),
    "Hebrew": ("כרטיס", "לקוח"),
    "Arabic": ("البطاقة", "العميل"),
    "Hindi": ("कार्ड", "ग्राहक"),
    "Thai": ("บัตร", "ลูกค้า"),
    "French": ("réglé", "été"),
    "English": ("card", "client"),
}


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _echo(httpx_mock, text: str, mode: str, stream: bool) -> tuple:
    """What the provider got, and what the client gets when the provider answers with it."""
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)["messages"][0]["content"]
        seen.append(sent)
        if not stream:
            message = {"role": "assistant", "content": sent}
            return httpx.Response(200, json={"id": "c", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
        parts = [sent[at : at + 4] for at in range(0, len(sent), 4)]
        events = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": p}}]} for p in parts]
        frames = [f"data: {json.dumps(e)}\n\n".encode() for e in events] + [b"data: [DONE]\n\n"]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(frames))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Shield-Masking-Mode": mode},
        json={"model": "m", "stream": stream, "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    if not stream:
        return seen[0], response.json()["choices"][0]["message"]["content"]
    events = [json.loads(line[6:]) for line in response.text.split("\n") if line.startswith("data: {")]
    return seen[0], "".join(e["choices"][0]["delta"].get("content") or "" for e in events)


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("card", CARDS, ids=ascii)
@pytest.mark.parametrize("script", sorted(WORDS))
def test_a_card_between_spaces_is_restored(httpx_mock, script, card, stream):
    before, after = WORDS[script]
    text = f"{before} {card} {after}"
    sent, got = _echo(httpx_mock, text, "SYNTHETIC", stream)
    assert card not in sent
    assert sent.startswith(f"{before} ") and sent.endswith(f" {after}")
    assert got == text


@pytest.mark.parametrize("after", [" договор", " (visa)", " ", "  7", " - x", "- договор", "\n", "."], ids=ascii)
@pytest.mark.parametrize("card", CARDS, ids=ascii)
def test_the_provider_gets_what_follows_the_card(httpx_mock, card, after):
    text = f"карта {card}{after}"
    sent, got = _echo(httpx_mock, text, "STRUCTURAL_TAG", False)
    assert sent == f"карта [CREDIT_CARD_1]{after}"
    assert got == text


def test_a_card_has_one_stand_in_whatever_follows_it(httpx_mock):
    card = CARDS[0]
    text = f"{card} договор, {card} (visa), {card}\u060c {card} {card}."
    sent, got = _echo(httpx_mock, text, "STRUCTURAL_TAG", False)
    assert set(re.findall(r"\[\w+\]", sent)) == {"[CREDIT_CARD_1]"}
    assert got == text


@pytest.mark.parametrize("card", CARDS, ids=ascii)
def test_a_card_finding_holds_the_card_only(card):
    for after in (" д", " (", " ", "-", " -", " - ", "\u2015 ", ""):
        spans = pii_engine.detect_spans(f"n {card}{after}")
        assert [span[3] for span in spans] == [card], ascii(after)
