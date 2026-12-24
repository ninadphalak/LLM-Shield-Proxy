"""In text, a card finding ends on the card's last digit.

It used to hold the space after the card too, unless an ASCII letter or digit followed. The
provider got the text without the space, the same card had a second stand-in when no space
followed it, and before a word in another script a synthetic stand-in stood glued to that word,
where the reply does not restore it. Headers, URLs, identifiers and object keys keep the longer
finding: their rules for bare numbers would let the card through without it.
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


@pytest.mark.parametrize("card", ["4111111111111111", "4222222222222"])
@pytest.mark.parametrize("after", [" (visa)", " , x", " / 7"])
def test_a_card_outside_text_is_still_replaced(httpx_mock, card, after):
    httpx_mock.add_response(method="POST", json={"id": "c", "choices": []})
    value = f"{card}{after}"
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Customer": value, "X-Card-Number": value},
        json={
            "model": "m",
            "metadata": {value: "v"},  # an object key
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "tool", "tool_call_id": value, "content": "ok"},  # an identifier
            ],
        },
    )
    assert response.status_code == 200, response.text
    request = httpx_mock.get_requests()[-1]
    assert request.headers["X-Customer"].startswith("[REDACTED_CREDIT_CARD]")
    assert request.headers["X-Card-Number"].startswith("[REDACTED_CREDIT_CARD]")
    assert card not in request.content.decode()


@pytest.mark.parametrize("card", ["4111111111111111", "4222222222222"])
def test_a_card_in_a_url_is_still_replaced(httpx_mock, monkeypatch, card):
    monkeypatch.setattr(settings, "QUERY_FORWARD_ALLOW", "card,note")
    httpx_mock.add_response(method="GET", json={"data": []})
    response = client.get(f"/v1/files/{card}%20(visa)?note=order%207&card={card}%20,%20x", headers=KEY)
    assert response.status_code == 200, response.text
    # A query value with a finding is dropped, the others are forwarded.
    assert httpx_mock.get_requests()[-1].url.raw_path == b"/v1/files/REDACTED_CREDIT_CARD?note=order%207"


@pytest.mark.parametrize("gap", ["  ", "- ", " - ", "--"])
@pytest.mark.parametrize("first, last", [("3782 822463", "10005"), ("3056 930902", "5904")])
def test_a_card_after_a_date_with_one_wider_gap_is_replaced(httpx_mock, first, last, gap):
    sent, got = _echo(httpx_mock, f"2026-12-21 {first}{gap}{last} ok", "STRUCTURAL_TAG", False)
    assert sent == "2026-12-21 [CREDIT_CARD_1] ok"
    assert got == f"2026-12-21 {first}{gap}{last} ok"


def test_a_13_digit_card_is_named_a_card_before_a_space(httpx_mock):
    sent, _got = _echo(httpx_mock, "n 4222222222222 (visa)", "STRUCTURAL_TAG", False)
    assert sent == "n [CREDIT_CARD_1] (visa)"


@pytest.mark.parametrize(
    "text, address",
    [("+5583.2981 7780 261206 127.0.0.1 x", "127.0.0.1"), ("5583.2981 7780 261206 0.0.0.0 x", "0.0.0.0")],
)
def test_a_local_address_after_a_card_finding_is_judged_before_the_cut(text, address):
    # A local address is sent unless another finding touches it. Here the card finding does,
    # with the space that is cut from it, so the cut comes after that rule.
    found = [(span[2], span[3]) for span in pii_engine.detect_spans(text)]
    assert ("CREDIT_CARD", " 7780 261206") in found
    assert found[-1] == ("IP_ADDRESS", address)


# --- REDACTION_ALLOW_VALUES reads the finding as it ends after the cut -------------------------


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("after", [" договор", " ok", " (visa)", "- x", " - x", ".", ", x", ""], ids=ascii)
def test_an_allowed_card_is_left_alone_whatever_follows_it(httpx_mock, monkeypatch, after, stream):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "4111111111111111")
    text = f"карта 4111111111111111{after}"
    assert _echo(httpx_mock, text, "STRUCTURAL_TAG", stream) == (text, text)


SEPARATORS = [" ", "  ", "\t", "\n", "\u00a0", "-", " -", "- ", " - ", "\u2013", "\u2015", "\u2015 ", ".", ". ", ", ", ":", "/", "(", " (", "\u060c ", "\u3002"]
FOLLOWERS = ["договор", "πελάτης", "לקוח", "العميل", "ग्राहक", "ลูกค้า", "客户", "式会社", "고객", "été", "", "\U0001f600", "(visa)", "]"]


@pytest.mark.parametrize("card", CARDS, ids=ascii)
def test_an_allowed_card_before_every_separator_and_follower(monkeypatch, card):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", card)
    for separator in SEPARATORS:
        for follower in FOLLOWERS:
            text = f"n {card}{separator}{follower}"
            assert pii_engine.detect_spans(text) == [], ascii(text)


@pytest.mark.parametrize(
    "text",
    [
        "n 41111111111111112 x",  # one digit glued to it
        "n 14111111111111111 x",
        "n 4111111111111111 78 x",  # a number that goes on after a space or a dash
        "n 4111111111111111-7",
        "n 4111111111111111 \u0667\u0668 x",
        "n 4111111111111111411111111111 x",  # inside a longer digit run
    ],
    ids=ascii,
)
def test_an_allowed_card_inside_a_longer_finding_is_replaced(httpx_mock, monkeypatch, text):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "4111111111111111")
    sent, got = _echo(httpx_mock, text, "STRUCTURAL_TAG", False)
    assert "4111111111111111" not in sent
    assert got == text


def test_an_allowed_card_keeps_nothing_else(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "4111111111111111")
    text = "n 4111111111111111 (415-555-0134, 5555555555554444 (x)"
    sent, got = _echo(httpx_mock, text, "STRUCTURAL_TAG", False)
    assert sent == "n 4111111111111111 ([PHONE_1], [CREDIT_CARD_1] (x)"
    assert got == text


def test_the_allow_list_outside_text_is_as_before(httpx_mock, monkeypatch):
    # Headers and object keys do not read the list. An identifier does, but its findings are not
    # cut, so a card with a space after it is not the allowed value there.
    card = "4111-1111-1111-1111"
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", card)
    httpx_mock.add_response(method="POST", json={"id": "c", "choices": []})
    messages = [{"role": "tool", "tool_call_id": f"{card}{after}", "content": "ok"} for after in ("", " (visa)")]
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Customer": f"{card} (visa)", "X-Order": card},
        json={"model": "m", "metadata": {f"{card} (visa)": "v"}, "messages": messages},
    )
    assert response.status_code == 200, response.text
    request = httpx_mock.get_requests()[-1]
    body = json.loads(request.content)
    assert request.headers["X-Customer"] == "[REDACTED_CREDIT_CARD](visa)"
    assert request.headers["X-Order"] == "[REDACTED_CREDIT_CARD]"
    assert card not in str(body["metadata"])
    assert body["messages"][0]["tool_call_id"] == card
    assert card not in body["messages"][1]["tool_call_id"]
