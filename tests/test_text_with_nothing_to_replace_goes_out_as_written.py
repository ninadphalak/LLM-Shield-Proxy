"""At the HTTP boundary: text in which nothing is found reaches the provider as the client wrote it.

The detectors read a normalised copy of the text (Unicode NFKC, invisible characters removed),
so a value written in full-width digits or with a zero-width space inside is still found. Before,
that normalised copy was also what the provider got when nothing was found in it: a full-width
comma became an ASCII comma, a circled digit a plain digit, a ligature two letters. Now such text
goes out as written, apart from the invisible characters the proxy strips from all request text.
A text in which something is found does so too, but for the value: tests/test_text_around_a_value_stays_as_written.py.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import INVISIBLE_CHARS_PATTERN

client = TestClient(app)

CHAT = "https://api.openai.com/v1/chat/completions"
GUARD = "/v1/guard/redact"
# Built at run time: a key-shaped literal is not written into the repository.
BYOK = {"Authorization": "Bearer " + "sk-" + "proj-" + "as-written-test-key"}
ZWJ, ZWSP, ZWNJ = "\u200d", "\u200b", "\u200c"

# Texts with nothing to replace that NFKC would change.
NOTHING_TO_REPLACE = {
    "japanese-fullwidth-punctuation": "今日は（月曜日）、会議があります！よろしくお願いします？",
    "japanese-halfwidth-katakana": "ｶﾀｶﾅのﾃｽﾄです。",
    "japanese-fullwidth-digits": "会議は１５時から３０分です。",
    "chinese-fullwidth-comma": "你好，我们明天见。请确认：时间是下午３点。",
    "chinese-fullwidth-question": "这是什么？我不知道！",
    "korean-fullwidth-digits": "안녕하세요, 내일 회의는 ２시입니다！",
    "korean-fullwidth-parentheses": "회의록（초안）을 확인해 주세요．",
    "ideographic-space": "Ｈｅｌｌｏ\u3000ｗｏｒｌｄ",
    "circled-digits": "Steps: ① open ② save ③ close",
    "fullwidth-latin-and-digits": "Order ｑｔｙ: ４２ units",
    "ligatures": "The ﬁnal ﬂow is eﬃcient",
    "superscripts": "E = mc² and x³ + y⁴",
    "mathematical-bold": "\U0001d401\U0001d428\U0001d425\U0001d41d text here",
    "fractions-and-numero": "Chapter Ⅳ, see ½ of №5",
    "unit-symbols": "Distance 5㎞ at 20℃ and 10Ω",
    "ellipsis-and-trademark": "Wait… the Widget™ is here",
    "no-break-space": "Bonjour\u00a0! Prix\u00a0: 100\u00a0EUR",
    "arabic-presentation-forms": "ﻻ ﺑﺄﺱ",
    "emoji-zwj-sequence": "Family: \U0001f468" + ZWJ + "\U0001f469" + ZWJ + "\U0001f467 ok",
    "zero-width-space": "long" + ZWSP + "word with a break ①",
}


def _tag_mode(monkeypatch) -> None:
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")


def _chat(httpx_mock, text: str, reply: str = "ok") -> tuple[Dict[str, Any], Any]:
    httpx_mock.add_response(
        method="POST", url=CHAT, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": reply}}]}
    )
    response = client.post(
        "/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    )
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[0].content.decode("utf-8"))
    return sent, response


@pytest.mark.parametrize("case", list(NOTHING_TO_REPLACE))
def test_text_with_nothing_to_replace_reaches_the_provider_as_written(httpx_mock, monkeypatch, case):
    _tag_mode(monkeypatch)
    text = NOTHING_TO_REPLACE[case]

    sent, response = _chat(httpx_mock, text, reply=text)

    # Only the invisible characters the proxy strips from all request text are gone.
    joined = case == "emoji-zwj-sequence"  # a joiner in an emoji is part of the writing
    assert sent["messages"][0]["content"] == (text if joined else INVISIBLE_CHARS_PATTERN.sub("", text))
    assert response.json()["choices"][0]["message"]["content"] == text


def test_the_invisible_characters_are_still_stripped(httpx_mock, monkeypatch):
    """The documented defence that does not depend on a finding: tag characters, zero-width space."""
    _tag_mode(monkeypatch)
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "4111111111111111")
    text = "note" + hidden + " a" + ZWSP + "b ①"

    sent, _ = _chat(httpx_mock, text)

    assert sent["messages"][0]["content"] == "note ab ①"


# A value written so that only the normalised copy shows it: found, replaced and restored.
HIDDEN_VALUES = {
    "fullwidth-card": ("card ４１１１ １１１１ １１１１ １１１１ ok", "card [CREDIT_CARD_1] ok", "CREDIT_CARD"),
    "fullwidth-dash-ssn": ("ssn １２３－４５－６７８９ ok", "ssn [SSN_1] ok", "SSN"),
    "zero-width-space-email": ("mail john" + ZWSP + ".doe@example.com ok", "mail [EMAIL_1] ok", "EMAIL"),
    "fullwidth-at-email": ("mail john＠example.com ok", "mail [EMAIL_1] ok", "EMAIL"),
}


@pytest.mark.parametrize("case", list(HIDDEN_VALUES))
def test_a_value_hidden_by_unicode_is_still_found_and_restored(httpx_mock, monkeypatch, case):
    _tag_mode(monkeypatch)
    text, expected, tag = HIDDEN_VALUES[case]

    sent, response = _chat(httpx_mock, text, reply=f"seen [{tag}_1]")

    assert sent["messages"][0]["content"] == expected
    restored = response.json()["choices"][0]["message"]["content"]
    assert restored.startswith("seen ") and f"[{tag}_1]" not in restored


def test_text_with_a_finding_is_sent_as_written_but_for_the_value(httpx_mock, monkeypatch):
    _tag_mode(monkeypatch)
    text = "你好，我的邮箱是 john@example.com！谢谢①"

    sent, _ = _chat(httpx_mock, text)

    assert sent["messages"][0]["content"] == "你好，我的邮箱是 [EMAIL_1]！谢谢①"


def test_guard_texts_with_nothing_to_replace_come_back_as_written(monkeypatch):
    _tag_mode(monkeypatch)
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    texts = [NOTHING_TO_REPLACE["chinese-fullwidth-comma"], "mail john＠example.com", "a" + ZWSP + "b ①"]
    headers = {"X-Session-ID": "as-written-guard", "Authorization": "Bearer dev-key"}

    response = client.post(GUARD, headers=headers, json={"texts": texts})

    assert response.status_code == 200, response.text
    assert response.json()["texts"] == [texts[0], "mail [EMAIL_1]", "ab ①"]


def test_a_participant_name_in_fullwidth_letters_is_not_forwarded_folded(httpx_mock, monkeypatch):
    """The `name` rule tokenises a capitalised name in which nothing is found. A full-width name
    used to come back folded to ASCII, which the rule took as a finding, and was sent in clear."""
    _tag_mode(monkeypatch)
    httpx_mock.add_response(method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "name": "Ｊｏｈｎ", "content": "hi"}]}

    response = client.post("/v1/chat/completions", headers=BYOK, json=body)

    assert response.status_code == 200
    name = json.loads(httpx_mock.get_requests()[0].content.decode("utf-8"))["messages"][0]["name"]
    assert name not in ("John", "Ｊｏｈｎ")


# A base64 data URI of text with nothing found in the decoded text: only its prefix can change.
# `metadata` is a field with blob handling, where a data URI is classified before it is scanned.
CLEAN_PAYLOAD = base64.b64encode("hello there, nothing here".encode()).decode()


def _metadata_note(httpx_mock, value: str) -> str:
    httpx_mock.add_response(method="POST", url=CHAT, json={"choices": [{"message": {"content": "ok"}}]})
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "metadata": {"note": value}}
    response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[0].content.decode("utf-8"))["metadata"]["note"]


def test_a_data_uri_with_a_value_in_its_prefix_has_the_value_replaced(httpx_mock, monkeypatch):
    _tag_mode(monkeypatch)
    email = "john.doe" + "@example.com"

    forwarded = _metadata_note(httpx_mock, "data:text/plain;name=" + email + ";base64," + CLEAN_PAYLOAD)

    assert email not in forwarded
    assert forwarded == "data:text/plain;name=[EMAIL_1];base64," + CLEAN_PAYLOAD


TAGS = "".join(chr(0xE0000 + ord(c)) for c in "hidden text")  # Unicode tag characters, built at run time
PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(64))).decode()
WRAPPED = CLEAN_PAYLOAD[:8] + "\r\n" + CLEAN_PAYLOAD[8:]


@pytest.mark.parametrize(
    "prefix",
    ["data:text/plain;name=note" + ZWSP + ".txt;base64,", "data:text/plain;name=" + TAGS + ";base64,"],
    ids=["zero-width-space", "tag-characters"],
)
@pytest.mark.parametrize("payload", [CLEAN_PAYLOAD, WRAPPED], ids=["one-line", "wrapped"])
def test_a_data_uri_with_nothing_found_is_forwarded_byte_for_byte(httpx_mock, monkeypatch, prefix, payload):
    """Nothing is found in the prefix or the decoded text: the whole URI goes out as written,
    invisible characters in the prefix included (documented in LIMITATIONS.md)."""
    _tag_mode(monkeypatch)
    value = prefix + payload

    assert _metadata_note(httpx_mock, value) == value


def test_a_data_uri_of_an_image_with_invisible_characters_in_its_prefix_is_forwarded_as_written(httpx_mock, monkeypatch):
    _tag_mode(monkeypatch)
    value = "data:image/png;name=a" + ZWSP + TAGS + ".png;base64," + PNG

    assert _metadata_note(httpx_mock, value) == value


def test_a_data_uri_with_a_value_in_its_text_loses_the_invisible_characters_of_its_prefix(httpx_mock, monkeypatch):
    _tag_mode(monkeypatch)
    payload = base64.b64encode(("mail john.doe" + "@example.com").encode()).decode()

    forwarded = _metadata_note(httpx_mock, "data:text/plain;name=a" + ZWSP + TAGS + ";base64," + payload)

    assert forwarded.startswith("data:text/plain;name=a;base64,")
    assert base64.b64decode(forwarded.split(",", 1)[1]).decode() == "mail [EMAIL_1]"


# The same on the OpenAI Responses and Gemini routes, through a virtual key.
ROUTES = {
    "responses": ("https://api.openai.com", "/v1/responses", lambda t: {"model": "gpt-4o", "input": t}, lambda b: b["input"]),
    "gemini": (
        "https://generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.0-flash:generateContent",
        lambda t: {"contents": [{"role": "user", "parts": [{"text": t}]}]},
        lambda b: b["contents"][0]["parts"][0]["text"],
    ),
}


@pytest.mark.parametrize("route", list(ROUTES))
@pytest.mark.parametrize(
    "text, expected",
    [
        (NOTHING_TO_REPLACE["chinese-fullwidth-comma"], NOTHING_TO_REPLACE["chinese-fullwidth-comma"]),
        ("a" + ZWSP + "b ①", "ab ①"),
        ("mail john＠example.com ①", "mail [EMAIL_1] ①"),
    ],
    ids=["nothing-found", "invisible-character", "value-found"],
)
def test_responses_and_gemini_routes_forward_text_the_same_way(httpx_mock, monkeypatch, route, text, expected):
    _tag_mode(monkeypatch)
    base, path, build, forwarded = ROUTES[route]
    key = "vk-as-written-" + route
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "provider-key-for-tests")
    httpx_mock.add_response(method="POST", url=base + path, json={"ok": True})

    response = client.post(path, headers={"Authorization": "Bearer " + key}, json=build(text))

    assert response.status_code == 200, response.text
    assert forwarded(json.loads(httpx_mock.get_requests()[0].content.decode("utf-8"))) == expected
