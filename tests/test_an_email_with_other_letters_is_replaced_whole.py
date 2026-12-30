"""An email address with a letter outside ASCII, in the name or in the domain, is replaced whole and comes back.

Checked on what the provider receives and what the client gets, on each route, streamed or not, in each
masking mode. The addresses are made up. Letters are written as escapes so no editor can change their form.
"""

import base64
import itertools
import json
import random
import re
import string
import time
import unicodedata
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import (
    _decode_base64_candidate,
    _EmailFinder,
    _found_in_decoded,
    _is_utf8,
    pii_engine,
)
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)
BS = chr(92)
EMAILS = {
    "ascii": "nancy.miller@example.com",
    "inside-the-name": "m\u00fcller@example.com",
    "in-a-dotted-name": "jos\u00e9.garc\u00eda@example.com",
    "first": "\u00e9lodie.martin@example.com",
    "last": "andr\u00e9@example.com",
    "in-the-domain": "info@m\u00fcller-bau.de",
    "at-the-end-of-a-label": "info@caf\u00e9.fr",
    "in-a-later-label": "anna@mail.m\u00fcller.de",
    "in-both": "j\u00fcrgen@m\u00fcller.de",
    "ascii-form-of-the-domain": "j\u00fcrgen@xn--mller-kva.de",
    "ascii-form-of-the-last-label": "ivan@xn--e1afmkfd.xn--p1ai",
    "polish": "\u0142ukasz.\u017cak@example.pl",
    "czech": "ji\u0159\u00ed@example.cz",
    "greek": "\u03bc\u03b1\u03c1\u03af\u03b1@\u03c0\u03b1\u03c1\u03ac\u03b4\u03b5\u03b9\u03b3\u03bc\u03b1.\u03b5\u03bb",
    "cyrillic": "\u0438\u0432\u0430\u043d.\u043f\u0435\u0442\u0440\u043e\u0432@\u043f\u043e\u0447\u0442\u0430.\u0440\u0444",
    "cyrillic-last-label": "ivan@example.\u0440\u0444",
    "hebrew": "\u05d3\u05e0\u05d4@example.com",
    "hindi-with-vowel-signs": "\u0928\u0940\u0928\u093e@example.com",
    "chinese-name": "\u738b\u4f1f@example.cn",
}
MODES = ["SYNTHETIC", "STRUCTURAL_TAG", "SCRUB", "STATELESS_CRYPTO", "HMAC"]
SHAPES = {
    "sentence": lambda email: f"Please write to {email} about the invoice.",
    "json": lambda email: json.dumps({"to": email, "n": 1}, ensure_ascii=False),
    "json-with-escapes": lambda email: json.dumps({"to": email, "n": 1}),
}
_sessions = itertools.count()


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test-only")


def _reply(route: str, said: str, stream: bool) -> httpx.Response:
    """The provider repeats `said`, streamed in pieces of seven characters."""
    pieces = [said[at : at + 7] for at in range(0, len(said), 7)]
    if route == "messages":
        usage = {"input_tokens": 1, "output_tokens": 1}
        message = {"id": "m1", "type": "message", "role": "assistant", "model": "m", "content": [], "stop_reason": None, "usage": usage}
        if not stream:
            return httpx.Response(200, json={**message, "content": [{"type": "text", "text": said}], "stop_reason": "end_turn"})
        events = [
            {"type": "message_start", "message": message},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            *({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": piece}} for piece in pieces),
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}},
            {"type": "message_stop"},
        ]
        sse = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=sse)
    if not stream:
        message = {"role": "assistant", "content": said}
        return httpx.Response(200, json={"id": "c", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
    chunk = {"id": "c", "object": "chat.completion.chunk"}
    chunks = [{**chunk, "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}]} for piece in pieces]
    chunks.append({**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    sse = "".join(f"data: {json.dumps(one)}\n\n" for one in chunks) + "data: [DONE]\n\n"
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=sse)


def _ask(httpx_mock, route: str, text: str, mode: str, stream: bool) -> tuple:
    """(what the provider receives for `text`, what the client gets back)."""
    received = []

    def provider(request):
        said = json.loads(request.content)["messages"][-1]["content"]
        received.append(said if isinstance(said, str) else said[0]["text"])
        return _reply(route, received[-1], stream)

    httpx_mock.add_callback(provider)
    key = "sk-" + "proj-accent-test"
    headers = {"X-Session-ID": f"letters-{next(_sessions)}", "X-Shield-Masking-Mode": mode}
    headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"} if route == "messages" else {"Authorization": f"Bearer {key}"})
    body = {"model": "claude-sonnet-4-5", "max_tokens": 50, "stream": stream, "messages": [{"role": "user", "content": text}]}
    response = client.post(f"/v1/{route}", headers=headers, json=body)
    assert response.status_code == 200, response.text
    if not stream:
        reply = response.json()
        return received[0], reply["content"][0]["text"] if route == "messages" else reply["choices"][0]["message"]["content"]
    events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
    if route == "messages":
        return received[0], "".join(event.get("delta", {}).get("text", "") for event in events)
    return received[0], "".join(choice["delta"].get("content") or "" for event in events for choice in event["choices"])


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("route", ["chat/completions", "messages"])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", list(EMAILS))
def test_nothing_of_the_address_is_sent_and_it_comes_back(httpx_mock, name, mode, route, stream):
    for make in SHAPES.values():
        text = make(EMAILS[name])
        sent, back = _ask(httpx_mock, route, text, mode, stream)
        before, after = make("|").split("|")
        assert sent.startswith(before) and sent.endswith(after), ascii(sent)
        stand_in = sent[len(before) : len(sent) - len(after)]
        # One tag, one token, or one made-up address: nothing in front of it and nothing behind it.
        shape = r"[A-Za-z0-9._%+-]+@example\.(?:com|net|org)" if mode == "SYNTHETIC" else r"\[[A-Z][A-Za-z0-9_=:.\-]+\]"
        assert re.fullmatch(shape, stand_in), ascii(sent)
        if mode not in ("SCRUB", "HMAC"):
            assert back == text


@pytest.mark.parametrize("name", list(EMAILS))
def test_an_accent_written_as_a_character_of_its_own(name):
    text = unicodedata.normalize("NFD", f"Write to {EMAILS[name]} now.")
    vault = Vault(synthetic=False)
    sent = pii_engine.redact_text(text, vault)
    assert sent == "Write to [EMAIL_1] now."
    assert vault.rehydrate(sent) == unicodedata.normalize("NFKC", text)


# The same text with an ASCII letter is treated the same way: the letter decides nothing else.
@pytest.mark.parametrize(
    "text",
    [
        "postgres://app:P{}sswort9@db.example.com:5432/shop",
        "smtp://{}lice@gmail.com:587",
        "mailto:m{}ller@example.com?subject=x",
        "Hans M{}ller <hans@example.com>, <m{}ller@example.com>",
        "m{}ller@example.com,j{}n@example.com;k{}t@example.com",
        "info@m{}ller.de.",
        "info@m{}ller.de-Adresse",
        "info@m{}ller.de/impressum",
        "m{}ller+news@example.com",
        "https://t.me/m{}ller@example.com/x",
        "git@github.com:m{}ller/repo.git",
        "npm i @sch{}pe/core@1.2.3",
        "m{}ller@localhost",
        "@m{}ller.de hello",
        "user@m{}ller",
        "m{}ller@example.com2",
        "x@{}.b",
        '{{"m{}ller@example.com": 1}}',
    ],
)
def test_the_letter_changes_nothing_else(text):
    letters = text.count("{}")
    plain, accented = (pii_engine.redact_text(text.format(*[letter] * letters), Vault(synthetic=False)) for letter in "a\u00fc")
    assert accented.replace("\u00fc", "a") == plain


# The words around an address stay, in scripts that write no space there.
@pytest.mark.parametrize(
    ("text", "sent"),
    [
        ("\u8bf7\u5199\u4fe1\u7ed9nancy@example.com\u8c22\u8c22", "\u8bf7\u5199\u4fe1\u7ed9[EMAIL_1]\u8c22\u8c22"),
        ("nancy@example.com\uc73c\ub85c", "[EMAIL_1]\uc73c\ub85c"),
        ("info@caf\u00e9.fr\uc5d0\uc11c", "[EMAIL_1]\uc5d0\uc11c"),
        ("\u05dcnancy@example.com", "\u05dc[EMAIL_1]"),
        ("\u043f\u043e\u0447\u0442\u0430:nancy@example.com", "\u043f\u043e\u0447\u0442\u0430:[EMAIL_1]"),
        ("\u0438\u0432\u0430\u043d.petrov@example.com", "[EMAIL_1]"),
        # Letters of two scripts in one name: no part of it stays.
        ("to \u0391\u0411@example.com now", "to [EMAIL_1] now"),
        ("to \u0430nna\u00e9@example.com now", "to [EMAIL_1] now"),
        ("to \u0430lex\u0430ndr@m\u00fcller.de now", "to [EMAIL_1] now"),
        ("to \u0391\u0411\u4e2d@example.com now", "to [EMAIL_1] now"),
        ("to \u0391\u0411\u4e2d\u0414@example.com now", "to [EMAIL_1] now"),
        ("to jos\u00e9\u4e2d\u6587@example.com now", "to [EMAIL_1] now"),
        ("to nancy@ex\u0430mple.com now", "to [EMAIL_1] now"),
        ("to nancy@mail.ex\u0430mple.com now", "to [EMAIL_1] now"),
        ("to info@m\u00fcller\u0411.de\u0438 now", "to [EMAIL_1]\u0438 now"),
        ("nancy@example.com\u0438 bob", "[EMAIL_1]\u0438 bob"),
        # Stated in LIMITATIONS.md: the word before such a name goes with it.
        ("\u8bf7\u5199\u4fe1\u7ed9jos\u00e9@example.com", "[EMAIL_1]"),
        # Stated in LIMITATIONS.md: a domain in such a script is not found.
        ("\u7528\u6237@\u4f8b\u5b50.\u4e2d\u56fd", "\u7528\u6237@\u4f8b\u5b50.\u4e2d\u56fd"),
    ],
)
def test_words_next_to_an_address(text, sent):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == sent


@pytest.mark.parametrize(
    ("text", "sent"),
    [
        ('{"a":"x' + BS + 'n\u00e9mile@example.com"}', '{"a":"x' + BS + 'n[EMAIL_1]"}'),
        ('{"a":"x' + BS + 'n' + BS + 'u00e9mile@m\u00fcller.de"}', '{"a":"x' + BS + 'n[EMAIL_1]"}'),
        ("C:" + BS + "temp" + BS + "n\u00e9mile@example.com", "C:" + BS + "temp[EMAIL_1]"),
    ],
)
def test_after_the_letter_of_an_escape(text, sent):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == sent


@pytest.mark.parametrize("email", [EMAILS["last"], EMAILS["in-the-domain"], EMAILS["cyrillic"]])
def test_in_a_key_and_in_encoded_text(email):
    read = pii_engine.redact_payload({"input": {email: "x"}}, Vault(synthetic=False))
    assert read["input"] == {"[EMAIL_1]": "x"}
    entities = "".join(f"&#{ord(one)};" if ord(one) > 127 else one for one in email)
    coded = base64.b64encode(f"Write to {email}".encode()).decode()
    for encoded in (quote(email), entities, coded, coded.rstrip("=")):
        assert re.fullmatch(r"\[[A-Z0-9_]+_1\]", pii_engine.redact_text(encoded, Vault(synthetic=False))), encoded


@pytest.mark.parametrize("user", ["u1234", "u12345678", "u04611234"])
@pytest.mark.parametrize("before", ["CORP" + BS, "H:" + BS, BS + BS + "share" + BS])
def test_a_user_name_after_a_path_is_no_letter_written_in_json(before, user):
    """JSON writes the backslash twice, and "\\\\u1234" in JSON inside JSON would be one letter."""
    text = json.dumps({"note": "login " + before + user + "@corp.example.com now"})
    masked = pii_engine.redact_text(text, Vault(synthetic=False))
    assert json.loads(masked) == {"note": "login " + before + "[EMAIL_1] now"}


def test_a_user_name_after_a_domain_in_plain_text_and_in_json_inside_json():
    text = "login CORP" + BS + "u1234@corp.example.com"
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == "login CORP[EMAIL_1]"
    nested = json.dumps({"body": json.dumps({"note": text})})
    masked = pii_engine.redact_text(nested, Vault(synthetic=False))
    assert "corp.example" not in masked and "u1234" not in masked
    json.loads(json.loads(masked)["body"])


@pytest.mark.parametrize("name", ["\u00e9mile", "\u00e9", "\u043c\u0430\u0448\u0430"])
def test_a_letter_at_the_start_in_json_inside_json(name):
    text = json.dumps({"body": json.dumps({"to": name + "@example.com", "port": 5})})
    masked = pii_engine.redact_text(text, Vault(synthetic=False))
    assert json.loads(json.loads(masked)["body"]) == {"to": "[EMAIL_1]", "port": 5}


def test_a_random_id_is_not_read_as_an_address():
    """Its base64 form decodes to noise: this one to an "@" with a letter and a dot after it."""
    assert not pii_engine.detect_spans("ek_iQFmgLsS50kYiemZkSTAfIWiDbDHOa3d8KkYjD3O", entropy_tier=False)
    noise = random.Random(1)
    letters = string.ascii_letters + string.digits + "-_"
    ids = ["".join(noise.choices(letters, k=noise.randrange(16, 200))) for _ in range(20_000)]
    read_by_the_finder = [
        one for one in ids
        if (raw := _decode_base64_candidate(one)) and _found_in_decoded(raw.decode("utf-8", "ignore"), [("EMAIL", _EmailFinder())], _is_utf8(raw))
    ]  # fmt: skip
    assert read_by_the_finder == []


def test_encoded_text_cut_inside_a_letter():
    """Of a long run only the edges are decoded, and an edge can fall inside a letter."""
    padding = "\u00e9" * 6_000
    for text in (f"a{EMAILS['in-both']} {padding}", f"{padding} {EMAILS['in-both']}"):
        for pad in ("", "x", "xx"):
            coded = base64.b64encode((pad + text).encode()).decode()
            found = pii_engine.detect_spans(f"see {coded} here", entropy_tier=False)
            assert [span[2] for span in found] == ["BASE64_OBFUSCATED_PII"]


@pytest.mark.parametrize(
    "text",
    [
        "\u00e9@" * 200_000,
        ("\u00e9" * 63 + "@" + "\u00e9" * 250 + " ") * 1_200,
        ("\u00e9@" + "1." * 120) * 1_600,
        "\u00e9@" + "a." * 200_000,
        ("a" * 64 + "@") * 6_000 + "\u00e9",
    ],
)
def test_a_long_text_takes_time_that_grows_with_it(text):
    finder = _EmailFinder()
    started = time.perf_counter()
    assert list(finder.finditer(text)) == []
    assert time.perf_counter() - started < 5
