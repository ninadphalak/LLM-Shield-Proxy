"""A stand-in beside a letter of another script is restored.

The detectors take only ASCII letters, digits and "_" for part of a value, so they replace a value
that stands directly beside a Cyrillic, Greek, Hebrew, Arabic, Devanagari or Thai letter. The reply
is read with the same boundary for a stand-in that holds a digit, an "@" or a "_". A plain word,
such as a name, is also left alone beside Latin letters with accents and beside any digit, where it
can be part of a longer word.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault

client = TestClient(app, raise_server_exceptions=False)
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "scripts-test"}
VALUES = {
    "phone": "415-555-0199",
    "card": "4111111111111111",
    "SSN": "536-22-1234",
    "IBAN": "GB29NWBK60161331926819",
    "e-mail": "maria.lindqvist@example.org",
    "IPv4": "81.2.69.142",
    "IPv6": "2a02:6b8:1:2:3:4:5:6789",
    "key": "AKIA" + "IOSFODNN7EXAMPL3",
}
# A letter that ends a word and one that starts the next.
LETTERS = {
    "Russian": ("а", "д"),
    "Greek": ("ς", "κ"),
    "Hebrew": ("ל", "ש"),
    "Arabic": ("و", "ا"),
    "Hindi": ("क", "ग"),
    "Thai": ("ณ", "ค"),
    "French": ("é", "à"),
    "Japanese": ("々", "は"),
    "Chinese": ("请", "的"),
    "Korean": ("고", "님"),
}


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _reply(httpx_mock, value: str, answer_text: str, stream: bool, request_text: str = "see {} ok") -> tuple:
    """The text the client gets, and what stands in the request for the value.

    The provider answers `answer_text` with the stand-in in it, or the request itself for "echo".
    """
    seen = {}

    def answer(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)["messages"][0]["content"]
        assert value not in sent
        head, _, tail = request_text.partition("{}")
        seen["tag"] = sent[len(head) : len(sent) - len(tail)]
        text = sent if answer_text == "echo" else answer_text.format(seen["tag"])
        if not stream:
            message = {"role": "assistant", "content": text}
            return httpx.Response(200, json={"id": "c", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
        parts = [text[at : at + 4] for at in range(0, len(text), 4)]
        events = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": p}}]} for p in parts]
        frames = [f"data: {json.dumps(e)}\n\n".encode() for e in events] + [b"data: [DONE]\n\n"]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(frames))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Shield-Masking-Mode": "SYNTHETIC"},
        json={"model": "m", "stream": stream, "messages": [{"role": "user", "content": request_text.format(value)}]},
    )
    assert response.status_code == 200, response.text
    if not stream:
        return response.json()["choices"][0]["message"]["content"], seen["tag"]
    events = [json.loads(line[6:]) for line in response.text.split("\n") if line.startswith("data: {")]
    return "".join(e["choices"][0]["delta"].get("content") or "" for e in events), seen["tag"]


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("kind", sorted(VALUES))
@pytest.mark.parametrize("script", sorted(LETTERS))
def test_a_value_beside_a_letter_comes_back_as_it_was_sent(httpx_mock, script, kind, stream):
    before, after = LETTERS[script]
    text = f"{before}{{}}{after} ok"
    got, _tag = _reply(httpx_mock, VALUES[kind], "echo", stream, request_text=text)
    assert got == text.format(VALUES[kind])


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
@pytest.mark.parametrize("kind", ["card", "SSN", "IPv4", "key"])
@pytest.mark.parametrize(
    "before, after",
    [("x", ""), ("", "x"), ("7", ""), ("", "7"), ("_", ""), ("", "_"), ("", "_d"), ("д_", ""), ("", "\uff3f"), ("", "\uff11"), ("", "\ufb01")],
    ids=ascii,
)
def test_a_stand_in_beside_an_ascii_letter_digit_or_underscore_is_left(httpx_mock, before, after, kind, stream):
    got, tag = _reply(httpx_mock, VALUES[kind], f"n {before}{{}}{after} ok", stream)
    assert got == f"n {before}{tag}{after} ok"


def _vault() -> Vault:
    vault = Vault(synthetic=True)
    for original, token in (("Priya", "Mark"), ("Oslo", "New Kim"), ("+44 20 7946 0958", "555-010-7788"), ("acme-1", "ref_abcdef")):
        vault._register_restorable(original, token)
    return vault


CASES = [
    # A name: restored beside a letter of another script.
    ("для Markа, приMark", "для Priyaа, приPriya"),
    ("وMark الMark לMark", "وPriya الPriya לPriya"),
    ("คุณMarkครับ Markको στονMark", "คุณPriyaครับ Priyaको στονPriya"),
    ("Markさん 々Mark Mark님", "Priyaさん 々Priya Priya님"),
    ("вNew Kimе", "вOsloе"),
    # A mixed word starts like a name now and then; it is read as the name.
    ("Markетинг", "Priyaетинг"),
    # A name: part of a longer word beside a Latin letter, a digit of any script or "_".
    ("Marks Markéting éMark Markı", "Marks Markéting éMark Markı"),
    ("Mark7 ٣Mark Mark३ Mark_ _Mark", "Mark7 ٣Mark Mark३ Mark_ _Mark"),
    # A number, or a reference with "_": only ASCII letters, digits and "_" join it.
    ("é555-010-7788é ٣555-010-7788३", "é+44 20 7946 0958é ٣+44 20 7946 0958३"),
    ("éref_abcdefд", "éacme-1д"),
    ("5555-010-7788 555-010-77889 555-010-7788_ x555-010-7788", "5555-010-7788 555-010-77889 555-010-7788_ x555-010-7788"),
]


@pytest.mark.parametrize("text, restored", CASES, ids=ascii)
def test_which_neighbours_make_a_stand_in_part_of_a_longer_word(text, restored):
    vault = _vault()
    assert vault.rehydrate(text) == restored
    for view in (vault, json_escaped_vault(vault)):
        want = view.rehydrate(text)
        for cut in range(1, len(text)):
            buffer = SSERehydrationBuffer(view)
            got = buffer.process_delta_text(text[:cut]) + buffer.process_delta_text(text[cut:])
            assert got + buffer.process_delta_text("", is_final=True) == want, cut
        buffer = SSERehydrationBuffer(view)
        assert "".join(map(buffer.process_delta_text, text)) + buffer.process_delta_text("", is_final=True) == want


def test_a_name_in_another_script_is_left_inside_a_longer_word():
    vault = Vault(synthetic=True)
    vault._register_restorable("Priya", "Анна")
    assert vault.rehydrate("Анна, Аннаs Аннад дАнна Анна.") == "Priya, Аннаs Аннад дАнна Priya."
