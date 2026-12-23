"""A stand-in beside a character that NFKC writes as several ("№", "℡", "™", "ﬁ", "⑩").

The word-boundary check reads the characters beside a stand-in in their NFKC form. When that
form is not one character, the character itself decides: "№" is a sign, so the stand-in after it
is restored; "ﬁ" is a letter, so a name-like stand-in glued to it is part of a longer word.
"""

from __future__ import annotations

import json
import re
import sys
import unicodedata
from typing import List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault

client = TestClient(app, raise_server_exceptions=False)
EMAIL = "maria.lindqvist@example.org"
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "folding-test"}
SIGNS = ["\u2122", "\u2121", "\u2116", "\u337f", "\u2026", "\u2474", "\u00bd"]  # ™ ℡ № ㍿ … ⑴ ½
LETTERS = ["\ufb01", "\u2469", "\u0149"]  # ﬁ ⑩ ŉ


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def _reply(httpx_mock, style: str, before: str, after: str, how: str) -> tuple:
    """The text the client gets, and the stand-in, when the provider answers `before<stand-in>after`."""
    seen = {}

    def answer(request: httpx.Request) -> httpx.Response:
        tag = re.search(r"mail (\S+) end", json.loads(request.content)["messages"][0]["content"]).group(1)
        assert tag != EMAIL
        seen["tag"] = tag
        text = f"{before}{tag}{after}"
        if how == "whole":
            message = {"role": "assistant", "content": text}
            return httpx.Response(200, json={"id": "c", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})
        parts: List[str] = [before, tag, after] if how == "cut" else [text]
        events = [{"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": p}}]} for p in parts]
        frames = [f"data: {json.dumps(e)}\n\n".encode() for e in events] + [b"data: [DONE]\n\n"]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(frames))

    httpx_mock.add_callback(answer, method="POST")
    response = client.post(
        "/v1/chat/completions",
        headers={**KEY, "X-Shield-Masking-Mode": style},
        json={"model": "m", "stream": how != "whole", "messages": [{"role": "user", "content": f"mail {EMAIL} end"}]},
    )
    assert response.status_code == 200, response.text
    if how == "whole":
        return response.json()["choices"][0]["message"]["content"], seen["tag"]
    assert "shield_stream_aborted" not in response.text
    events = [json.loads(line[6:]) for line in response.text.split("\n") if line.startswith("data: {")]
    return "".join(e["choices"][0]["delta"].get("content") or "" for e in events), seen["tag"]


@pytest.mark.parametrize("how", ["cut", "one chunk", "whole"])
@pytest.mark.parametrize("style", ["STRUCTURAL_TAG", "SYNTHETIC"])
@pytest.mark.parametrize("sign", SIGNS, ids=ascii)
def test_a_stand_in_beside_a_sign_is_restored(httpx_mock, sign, style, how):
    text, _tag = _reply(httpx_mock, style, f"Order {sign}", f"{sign} is late", how)
    assert text == f"Order {sign}{EMAIL}{sign} is late"


@pytest.mark.parametrize("how", ["cut", "one chunk", "whole"])
@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("letter", LETTERS, ids=ascii)
def test_a_stand_in_glued_to_a_letter_reads_the_same_streamed_and_whole(httpx_mock, letter, side, how):
    before, after = (f"see {letter}", " ok") if side == "before" else ("see ", f"{letter} ok")
    text, tag = _reply(httpx_mock, "SYNTHETIC", before, after, how)
    # Part of a longer word, as beside "x". "\u0149" is an apostrophe and an "n" in NFKC, so after
    # an address it is the apostrophe that touches it: the detectors find an address there.
    restored = side == "after" and letter == "\u0149"
    assert text == f"{before}{EMAIL if restored else tag}{after}"


@pytest.mark.parametrize("letter", LETTERS, ids=ascii)
def test_a_tag_beside_a_letter_is_restored(httpx_mock, letter):
    text, _tag = _reply(httpx_mock, "STRUCTURAL_TAG", f"see {letter}", f"{letter} ok", "cut")
    assert text == f"see {letter}{EMAIL}{letter} ok"


def _odd_characters() -> List[str]:
    """Every character whose NFKC form is not one character, the surrogates and the non-characters."""
    out = []
    for point in range(sys.maxunicode + 1):
        char = chr(point)
        if 0xD800 <= point <= 0xDFFF or point & 0xFFFE == 0xFFFE or 0xFDD0 <= point <= 0xFDEF:
            out.append(char)
        elif len(unicodedata.normalize("NFKC", char)) != 1:
            out.append(char)
    return out


@pytest.mark.parametrize("token", ["Maya", "[P_1]", "\u2116x\ufb01"])
def test_no_character_beside_a_stand_in_stops_the_restore(token):
    vault = Vault(synthetic=True)
    vault._register_restorable("Ann \u2116", token)
    odd = _odd_characters()
    assert len(odd) > 3000
    for view in (vault, json_escaped_vault(vault)):
        for char in odd:
            text = f"a {char}{token}{char} b"
            want = view.rehydrate(text)
            for limit in (36, 60):  # the bytes are counted before, and at, the first restore
                assert view.rehydrate(text, max_output_bytes=limit) == want
            buffer = SSERehydrationBuffer(view, max_output_bytes=60)
            at = 3 + len(token)
            got = [buffer.process_delta_text(part) for part in (text[:3], text[3:at], text[at:])]
            assert "".join(got) + buffer.process_delta_text("", is_final=True) == want, ascii(char)
            if token not in ("Maya", "[P_1]"):
                continue
            folded = unicodedata.normalize("NFKC", char)
            # A name is part of a longer word beside a Latin letter or a digit, not beside a
            # letter of another script (test_restore_beside_letters_of_other_scripts.py).
            latin = folded.isascii() or unicodedata.name(char, "").startswith("LATIN")
            word = folded.isalnum() and char.isalnum() and latin
            assert (token not in want) == (token == "[P_1]" or not word), ascii(char)
