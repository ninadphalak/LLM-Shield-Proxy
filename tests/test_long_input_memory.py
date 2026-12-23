"""Patterns that repeat a group hold a bounded amount of memory on a long text, and match as before.

`re` keeps some 200 bytes for each round of a plain repeated group until the match ends. The
patterns below repeat their parts in atomic groups of up to 500 instead.
"""

from __future__ import annotations

import json
import re
import tracemalloc

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import TIER1_PATTERNS, _escape_aware, _Gated
from llm_shield_proxy.engines.request_walk import GEMINI_PART, TOKEN_ID_PATH

BEGIN = "-----BEGIN RSA PRIVATE" + " KEY-----"
END = BEGIN.replace("BEGIN", "END")
KEY_BLOCK = next(p.regex for name, p in TIER1_PATTERNS if name == "SSH_PRIVATE_KEY" and isinstance(p, _Gated))
SLACK = dict(TIER1_PATTERNS)["SLACK_TOKEN"]
SLACK_PREFIX = "xox" + "b"

# The same patterns with a plain repeat, to compare with.
PLAIN_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----(?:(?:[A-Za-z0-9+/=\s\\:,.]|-(?!----)){0,16384}"
    r"-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----|(?:(?:\r?\n|\\r\\n|\\n)[ \t]*+"
    r"(?:[A-Za-z0-9+/=]++[ \t]*+(?=\r?\n|\\r\\n|\\n)|[A-Za-z0-9+/=]{1,255}+[ \t]*+$))*)"
)
PLAIN_SLACK = re.compile(r"(?<![A-Za-z0-9_])x(?:ox[baprse]|app)-(?:[0-9a-zA-Z]+-)+[0-9a-zA-Z]+(?![A-Za-z0-9_])")

# The pattern, and the head, the repeated part and the end of the text.
LONG_TEXTS = {
    "one-letter lines": (KEY_BLOCK, BEGIN, "\nA", ""),
    "one-letter lines, CRLF": (KEY_BLOCK, BEGIN, "\r\nA", ""),
    "one-letter lines in JSON text": (KEY_BLOCK, BEGIN, "\\nA", ""),
    "one-letter lines in JSON text, CRLF": (KEY_BLOCK, BEGIN, "\\r\\nA", ""),
    "lines with blanks": (KEY_BLOCK, BEGIN, "\n A \t", ""),
    "full lines": (KEY_BLOCK, BEGIN, "\n" + "A" * 64, ""),
    "an END line far away": (KEY_BLOCK, BEGIN, "\nA", "\n" + END),
    "header characters": (KEY_BLOCK, BEGIN, "A: ", END),
    "many keys": (KEY_BLOCK, "", BEGIN + "\nA" * 9000, ""),
    "token parts": (SLACK, SLACK_PREFIX, "-1", ""),
    "token parts, last one joined": (SLACK, SLACK_PREFIX, "-1", "_"),
    "token parts in JSON text": (_escape_aware(SLACK), SLACK_PREFIX, "-1", "\\n"),
    "indexes of a path": (TOKEN_ID_PATH, "prompt", "[0]", ""),
    "names of a path": (GEMINI_PART, "", "batch.", "contents.parts"),
    "names of another path": (GEMINI_PART, "", "requests[0].", "x"),
}


@pytest.mark.parametrize("name", LONG_TEXTS)
def test_a_long_text_takes_little_memory(name):
    pattern, head, part, tail = LONG_TEXTS[name]
    text = head + part * (1_000_000 // len(part)) + tail
    tracemalloc.start()
    try:
        # A path is matched whole; the others are looked for in the text.
        found = pattern.fullmatch(text) if "path" in name else [match.span() for match in pattern.finditer(text)]
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert bool(found) == (tail != "x")
    assert peak < 5_000_000


@pytest.mark.parametrize("lines", [0, 1, 2, 499, 500, 501, 999, 1000, 1001, 1500])
@pytest.mark.parametrize("newline", ["\n", "\r\n", "\\n", "\\r\\n", "\n  "])
@pytest.mark.parametrize("end", ["", "\n", "\nWhy does it fail?", "\n\nA", "\n" + "A" * 255, "\n" + "A" * 256, "\nA:", " ", "\n" + END, "\n" + END[:-1]])
def test_a_key_block_ends_at_the_same_place(lines, newline, end):
    text = f"key: {BEGIN}" + (newline + "MIIEow+/") * lines + end
    assert [m.span() for m in KEY_BLOCK.finditer(text)] == [m.span() for m in PLAIN_KEY_BLOCK.finditer(text)]


@pytest.mark.parametrize("parts", [0, 1, 2, 3, 500, 501, 502, 1001])
@pytest.mark.parametrize("end", ["", "-", "--1", "_", "-_", "-1_", "-1_2-3", ".", " ", "-\u00e9", "\u00e9", "-1" + SLACK_PREFIX + "-1-2", " " + SLACK_PREFIX + "-1-2"])
def test_a_token_in_parts_ends_at_the_same_place(parts, end):
    text = "token " + SLACK_PREFIX + "-1a" * parts + end
    assert [m.span() for m in SLACK.finditer(text)] == [m.span() for m in PLAIN_SLACK.finditer(text)]


@pytest.mark.parametrize("parts", [0, 1, 500, 501, 1001])
def test_a_long_path_is_read_as_before(parts):
    assert TOKEN_ID_PATH.fullmatch("input" + "[12]" * parts)
    assert not TOKEN_ID_PATH.fullmatch("input" + "[12]" * parts + "[")
    path = "batch.requests[3]." * parts + "contents[0].parts[1]"
    assert GEMINI_PART.fullmatch(path)
    assert not GEMINI_PART.fullmatch("x" + path) and not GEMINI_PART.fullmatch(path + ".batch")


def test_a_long_key_block_never_reaches_the_provider(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    httpx_mock.add_response(method="POST", url="https://api.openai.com/v1/chat/completions", json={"choices": []})
    text = f"see\n{BEGIN}" + "\nMIIEow+/" * 5000 + "\nWhy does it fail?"

    response = TestClient(app).post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-abc123"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[0].content)["messages"][0]["content"]
    assert re.fullmatch(r"see\n\[SSH_PRIVATE_KEY_\d+\]\nWhy does it fail\?", sent), sent[:200]
