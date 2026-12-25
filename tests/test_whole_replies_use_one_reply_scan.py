"""A whole reply is scanned in one place (`ReplyScan`), on every route (ENABLE_RESPONSE_PII_REDACTION).

An unusual character can hide a value from the detectors: a full-width "@", a no-break space after a
label, an invisible character inside a number. The value was found in a normalized copy of the reply,
and the client got that whole copy. Now every finding is a place in the reply as the model wrote it:
the value is replaced, and the rest stays. What was hidden before is still hidden.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.reply_scan import _normalized_parts
from llm_shield_proxy.streaming.streaming import redact_model_originated_text
from tests.test_the_reply_scan_leaves_stand_ins import _splits, _streamed, _whole

client = TestClient(app)

PHONE = "+49 30 1234567"
OWN = {
    "PHONE": PHONE,
    "EMAIL": "anna.berg@firma.example",
    "IP_ADDRESS": "203.0.113.77",
    "IBAN": "GB29NWBK60161331926819",
    "CREDIT_CARD": "4111 1111 1111 1111",
    "SSN": "219-09-9999",
    "PASSWORD": "Kiwi-918-lamp9",
}
# What the model writes, and the part of it that is the value.
WRITTEN = [
    ("password: Tr0ub4dor3x", "Tr0ub4dor3x"),
    ("DB_PASSWORD=Tr0ub4dor3x", "Tr0ub4dor3x"),
    ("kim4821@northwind.io", "kim4821@northwind.io"),
    ("+47 41 282913", "282913"),
    ("415-867-5309", "415-867-5309"),
    ("5500 0055 5555 5559", "5500 0055 5555 5559"),
    ("219-09-1234", "219-09-1234"),
    ("198.51.100.23", "198.51.100.23"),
    ("GB82WEST12345698765432", "GB82WEST12345698765432"),
    ("2457 Cedar Avenue", "2457 Cedar Avenue"),
    ("tango8Fox9917dElta4Kq2Zz7Wb1", "tango8Fox9917dElta4Kq2Zz7Wb1"),
    ("date of birth: March 12, 1980", "March 12, 1980"),
    ("https://u:hunter2pass@", "hunter2pass"),
]
# Not glued together, and no "_", which goes on with a word: what stands there is another text.
JOINERS = [" ", "@", ":", "/", "=", "-", ".", ",", "|", "+", "&", "\n", "(", ": ", ", ", "://", '"']
SENTENCES = ["{} ok", "see https://db.example.com/{} ok", "password: {} ok"]


@pytest.fixture(autouse=True)
def _scan_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    monkeypatch.setattr(settings, "MAX_RETRIES", 0, raising=False)


def _full_width(text: str) -> str:
    return re.sub("[!-~]", lambda m: chr(ord(m[0]) + 0xFEE0), text)


@pytest.mark.parametrize("entity_type", OWN)
@pytest.mark.parametrize("around", ["{}", "Cafe\u0301\u2026 {} \u4eca\u65e5", "\uff41\uff42\uff43 {}\u200b"])
def test_a_value_hidden_beside_a_word_is_hidden_beside_a_stand_in(entity_type, around):
    """Hidden with a word in place of the stand-in, and with nothing there."""
    vault = Vault(session_id="3")
    own = vault.get_or_create_token(OWN[entity_type], entity_type)
    checked, shown = 0, []
    for written, value in WRITTEN:
        for joiner in JOINERS:
            for sentence in SENTENCES:
                for form in (f"{written}{joiner}\0", f"\0{joiner}{written}"):
                    text = around.replace("{}", sentence).replace("{}", form)
                    if any(value in _whole(text.replace("\0", other), vault) for other in ("office", "")):
                        continue
                    checked += 1
                    if value in _whole(text.replace("\0", own), vault):
                        shown.append(text)
    assert checked > 1000
    assert shown == []


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Write to bob\uff20example.org\u2026 at 5\u00a0pm.", "Write to [EMAIL_REDACTED]\u2026 at 5\u00a0pm."),
        ("\u201cCafe\u0301\u201d \u2116 5: b\u200bob@example.org \u00bd", "\u201cCafe\u0301\u201d \u2116 5: [EMAIL_REDACTED] \u00bd"),
        ("bob@example.org, bob\uff20example.org \ufb01n", "[EMAIL_REDACTED], [EMAIL_REDACTED] \ufb01n"),
        (_full_width("Card:") + " 5500\u00a00055\u00a05555\u00a05559\u2026", _full_width("Card:") + " [CREDIT_CARD_REDACTED]\u2026"),
        ("\u4eca\u65e5\uff1a" + _full_width("bob@example.org") + "\uff0c\u660e\u65e5", "\u4eca\u65e5\uff1a[EMAIL_REDACTED]\uff0c\u660e\u65e5"),
        ("\U0001f600 219\u200b-09-\u20601234 \U0001f600\u200d\U0001f600", "\U0001f600 [SSN_REDACTED] \U0001f600\u200d\U0001f600"),
        ("No value\u2026 \uff21\uff22\uff23 \u00bd", "No value\u2026 \uff21\uff22\uff23 \u00bd"),
        ('{"n": 5500005555555559, "x": "\uff41\u200b"}', '{"n": "[CREDIT_CARD_REDACTED]", "x": "\uff41\u200b"}'),
    ],
)
def test_only_the_value_behind_an_unusual_character_is_replaced(text, expected):
    assert redact_model_originated_text(text, Vault(session_id="s")) == expected


@pytest.mark.parametrize(
    "written, value",
    [
        ("DATABASE_URL=postgres://app:hunter2pass@\u2026rds.amazonaws.com:5432/db", "hunter2pass"),
        ("Write to kim4821@north\u2026wind.io today.", "kim4821"),
        ("Write to joh\u2026@example.org today.", "joh"),
    ],
)
def test_a_value_with_an_ellipsis_in_it_is_hidden_whole_and_in_every_split(written, value):
    text = written + "\nThen start the service again and look at the log, and tell the team when it is up and running."
    vault = Vault(session_id="s")
    assert value not in _whole(text, vault)
    assert [chunks for chunks in _splits(text) if value in _streamed(chunks, vault)] == []


def test_a_stand_in_beside_a_hidden_value_is_restored():
    vault = Vault(session_id="s")
    own = vault.get_or_create_token(PHONE, "PHONE")
    out = _whole(f"\uff34el {own} 24 hours, or bob\uff20example.org\u2026", vault)
    assert out == f"\uff34el {PHONE} 24 hours, or [EMAIL_REDACTED]\u2026"


@pytest.mark.parametrize("text, scans", [("Done.", 1), ("\u201cCaf\u00e9\u201d", 1), ("Done\u2026", 2)])
def test_a_text_is_scanned_again_only_when_its_normalized_form_differs(monkeypatch, text, scans):
    read, detect = [], pii_engine.detect_spans
    monkeypatch.setattr(pii_engine, "detect_spans", lambda shown, **options: read.append(shown) or detect(shown, **options))
    assert redact_model_originated_text(text, Vault(session_id="s")) == text
    assert len(read) == scans


@pytest.mark.parametrize("before", ["", "a", "e\u0301", "\u1100", "x\u200b"])
def test_the_parts_of_a_text_are_its_normalized_form_in_place(before):
    for code in [*range(0x80, 0xD800), *range(0xF900, 0x10000), *range(0x1D400, 0x1D800), *range(0xE0000, 0xE0080)]:
        text = f"{before}{chr(code)}\u0301b"
        parts = list(_normalized_parts(text))
        assert "".join(part[0] for part in parts) == normalize_and_desmuggle(text)
        assert "".join(text[start:end] for _, start, end, _ in parts) == text


# Over HTTP and Envoy: the provider answers with the stand-in it was sent.
PLAIN = ("Call {} 24 hours before.\npassword: Tr0ub4dor3x\n",
         "Call {} 24 hours before.\npassword: [PASSWORD_REDACTED]\n")
ODD = ("\u201cCafe\u0301\u201d \u2116 5\u2026 call {} 24 hours before, or bob\uff20example.org (\u00bd day).",
       "\u201cCafe\u0301\u201d \u2116 5\u2026 call {} 24 hours before, or [EMAIL_REDACTED] (\u00bd day).")
texts = pytest.mark.parametrize("written, expected", [PLAIN, ODD], ids=["plain", "unusual characters"])

OPENAI, ANTHROPIC = "https://api.openai.com", "https://api.anthropic.com"
GEMINI = "https://generativelanguage.googleapis.com"
ASK = {"model": "m", "max_tokens": 9, "stream": False, "messages": [{"role": "user", "content": "<<{}>>"}]}
CHAT_REPLY = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "{}"}, "finish_reason": "stop"}]}
MESSAGES_REPLY = {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "{}"}], "stop_reason": "end_turn"}
# route: (upstream, path, request, reply)
ROUTES = {
    "chat": (OPENAI, "/v1/chat/completions", ASK, CHAT_REPLY),
    "messages": (ANTHROPIC, "/v1/messages", ASK, MESSAGES_REPLY),
    "chat on Messages": (ANTHROPIC, "/v1/chat/completions", ASK, MESSAGES_REPLY),
    "responses": (OPENAI, "/v1/responses", {"model": "m", "input": "<<{}>>"}, {
        "object": "response", "output": [
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "{}", "annotations": []}]}]}),
    "gemini": (GEMINI, "/v1beta/models/gemini-2.5-flash:generateContent",
               {"contents": [{"role": "user", "parts": [{"text": "<<{}>>"}]}]},
               {"candidates": [{"content": {"role": "model", "parts": [{"text": "{}"}]}, "index": 0}]}),
    "ollama": (OPENAI, "/api/chat", ASK, {"model": "m", "message": {"role": "assistant", "content": "{}"}, "done": True}),
    "not JSON": (OPENAI, "/v1/chat/completions", ASK, "{}"),
}


def _filled(shape, text: str):
    if isinstance(shape, dict):
        return {key: _filled(value, text) for key, value in shape.items()}
    if isinstance(shape, list):
        return [_filled(value, text) for value in shape]
    return shape.replace("{}", text) if isinstance(shape, str) else shape


def _strings(node) -> list:
    if isinstance(node, (dict, list)):
        return [text for value in (node.values() if isinstance(node, dict) else node) for text in _strings(value)]
    return [node]


def _send(httpx_mock, path: str, body: dict, answer, headers=None):
    httpx_mock.add_callback(answer)
    key = {"Authorization": "Bearer " + "sk-" + "proj-" + "whole-reply-test", "x-goog-api-key": "whole-reply-test"}
    return client.request("POST" if body else "GET", path, headers={**key, **(headers or {})}, json=body or None)


@texts
@pytest.mark.parametrize("route", ROUTES)
def test_a_whole_reply_hides_the_models_value_and_keeps_the_rest(httpx_mock, monkeypatch, route, written, expected):
    upstream, path, body, reply = ROUTES[route]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)

    def answer(request: httpx.Request) -> httpx.Response:
        own = re.search("<<(.*?)>>", " ".join(map(str, _strings(json.loads(request.content)))))[1]
        assert own != PHONE
        filled = _filled(reply, written.format(own))
        return httpx.Response(200, text=filled) if isinstance(filled, str) else httpx.Response(200, json=filled)

    response = _send(httpx_mock, path, _filled(body, PHONE), answer)
    assert response.status_code == 200, response.text
    got = [response.text] if isinstance(reply, str) else _strings(response.json())
    assert expected.format(PHONE) in got


# These replies hold no stand-in: a JSON-RPC body has ciphertexts, and the other two answer no text of the caller.
@texts
@pytest.mark.parametrize("route", ["JSON-RPC", "retrieval", "provider error"])
def test_a_reply_without_stand_ins_hides_the_models_value_and_keeps_the_rest(httpx_mock, monkeypatch, route, written, expected):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    text = written.format("them")
    status, path, body, reply = {
        "JSON-RPC": (200, "/v1/chat/completions", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
                     {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}}),
        "retrieval": (200, "/v1/responses/resp_1", {}, _filled(ROUTES["responses"][3], text)),
        "provider error": (400, "/v1/chat/completions", ASK, {"error": {"message": "no", "metadata": {"raw": text}}}),
    }[route]
    response = _send(httpx_mock, path, body, lambda _request: httpx.Response(status, json=reply))
    assert response.status_code == status, response.text
    assert expected.format("them") in _strings(response.json())


@texts
@pytest.mark.asyncio
async def test_a_whole_reply_behind_envoy(monkeypatch, written, expected):
    pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")
    from tests.test_values_in_ext_proc_reply_urls import _cut, _Streaming

    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "ab12" * 16)
    exchange = _Streaming(
        "/v1/chat/completions",
        lambda own: _cut(json.dumps(_filled(CHAT_REPLY, written.format(own))).encode(), 40),
        "application/json", value=PHONE, body={},
    )
    assert expected.format(PHONE) in _strings(json.loads(await exchange.run()))
