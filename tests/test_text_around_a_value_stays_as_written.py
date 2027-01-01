"""One value in a text does not change the rest of it.

The detectors read a text in Unicode NFKC, where "10⁶" is "106" and a full-width comma is ",". Before, a text
with one value in it was sent, and came back, in that form. An agent that edits a file then searched for a line
that is not in the file, and one that writes it wrote "106" for "10⁶".
"""

from __future__ import annotations

import json
import random
import unicodedata

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy import Shield
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.written_text import between, changes
from llm_shield_proxy.engines.pii_engine import INVISIBLE_CHARS_PATTERN, normalize_and_desmuggle, pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)
EMAIL = "ana@example.com"
DECOMPOSED = unicodedata.normalize("NFD", "é ü 한글")
TEXTS = [
    "Contact %s. 10⁶ cells, 5 m², № 7, ½ cup, 20 ℃, Widget™ … ﬁn",
    "今天（星期一）见：%s，谢谢！①",
    "お問い合わせは「%s」まで。ｶﾀｶﾅ、３時～５時",
    "Bonjour\u00a0! Prix\u202f: 100\u00a0€, écrire à %s\u00a0; merci",
    "mitä²" + DECOMPOSED + " %s " + DECOMPOSED,
    '{"note": "10⁶ cells", "mail": "%s", "city": "東京（日本）", "id": 7}',
    "%s\u3000％\n①②③\t%s ² %s",
]


def _keys(monkeypatch):
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-" + "provider-key")
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)


@pytest.mark.parametrize("text", TEXTS)
def test_only_the_value_changes(text):
    shield = Shield()
    text = text.replace("%s", EMAIL)

    sent = shield.redact(text)

    parts = text.split(EMAIL)
    assert EMAIL not in sent and all(part in sent for part in parts)
    assert shield.restore(sent) == text


@pytest.mark.parametrize("text", TEXTS)
def test_the_provider_and_the_client_get_the_text_as_written(httpx_mock, monkeypatch, text):
    _keys(monkeypatch)
    text, seen = text.replace("%s", EMAIL), []

    def reply(request):
        seen.append(json.loads(request.content)["messages"][0]["content"])
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": seen[0]}}]})

    httpx_mock.add_callback(reply)
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    response = client.post("/v1/chat/completions", headers={"Authorization": "Bearer dev-key"}, json=body)

    assert EMAIL not in seen[0] and all(part in seen[0] for part in text.split(EMAIL))
    assert response.json()["choices"][0]["message"]["content"] == text


def test_a_text_read_before_the_one_that_gives_a_value_away_stays_as_written_too(httpx_mock, monkeypatch):
    _keys(monkeypatch)
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")
    secret = "Tr0ub4dor" + "Zebra77"
    texts = [f"10⁶ {secret}：{EMAIL}！", f"password: {secret}"]
    httpx_mock.add_callback(lambda request: seen.append(json.loads(request.content)) or httpx.Response(200, json={"choices": []}))
    seen: list = []

    client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer dev-key"},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text} for text in texts]},
    )

    first = seen[0]["messages"][0]["content"]
    assert first.startswith("10⁶ [") and first.endswith("]：[EMAIL_1]！") and secret not in first


@pytest.mark.parametrize(
    "text, sent",
    [
        ("card ４１１１ １１１１ １１１１ １１１１。10⁶", "card [CREDIT_CARD_1]。10⁶"),
        ("mail john＠example.com（①）", "mail [EMAIL_1]（①）"),
        ("10⁶ jo\u200bhn@example.com ①", "10⁶ [EMAIL_1] ①"),
        ("№\u200b5 john@example.com", "№5 [EMAIL_1]"),
    ],
)
def test_a_value_hidden_by_unicode_is_still_replaced(text, sent):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == sent


def _written(text):
    return INVISIBLE_CHARS_PATTERN.sub("", text)


def test_every_character_that_reads_as_another_is_found_again():
    for code in range(0x110000):
        if 0xD800 <= code < 0xE000:
            continue
        text = "a" + chr(code) + "b"
        read = normalize_and_desmuggle(text)
        if read != _written(text):
            changed = changes(text, read, normalize_and_desmuggle)
            assert between(read, [(0, len(read))], changed) == [text], hex(code)


def test_any_text_is_put_together_from_its_parts():
    rnd = random.Random(7)
    some = "⁶（）①ﬁ½é\u0301\u0308ｶﾞ한ᄒ\u1161\u11abㅎ℃\u00a0 a1\n漢字ﷺ"
    for _ in range(5000):
        text = "".join(rnd.choices(some, k=rnd.randint(1, 12)))
        read = normalize_and_desmuggle(text)
        changed = changes(text, read, normalize_and_desmuggle)
        assert between(read, [(0, len(read))], changed) == [text]
        cut = rnd.randint(0, len(read))
        left, right = between(read, [(0, cut), (cut, len(read))], changed)
        assert normalize_and_desmuggle(left + right) in (read, normalize_and_desmuggle(read))


def test_a_text_whose_parts_do_not_add_up_goes_out_as_it_was_read():
    """An invisible character between a letter and its accent: read, they stay two, and written they join."""
    text = "e\u200b\u0301 " + EMAIL
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == "e\u0301 [EMAIL_1]"
