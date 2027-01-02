"""The local name model reads a word in pieces and can leave one out: of "Brandstätter" all but the "r".

The made-up name then stood against that letter ("Thomasr"). The provider read a letter of the name, and the
reply kept the made-up name, because a stand-in inside a longer word is not restored.
"""

from __future__ import annotations

import types

import pytest

from llm_shield_proxy.engines import onnx_names
from llm_shield_proxy.engines.onnx_names import whole_words
from llm_shield_proxy.engines.pii_engine import PIIEngine
from llm_shield_proxy.engines.vault import Vault

# (text, what the model found, the names)
CASES = [
    ("Gruß, Jörg Brandstätter.", ["Jörg Brandstätte"], ["Jörg Brandstätter"]),
    ("Gruß, Jörg Brandstätter.", ["örg Brandstätt"], ["Jörg Brandstätter"]),
    ("KONTO VON OLENA BONDARENKO", ["LENA", "BONDAR", "KO"], ["OLENA", "BONDARENKO"]),
    ("Zielińskiemu wysłano", ["Zieliński"], ["Zielińskiemu"]),
    ("Ana-María O'Neill, 12", ["María", "Nei"], ["María", "Neill"]),
    ("Иван Петрович и Γιώργος", ["Петров", "Γιώργ"], ["Петрович", "Γιώργος"]),
    ("Anna2 and Bob_x", ["Anna", "Bob"], ["Anna", "Bob"]),
    ("王小明和李雷", ["王小明", "李雷"], ["王小明", "李雷"]),
    ('{"to": "x\\nAnna"}', ["Ann"], ["Anna"]),
    ("(Anna)", ["(Anna"], ["(Anna"]),
]


def _spans(text, parts):
    at, spans = 0, []
    for part in parts:
        start = text.index(part, at)
        at = start + len(part)
        spans.append((start, at))
    return spans


@pytest.mark.parametrize("text, found, names", CASES)
def test_a_name_has_the_whole_of_its_words(text, found, names):
    assert [text[start:end] for start, end in whole_words(text, _spans(text, found))] == names


def test_a_very_long_word_is_not_read_to_its_end():
    text = "x" * 100_000 + "Anna" + "y" * 100_000
    [(start, end)] = whole_words(text, [(100_000, 100_004)])
    assert end - start < 100


def test_the_reply_gets_the_name_back(monkeypatch):
    text = "Gruß, Jörg Brandstätter"
    monkeypatch.setattr(onnx_names, "find_names", lambda *_args, **_options: ([(6, len(text) - 1)], True))
    engine = PIIEngine()
    monkeypatch.setattr(engine, "enable_tier3", True)
    monkeypatch.setattr(engine, "_onnx_session", object())
    monkeypatch.setattr(engine, "_tokenizer", types.SimpleNamespace())
    vault = Vault(synthetic=True)

    sent = engine.redact_text(text, vault)

    assert sent.startswith("Gruß, ") and "Brandst" not in sent
    assert vault.rehydrate(sent) == text
