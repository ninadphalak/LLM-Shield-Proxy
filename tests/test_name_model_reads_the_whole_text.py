"""The local name model (Tier 3 ONNX) reads the whole text of a request, its last word included.

Through the proxy: a request goes in and a stub provider records what it receives. The model is
a stand-in that behaves like the real export: it takes at most 512 tokens and raises past that.
The Tier 3 CI job runs this file with numpy installed; tests/test_tier3_onnx_ner.py has the same
cases on the real model.
"""

from __future__ import annotations

import re
import types

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.onnx_names import names_in
from llm_shield_proxy.engines.pii_engine import pii_engine

client = TestClient(app)
KEY = "vk-name-model"
MODEL_TOKENS = 512


class NameModel:
    """Tokenizer and model in one. Each word or punctuation mark is one token; a capitalised word
    is a name. `closing` adds [CLS] and [SEP], as BERT tokenizers do; `label_special` makes the
    model label those as names too, which a real model can."""

    CLS, SEP, WORD, NAME = 101, 102, 1, 2

    def __init__(self, closing: bool = True, label_special: bool = False) -> None:
        self.closing, self.label_special = closing, label_special
        self.sizes: list = []

    def encode(self, text):
        found = [(m.start(), m.end()) for m in re.finditer(r"\w+|[^\w\s]", text)]
        ids = [self.NAME if text[start].isupper() else self.WORD for start, _end in found]
        special = [0] * len(ids)
        if self.closing:
            found = [(0, 0), *found, (0, 0)]
            ids, special = [self.CLS, *ids, self.SEP], [1, *special, 1]
        return types.SimpleNamespace(
            ids=ids, attention_mask=[1] * len(ids), offsets=found, special_tokens_mask=special
        )

    def get_inputs(self):
        return [types.SimpleNamespace(name="input_ids"), types.SimpleNamespace(name="attention_mask")]

    def run(self, _outputs, inputs):
        import numpy as np

        ids = inputs["input_ids"]
        self.sizes.append(ids.shape[1])
        if ids.shape[1] > MODEL_TOKENS:
            raise RuntimeError("the model takes 512 tokens")
        named = (ids == self.NAME) | (self.label_special & (ids > 100))
        return [np.stack([~named, named], axis=2).astype(np.float32)]


@pytest.fixture
def provider(monkeypatch, httpx_mock):
    """Posts a chat message; returns (status, the text the provider received or None, the reply)."""
    pytest.importorskip("numpy")  # the `ner` extra
    for name, value in {
        "VALID_VIRTUAL_KEYS": KEY, "_valid_virtual_keys_set": frozenset({KEY}),
        "UPSTREAM_BASE_URL": "https://api.openai.com", "UPSTREAM_API_KEY": "sk-proxy-global-key",
        "SHIELD_FAILURE_MODE": "FAIL_CLOSED", "ENABLE_AGENT_BREAKER": False, "ENABLE_CANARY_TRIPWIRE": False,
        "REDACTION_DISABLED_TYPES": "",
    }.items():
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(
        json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]}, is_reusable=True, is_optional=True
    )

    def post(text: str) -> tuple:
        before = len(httpx_mock.get_requests())
        response = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {KEY}", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
        )
        sent = httpx_mock.get_requests()[before:]
        import json

        return response.status_code, json.loads(sent[-1].content)["messages"][0]["content"] if sent else None, response

    return post


def _use(monkeypatch, **how) -> NameModel:
    model = NameModel(**how)
    monkeypatch.setattr(pii_engine, "_onnx_session", model)
    monkeypatch.setattr(pii_engine, "_tokenizer", model)
    return model


HOW = [{}, {"closing": False}, {"label_special": True}]


# The last word of the text.


@pytest.mark.parametrize("how", HOW, ids=["closing token", "no closing token", "closing token labelled"])
@pytest.mark.parametrize("stop", ["", "."])
def test_a_name_that_ends_the_text_is_replaced(monkeypatch, provider, how, stop):
    _use(monkeypatch, **how)
    status, received, _reply = provider(f"please ask Ravi Kumar{stop}")
    assert (status, received) == (200, f"please ask [PERSON_1]{stop}")


@pytest.mark.parametrize("how", HOW, ids=["closing token", "no closing token", "closing token labelled"])
def test_text_without_a_name_is_sent_as_written(monkeypatch, provider, how):
    _use(monkeypatch, **how)
    assert provider("please ask the team")[:2] == (200, "please ask the team")


def test_added_tokens_end_a_name_and_are_never_part_of_one():
    offsets = [(0, 0), (1, 4), (5, 9), (0, 0), (0, 0)]
    special = [1, 0, 0, 1, 1]
    assert names_in([1, 1, 1, 1, 1], offsets, special) == [(1, 9)]
    assert names_in([1, 0, 0, 1, 1], offsets, special) == []
    assert names_in([0, 0, 1, 0, 0], offsets, special) == [(5, 9)]
    assert names_in([], []) == []
