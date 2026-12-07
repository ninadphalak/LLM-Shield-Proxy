"""Coding-agent tool results: hashes and ids are not rewritten, and every replacement comes back.

Each test sends a request through the proxy to a stub provider. The restore tests echo the
redacted text back, so the client must get its own text back in every masking mode that
restores, streamed and not. Key-shaped values are built from parts at run time.
"""

from __future__ import annotations

import json
import random

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

from tests.test_overlapping_detections import RESTORING_MODES, _one_by_one, _round_trip

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)


def _hex(seed: int, length: int) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


SHA = "4bae2c7d83a1194be5ecbe624469ec85053e4b81"


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)


def _forwarded(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


# --- A replacement never runs over a space or into the next word ------------------------------

AWS_KEY = "AK" + "IA" + "Q4IV4ZSFS22U95W1"


@pytest.mark.parametrize(
    "text, expected",
    [
        (f"{SHA} 4bae2c7d83 feat(duckdb): x", "[SECRET_KEY_1] 4bae2c7d83 feat(duckdb): x"),
        (f"{SHA} 42 files changed", "[SECRET_KEY_1] 42 files changed"),
        (f"key {AWS_KEY} 12 files", "key [AWS_API_KEY_1] 12 files"),
    ],
    ids=["hash then a word", "hash then a number", "key then a number"],
)
def test_a_secret_replacement_stops_at_the_space(text, expected, httpx_mock):
    assert _forwarded(text, httpx_mock) == expected


def test_a_phone_number_still_takes_the_rest_of_its_digit_groups(httpx_mock):
    assert _forwarded("call 3333 3333 3333 now", httpx_mock).count("3333") == 0


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
def test_a_hash_before_a_word_is_restored_in_every_restoring_mode(mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text = f"{SHA} 4bae2c7d83 feat(duckdb): x\nuuid=09758340-03ed-404b-ab12-a8ee4e83fa40 ok"

    sent, got = _round_trip(text, header, f"code-{mode}-{stream}", httpx_mock, _one_by_one if stream else None)

    assert SHA not in sent, sent
    assert got == text, (sent, got)
