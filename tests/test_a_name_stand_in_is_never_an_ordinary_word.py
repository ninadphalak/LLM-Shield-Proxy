"""A made-up name is never also a month, a place or a common English word.

The stand-in for a name is a first name from Faker's list, and that list holds April, Austin,
Mark, Grant and Don. A reply that wrote "14 April 2026" got a person's name in place of the
month, because every whole word equal to a stand-in is restored.
"""

from __future__ import annotations

import json

import httpx
import pytest
from faker.providers.person.en_US import Provider as EnglishNames
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.ner_plugin import NamePlugin
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import RedisVaultStore, Vault
from tests.fake_redis import FakeRedisServer

NAMES_URL = "http://127.0.0.1:9/analyze"
PEOPLE = ["Peter Haddad", "Ravi Kumar", "Ngozi Okafor", "Lena Fischer", "Tomasz Nowak"]
NOTE = (
    "Minutes, 14 April 2026, Austin office. Present: {}, {}, {}, {} and {}. Mark the grant file as "
    "closed. Grant holders in Virginia and San Jose don't reply before Summer. Don't Bill them twice."
)
NOTES = 400


@pytest.fixture
def client(monkeypatch):
    """The proxy with made-up values on, and a name service that marks PEOPLE."""
    monkeypatch.setattr(vault_module, "_SYNTHETIC_SEED_KEY", b"k" * 32)
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)

    def names(request: httpx.Request) -> httpx.Response:
        text = json.loads(request.content)["text"]
        found = [(text.find(name), name) for name in PEOPLE]
        return httpx.Response(200, json=[
            {"start": at, "end": at + len(name), "entity_type": "PERSON"} for at, name in found if at >= 0
        ])

    monkeypatch.setattr(
        pii_engine, "_ner_plugin", NamePlugin(NAMES_URL, transport=httpx.MockTransport(names))
    )
    return TestClient(app)


def test_a_reply_that_repeats_the_note_gives_the_note_back(client, httpx_mock):
    received = []

    def provider(request: httpx.Request) -> httpx.Response:
        received.append(json.loads(request.content)["messages"][0]["content"])
        message = {"role": "assistant", "content": received[-1]}
        return httpx.Response(200, json={"id": "c", "choices": [{"message": message}]})

    httpx_mock.add_callback(provider, is_reusable=True)
    note = NOTE.format(*PEOPLE)
    changed = 0
    for number in range(NOTES):
        response = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer " + "sk-" + "proj-" + "mock-key", "X-Session-ID": f"note-{number}"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": note}]},
        )
        assert response.status_code == 200, response.text
        changed += response.json()["choices"][0]["message"]["content"] != note

    assert len(received) == NOTES
    assert not any(name in text for text in received for name in PEOPLE)
    assert changed == 0, f"{changed} of {NOTES} notes came back changed"


def _vault(shared: bool, session: str) -> Vault:
    if not shared:
        return Vault(session_id=session, synthetic=True)
    server = FakeRedisServer()
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    vault = store.get_vault(session)
    vault.synthetic = True
    return vault


@pytest.mark.parametrize("shared", [False, True], ids=["in-process", "redis"])
def test_no_name_stand_in_is_an_ordinary_word(monkeypatch, shared):
    monkeypatch.setattr(vault_module, "_SYNTHETIC_SEED_KEY", b"k" * 32)
    ordinary = {"April", "Austin", "Mark", "Grant", "May", "June", "Don", "Bill", "Virginia", "Summer"}
    for number in range(500 if shared else 5000):
        vault = _vault(shared, f"s{number}")
        assert vault.get_or_create_token("Ngozi Okafor", "PERSON") not in ordinary
        assert vault.get_or_create_one_way_token("Lena Fischer", "PERSON") not in ordinary


def test_most_names_can_still_be_drawn():
    """A short list of names left would give more values of one session the bracket tag."""
    names = EnglishNames.first_names
    left = sum(weight for name, weight in names.items() if name not in vault_module._ORDINARY_WORD_NAMES)
    assert left > 0.8 * sum(names.values())
