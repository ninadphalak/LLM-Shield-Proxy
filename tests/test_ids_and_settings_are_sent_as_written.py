"""The digits in a UUID, numbers of zeros, and settings such as CMAKE_BUILD_TYPE=RelWithDebInfo are sent as written.

Of 3,000 UUIDs after "clientId: " 238 had their middle groups replaced as a phone or a card number, and a build setting
reached the model as an AWS key, so it read a leaked key where there was none.
"""

from __future__ import annotations

import json
import random
import uuid

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

CARD = "4111" + "1111" * 3


def _sent(text):
    return pii_engine.redact_text(text, Vault(synthetic=False))


@pytest.mark.parametrize(
    "write",
    ["clientId: {}", "token {}", "{}", '{{"id": "{}"}}', "/v1/keys/{}/rotate"],
)
def test_a_uuid_is_sent_as_written(write):
    rng = random.Random(7)
    texts = [write.format(uuid.UUID(int=rng.getrandbits(128), version=4)) for _ in range(400)]
    assert [_sent(text) for text in texts] == texts


@pytest.mark.parametrize(
    "text",
    [
        "00000000-0000-0000-0000-000000000000",
        "tenant_id: 11111111-1111-1111-1111-111111111111",
        "id 12345678-1234-1234-1234-123456789012",
        "0000002c  00000000  00000000  0000004c",
        "0000-0000-0000",
        "m_SceneGUID: 00000000000000000000000000000000",
        "convert 101110001011000110000110 to decimal",
        "10000001 01100111 11001111 00110101 00010011",
        "ISBN 9784451770127",
        "ISBN-13: 978-5-39-138352-5, ISBN 0-306-40615-2",
        "distributionBase=GRADLE_USER_HOME",
        "cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo ..",
        "AWS_PROFILE=acme-gbl-auto-admin",
        "inquiry_length=DEVICE_DEFAULT_INQUIRY_LENGTH,",
        "CONF_TCMALLOC=--disable-gperf-tcmalloc",
        "deploy ALL=(ALL) NOPASSWD:ALL",
        "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl",
    ],
)
def test_it_is_sent_as_written(text):
    assert _sent(text) == text


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("api_key: 5a294e15-84c6-4017-9319-717b51d49a97", "84c6-4017"),
        (f"id {CARD[:8]}-{CARD[8:12]}-{CARD[12:]}-1234-123456789012", CARD[:8]),
        (f"5a294e15-84c6-4017-9319-717b51d49a97 {CARD}", CARD),
        ("5a294e15-84c6-4017-9319-717b51d49a97 415-555-0132", "555-0132"),
        (f"ISBN {CARD}", CARD),
        ("ISBN: 4155550123", "4155550123"),
        (f"ISBN 9784451770127 {CARD}", CARD),
        ("number 9784451770127", "9784451770127"),
        ("1010 0101 415-555-0132", "555-0132"),
        ("DB_PASSWD=ALLxyz", "ALLxyz"),
        ("NOPASSWD:ALL\nPASSWD:hunter2x", "hunter2x"),
        # Letters at random, a digit, and a name that says what it holds.
        ("CONFIG_VALUE=KjHwQpLzMxNvBtRs", "KjHwQpLz"),
        ("CONFIG_VALUE=kqzvxwjrtplmnb", "kqzvxw"),
        ("CONFIG_VALUE=Maple_River_4711x", "Maple_River"),
        ("Zq8Xw2Lp9Rt4Yv7KmN3bH6cJ=support", "Zq8Xw2Lp"),
        ("KjHwQpLzMxNvBtRsWdCfGy=Support", "KjHwQpLz"),
        ("API_TOKEN=GrandeVoiture_Rouge", "GrandeVoiture"),
    ],
)
def test_a_secret_or_a_number_is_still_replaced(text, value):
    assert value not in _sent(text)


def test_a_uuid_in_a_field_named_like_a_key_is_replaced_whole():
    value = "5a294e15-84c6-4017-9319-717b51d49a97"
    body = {"messages": [{"role": "user", "content": json.dumps({"api_key": value})}]}
    vault = Vault()
    sent = json.dumps(pii_engine.redact_payload(body, vault))
    assert "84c6" not in sent and "717b51d49a97" not in sent


def test_an_answer_gives_a_uuid_back(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True, raising=False)
    text = "clientId: 9368ec7b-a963-4893-9700-7186335d2066"
    vault = Vault()
    assert vault.rehydrate(pii_engine.redact_text(text, vault)) == text
