"""Version numbers, dates and times reach the provider as written; addresses and cards do not.

An IPv4 shape is no address inside a longer dotted number, or right after a word such as "version".
A card shape is no card when it reads as a date and time.
"""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.engines.pii_engine import _WORDS_BEFORE_A_VERSION, pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)
CARD = "4111 1111 1111 1111"


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _sent(text: str) -> str:
    """What the provider gets. The reply always gets the text back."""
    vault = Vault()
    sent = pii_engine.redact_text(text, vault)
    assert vault.rehydrate(sent) == text
    return sent


AS_WRITTEN = [
    # Part of a longer dotted number.
    "SNMP id is 1.3.6.1.2.1.1.5.0",
    "OID 1.3.6.1.4.1.311.21.20 200 ok",
    "OID 1.3.6.1.4.1.2.8 is set",
    "see 192.168.1.1.5 there",
    # Right after a word that names a version or a place in a document.
    "version 4.18.2.1",
    "Firmware 10.2.0.7",
    "v4.18.2.1 is out",
    "Section 3.2.1.4.",
    "version: 4.18.2.1, firmware=10.2.0.7, clause#3.2.1.4",
    # A date and time.
    "Backup 20261103140509",
    "Backup 20261103140509 done",
    "dump-20261103-140509.sql",
    "2026-11-03-14-05-09 start",
    "20261103140509 200 ok",
    "2026-11-03 20261103140509 ok",
]


@pytest.mark.parametrize("text", AS_WRITTEN)
def test_it_is_sent_as_written(text):
    assert _sent(text) == text


@pytest.mark.parametrize("word", _WORDS_BEFORE_A_VERSION)
@pytest.mark.parametrize("joint", ["", " ", ":", "=", "#", ": "])
def test_every_word_of_the_list_counts(word, joint):
    text = f"the {word}{joint}4.18.2.1 is out"
    assert _sent(text) == text
    assert _sent(text.upper()) == text.upper()


REPLACED = [
    # Another word, or a word that only ends like one of the list, or not right before it.
    ("server 10.2.0.7 is down", "server [IP_ADDRESS_1] is down"),
    ("conversion 10.2.0.7", "conversion [IP_ADDRESS_1]"),
    ("ip_table 10.2.0.7", "ip_table [IP_ADDRESS_1]"),
    ("the version on 10.2.0.7", "the version on [IP_ADDRESS_1]"),
    ("version, 10.2.0.7", "version, [IP_ADDRESS_1]"),
    # Words that also stand before a real address: a flag, a verb, a routing table, a host.
    ("ssh -v 10.0.0.5", "ssh -v [IP_ADDRESS_1]"),
    ("ping -v 192.168.1.50", "ping -v [IP_ADDRESS_1]"),
    ("nmap -v 192.168.1.10", "nmap -v [IP_ADDRESS_1]"),
    ("curl -v 10.0.0.5:8080/health", "curl -v [IP_ADDRESS_1]:8080/health"),
    ("nc -v 10.0.0.5 22", "nc -v [IP_ADDRESS_1]"),  # the port goes with the address
    ("Please release 192.168.1.50 from the DHCP pool", "Please release [IP_ADDRESS_1] from the DHCP pool"),
    ("ip route show table 10.0.0.5", "ip route show table [IP_ADDRESS_1]"),
    ("web: 10.0.0.4, build: 10.0.0.5", "web: [IP_ADDRESS_2], build: [IP_ADDRESS_1]"),
    # A full stop after the address, a prefix length, a port.
    ("Connect to 10.2.0.7.", "Connect to [IP_ADDRESS_1]."),
    ("192.168.1.1", "[IP_ADDRESS_1]"),
    ("allow 10.2.0.0/16", "allow [IP_ADDRESS_1]/16"),
    ("IP 10.0.0.5.51234 > 8.8.4.4.53: UDP", "IP [IP_ADDRESS_2] > [IP_ADDRESS_1]: UDP"),
    # Cards in every usual grouping.
    (f"card {CARD}", "card [CREDIT_CARD_1]"),
    ("pay 4111-1111-1111-1111 now", "pay [CREDIT_CARD_1] now"),
    ("pay 3782 822463 10005 now", "pay [CREDIT_CARD_1] now"),
    ("pay 3782-822463-10005 now", "pay [CREDIT_CARD_1] now"),
    ("pay 30569309025904 now", "pay [CREDIT_CARD_1] now"),
    # 14 digits that are no date and time: month 13, day 32, hour 24, minute 60, year 21xx.
    ("card 20261303140509", "card [CREDIT_CARD_1]"),
    ("card 20261132140509", "card [CREDIT_CARD_1]"),
    ("card 20261103240509", "card [CREDIT_CARD_1]"),
    ("card 20261103146009", "card [CREDIT_CARD_1]"),
    ("card 21261103140509", "card [CREDIT_CARD_1]"),
    # Valid Diners Club cards of 14 digits, which read as a date and time in every part but the year.
    ("pay 36001231235900 now", "pay [CREDIT_CARD_1] now"),
    ("pay 30051103140502 now", "pay [CREDIT_CARD_1] now"),
    # 17 digits in groups of 3, 7 and 7: a UnionPay card can be written so.
    ("pay 620-0000000-0000018 now", "pay [CREDIT_CARD_1] now"),
    ("pay 621-2345678-9012347 now", "pay [CREDIT_CARD_1] now"),
    ("pay 625 0941006 5285998 now", "pay [CREDIT_CARD_1] now"),
    ("Order 114-3941689-8772232", "Order [CREDIT_CARD_1]"),
]


@pytest.mark.parametrize("text, sent", REPLACED)
def test_an_address_or_a_card_is_replaced(text, sent):
    assert _sent(text) == sent


@pytest.mark.parametrize("card", ["620-0000000-0000018", "625 0941006 5285998", "4111 1111 1111 1111"])
@pytest.mark.parametrize("joint", [" ", "-"])
def test_a_card_right_after_a_date_and_time_is_replaced(card, joint):
    sent = _sent(f"at 20261103140509{joint}{card} ok")
    assert not any(group in sent for group in re.split("[ -]", card))


BESIDE = [
    ("version 4.18.2.1 on 10.2.0.7", "version 4.18.2.1 on [IP_ADDRESS_1]"),
    ("10.2.0.7 1.3.6.1.2.1.1.5.0", "[IP_ADDRESS_1] 1.3.6.1.2.1.1.5.0"),
    ("10.2.0.7 20261103140509 GET /", "[IP_ADDRESS_1] 20261103140509 GET /"),
    ("20261103140509 10.2.0.7 GET /", "20261103140509 [IP_ADDRESS_1] GET /"),
    ("20261103-140509 4111-1111-1111-1111", "20261103-140509 [CREDIT_CARD_1]"),
    (f"{CARD} 20261103-140509", "[CREDIT_CARD_1] 20261103-140509"),
    ("SSN 219-09-1000 20261103140509", "SSN [SSN_1] 20261103140509"),
    ("Backup 20261103140509, call 415-555-0132", "Backup 20261103140509, call [PHONE_1]"),
]


@pytest.mark.parametrize("text, sent", BESIDE)
def test_a_value_beside_one_is_replaced_and_nothing_else(text, sent):
    assert _sent(text) == sent


def test_the_setting_for_lookalikes_replaces_them(monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert _sent("version 4.18.2.1") == "version [IP_ADDRESS_1]"
    assert _sent("Backup 20261103140509") == "Backup [CREDIT_CARD_1]"


def test_over_http_the_reply_keeps_what_the_request_sent(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    text = "Firmware 10.2.0.9, version 4.18.2.1, OID 1.3.6.1.2.1.1.5.0, at 20261103140509."
    httpx_mock.add_response(json={"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]})
    reply = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-abc123"},
        json={"model": "m", "messages": [{"role": "user", "content": f"{text} Server 10.2.0.7."}]},
    )
    forwarded = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    assert forwarded == f"{text} Server [IP_ADDRESS_1]."
    assert reply.json()["choices"][0]["message"]["content"] == text


def test_no_supported_issuer_has_a_number_that_starts_like_the_years():
    for head in range(190000, 210000):
        digits = f"{head}00000000"
        assert not pii_engine_module._is_payment_iin(digits) and not pii_engine_module._issued_lengths(digits)
