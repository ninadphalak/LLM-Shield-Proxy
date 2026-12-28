"""A number in four parts right after a word such as "version" is sent as written.

Only the text of such a number changes: longer dotted numbers, addresses after any other word, cards and
phone numbers are found as before.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import _WORDS_BEFORE_A_VERSION, PIIEngine, pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _sent(text: str) -> str:
    """What the provider gets, with bracketed stand-ins. The reply gets the text back, with these and
    with the default ones, which look like the value."""
    for look_real in (True, False):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", look_real)
            vault = Vault()
            sent = pii_engine.redact_text(text, vault)
        assert vault.rehydrate(sent) == text, (look_real, sent)
    return sent


@pytest.mark.parametrize("word", ["version", "ver", "firmware", "section", "clause", "chapter", "figure"])
@pytest.mark.parametrize("joint", [" ", ":", "=", "#", ": "])
@pytest.mark.parametrize("after", ["", ".", ", then", " is out"])
def test_it_is_sent_as_written(word, joint, after):
    assert word in _WORDS_BEFORE_A_VERSION and len(_WORDS_BEFORE_A_VERSION) == 7
    text = f"the {word}{joint}4.18.2.1{after}"
    assert _sent(text) == text
    assert _sent(text.upper()) == text.upper()


ADDRESS = "[IP_ADDRESS_1]"
REPLACED = [
    # Another word, a word that only ends like one of the seven, or not right before the number.
    ("server 10.0.0.5", f"server {ADDRESS}"),
    ("conversion 10.0.0.5", f"conversion {ADDRESS}"),
    ("ip_version 10.0.0.5", f"ip_version {ADDRESS}"),
    ("the version on 10.0.0.5", f"the version on {ADDRESS}"),
    ("version, 10.0.0.5", f"version, {ADDRESS}"),
    # Words that also stand before an address: a flag, a verb, a routing table, a host.
    ("ssh -v 10.0.0.5", f"ssh -v {ADDRESS}"),
    ("curl -v 10.0.0.5:8080/health", f"curl -v {ADDRESS}:8080/health"),
    ("nmap -v 192.168.1.10", f"nmap -v {ADDRESS}"),
    ("Please release 192.168.1.50 from the DHCP pool", f"Please release {ADDRESS} from the DHCP pool"),
    ("ip route show table 10.0.0.5", f"ip route show table {ADDRESS}"),
    ("build: 10.0.0.5", f"build: {ADDRESS}"),
    # Five or more parts, also after one of the seven words: as before.
    ("SNMP id is 1.3.6.1.2.1.1.5.0", "SNMP id is [IP_ADDRESS_2].[IP_ADDRESS_1]"),
    ("ssh to 10.0.0.5.1", f"ssh to {ADDRESS}"),
    ("Connect to 203.0.113.42.1 now", f"Connect to {ADDRESS} now"),
    ("see 192.168.1.1.5 there", f"see {ADDRESS} there"),
    ("IP 10.0.0.5.443 > x", f"IP {ADDRESS} > x"),
    ("version 4.18.2.1.5", f"version {ADDRESS}"),
    ("version 1.3.6.1.2.1.1.5.0", "version [IP_ADDRESS_2].[IP_ADDRESS_1]"),
    # A version right beside a real value.
    ("version 4.18.2.1 on 10.0.0.5", f"version 4.18.2.1 on {ADDRESS}"),
    ("version 4.18.2.1, 10.0.0.5", f"version 4.18.2.1, {ADDRESS}"),
    ("version 4.18.2.1, 4111 1111 1111 1111", "version 4.18.2.1, [CREDIT_CARD_1]"),
    ("version 4.18.2.1 4111111111111111", "version 4.18.2.1 [CREDIT_CARD_1]"),
    ("version 4.18.2.1 4111 1111 1111 1111", "version 4.18.2.1 [PHONE_2] [PHONE_1]"),  # as on main
    ("version 4.18.2.1-4111-1111-1111-1111", "version 4.18.2.1-[PHONE_2]-[PHONE_1]"),
    ("Firmware 10.2.0.7 20261103140509", "Firmware 10.2.0.7 [CREDIT_CARD_1]"),
    ("version 4.18.2.1 415-555-0132", "version 4.18.2.1 [PHONE_1]"),
    ("version 4.18.2.1 call 415-555-0132", "version 4.18.2.1 call [PHONE_1]"),
]


@pytest.mark.parametrize("text, sent", REPLACED)
def test_everything_else_is_replaced_as_before(text, sent):
    assert _sent(text) == sent


def test_the_setting_for_lookalikes_replaces_it(monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert _sent("version 4.18.2.1") == f"version {ADDRESS}"


def test_a_custom_pattern_may_be_named_version_number(monkeypatch, tmp_path):
    path = tmp_path / "patterns.yaml"
    path.write_text("custom_patterns:\n  - name: VERSION_NUMBER\n    pattern: 'BLD-[0-9]{6}'\n", encoding="utf-8")
    monkeypatch.setattr(settings, "CUSTOM_REGEX_PATH", str(path))
    sent = PIIEngine().redact_text("ship BLD-123456 as version 4.18.2.1", Vault())
    assert sent == "ship [VERSION_NUMBER_1] as version 4.18.2.1"


@pytest.mark.parametrize("look_real", [True, False])
def test_over_http_the_reply_keeps_what_the_request_sent(look_real, monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", look_real)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    text = "Firmware 10.2.0.9, version 4.18.2.1."

    def echo(request):
        content = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]})

    httpx_mock.add_callback(echo)
    asked = f"{text} Server 10.0.0.5. Version 4.18.2.1 4111111111111111."
    reply = client.post(
        "/v1/chat/completions",
        headers={"Authorization": "Bearer sk-proj-abc123"},
        json={"model": "m", "messages": [{"role": "user", "content": asked}]},
    )
    forwarded = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    assert forwarded.startswith(text) and "10.0.0.5" not in forwarded and "4111" not in forwarded
    assert reply.json()["choices"][0]["message"]["content"] == asked
