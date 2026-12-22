"""Loopback, "any address" and broadcast addresses are sent unchanged: they identify no one."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
client = TestClient(app)

UNCHANGED = [
    "uvicorn listens on 0.0.0.0:8080, not on 127.0.0.1:8080.",
    '{"bind": "127.0.0.1", "dns": "127.0.0.53", "last": "127.255.255.254"}',
    "bind to :: or ::1, or [::1]:443",
    "send the DHCP discover to 255.255.255.255",
    '::ffff:127.0.0.1 - "GET / HTTP/1.1" 200 and ::ffff:127.0.0.1:52344',
    "export HOST=127.0.0.1_test",
    "first line\\n127.0.0.1 localhost",
    "http://127.0.0.1:8000/v1 and redis://127.0.0.1:6379/0",
]
# An address of a machine, private or public, is replaced as before.
REPLACED = [
    ("connect to 10.0.0.1 now", "10.0.0.1"),
    ("host 172.16.4.9:22", "172.16.4.9"),
    ("host 192.168.1.20.", "192.168.1.20"),
    ("link-local 169.254.10.1", "169.254.10.1"),
    ("host fd12:3456:789a::1", "fd12:3456:789a::1"),
    ("host fe80::1ff:fe23:4567:890a", "fe80::1ff:fe23:4567:890a"),
    ("client ::ffff:10.20.30.40", "10.20.30.40"),
    ("client 128.0.0.1", "128.0.0.1"),
    ("client 12.127.0.0", "12.127.0.0"),
    ("client 0.0.0.01", "0.0.0.01"),
    ("client 255.255.255.25", "255.255.255.25"),
    ('{"ip": "203.0.113.7"}', "203.0.113.7"),
    ("127.0.0.1 -> 203.0.113.7:443", "203.0.113.7"),
    # A longer dotted number that starts like one is not one.
    ("node 127.0.0.1.44", "127.0.0.1.44"),
]


@pytest.fixture(autouse=True)
def restoring_defaults(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "test-secret-not-a-real-one")


def _forwarded(text: str, mode: str | None, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    headers = {**BYOK, "X-Session-ID": f"local-{mode}"}
    if mode:
        headers["X-Shield-Masking-Mode"] = mode
    response = client.post(
        "/v1/chat/completions", headers=headers, json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


@pytest.mark.parametrize("lookalikes", [False, True])
@pytest.mark.parametrize("mode", [None, "SCRUB", "HMAC", "STATELESS_CRYPTO"])
def test_an_address_that_names_no_machine_reaches_the_provider(mode, lookalikes, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", lookalikes)
    text = "\n".join(UNCHANGED)
    assert _forwarded(text, mode, httpx_mock) == text


@pytest.mark.parametrize("text, address", REPLACED)
def test_an_address_of_a_machine_is_still_replaced(text, address, httpx_mock):
    assert address not in _forwarded(text, None, httpx_mock)


@pytest.mark.parametrize("synthetic", [False, True])
@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0", "::ffff:127.0.0.1", "255.255.255.255"])
@pytest.mark.parametrize("joint", [" ", "-"])
@pytest.mark.parametrize(
    "value",
    ["4111111111111111", "4111 1111 1111 1111", "378282246310005", "5555-5555-5555-4444", "415-555-0134", "536-22-8147"],
)
def test_a_value_next_to_a_local_address_is_replaced(value, joint, address, synthetic, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    text = f"login from {address}{joint}{value} ok"
    sent = _forwarded(text, None, httpx_mock)
    assert value not in sent and sent.startswith(f"login from {address}"), sent
    vault = Vault()
    assert vault.rehydrate(pii_engine.redact_text(text, vault)) == text


def test_a_header_value_with_a_loopback_address_has_no_finding():
    assert pii_engine.detect_spans("127.0.0.1", tier1_only=True, formats_of_1_8=True) == []


def test_a_network_is_restored_with_its_prefix_length():
    text = "allow 10.0.0.0/8 and 192.168.0.0/16"
    vault = Vault()
    sent = pii_engine.redact_text(text, vault)
    assert "10.0.0.0" not in sent and "/8 and " in sent and sent.endswith("/16")
    assert vault.rehydrate(sent) == text
