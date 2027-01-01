"""Loopback, "any address", broadcast, subnet masks and private networks are sent unchanged: they name no machine."""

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
    "first line\\n127.0.0.1 localhost",
    "http://127.0.0.1:8000/v1 and redis://127.0.0.1:6379/0",
    "netmask 255.255.255.0 or 255.255.240.0, 255.0.0.0, 255.128.0.0, 255.255.255.252",
    "access-list 10 permit any 0.0.0.255, ospf area 0.0.0.1, 0.255.255.255",
    "curl http://169.254.169.254/latest/meta-data/",
]
# A private network with its size: no host part, so no machine.
NETWORKS = [
    'vpc_cidr = "10.0.0.0/16"\nsubnets = ["10.0.101.0/24", "10.0.102.0/24"]',
    "- subnet: 172.20.0.0/16",
    "podSubnet: 10.244.0.0/16\nserviceSubnet: 10.96.0.0/12",
    "allow 10.0.0.0/8; allow 192.168.0.0/16; deny all;",
    '{"10.0.7.0\\/24": [], "nat": "100.64.0.0/10"}',
    "fc00::/7, fe80::/10 and fd00:10:1::/48",
    "route 10.8.0.0 255.255.255.0\nnetwork 10.9.0.0 mask 255.255.0.0\nsubnet 192.168.4.0 netmask 255.255.252.0",
    "permit 10.1.0.0 0.0.0.255",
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
    ("mask 255.255.1.0", "255.255.1.0"),
    # A machine with the size of its network, one address, two addresses, and sizes that do not fit.
    ("Address = 10.8.0.1/24", "10.8.0.1"),
    ("gateway 172.20.0.1 in 172.20.0.0/16", "172.20.0.1"),
    ("AllowedIPs = 10.8.0.2/32", "10.8.0.2"),
    ("link 10.8.0.2/31", "10.8.0.2"),
    ("odd 10.0.0.0/33", "10.0.0.0"),
    ("odd 10.0.0.0/7", "10.0.0.0"),
    ("odd 10.0.0.0/16.5", "10.0.0.0"),
    ("alone 10.0.0.0 here", "10.0.0.0"),
    ("address 192.168.4.7 255.255.255.0", "192.168.4.7"),
    ("host fe80::1/64", "fe80::1"),
    # A public network says whose it is.
    ("allow 203.0.113.0/24", "203.0.113.0"),
    ("allow 2001:db8:200::/64", "2001:db8:200::"),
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


@pytest.mark.parametrize("mode", [None, "SCRUB", "HMAC", "STATELESS_CRYPTO"])
def test_a_private_network_reaches_the_provider(mode, httpx_mock):
    text = "\n".join(NETWORKS)
    assert _forwarded(text, mode, httpx_mock) == text


@pytest.mark.parametrize("text", ["allow 10.0.0.0/8 and 192.168.0.0/16", "allow 203.0.113.0/24 and 198.51.100.0/22"])
def test_a_replaced_network_is_restored_with_its_prefix_length(text, monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    vault = Vault()
    sent = pii_engine.redact_text(text, vault)
    assert text.split()[1].partition("/")[0] not in sent and sent[-3:] == text[-3:]
    assert vault.rehydrate(sent) == text


@pytest.mark.parametrize("value", ["4111-1111-1111-1111", "415-555-0134", "203.0.113.7", "ana@example.com"])
def test_a_value_next_to_a_private_network_is_replaced(value):
    text = f"allow 10.0.0.0/8, {value} and 172.16.0.0/12, {value}"
    vault = Vault()
    sent = pii_engine.redact_text(text, vault)
    assert value not in sent and sent.startswith("allow 10.0.0.0/8, ") and "172.16.0.0/12" in sent
    assert vault.rehydrate(sent) == text
