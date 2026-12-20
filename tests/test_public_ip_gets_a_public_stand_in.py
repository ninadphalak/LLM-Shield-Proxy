"""A public IP address gets a public stand-in.

`fake.ipv4()` and `fake.ipv6()` draw from the whole address space, so a public address
could get a private, loopback or multicast stand-in. The MCP gateway checks the URLs that
sanitization introduced against the egress denylist, so a tool call naming a public host by
its address was refused as an SSRF attempt in some processes and not in others (the draw
depends on the seed key and the session). `test_mcp_routing.py::
test_tools_call_public_url_argument_is_forwarded_upstream` failed that way now and then.
"""

from __future__ import annotations

import pytest
from faker import Faker

from llm_shield_proxy.engines.vault import _stand_in
from llm_shield_proxy.security.egress_guard import is_public_ip

SEEDS = range(2000)


def _draws(original: str):
    fake = Faker()
    for seed in SEEDS:
        fake.seed_instance(seed)
        yield _stand_in(fake, "IP_ADDRESS", seed, original)


@pytest.mark.parametrize(
    "original",
    ["93.184.216.34", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:93.184.216.34"],
)
def test_every_stand_in_for_a_public_address_is_public(original):
    drawn = list(_draws(original))
    assert all(is_public_ip(stand_in) for stand_in in drawn), [s for s in drawn if not is_public_ip(s)][:5]
    assert len(set(drawn)) > len(drawn) // 2  # still spread out, not one fixed address


def test_an_ipv6_original_still_gets_an_ipv6_stand_in():
    assert all(":" in stand_in for stand_in in _draws("2606:2800:220:1:248:1893:25c8:1946"))


@pytest.mark.parametrize("original", ["10.0.0.5", "192.168.1.20", "fe80::1"])
def test_a_private_address_gets_the_same_stand_in_as_before(original):
    fake = Faker()
    for seed in range(50):
        fake.seed_instance(seed)
        before = fake.ipv6() if ":" in original else fake.ipv4()
        fake.seed_instance(seed)
        assert _stand_in(fake, "IP_ADDRESS", seed, original) == before


def test_the_stand_in_for_a_public_address_is_stable_for_one_seed():
    fake = Faker()
    fake.seed_instance(7)
    first = _stand_in(fake, "IP_ADDRESS", 7, "93.184.216.34")
    fake.seed_instance(7)
    assert _stand_in(fake, "IP_ADDRESS", 7, "93.184.216.34") == first


@pytest.mark.parametrize("original", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
def test_a_public_stand_in_is_built_when_no_draw_is_public(original, monkeypatch):
    """Even a Faker that only ever draws private addresses yields a public stand-in."""
    fake = Faker()
    monkeypatch.setattr(fake, "ipv4_public", lambda: "10.0.0.1", raising=False)
    monkeypatch.setattr(fake, "ipv6", lambda: "fe80::1", raising=False)
    for seed in range(200):
        fake.seed_instance(seed)
        stand_in = _stand_in(fake, "IP_ADDRESS", seed, original)
        assert is_public_ip(stand_in), stand_in
        assert (":" in stand_in) == (":" in original)
