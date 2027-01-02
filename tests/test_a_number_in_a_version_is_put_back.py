"""The time in the version of a Go module is no card number, and what is replaced in a longer name comes back.

"v0.0.0-20240606120523-5a60cdf6a761" was read as a card from its "0-2024" to the 5 of the hash. The stand-in then
stood right before a letter, where a reply is not restored, so an agent that copied a go.mod wrote made-up versions.
"""

from __future__ import annotations

import random

import pytest

from llm_shield_proxy import Shield
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine

_random = random.Random(7)


def _digits(count: int) -> str:
    return "".join(_random.choices("0123456789", k=count))


def _hex(count: int) -> str:
    return "".join(_random.choices("0123456789abcdef", k=count - 1)) + "f"


def _day() -> str:
    return f"20{_random.randint(18, 27)}{_random.randint(1, 12):02d}{_random.randint(1, 28):02d}"


def _time() -> str:
    return f"{_random.randint(0, 23):02d}{_random.randint(0, 59):02d}{_random.randint(0, 59):02d}"


BUILDS = {
    "go": lambda: f"golang.org/x/net v0.0.0-{_day()}{_time()}-{_hex(12)} // indirect",
    "go after a tag": lambda: f"v1.2.3-0.{_day()}{_time()}-{_hex(12)}",
    "image tag": lambda: f"image: app:{_day()}-{_digits(6)}-{_hex(7)}",
    "image tag with a time": lambda: f"app:{_day()}-{_time()}",
    "migration": lambda: f"{_day()}{_time()}-create-users.js",
    "backup": lambda: f"backup-{_day()}-{_time()}.tar.gz",
    "build metadata": lambda: f"1.2.3+{_day()}",
}
NAMES = {
    "pod": lambda: f"app-{_digits(10)}-{_hex(5)}",
    "request": lambda: f"req-{_digits(10)}-{_hex(6)}",
    "script": lambda: f"main-17{_digits(11)}-{_hex(8)}.js",
    "shard": lambda: f"shardId-{_digits(12)}-{_hex(4)}",
    "underscore": lambda: f"app-{_digits(10)}-{_digits(3)}_{_hex(4)}",
}


@pytest.mark.parametrize("name", BUILDS)
def test_a_build_with_its_time_is_sent_as_written(name):
    for _ in range(300):
        text = BUILDS[name]()
        assert pii_engine.detect_spans(text) == [], text


@pytest.mark.parametrize("name", [*BUILDS, *NAMES])
@pytest.mark.parametrize("lookalikes", [False, True])
def test_what_is_replaced_in_a_name_comes_back(name, lookalikes, monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", lookalikes)
    for _ in range(300):
        text = f"use {(BUILDS.get(name) or NAMES[name])()} here"
        shield = Shield()
        assert shield.restore(shield.redact(text)) == text


@pytest.mark.parametrize(
    "text, value",
    [
        ("v1-4111111111111111-5a60cdf6a761", "4111111111111111"),
        ("20240606-4111111111111111-5a60", "4111111111111111"),
        ("backup-20260101 4111 1111 1111 1111", "4111 1111 1111 1111"),
        ("4111 1111 1111 1111abc", "4111 1111 1111 1111"),
        ("card 20240606120523", "20240606120523"),
        ("call +20 2024 0606", "2024 0606"),
        ("tel +20240606", "20240606"),
        ("cust-415-555-0132-5a", "415-555-0132"),
        ("cc 4111-1111-1111-1112", "4111-1111-1111-1112"),
    ],
)
def test_a_card_or_a_phone_is_still_found(text, value):
    found = "".join(span[3] for span in pii_engine.detect_spans(text))
    assert value in found, found


def test_the_word_cc_in_a_hash_is_no_card_word():
    assert pii_engine.detect_spans("lot 9325411616183968-25cc5d") == []
