"""A stream never cuts a complete stand-in in two.

The end of a streamed buffer is held back while it may be the start of a token. When that
held end began inside a complete token ("…:c43b:64d9:" where another stand-in starts with
"64d9:"), the part before it was sent out, and `rehydrate` had left the token alone because
it crossed the hold: the client received the stand-in, not its value. It depended on which
stand-ins a session drew, so tests/test_ipv6_addresses.py failed in about one run in two
hundred.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer

FIRST = "1055:7ae6:49ef:8f71:631d:5fb6:c43b:64d9"
SECOND = "64d9:1a2b:3c4d:5e6f:7a8b:9c0d:1e2f:3a4b"


def _vault() -> Vault:
    vault = Vault(synthetic=True)
    vault._register_restorable("2001:db8::7", FIRST)
    vault._register_restorable("2001:db8::9", SECOND)
    return vault


def _stream(vault: Vault, text: str) -> str:
    buffer = SSERehydrationBuffer(vault)
    return "".join(buffer.process_delta_text(c) for c in text) + buffer.process_delta_text("", is_final=True)


@pytest.mark.parametrize(
    "reply",
    [
        f"error at {FIRST}: refused",
        f"from {FIRST}:52814 closed",
        f"{FIRST}:",
        f"a {FIRST}:{SECOND} b",
    ],
)
def test_a_token_followed_by_the_start_of_another_is_restored(reply):
    vault = _vault()
    want = reply.replace(FIRST, "2001:db8::7").replace(SECOND, "2001:db8::9")
    assert _stream(vault, reply) == want


def test_the_hold_covers_the_whole_token_that_runs_into_it():
    vault = _vault()
    text = f"error at {FIRST}:"
    assert vault.tail_hold_length(text) == len(FIRST) + 1


def test_a_token_that_ends_before_the_hold_is_not_held():
    vault = _vault()
    text = f"error at {FIRST} and 64d9:"
    assert vault.tail_hold_length(text) == len("64d9:")
