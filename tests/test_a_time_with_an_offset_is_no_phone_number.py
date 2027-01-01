"""The date of `git log` is sent as written.

`Date:   Wed Dec 30 01:47:30 2026 -0600`: the year and the offset from UTC have the shape of a local phone number.
West of Greenwich each commit of a log was sent with a made-up year, and a model that wrote a changelog used it.
"""

from __future__ import annotations

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

OFFSETS = ["-0100", "-0330", "-0500", "-0600", "-0700", "-0800", "-0930", "-1200", "+0000", "+0530"]
TIMES = {
    "git-log": "commit 1\nDate:   Wed Dec 30 01:47:30 2026 %s\n\n    call the phone parser",
    "no-seconds": "Dec 30 01:47 2026 %s",
    "diff-u": "--- a/x.py\t2026-12-30 01:47:30.123456789 %s\n+++ b/x.py\t2026-12-30 01:47:31.000000000 %s",
    "python-log": "2026-12-30 01:47:30.123456%s INFO started\n2026-12-30T01:47:30,123456%s",
    "git-cat-file": "author Ana Lopez <[EMAIL_1]> 1798616850 %s\ncommitter Ana Lopez <[EMAIL_1]> 1798616857 %s",
    "iso": "2026-12-30 01:47:30 %s",
    "mail": "Wed, 30 Dec 2026 01:47:30 %s",
}


@pytest.mark.parametrize("offset", OFFSETS)
@pytest.mark.parametrize("name", TIMES)
def test_it_is_sent_as_written(name, offset):
    text = TIMES[name].replace("%s", offset)
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == text


def test_redact_lookalikes_still_replaces_it(monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    assert "2026 -0600" not in pii_engine.redact_text("01:47:30 2026 -0600", Vault(synthetic=False))


@pytest.mark.parametrize(
    "text, value",
    [
        ("call 2026 -0600", "2026 -0600"),
        ("phone: 2026-0600", "2026-0600"),
        ("at 10:30 call 415 555 -0134", "555 -0134"),
        ("10:30 2026 -0699 phone", "2026 -0699"),
        ("10:30 2345 -0600 phone", "2345 -0600"),
        ("Ana <[EMAIL_1]> 4155550134", "4155550134"),
        ("10:30:00.415-555-0134", "555-0134"),
        ("10:30:00 415-555-0134", "415-555-0134"),
        ("10:30:00 2026 415-555-0134", "415-555-0134"),
    ],
)
def test_a_phone_number_is_still_replaced(text, value):
    assert value not in pii_engine.redact_text(text, Vault(synthetic=False))
