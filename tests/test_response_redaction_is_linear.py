"""Response redaction builds its output in one pass.

`redact_model_originated_text` spliced each marker into a list of characters, right to left,
which is quadratic in the number of matches: 1 MB of dense matches took 6.7 to 9.3 s on the
development machine, per reply, with ENABLE_RESPONSE_PII_REDACTION on. It now builds the
result from the spans in one pass (as `redact_text` has since 1.7.3). The output is
unchanged; the reference below is the 1.7.3 algorithm. It returned the whole text in its normalized
form when an unusual character hid a value. Now only the value is replaced (second test).
"""

from __future__ import annotations

import random
import re
import time
from collections import Counter

import pytest

from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import redact_model_originated_text


def _reference(text: str, vault: Vault) -> str:
    """redact_model_originated_text as it was in 1.7.3 (splicing), scanner errors aside."""
    spans = pii_engine.detect_spans(text, metered=False)
    known = vault.token_to_original

    def _apply(source: str, found: list) -> str:
        result = list(source)
        for start, end, entity_type, matched_text in reversed(found):
            if matched_text in known:
                continue
            result[start:end] = list(f"[{entity_type}_REDACTED]")
        return "".join(result)

    redacted = _apply(text, spans)
    normalized = normalize_and_desmuggle(text)
    if normalized != text:
        normalized_spans = pii_engine.detect_spans(normalized, metered=False)
        raw = Counter(span[3] for span in spans if span[3] not in known)
        norm = Counter(span[3] for span in normalized_spans if span[3] not in known)
        if any(count > raw[value] for value, count in norm.items()):
            return _apply(normalized, normalized_spans)
    return redacted


def _vault_with_known_token() -> Vault:
    vault = Vault(synthetic=False)
    vault.get_or_create_token("known.user@example.org", "EMAIL")
    return vault


VALUES = [
    "a.b@example.org",
    "4111 1111 1111 1111",
    "4111111111111111",
    "219-09-9999",
    "+1 415 555 0100",
    "(415) 555-0100",
    "GB82 WEST 1234 5698 7654 32",
    "203.0.113.7",
    "AKIA" + "QZ7XW4R2T9KMB3VD",  # built at runtime: no credential-shaped literal in the tree
    "known.user@example.org",
    "b​ob@example.org",
    "bob＠example.org",
    "x" * 40,
]
SEPARATORS = ["", " ", "\n", ",", ";", "-", "@", "."]

CORPUS = [
    "",
    "nothing to see here",
    "a.b@example.org",
    "a.b@example.orgc.d@example.org",  # adjacent
    "4111111111111111219-09-9999",  # adjacent, different types
    "call 415-555-0100 or 4155550100 or 4111 1111 1111 1111 now",  # overlapping candidates
    "known.user@example.org and a.b@example.org",  # a known token is left alone
    "bob＠example.org and bob@example.org",  # the normalization branch
]
_rng = random.Random(20261205)
for _ in range(300):
    CORPUS.append("".join(_rng.choice(VALUES) + _rng.choice(SEPARATORS) for _ in range(_rng.randint(1, 30))))


PLAIN = [text for text in CORPUS if normalize_and_desmuggle(text) == text]
ODD = [text for text in CORPUS if text not in PLAIN]


@pytest.mark.parametrize("text", PLAIN)
def test_output_is_identical_to_the_splicing_version(text):
    assert redact_model_originated_text(text, _vault_with_known_token()) == _reference(text, _vault_with_known_token())


@pytest.mark.parametrize("text", ODD)
def test_with_an_unusual_character_as_much_is_hidden_and_the_rest_is_kept(text):
    out = redact_model_originated_text(text, _vault_with_known_token())
    reference = _reference(text, _vault_with_known_token())
    for value in ("example.org", "4111", "0100", "9999", "7654", "AKIA", "203.0"):
        assert normalize_and_desmuggle(out).count(value) <= reference.count(value)
    at = 0
    for piece in re.split(r"\[[A-Z_]+_REDACTED\]", out):
        at = text.index(piece, at) + len(piece)


def _dense(size: int) -> str:
    out, total, index = [], 0, 0
    while total < size:
        piece = f"x user{index}@example.org 4111 1111 1111 1111 219-09-{index % 10000:04d} "
        out.append(piece)
        total += len(piece)
        index += 1
    return "".join(out)[:size]


def test_two_megabytes_of_dense_matches_is_linear():
    """About 75,000 matches. Measured here: 38 s with the splicing version, 2.2 s now."""
    text = _dense(2 * 1024 * 1024)

    started = time.perf_counter()
    redacted = redact_model_originated_text(text, Vault(synthetic=False))
    elapsed = time.perf_counter() - started

    assert "@example.org" not in redacted
    assert elapsed < 10, f"{elapsed:.1f} s"
