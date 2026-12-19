"""Property tests for the text detectors: values planted in random text, round trips, time.

* A value of a type the proxy finds by its shape (an email address, a card number that
  passes the Luhn check, an SSN, a provider key) is replaced wherever it stands in random
  text, as long as something that is not part of the value stands on each side of it.
* A labeled password or key is replaced, and so is the same value written again later in
  the same text without its label. Before this change the second one reached the provider.
* Restoring the replaced text gives back the text the detectors read (normalised: invisible
  characters removed, compatibility forms folded), with nothing left over.
* No text of a few thousand characters, built from the characters the patterns care about,
  takes more than a second (a pattern that backtracks would).
"""

from __future__ import annotations

import time

from hypothesis import example, given
from hypothesis import strategies as st

from llm_shield_proxy.engines.pii_engine import _as_written, normalize_and_desmuggle, pii_engine
from llm_shield_proxy.engines.vault import Vault


def _luhn_digit(prefix: str) -> str:
    total = 0
    for index, char in enumerate(reversed(prefix + "0")):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - total % 10) % 10)


emails = st.from_regex(r"[a-z][a-z0-9]{2,8}\.[a-z]{2,8}@[a-z]{3,10}\.(com|org|net)", fullmatch=True)
cards = st.integers(0, 10**14 - 1).map(lambda n: "4" + str(n).zfill(14)).map(lambda p: p + _luhn_digit(p))
ssns = st.tuples(st.integers(1, 665), st.integers(1, 99), st.integers(1, 9999)).map(
    lambda t: f"{t[0]:03d}-{t[1]:02d}-{t[2]:04d}"
)
_KEY_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
provider_keys = st.one_of(
    st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", min_size=16, max_size=16).map(lambda k: "AKIA" + k),
    st.text(alphabet=_KEY_CHARS, min_size=40, max_size=40).map(lambda k: "sk-proj-" + k),
    st.text(alphabet=_KEY_CHARS, min_size=36, max_size=36).map(lambda k: "ghp_" + k),
)
shaped_values = st.one_of(emails, cards, ssns, provider_keys)
# Passwords as people write them: mixed classes, at least one digit and one symbol, and at
# least 8 characters (a shorter repeat is left to its label, see _REPEAT_MIN_CHARS).
passwords = st.tuples(
    st.text(alphabet="abcdefghijkmnopqrstuvwxyz", min_size=5, max_size=8),
    st.text(alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ", min_size=1, max_size=4),
    st.text(alphabet="23456789", min_size=1, max_size=4),
    st.text(alphabet="!#%&*", min_size=1, max_size=3),
).map("".join)
labels = st.sampled_from(["password: ", "password=", "DB_PASSWORD=", "passwd: ", "api_key: "])
filler = st.text(alphabet=st.characters(codec="utf-8", exclude_categories=("Cs",)), max_size=80)
separators = st.sampled_from([" ", "\n", ", ", " (", ": ", "\t"])


def _redact(text: str) -> str:
    return pii_engine.redact_text(text, Vault(synthetic=False))


@given(shaped_values, filler, filler, separators)
def test_a_value_found_by_its_shape_is_replaced_in_any_surrounding_text(value, before, after, separator):
    text = before + separator + value + separator[::-1] + after
    assert value not in _redact(text)


@given(labels, passwords, filler, filler, separators)
@example("password: ", "#8GKx3#FD9j" "NFzj!GT#K6", "", "", " ")
@example("password=", "aaaaaA2&", "", "", " ")
def test_a_labeled_secret_and_its_unlabeled_repeat_are_replaced_together(label, secret, before, after, separator):
    # The label rules decide what the value is (they decline a run of one letter as a
    # placeholder, and end a value at "&" after "password="). Whatever value they find, it
    # is replaced wherever else it stands alone in the text.
    text = before + separator + label + secret + separator + "and again " + secret + separator + after
    working = normalize_and_desmuggle(text)
    found = {
        working[start:end]
        for start, end, entity_type, _ in pii_engine.detect_spans(working)
        if entity_type in ("PASSWORD", "SECRET_KEY") and end - start >= 8
    }
    redacted = _redact(text)
    for value in found:
        assert value not in redacted


def test_the_unlabeled_repeat_of_a_labeled_password_is_replaced():
    secret = "Sup3r$ec" "ret!42"
    redacted = _redact(f"DB_PASSWORD={secret} and later I typed {secret} again")
    assert secret not in redacted


@given(st.text(max_size=300))
@example("\xad\xb8")
def test_restoring_gives_back_the_text_the_detectors_read(text):
    vault = Vault(synthetic=False)
    redacted = pii_engine.redact_text(text, vault)
    restored = vault.rehydrate(redacted)
    # Text in which nothing is found goes out as written less its invisible characters;
    # text in which something is found goes out normalised.
    working = normalize_and_desmuggle(text)
    assert restored in (text, working, _as_written(text, working))


@given(st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=300))
def test_printable_ascii_round_trips_exactly(text):
    vault = Vault(synthetic=False)
    assert vault.rehydrate(pii_engine.redact_text(text, vault)) == text


@given(st.text(alphabet="a1@._-+ :/=\n\"'0x#", min_size=2000, max_size=6000))
def test_no_text_of_pattern_characters_is_slow(text):
    started = time.monotonic()
    pii_engine.redact_text(text, Vault(synthetic=False))
    assert time.monotonic() - started < 1.0
