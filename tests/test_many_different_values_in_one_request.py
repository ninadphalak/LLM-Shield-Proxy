"""A request with many different values is read in time that grows with its size.

A value found by its label is looked for in the rest of the request. The work is counted here, not
timed: how many characters the searches read, and how often the pattern of the known values is built.
"""

from __future__ import annotations

import random
import re

import pytest

from llm_shield_proxy.engines import known_values
from llm_shield_proxy.engines import pii_engine as engine
from llm_shield_proxy.engines.known_values import KnownValues
from llm_shield_proxy.engines.vault import Vault


class _Read(str):
    """A text that counts the characters `find` can read in it."""

    read = 0

    def find(self, value, start=0, *end):
        at = super().find(value, start, *end)
        _Read.read += (len(self) if at < 0 else at + len(value)) - start
        return at


class _CountedRe:
    """The module `re`, counting the calls made through it."""

    calls = 0

    def __getattr__(self, name):
        _CountedRe.calls += 1
        return getattr(re, name)


def _labeled(count: int) -> tuple:
    text = "".join(f"password=Pw{number:06}#x\n" for number in range(count))
    return text, [(line * 20 + 9, line * 20 + 19, "PASSWORD", text[line * 20 + 9 : line * 20 + 19]) for line in range(count)]


def test_the_search_for_repeats_reads_the_text_a_fixed_number_of_times(monkeypatch):
    monkeypatch.setattr(engine, "re", _CountedRe())
    reads = []
    for count in (500, 1_000, 2_000):
        text, spans = _labeled(count)
        _Read.read = _CountedRe.calls = 0
        assert list(engine._repeats(_Read(text), spans)()) == []
        reads.append(_Read.read / len(text) + _CountedRe.calls)  # a pattern for each value counts as well
    # The same bound for every number of values.
    assert max(reads) <= 130, reads


def test_the_pattern_of_known_values_is_not_built_again_for_every_value(monkeypatch):
    built = []
    compile_pattern = known_values.re.compile
    monkeypatch.setattr(known_values.re, "compile", lambda *pattern: built.append(1) or compile_pattern(*pattern))
    known = KnownValues()
    for number in range(2_000):  # each starts with a character of its own
        value = f"{chr(0x4E00 + number)}a1!{number:05}"
        known.add(value, "PASSWORD")
        assert [span[:2] for span in known.find(f"I typed {value} here")] == [(8, 17)]
    assert len(built) < 700, len(built)


def test_a_place_is_compared_with_long_values_only_where_the_text_goes_on_like_one():
    long = "".join(random.Random(1).choices("abcdefgh123456789", k=1_100))
    known = KnownValues()
    for length in range(24, 1_100):
        known.add(long[:length], "SECRET_KEY")
    assert known._index.longest(long[:22] + " " + "x" * 2_000, 0) == ""
    assert [span[:2] for span in known.find(f"{long[:22]} {long[:900]} {long[:30]}")] == [(23, 923), (924, 954)]


def test_a_known_value_at_the_end_of_a_text_ends_with_the_text():
    known = KnownValues()
    for value in ("Pw00007#x", "Pw00007#x y9"):
        known.add(value, "PASSWORD")
    assert known.find("a Pw00007#x") == [(2, 11, "PASSWORD", "Pw00007#x")]


def test_one_pass_for_many_values_finds_what_a_search_for_each_finds(monkeypatch):
    # The search for each value is what few values still get.
    rng = random.Random(7)
    new = 0
    for _ in range(400):
        values = ["".join(rng.choices("ab1#_-\u00e9 ", k=rng.choice([8, 9, 12, 63, 64, 70, 256]))) for _ in range(12)]
        values += [value[: rng.randrange(8, len(value) + 1)] for value in values]
        text = "".join(rng.choice(values) + rng.choice([" ", "", "x", "_", ".", "\n"]) for _ in range(40))
        first = {value: text.find(value) for value in values if value in text}
        spans = [(at, at + len(value), "PASSWORD", value) for value, at in first.items()]
        monkeypatch.setattr(engine, "_FEW_VALUES", 100, raising=False)
        each = engine._resolve_overlaps(text, list(spans), False, engine._repeats(text, spans)())
        monkeypatch.setattr(engine, "_FEW_VALUES", 0, raising=False)
        assert engine._resolve_overlaps(text, list(spans), False, engine._repeats(text, spans)()) == each
        new += len(each)
    assert new > 5_000


@pytest.mark.parametrize("end", ["", "\n"], ids=["at the end of the text", "before a newline"])
def test_a_value_gets_the_same_label_at_the_end_of_a_text_as_anywhere_else(end):
    first, longer = "kq79#19zmXp0" + "Ls2", "kq79zz81LmQw0" + "-7dPx3"  # the same first four characters
    text = f"password: {first}\napi_key: {longer}\ntoken: {first}{end}"

    sent = engine.pii_engine.redact_text(text, Vault("end-of-text", synthetic=False))

    assert sent == f"password: [SECRET_KEY_1]\napi_key: [SECRET_KEY_2]\ntoken: [SECRET_KEY_1]{end}"


@pytest.mark.parametrize("count", [3, 300])
def test_every_repeat_of_every_value_is_replaced_and_restored(count):
    values = [f"Pw{number:05}#z" for number in range(count)]
    text = "\n".join(f"password: {value}" for value in values) + "\nI typed " + " and ".join(reversed(values)) + "."
    vault = Vault("many-values", synthetic=False)

    sent = engine.pii_engine.redact_text(text, vault)

    assert not any(value in sent for value in values)
    assert sent.count("[PASSWORD_") == 2 * count
    assert vault.rehydrate(sent) == text
