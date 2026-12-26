"""A password such as `a!a!a!a!` stands at every second place of a text made of the same unit.

The findings, the memory and the steps of the search are counted, not timed. The values are made up.
"""

from __future__ import annotations

import random
import tracemalloc

import pytest

from llm_shield_proxy.engines import known_values
from llm_shield_proxy.engines import pii_engine as engine
from llm_shield_proxy.engines.known_values import KnownValues, ValueIndex
from llm_shield_proxy.engines.vault import Vault


def _text(unit: str, lengths: int, size: int) -> str:
    values = [(unit * 200)[: 8 + number] for number in range(lengths)]
    head = "".join(f'password: "{value}"\n' for value in values)
    return head + unit * ((size - len(head)) // len(unit))


@pytest.mark.parametrize("lengths", [1, 50, 80])
@pytest.mark.parametrize("unit", ["a!", "!", "ab "])
def test_the_findings_do_not_grow_with_the_number_of_values(unit, lengths):
    text = _text(unit, lengths, 20_000)
    spans = [(0, 8 + number, "PASSWORD", (unit * 200)[: 8 + number]) for number in range(lengths)]
    start = text.index("\n" + unit * 20) + 1 if lengths == 1 else len(text) // 2
    text = text[start:]

    found = list(engine._repeats(text, [span for span in spans if text.startswith(span[3])])())

    assert len(found) <= len(text) + lengths


def test_the_memory_is_a_small_multiple_of_the_text():
    text = _text("a!", 80, 20_000)
    engine.pii_engine.redact_text(text[:100], Vault("warm-up"))

    tracemalloc.start()
    try:
        engine.pii_engine.redact_text(text, Vault("memory"))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < 500 * len(text), peak


@pytest.mark.parametrize("last", ["#", "~", ""])
def test_a_place_is_not_compared_with_every_value_that_looks_like_the_text(last):
    class Counted(dict):
        steps = 0

        def __getitem__(self, value):
            Counted.steps += 1
            return super().__getitem__(value)

    index = ValueIndex(("a!" * 200)[: 8 + number] + last for number in range(240))
    index.shorter = Counted(index.shorter)
    text = "a!" * 2_000
    for start in range(len(text)):
        index.longest(text, start)

    assert Counted.steps <= 2 * len(text)


def test_the_index_finds_the_longest_value_whatever_order_they_came_in():
    rng = random.Random(3)
    for _ in range(400):
        letters = rng.choice(["a!", "ab#", "a", "\u00e9\u0663 x"])
        values = list({"".join(rng.choices(letters, k=rng.randrange(4, 14))) for _ in range(rng.randrange(1, 25))})
        added = ValueIndex(values[: len(values) // 2])
        for value in values[len(values) // 2 :]:
            added.add(value)
        text = "".join(rng.choices([*values, *letters, "#"], k=12))
        for index in (added, ValueIndex(values)):
            for start in range(len(text) + 1):
                standing = [value for value in values if text.startswith(value, start)]
                assert index.longest(text, start) == max(standing, key=len, default="")
            for value in values:
                assert index.shorter[value] == max((v for v in values if v != value and value.startswith(v)), key=len, default="")


def _every_repeat(text: str, raw_spans: list) -> list:
    """The reference: a span for every value at every place."""
    values: dict = {}
    for start, end, entity_type, _matched in raw_spans:
        if entity_type in engine._REPEATED_TYPES and end - start >= engine._REPEAT_MIN_CHARS:
            values.setdefault(text[start:end], entity_type)
    found = list(raw_spans)
    taken = {span[:2] for span in raw_spans}
    for value, entity_type in values.items():
        for start in range(len(text) - len(value) + 1):
            end = start + len(value)
            if text.startswith(value, start) and (start, end) not in taken and engine._stands_alone(text, start, end):
                found.append((start, end, entity_type, value))
    return found


@pytest.mark.parametrize("few", [0, 64], ids=["one pass", "a search for each value"])
def test_what_is_replaced_is_what_all_repeats_together_give(few, monkeypatch):
    monkeypatch.setattr(engine, "_FEW_VALUES", few)
    rng = random.Random(11)
    for _ in range(500):
        unit = rng.choice(["a!", "!", "ab ", "a!b", "x-1.", "#a#", "\u00e9!", "a!bcd"])
        values = [(unit * 40)[rng.randrange(len(unit)) :][: rng.randrange(8, 40)] for _ in range(6)]
        text = "".join(rng.choice([*values, unit * 9, "x", " ", "\n"]) for _ in range(14))
        spans = []
        for value in values:
            at = text.find(value)
            if at >= 0:
                spans.append((at, at + len(value), rng.choice(["PASSWORD", "SECRET_KEY", "PHONE"]), value))
        expected = engine._resolve_overlaps(text, _every_repeat(text, spans), False)
        assert engine._resolve_overlaps(text, list(spans), False, engine._repeats(text, spans)()) == expected


def test_adding_a_value_reads_only_the_values_that_start_with_it():
    class Counted(list):
        reads = 0

        def __getitem__(self, at):
            Counted.reads += 1
            return super().__getitem__(at)

        def __iter__(self):
            Counted.reads += len(self)
            return super().__iter__()

    index = ValueIndex()
    index._sorted = Counted()
    for number in range(3_000):
        index.add(f"Pw{number:05}#x")

    assert Counted.reads <= 40 * 3_000, Counted.reads  # two searches in sorted order for each value


def test_a_search_goes_on_when_another_request_replaces_the_index(monkeypatch):
    known = KnownValues()
    for value in ("Pw00007#", "Pw00007#x!"):
        known.add(value, "PASSWORD")
    at_an_end = known_values._AT_AN_END

    class Replaces:
        """As when old values are dropped between two steps of the search."""

        def match(self, text, at):
            known._index = ValueIndex(["another#1"])
            return at_an_end.match(text, at)

    monkeypatch.setattr(known_values, "_AT_AN_END", Replaces())

    # The longer value does not end at a word end here, so the search goes on to the shorter one.
    assert known.find("a Pw00007#x!y") == []
    known._index = ValueIndex(known.values)
    assert [span[3] for span in known.find("a Pw00007#x! b")] == ["Pw00007#x!"]
