"""A value that stands at every place of a long text costs memory by the size of the text only.

What is replaced is compared with a plain reference that keeps every place of every value.
"""

from __future__ import annotations

import random
import tracemalloc

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import pii_engine as engine
from llm_shield_proxy.engines.vault import Vault


def _head(unit: str, count: int, label: str = "password") -> str:
    return "".join(f'{label}: "{(unit * 200)[: 8 + number]}"\n' for number in range(count))


SHAPES = {
    "one symbol": lambda size: _head("!", 60) + "!" * size,
    "two types": lambda size: _head("!", 30) + _head("?!", 30, "api_key") + "!" * (size // 2) + "?!" * (size // 4),
    "a short unit": lambda size: _head("a!", 60) + "a!" * (size // 2),
    "a short known value": lambda size: "password: a1!b\n" + "a1!b " * (size // 5),
}


def _peak(text: str) -> int:
    vault = Vault("memory")
    tracemalloc.start()
    try:
        engine.pii_engine.redact_text(text, vault)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("allow", ["", "!!!!!!!!!!,a!a!a!a!a!,a1!b"], ids=["", "allowed values"])
@pytest.mark.parametrize("shape", SHAPES)
def test_the_memory_grows_with_the_text_and_not_with_the_places(shape, allow, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", allow)
    engine.pii_engine.redact_text(SHAPES[shape](500), Vault("warm-up"))

    small, large = _peak(SHAPES[shape](40_000)), _peak(SHAPES[shape](160_000))

    # The text, its copies and what is replaced; an object for each place would not fit in this.
    assert (large - small) / 120_000 < 90, (small, large)


def test_touching_findings_are_joined_with_one_read_of_the_text():
    class Read(str):
        characters = 0

        def __getitem__(self, at):
            piece = super().__getitem__(at)
            Read.characters += len(piece)
            return piece

    text = "ab" * 5_000
    spans = [(at, at + 2, "PASSWORD", "ab") for at in range(0, len(text), 2)]
    assert engine._spans_for_vault(spans, Read(text), Vault("join")) == [(0, len(text), "PASSWORD", text)]
    assert Read.characters <= 2 * len(text), Read.characters


def _reference(text: str, spans: list) -> list:
    """The rule in words: the earliest start, then the longest; what a dropped span has past the kept ones
    is kept too, the longest part first, and of equal parts the one of the span that came first."""
    ssn = {span[0] for span in spans if span[2] == "SSN"}
    spans = sorted(spans, key=lambda s: (s[0], s[2] == "CREDIT_CARD" and s[0] in ssn, s[0] - s[1], s[2] == "PASSWORD"))
    kept: list = []
    dropped = []
    for span in spans:
        if not kept or span[0] >= kept[-1][1]:
            kept.append(span)
        else:
            dropped.append(span)
    parts = []
    for start, end, entity_type, _value in dropped:
        for first, last, _type, _kept_value in kept:
            if first < end and last > start:
                if start < first:
                    parts.append((start, first, entity_type))
                start = max(start, last)
        if start < end:
            parts.append((start, end, entity_type))
    done = -1
    for start, end, entity_type in sorted(parts, key=lambda part: (part[0], part[0] - part[1])):
        start = max(start, done)
        if start < end:
            done = end
            if any(character.isalnum() for character in text[start:end]):
                kept.append((start, end, entity_type, text[start:end]))
    return sorted(kept)


def test_overlapping_findings_give_what_the_rule_in_words_gives(monkeypatch):
    # Only the overlap rule: growing over digits, local addresses and the edges come after it.
    monkeypatch.setattr(engine, "_extend_span_over_digit_run", lambda text, end, *_limits, **_options: end)
    monkeypatch.setattr(engine, "_without_local_addresses", lambda _text, spans, _networks: spans)
    monkeypatch.setattr(engine, "_at_its_edges", lambda span: span)
    rng = random.Random(5)
    types = ["PASSWORD", "SECRET_KEY", "EMAIL", "SSN", "CREDIT_CARD", "PHONE"]
    ties = 0
    for _ in range(5_000):
        text = "".join(rng.choices("ab1- .!", k=rng.choice([6, 12, 40])))
        spans = []
        for _ in range(rng.randrange(1, 14)):
            start = rng.randrange(len(text))
            end = min(len(text), start + rng.randrange(1, rng.choice([4, 12, 30])))
            spans.append((start, end, rng.choice(types), text[start:end]))
        expected = _reference(text, spans)
        assert engine._resolve_overlaps(text, list(spans), False) == expected, (text, spans)
        ties += len({span[1] for span in spans}) < len(spans)
    assert ties > 2_000


def _every_place(text: str, raw_spans: list, without: object = ()):
    """`_repeats`, but a finding for every value at every place."""
    values: dict = {}
    for start, end, entity_type, _value in raw_spans:
        if entity_type in engine._REPEATED_TYPES and end - start >= engine._REPEAT_MIN_CHARS:
            values.setdefault(text[start:end], entity_type)
    taken = {span[:2] for span in raw_spans}
    found = [
        (start, start + len(value), entity_type, value)
        for value, entity_type in values.items()
        if entity_type not in without  # type: ignore[operator]
        for start in range(len(text) - len(value) + 1)
        if text.startswith(value, start)
        and (start, start + len(value)) not in taken
        and engine._stands_alone(text, start, start + len(value))
    ]
    found.sort(key=lambda span: (span[0], -span[1], span[2] == "PASSWORD"))
    return lambda: iter(found)


@pytest.mark.parametrize("few", [0, 64], ids=["one pass", "a search for each value"])
def test_the_whole_detector_gives_what_every_place_of_every_value_gives(few, monkeypatch):
    monkeypatch.setattr(engine, "_FEW_VALUES", few)
    rng = random.Random(21)
    one_by_one, every_repeat = engine._repeats, engine._repeats_over
    allowed = 0
    for _ in range(1_500):
        unit = rng.choice(["a!", "!", "ab ", "a!b", "x-1.", "#a#", "\u00e9!", "4 "])
        values = [(unit * 40)[rng.randrange(len(unit)) :][: rng.randrange(8, 40)] for _ in range(5)]
        parts = [f'{rng.choice(["password", "api_key", "token"])}: "{value}"\n' for value in values]
        parts += [rng.choice([*values, unit * 9, "x", " ", "4111 1111 1111 1111 "]) for _ in range(10)]
        rng.shuffle(parts)
        text = "".join(parts)
        monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", rng.choice(["", "", "PASSWORD", "SECRET_KEY"]))
        monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", rng.choice(["", ",".join(values[:3])]))
        found = engine.pii_engine.detect_spans(text)
        with monkeypatch.context() as every:
            every.setattr(engine, "_repeats", _every_place)
            every.setattr(engine, "_repeats_over", lambda _spans, repeats: [engine._at_its_edges(one) for one in repeats])
            assert engine.pii_engine.detect_spans(text) == found, text
            every.setattr(settings, "REDACTION_ALLOW_VALUES", "")
            allowed += engine.pii_engine.detect_spans(text) != found
    assert (engine._repeats, engine._repeats_over) == (one_by_one, every_repeat)
    assert allowed > 50


@pytest.mark.parametrize("few", [0, 64], ids=["one pass", "a search for each value"])
def test_an_allowed_value_that_runs_on_into_another_place_is_still_found(few, monkeypatch):
    monkeypatch.setattr(engine, "_FEW_VALUES", few)
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", "!a!!a!!a!")

    text = 'password: "!a!!a!!a!"\nalone !a!!a!!a! here\nlonger !a!!a!!a!!a! here'

    found = [(start - text.index("longer "), value) for start, _end, _type, value in engine.pii_engine.detect_spans(text)]

    # The first two are allowed. In the third the value stands twice, one over the other.
    assert found == [(7, "!a!!a!!a!"), (16, "!a!")]
