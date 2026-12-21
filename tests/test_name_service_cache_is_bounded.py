"""The name service's answer cache is bounded by answers and by the names they hold.

On 1.12.0 only the number of answers was limited: 1,000 texts with 2,000 names each held
288 MB of offsets.
"""

from __future__ import annotations

import json

import httpx

from llm_shield_proxy.engines.ner_plugin import NamePlugin, _AnswerCache


def _names(count: int):
    return [(1000 + i * 20, 1010 + i * 20, "PERSON") for i in range(count)]


def _held(cache: _AnswerCache) -> int:
    return sum(len(answer) for answer in cache._answers.values())


def test_many_distinct_short_texts_keep_the_entry_limit():
    cache = _AnswerCache(10_000)
    for i in range(12_000):
        cache.put(cache.key(f"text {i}", "en"), _names(1))
    assert len(cache._answers) == 10_000
    assert cache._names == _held(cache) == 10_000


def test_texts_with_thousands_of_names_stay_under_the_name_limit():
    cache = _AnswerCache(10_000)
    for i in range(100):
        cache.put(cache.key(f"text {i}", "en"), _names(2_000))
    assert _held(cache) == cache._names == 50_000
    assert cache.get(cache.key("text 99", "en")) is not None  # the newest are the ones kept
    assert cache.get(cache.key("text 0", "en")) is None


def test_storing_a_text_again_does_not_count_its_names_twice():
    cache = _AnswerCache(10)
    key = cache.key("text", "en")
    for count in (3, 7, 2):
        cache.put(key, _names(count))
        assert cache._names == _held(cache) == count


def test_one_answer_over_the_limit_is_not_kept_and_pushes_nothing_out():
    cache = _AnswerCache(10)
    small = cache.key("small", "en")
    cache.put(small, _names(1))
    cache.put(cache.key("huge", "en"), _names(cache.MIN_NAMES + 1))
    assert cache.get(small) is not None
    assert len(cache._answers) == 1


def test_a_text_sent_again_is_still_answered_from_memory_and_never_kept_as_text():
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(json.loads(request.content)["text"])
        return httpx.Response(200, json=[{"start": 4, "end": 11, "entity_type": "PERSON"}])

    plugin = NamePlugin("http://127.0.0.1:9/analyze", transport=httpx.MockTransport(answer))
    first = plugin.find_names("Ask Okonkwo now")
    assert plugin.find_names("Ask Okonkwo now") == first == [(4, 11, "PERSON")]
    assert asked == ["Ask Okonkwo now"]
    assert "Okonkwo" not in repr(plugin._cache._answers)
