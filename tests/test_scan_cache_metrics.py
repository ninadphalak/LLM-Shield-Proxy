# ruff: noqa: F401, F811
"""Metrics of the per-session scan cache (llm_shield_scan_cache_*)."""

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import _global_settings, settings
from llm_shield_proxy.engines import scan_cache
from llm_shield_proxy.engines.pii_engine import pii_engine
from tests.test_session_scan_cache import (
    KEY_A,
    NAME_TEXT,
    _chat,
    _headers,
    _post,
    _session,
    ner,
    proxy,
)

PREFIX = "llm_shield_scan_cache_"


def _value(name: str, **labels) -> float:
    return REGISTRY.get_sample_value(PREFIX + name, labels) or 0.0


class _Counts:
    """The change of every scan cache sample since it was created."""

    def __init__(self) -> None:
        self.before = self._read()

    @staticmethod
    def _read() -> dict:
        return {
            "hits": _value("hits_total"),
            "misses": _value("misses_total"),
            **{f"skip_{r}": _value("stores_skipped_total", reason=r) for r in ("reload", "incomplete", "too_large")},
            **{f"evict_{r}": _value("evictions_total", reason=r) for r in ("size", "expired")},
        }

    def __getitem__(self, name: str) -> float:
        return self._read()[name] - self.before[name]


def test_a_repeated_request_counts_misses_then_only_hits(proxy):
    body = _session(3)[-1]
    counts = _Counts()
    _post(proxy, body, _headers())
    assert counts["hits"] == 0 and counts["misses"] > 0
    misses = counts["misses"]
    _post(proxy, body, _headers())
    assert counts["misses"] == misses and counts["hits"] == misses
    assert counts["hits"] == scan_cache.cache.hits and counts["misses"] == scan_cache.cache.misses
    assert _value("entries") == len(scan_cache.cache._entries) > 0
    assert _value("bytes") == scan_cache.cache.size > 0


def test_a_small_bound_counts_size_evictions_and_keeps_the_gauges_in_step(monkeypatch, proxy):
    monkeypatch.setattr(settings, "SCAN_CACHE_MAX_BYTES", 2500)
    counts = _Counts()
    for n in (1, 2, 3):
        _post(proxy, _session(8)[-1], _headers(f"s-{n}"))
    assert counts["evict_size"] > 0 and counts["evict_expired"] == 0
    assert _value("bytes") == scan_cache.cache.size <= 2500
    assert _value("entries") == len(scan_cache.cache._entries)


def test_entries_unused_for_the_session_ttl_count_as_expired(monkeypatch, proxy):
    clock = [1000.0]
    monkeypatch.setattr(scan_cache, "_now", lambda: clock[0])
    body = _session(3)[-1]
    counts = _Counts()
    _post(proxy, body, _headers())
    clock[0] += settings.SESSION_TTL_SECONDS + 1
    _post(proxy, body, _headers())
    assert counts["hits"] == 0 and counts["evict_expired"] > 0


def test_a_reload_during_a_walk_counts_a_skipped_store_for_each_string(monkeypatch):
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    original = vars(_global_settings)
    text = "Write to dev.1.owner" + "@example.com if the build is still red today."
    counts = _Counts()
    profile = pii_engine.get_profile(KEY_A)
    with scan_cache.session_scope(KEY_A, "s-1", profile, "STRUCTURAL_TAG"):
        try:
            object.__setattr__(_global_settings, "__dict__", {**original, "SYNTAX_HASHES": "redact"})
            pii_engine._request_text_spans(text, profile)
            pii_engine._request_text_spans(text, profile)
        finally:
            object.__setattr__(_global_settings, "__dict__", original)
    assert counts["skip_reload"] == 2 and counts["hits"] == 0 and counts["misses"] == 0
    assert not scan_cache.cache._entries


def test_a_failed_ner_inference_under_fail_closed_refuses_and_stores_nothing(proxy, ner):
    ner.fail = True
    counts = _Counts()
    status, sent, _ = _post(proxy, _chat(NAME_TEXT), _headers())
    assert status == 503 and sent is None
    assert counts["hits"] == 0 and not scan_cache.cache._entries


def test_a_failed_ner_inference_under_fail_open_counts_an_incomplete_skip(monkeypatch, proxy, ner):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    ner.fail = True
    counts = _Counts()
    status, sent, _ = _post(proxy, _chat(NAME_TEXT), _headers())
    assert status == 200 and sent is not None
    assert counts["skip_incomplete"] == 1 and counts["hits"] == 0
    assert not scan_cache.cache._entries


def test_an_entry_larger_than_the_bound_counts_a_too_large_skip(monkeypatch, proxy):
    monkeypatch.setattr(settings, "SCAN_CACHE_MAX_BYTES", scan_cache.ENTRY_BYTES - 1)
    counts = _Counts()
    _post(proxy, _session(2)[-1], _headers())
    assert counts["skip_too_large"] > 0 and not scan_cache.cache._entries


@pytest.mark.parametrize("switch", ["setting", "no_session", "zero_bytes"])
def test_with_the_cache_off_or_unused_every_metric_stays_put(monkeypatch, proxy, switch):
    if switch == "setting":
        monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", False)
    if switch == "zero_bytes":
        monkeypatch.setattr(settings, "SCAN_CACHE_MAX_BYTES", 0)
    headers = _headers(session=None) if switch == "no_session" else _headers()
    counts, gauges = _Counts(), (_value("bytes"), _value("entries"))
    _post(proxy, _session(3)[-1], headers)
    _post(proxy, _session(3)[-1], headers)
    assert all(counts[name] == 0 for name in counts.before)
    assert (_value("bytes"), _value("entries")) == gauges


def test_the_metrics_output_holds_no_session_id_key_or_text(proxy):
    session = "session-id-that-must-not-leak-4711"
    body = _session(4)[-1]
    _post(proxy, body, _headers(session))
    _post(proxy, body, _headers(session))
    response = TestClient(app).get("/metrics")
    text = response.text
    lines = [line for line in text.splitlines() if line.startswith(PREFIX)]
    assert any("hits_total" in line for line in lines) and any("evictions_total" in line for line in lines)
    assert session not in text and KEY_A not in text and "example.com" not in text
    labels = {part.split("=")[0] for line in lines if "{" in line for part in line[line.index("{") + 1:line.index("}")].split(",")}
    assert labels == {"reason"}
