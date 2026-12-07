"""The path scan changes no real provider path and catches every hostile one.

A CI-sized run of `scripts/path_scan_corpus.py`: the fixed provider paths plus 5,000 random
provider-style ids must change 0 segments, and emails, SSNs, formatted phone numbers and
formatted card numbers in a segment (raw, percent-encoded once and twice, base64url) must
all be caught, by the forwarding scan and in the target a log line writes. The release numbers come from the full run (100,000 random ids).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _corpus():
    spec = importlib.util.spec_from_file_location("path_scan_corpus", REPO_ROOT / "scripts" / "path_scan_corpus.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_provider_path_segment_is_changed():
    result = _corpus().provider_corpus(5_000, seed=7)

    assert result["segments_changed"] == 0, result["changed_examples"]
    assert result["segments_scanned"] > 15_000


def test_every_hostile_segment_is_caught():
    result = _corpus().hostile_corpus(40, seed=7)

    assert result["missed"] == 0, result["missed_kinds"]
    assert result["caught"] == 40 * 4 * 4
    # The access line and the other log targets hide every one of them too.
    assert result["log_missed"] == 0, result["log_missed_kinds"]


def test_no_provider_query_pair_is_changed():
    """OpenRouter generation ids, presigned links, access tokens and other credentials in a
    query reach the upstream unchanged on ext_proc."""
    result = _corpus().query_corpus(300, seed=7)

    assert result["pairs_changed"] == 0, result["changed_examples"]
    assert result["pairs_scanned"] > 8_000


def test_every_hostile_query_value_is_caught():
    result = _corpus().hostile_query_corpus(40, seed=7)

    assert result["missed"] == 0, result["missed_kinds"]
    assert result["caught"] == 40 * 4 * 3
    assert result["log_missed"] == 0, result["log_missed_kinds"]
