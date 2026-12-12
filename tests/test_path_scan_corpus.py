"""The URL scan gate: provider URL shapes are never changed, personal data is caught.

A small run of scripts/path_scan_corpus.py (the release run uses 100,000 random ids).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "path_scan_corpus.py"


def test_the_corpus_changes_no_provider_piece_and_misses_no_value(capsys):
    spec = importlib.util.spec_from_file_location("path_scan_corpus", SCRIPT)
    assert spec is not None and spec.loader is not None
    corpus = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(corpus)

    status = corpus.main(["--random", "2000", "--personal", "10"])

    result = json.loads(capsys.readouterr().out)
    assert result["provider"]["pieces_changed"] == 0, result["provider"]["changed_examples"]
    assert result["personal"]["missed_gated"] == 0, result["personal"]["by_kind"]
    assert status == 0
