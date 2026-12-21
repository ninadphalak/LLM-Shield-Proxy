"""The labeled test set behind the detection scorecard.

The records are built by ``pii_leak_benchmark.detection_corpus``, so that the scorecard and
``pii-leak-benchmark detection`` measure the same set. This module re-exports it, and loads
it from this repository's own copy of the package, so the scorecard never measures with an
older installed version.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SOURCE = Path(__file__).resolve().parents[2] / "pii-leak-benchmark" / "pii_leak_benchmark" / "detection_corpus.py"
_spec = importlib.util.spec_from_file_location("_scorecard_detection_corpus", _SOURCE)
assert _spec and _spec.loader
_module = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _module
_spec.loader.exec_module(_module)

CORPUS_SHA256 = _module.CORPUS_SHA256
CORPUS_VERSION = _module.CORPUS_VERSION
SEED = _module.SEED
TYPES = _module.TYPES
Record = _module.Record
build = _module.build
corpus_jsonl = _module.corpus_jsonl
corpus_sha256 = _module.corpus_sha256
iter_records = _module.iter_records
