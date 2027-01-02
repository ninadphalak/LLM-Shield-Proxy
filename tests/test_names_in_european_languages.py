"""The page "Names in European languages" agrees with the committed results, and the results with the texts.

`tests/test_tier3_onnx_ner.py` runs the model itself.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FOLDER = REPO_ROOT / "benchmarks" / "european-names"
PAGE = REPO_ROOT / "website/docs/features/data-protection-pii-redaction/names-in-european-languages.md"


@pytest.fixture(scope="module")
def measure():
    """measure.py, with the corpus.py beside it. Neither name stays behind for other tests."""
    before = sys.path[:]
    spec = importlib.util.spec_from_file_location("european_names_measure", FOLDER / "measure.py")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.path[:] = before
        sys.modules.pop("corpus", None)


@pytest.fixture(scope="module")
def result():
    return json.loads((FOLDER / "results" / "name-model.json").read_text(encoding="utf-8"))


def test_the_counts_follow_from_the_findings(measure, result):
    assert result["corpus_sha256"] == measure.corpus.sha256(), "the texts changed: run measure.py again"
    assert measure.score(measure.corpus.texts(), result["findings"]) == result["scores"]


def test_the_page_shows_the_results(measure, result):
    shown = re.findall(r"<!-- results: \w+ -->\n(.*?)\n<!-- end -->", PAGE.read_text(encoding="utf-8"), re.DOTALL)
    assert shown == measure.tables(result).split("\n\n")


def test_every_language_has_the_same_sentences(measure):
    corpus = measure.corpus
    for language in corpus.LANGUAGES:
        assert {kind: len(s) for kind, s in corpus.WITH_NAMES[language].items()} == {
            kind: len(s) for kind, s in corpus.WITH_NAMES["en"].items()
        }
        assert len(corpus.WITHOUT_NAMES[language]) == len(corpus.WITHOUT_NAMES["en"])
    for text in corpus.texts():
        assert bool(text.names) == (text.kind != "none"), text.id
        assert not set("{}|[]") & set(text.text), text.id
        assert not any(text.text[start].isspace() or text.text[end - 1].isspace() for start, end in text.names), text.id


def test_a_name_counts_as_found_only_when_every_letter_is_covered(measure):
    text = measure.corpus.Text("de-full-00-0", "de", "full", "Frau Anna Groß kommt.", [(5, 14)], [])
    for finding, column in (([5, 14], "found"), ([5, 9], "in part"), ([15, 20], "missed"), (None, "missed")):
        findings = {text.id: [[*finding, "PERSON"]] if finding else []}
        counts = measure.score([text], findings)["de"]
        assert counts["all"][column] == 1 and counts["all"]["names"] == 1
        assert counts["texts with a name where an ordinary word is replaced too"] == (finding == [15, 20])
