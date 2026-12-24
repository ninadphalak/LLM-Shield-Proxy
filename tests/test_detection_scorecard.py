"""The detection scorecard: its test set, its scoring rules and the proxy's committed figures.

The scorecard itself lives in ``benchmarks/scorecard`` and is published at
``website/docs/features/detection-scorecard.md``. These tests keep the three in step:

* the test set is rebuilt from its seed and must hash to the frozen value;
* every committed result was measured on that test set, and its figures follow from its
  own stored findings;
* this proxy, measured now, does no worse on any figure than its committed result;
* the page is exactly what the committed results render to.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCORECARD_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "scorecard"


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCORECARD_DIR / filename)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


corpus = _load("scorecard_corpus", "scorecard_corpus.py")
scorecard = _load("detection_scorecard", "scorecard.py")


@pytest.fixture(scope="module")
def records():
    return corpus.build()


def test_the_test_set_is_frozen():
    assert corpus.corpus_sha256() == corpus.CORPUS_SHA256, (
        "The scorecard test set changed. If that was intended, update CORPUS_SHA256 and rerun "
        "every tool in benchmarks/scorecard/results (see benchmarks/scorecard/README.md)."
    )


def test_every_label_points_at_its_value(records):
    ids = set()
    for record in records:
        assert record.id not in ids
        ids.add(record.id)
        assert (record.kind == "negative") == (not record.spans)
        previous_end = -1
        for span in sorted(record.spans, key=lambda s: s["start"]):
            assert span["type"] in corpus.TYPES
            assert 0 <= span["start"] < span["end"] <= len(record.text)
            assert span["start"] >= previous_end, f"overlapping labels in {record.id}"
            previous_end = span["end"]
            value = record.text[span["start"] : span["end"]]
            assert value == value.strip() and any(ch.isalnum() for ch in value)


def test_every_type_has_enough_values_to_score(records):
    counts = {kind: 0 for kind in corpus.TYPES}
    for record in records:
        for span in record.spans:
            counts[span["type"]] += 1
    assert min(counts.values()) >= 50, counts
    assert sum(1 for r in records if r.kind == "negative") >= 100


def test_test_values_are_from_reserved_ranges(records):
    """Spot checks that no value could be a real person's or a real system's."""
    for record in records:
        for span in record.spans:
            value = record.text[span["start"] : span["end"]]
            if span["type"] == "EMAIL":
                assert value.split("@")[1].endswith(("example.com", "example.org", "example.net"))
            if span["type"] == "SSN":
                assert value[0] == "9", "SSNs use the 900 range, which is never issued"
            if span["type"] == "IP_ADDRESS":
                assert value.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:"))
            if span["type"] == "PHONE":
                digits = "".join(ch for ch in value if ch.isdigit())
                assert "55501" in digits or "79460" in digits or "7700900" in digits


# --------------------------------------------------------------------------- scoring rules


def _record(text, spans, kind="positive"):
    return corpus.Record("r", text, [{"start": s, "end": e, "type": t} for s, e, t in spans], kind, "t")


def test_a_partly_covered_value_counts_as_missed():
    record = _record("call 415-555-0134 now", [(5, 17, "PHONE")])
    metrics = scorecard.score([record], {"r": [(9, 17, "PHONE", 1.0)]}, "llm-shield-proxy")
    assert metrics["recall"]["PHONE"] == {"labeled": 1, "caught": 0, "partial": 1}


def test_a_value_covered_under_another_name_counts_as_caught():
    record = _record("ssn 939-38-8264", [(4, 15, "SSN")])
    metrics = scorecard.score([record], {"r": [(4, 15, "PHONE", 1.0)]}, "llm-shield-proxy")
    assert metrics["recall"]["SSN"]["caught"] == 1
    assert metrics["precision"]["PHONE"] == {"found": 1, "correct": 1}


def test_kinds_the_set_does_not_label_stay_out_of_precision():
    record = _record("Upgrade to version 4.2.1 next week.", [], "negative")
    findings = {"r": [(19, 24, "DATE_TIME", 0.85), (19, 24, "IP_ADDRESS", 0.9)]}
    metrics = scorecard.score([record], findings, "presidio")
    assert metrics["overall"] == {"found": 1, "correct": 0, "out_of_scope": 1}
    assert metrics["negatives"] == {"records": 1, "with_a_finding": 1}


def test_a_score_threshold_drops_weak_findings():
    record = _record("ssn 939388264", [(4, 13, "SSN")])
    findings = {"r": [(4, 13, "US_SSN", 0.4)]}
    assert scorecard.score([record], findings, "presidio")["recall"]["SSN"]["caught"] == 1
    assert scorecard.score([record], findings, "presidio-0.5", 0.5)["recall"]["SSN"]["caught"] == 0


def test_the_same_span_is_counted_once_in_overall_precision():
    record = _record("Order 185761060 shipped.", [], "negative")
    findings = {"r": [(6, 15, "US_BANK_NUMBER", 0.05), (6, 15, "US_PASSPORT", 0.05)]}
    metrics = scorecard.score([record], findings, "presidio")
    assert metrics["overall"]["found"] == 1
    assert metrics["precision"]["OTHER"]["found"] == 1


def test_one_flipped_value_is_within_the_drift_allowed_for_a_model_based_tool():
    # 64 of 68 against 65 of 68 is 1.5 points: a single borderline score moving on another CPU.
    assert abs(64 / 68 - 65 / 68) <= scorecard.allowed_drift(68)
    assert abs(62 / 68 - 65 / 68) > scorecard.allowed_drift(68)
    # On a large total the one-point floor applies.
    assert scorecard.allowed_drift(2311) == 0.01


def _timed_run(ms: float, host=None, caught=65) -> dict:
    environment = {"python": "3.12.0", **({"host": host} if host else {})}
    return {**_result_with(caught), "packages": {}, "environment": environment, "median_ms_per_record": ms}


def test_the_middle_run_is_kept_whole_with_the_times_of_all():
    runs = [_timed_run(ms, "a laptop") for ms in (9.0, 5.0, 6.0)]
    assert scorecard.middle_run(runs) == {**runs[2], "median_ms_of_each_run": [9.0, 5.0, 6.0]}
    with pytest.raises(SystemExit):
        scorecard.middle_run(runs[:2])
    # A value that flips between runs is allowed. A run that caught clearly less is not.
    assert scorecard.middle_run([*runs[:2], _timed_run(7.0, "a laptop", caught=64)])["median_ms_per_record"] == 7.0
    with pytest.raises(SystemExit):
        scorecard.middle_run([*runs[:2], _timed_run(7.0, "a laptop", caught=60)])
    with pytest.raises(SystemExit):
        scorecard.middle_run([*runs[:2], _timed_run(7.0, "a server")])


def test_times_are_called_comparable_only_when_every_row_names_the_same_machine():
    same = scorecard.times_note([_timed_run(1.0, "a laptop"), _timed_run(2.0, "a laptop")])
    assert "same machine, one tool at a time: a laptop." in same
    for other in (_timed_run(2.0, "a server"), _timed_run(2.0)):
        assert "do not compare their times" in scorecard.times_note([_timed_run(1.0, "a laptop"), other])
    assert "do not compare their times" in scorecard.times_note([_timed_run(1.0), _timed_run(2.0)])


def _result_with(caught: int, labeled: int = 68) -> dict:
    metrics = {
        "recall": {"AWS_ACCESS_KEY": {"labeled": labeled, "caught": caught, "partial": 0}},
        "precision": {"SECRET": {"found": 0, "correct": 0}},
        "overall": {"found": 0, "correct": 0, "out_of_scope": 0},
        "negatives": {"records": 0, "with_a_finding": 0},
    }
    return {
        "tool": "llm-guard",
        "name": "LLM Guard",
        "version": "0.3.16",
        "corpus_sha256": corpus.CORPUS_SHA256,
        "variants": [{"id": "llm-guard", "metrics": metrics, "summary": scorecard.summarize(metrics)}],
    }


@pytest.mark.parametrize(("committed", "fresh", "fails"), [(65, 64, False), (65, 65, False), (65, 62, True)])
def test_compare_allows_a_value_or_two_to_flip_and_no_more(tmp_path, monkeypatch, committed, fresh, fails):
    results = tmp_path / "results"
    results.mkdir()
    (results / "llm-guard.json").write_text(json.dumps(_result_with(committed)))
    fresh_path = tmp_path / "llm-guard.json"
    fresh_path.write_text(json.dumps(_result_with(fresh)))
    monkeypatch.setattr(scorecard, "RESULTS", results)
    assert scorecard.compare(str(fresh_path), None) == int(fails)


def test_code_ahead_of_a_release_is_not_labeled_as_that_release(monkeypatch):
    import subprocess

    def described(output):
        def run(*_args, **_kwargs):
            return subprocess.CompletedProcess([], 0, stdout=output + "\n", stderr="")

        return run

    monkeypatch.setattr(subprocess, "run", described("v1.12.0-36-ga64a121"))
    assert scorecard._proxy_version() == "1.12.0 plus unreleased changes on main"
    monkeypatch.setattr(subprocess, "run", described("v1.12.0-0-g4ccbf65"))
    assert "unreleased" not in scorecard._proxy_version()


def test_a_checkout_git_cannot_place_is_not_labeled_as_the_package_version(monkeypatch):
    import subprocess

    def no_tags(*_args, **_kwargs):
        raise subprocess.CalledProcessError(128, "git describe")

    monkeypatch.setattr(subprocess, "run", no_tags)
    monkeypatch.setattr(scorecard, "_VERSION_UNCHECKED", set())
    scorecard._proxy_version()
    # `run proxy` reads this and refuses to write a result.
    assert scorecard._VERSION_UNCHECKED


# --------------------------------------------------------------------------- committed results


def test_committed_results_follow_from_their_own_findings(records):
    results = scorecard.load_results()
    assert any(r["tool"] == "llm-shield-proxy" for r in results)
    for result in results:
        assert result["corpus_sha256"] == corpus.CORPUS_SHA256, result["tool"]
        findings = {k: [tuple(f) for f in v] for k, v in result["findings"].items()}
        for variant in result["variants"]:
            metrics = scorecard.score(records, findings, variant["id"], variant["min_score"])
            assert metrics == variant["metrics"], variant["id"]
            assert scorecard.summarize(metrics) == variant["summary"], variant["id"]


def test_this_proxy_does_no_worse_than_its_committed_figures(records):
    committed = json.loads((scorecard.RESULTS / "llm-shield-proxy.json").read_text())
    fresh = scorecard.build_result(scorecard.run_proxy(records), records)
    before, after = committed["variants"][0]["summary"], fresh["variants"][0]["summary"]
    dropped = {
        key: (before[key], after[key])
        for key in before
        if before[key] is not None and (after[key] is None or after[key] < before[key] - 1e-9)
    }
    assert not dropped, (
        f"Detection got worse on the scorecard: {dropped} (committed, now). If this is intended, "
        "rerun `python benchmarks/scorecard/scorecard.py run proxy --out "
        "benchmarks/scorecard/results/llm-shield-proxy.json` and `... page`, and say why in the PR."
    )


def test_the_published_page_matches_the_committed_results():
    assert scorecard.PAGE.read_text() == scorecard.render_page(scorecard.load_results()), (
        "website/docs/features/detection-scorecard.md is out of date. "
        "Run: python benchmarks/scorecard/scorecard.py page"
    )
