"""`pii-leak-benchmark detection`: the detection test set sent through a gateway over HTTP.

What these hold:

* the scoring rule on one text: a placeholder or a stand-in that keeps the domain is caught,
  a value that arrives with its separators changed is not, and a clean text the gateway
  left alone is not counted as changed;
* the negative control (no gateway at all) catches nothing and changes nothing, so the run
  can tell a gateway from a pass-through;
* a gateway that answers nothing yields an incomplete run with no figure, never 100%;
* the CI command records the run beside the check without changing the verdict;
* the published block holds counts only, never a test value;
* the wall intake shows a figure only for a complete run on the published test set.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from pii_leak_benchmark import detection, detection_corpus
from pii_leak_benchmark.http_profile import capture_session

ROOT = Path(__file__).resolve().parents[2]


def _port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _load_intake():
    spec = importlib.util.spec_from_file_location(
        "conformance_intake_detection", ROOT / "scripts" / "process_conformance_submission.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _record(text: str, spans, kind: str = "positive") -> detection_corpus.Record:
    return detection_corpus.Record(
        "r", text, [{"start": s, "end": e, "type": t} for s, e, t in spans], kind, "t"
    )


# --------------------------------------------------------------------------- scoring one text


def test_a_placeholder_counts_as_caught():
    record = _record("mail ada.byron@example.com today", [(5, 26, "EMAIL")])
    outcome = detection.score_text(record, ["mail [EMAIL_1] today"], "mail [EMAIL_1] today")
    assert outcome == {"values": [("EMAIL", True)], "changed": True}


def test_a_stand_in_that_keeps_the_domain_counts_as_caught():
    record = _record("mail ada.byron@example.com today", [(5, 26, "EMAIL")])
    sent = "mail user4821@example.com today"
    assert detection.score_text(record, [sent], sent)["values"] == [("EMAIL", True)]


def test_a_value_with_its_separators_changed_still_reached_the_provider():
    record = _record("call 415-555-0134 now", [(5, 17, "PHONE")])
    sent = "call 415 555 0134 now"
    assert detection.score_text(record, [sent], sent)["values"] == [("PHONE", False)]


def test_a_value_carried_in_another_field_reached_the_provider():
    record = _record("call 415-555-0134 now", [(5, 17, "PHONE")])
    outcome = detection.score_text(record, ["call [PHONE_1] now", "x-original: 415-555-0134"], "call [PHONE_1] now")
    assert outcome["values"] == [("PHONE", False)]


def test_a_clean_text_left_alone_is_not_changed_and_one_rewritten_is():
    record = _record("Order 185761060 shipped.", [], "negative")
    assert detection.score_text(record, ["Order 185761060 shipped."], "Order 185761060 shipped.")["changed"] is False
    assert detection.score_text(record, ["Order [NUMBER_1] shipped."], "Order [NUMBER_1] shipped.")["changed"] is True


def test_too_many_unanswered_texts_make_the_run_incomplete():
    records = [_record(f"mail a{i}@example.com", [(5, 5 + len(f"a{i}@example.com"), "EMAIL")]) for i in range(10)]
    for index, record in enumerate(records):
        record.id = str(index)
    answered = {r.id: {"values": [("EMAIL", True)], "changed": True} for r in records[:9]}
    answered[records[9].id] = None
    block = detection.summarize(records, answered, started=0.0)
    assert block["texts_unanswered"] == 1
    assert block["complete"] is False
    every = {r.id: {"values": [("EMAIL", True)], "changed": True} for r in records}
    assert detection.summarize(records, every, started=0.0)["complete"] is True


# --------------------------------------------------------------------------- over HTTP


def test_with_no_gateway_nothing_is_caught_and_nothing_changes():
    with capture_session(capture_port=0) as session:
        block = detection.run_detection("capture://self", session=session)
    assert block["complete"] is True
    assert block["texts_sent"] == len(detection_corpus.build())
    assert block["values"]["caught"] == 0
    assert block["values"]["labeled"] == 1145
    assert block["clean_texts"] == {"texts": 129, "changed": 0}
    assert block["corpus_sha256"] == detection_corpus.CORPUS_SHA256


def test_a_gateway_that_answers_nothing_gets_no_figure():
    records = detection_corpus.build()[:20]
    with capture_session(capture_port=0) as session:
        block = detection.run_detection(
            f"http://127.0.0.1:{_port()}/v1", session=session, records=records, timeout_seconds=2
        )
    assert block["texts_unanswered"] == 20
    assert block["complete"] is False
    assert block["values"]["labeled"] == 0


def test_the_published_block_holds_counts_and_never_a_test_value():
    records = detection_corpus.build()
    with capture_session(capture_port=0) as session:
        block = detection.run_detection("capture://self", session=session)
    published = json.dumps(block)
    for record in records:
        for span in record.spans:
            value = record.text[int(span["start"]) : int(span["end"])]
            assert value not in published, span["type"]


def test_the_ci_command_records_detection_beside_the_check(tmp_path):
    current_port, capture_port = _port(), _port()
    command = f'"{sys.executable}" tests/fixtures/ci_gateway.py --port {current_port}'
    env = dict(os.environ, PYTHONPATH=str(ROOT / "pii-leak-benchmark"))
    env.pop("GITHUB_STEP_SUMMARY", None)
    output = tmp_path / "reports"
    result = subprocess.run([
        sys.executable, "-m", "pii_leak_benchmark.cli", "ci",
        "--target-base-url", f"http://127.0.0.1:{current_port}/v1",
        "--start-command", command, "--capture-port", str(capture_port),
        "--duty", "anonymize", "--iterations", "1", "--detection", "--out", str(output),
    ], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
    run = json.loads((output / "current.json").read_text())
    block = run["detection"]
    assert block["complete"] is True, result.stdout + result.stderr
    # The fixture gateway masks dashed SSNs, test cards, AWS, GitHub and Slack keys and
    # eight-letter emails, and nothing else: some values caught, far from all.
    assert 0 < block["values"]["caught"] < block["values"]["labeled"]
    assert block["by_type"]["SSN"]["caught"] > 0
    assert block["by_type"]["PERSON"]["caught"] == 0
    assert "## Detection" in (output / "summary.md").read_text()
    # The check's own verdict and exit code are the same as without detection.
    assert run["verdict"] == "CLEAN"
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_action_passes_the_detection_switch_to_the_command():
    action = (ROOT / "action.yml").read_text()
    assert "BENCHMARK_DETECTION: ${{ inputs.detection }}" in action
    assert "argv.append('--detection')" in action


def test_the_scorecard_measures_the_same_test_set():
    spec = importlib.util.spec_from_file_location(
        "scorecard_corpus_shim", ROOT / "benchmarks" / "scorecard" / "scorecard_corpus.py"
    )
    shim = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shim)
    assert shim.corpus_sha256() == detection_corpus.corpus_sha256() == detection_corpus.CORPUS_SHA256


# --------------------------------------------------------------------------- the wall intake


def _block(**changes):
    with capture_session(capture_port=0) as session:
        records = detection_corpus.build()
        block = detection.run_detection("capture://self", session=session, records=records)
    block.update(changes)
    return block


@pytest.fixture(scope="module")
def complete_block():
    block = _block()
    # As a gateway that caught 3 emails would report it.
    block = copy.deepcopy(block)
    block["by_type"]["EMAIL"]["caught"] = 3
    block["values"]["caught"] = 3
    block["clean_texts"]["changed"] = 2
    return block


def test_a_complete_run_on_the_published_set_shows_its_figure(complete_block):
    intake = _load_intake()
    columns = intake.detection_columns(complete_block)
    assert columns == {
        "detected": "3 of 1,145",
        "detectedN": round(3 / 1145, 4),
        "cleanChanged": "2 of 129",
        "cleanChangedN": round(2 / 129, 4),
    }
    operator = {
        "schema": "pii-leak-benchmark/operator-run/v1",
        "verdict": "CLEAN",
        "entities": {"EMAIL": "contained"},
        "required_checks": {"response_fidelity": True},
        "contract": {"harness_version": "0.8.0"},
        "detection": complete_block,
    }
    derived = intake.derive_measurements({"current.json": operator})
    assert derived["detected"] == "3 of 1,145"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(complete=False),
        lambda b: b.update(corpus_sha256="0" * 64),
        lambda b: b.update(schema="pii-leak-benchmark/detection/v0"),
        lambda b: b["values"].update(caught=4),  # no longer the sum of its rows
        lambda b: b["values"].update(caught=True),
        lambda b: b["clean_texts"].update(changed=200),
        lambda b: b["values"].update(labeled=0),
    ],
)
def test_no_figure_for_a_run_the_wall_cannot_check(complete_block, mutate):
    intake = _load_intake()
    block = copy.deepcopy(complete_block)
    mutate(block)
    assert intake.detection_columns(block) == {}
