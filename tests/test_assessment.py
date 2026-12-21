from __future__ import annotations

import json

from llm_shield_proxy.assessment import load_assessment_records, run_assessment, write_assessment_report
from llm_shield_proxy.cli import assess_main


def test_assessment_is_aggregate_and_performs_no_network_calls(tmp_path, monkeypatch):
    source = tmp_path / "traffic.jsonl"
    source.write_text(
        "\n".join(
            [
                json.dumps({"messages": [{"role": "user", "content": "Email alice@example.com"}]}),
                json.dumps({"input": "No protected information here."}),
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")

    report = run_assessment(str(source), enable_tier2=False, enable_tier3=False)

    serialized = json.dumps(report)
    assert report["source"]["records"] == 2
    assert report["findings"]["entity_counts"]["EMAIL"] == 1
    assert report["privacy"] == {
        "raw_records_persisted": False,
        "redacted_records_persisted": False,
        "network_calls_performed": False,
    }
    assert "alice@example.com" not in serialized
    assert "[EMAIL_1]" not in serialized
    assert report["oscal"]["assessment-results"]["import-ap"]["href"].startswith("urn:uuid:")


def test_assessment_report_writes_json_html_and_oscal_without_source_content(tmp_path):
    source = tmp_path / "traffic.json"
    source.write_text(json.dumps(["SSN 123-45-6789"]), encoding="utf-8")
    report = run_assessment(str(source), enable_tier2=False, enable_tier3=False)

    paths = write_assessment_report(report, str(tmp_path / "report"))

    assert set(paths) == {"json", "html", "oscal"}
    combined = "".join((tmp_path / "report" / name).read_text(encoding="utf-8") for name in [
        "assessment.json",
        "assessment.html",
        "oscal-assessment-results.json",
    ])
    assert "123-45-6789" not in combined
    assert "[SSN_1]" not in combined


def test_assessment_is_reproducible_with_source_date_epoch(tmp_path, monkeypatch):
    source = tmp_path / "traffic.json"
    source.write_text(json.dumps(["Email alice@example.com"]), encoding="utf-8")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")

    first = run_assessment(str(source), enable_tier2=False, enable_tier3=False)
    second = run_assessment(str(source), enable_tier2=False, enable_tier3=False)

    assert first == second


def test_load_assessment_records_rejects_scalar_numbers(tmp_path):
    source = tmp_path / "bad.json"
    source.write_text("42", encoding="utf-8")

    try:
        load_assessment_records(source)
    except ValueError as exc:
        assert "object or string" in str(exc)
    else:
        raise AssertionError("Expected scalar JSON input to be rejected")


def test_assess_cli_returns_nonzero_for_missing_source(tmp_path, capsys):
    exit_code = assess_main(["--input", str(tmp_path / "missing.jsonl"), "--out", str(tmp_path / "out")])

    assert exit_code == 2
    assert "Assessment failed" in capsys.readouterr().err


def test_assessment_with_a_name_service_says_it_sent_the_text(tmp_path, monkeypatch):
    """`assess --enable-tier3` with NER_PLUGIN_URL set posts each record's text to that
    service. The report said `network_calls_performed: false`, the HTML said the assessment
    "performs no network calls", and `tier3_onnx_ner` read true with no model loaded."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from llm_shield_proxy.core.config import settings

    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"])
            body = b"[]"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(settings, "NER_PLUGIN_URL", f"http://127.0.0.1:{server.server_port}/analyze")
        monkeypatch.setattr(settings, "ONNX_MODEL_PATH", "")
        source = tmp_path / "traffic.jsonl"
        source.write_text(json.dumps({"input": "Patient Maria Lopez called about her results"}), encoding="utf-8")

        report = run_assessment(str(source), enable_tier2=False, enable_tier3=True)
        paths = write_assessment_report(report, str(tmp_path / "report"))
    finally:
        server.shutdown()

    assert received, "the name service was not called, so this test proves nothing"
    assert report["privacy"]["network_calls_performed"] is True
    assert report["configuration"]["tier3_name_service"] is True
    assert report["configuration"]["tier3_onnx_ner"] is False
    html_text = (tmp_path / "report" / "assessment.html").read_text(encoding="utf-8")
    assert "performs no network calls" not in html_text
    assert "name-detection service received" in html_text
    assert set(paths) == {"json", "html", "oscal"}


def test_assessment_without_tier3_reports_no_name_detection(tmp_path):
    source = tmp_path / "traffic.json"
    source.write_text(json.dumps(["Email alice@example.com"]), encoding="utf-8")

    report = run_assessment(str(source), enable_tier2=False, enable_tier3=False)

    assert report["configuration"]["tier3_onnx_ner"] is False
    assert report["configuration"]["tier3_name_service"] is False
    assert report["privacy"]["network_calls_performed"] is False


def test_assessment_with_a_name_service_and_no_records_claims_no_call(tmp_path, monkeypatch):
    from llm_shield_proxy.core.config import settings

    # Nothing listens here: a call would fail, and the test would see it.
    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "http://127.0.0.1:9/analyze")
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", "")
    source = tmp_path / "traffic.json"
    source.write_text("[]", encoding="utf-8")

    report = run_assessment(str(source), enable_tier2=False, enable_tier3=True)

    assert report["configuration"]["tier3_name_service"] is False
    assert report["privacy"]["network_calls_performed"] is False


def test_assessment_with_a_name_service_and_no_letters_claims_no_call(tmp_path, monkeypatch):
    """The plugin answers text with no letters without asking the service."""
    from llm_shield_proxy.core.config import settings

    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "http://127.0.0.1:9/analyze")
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", "")
    source = tmp_path / "traffic.json"
    source.write_text(json.dumps({"input": "4242-4242-4242-4242"}), encoding="utf-8")

    report = run_assessment(str(source), enable_tier2=False, enable_tier3=True)

    assert report["configuration"]["tier3_name_service"] is False
    assert report["privacy"]["network_calls_performed"] is False


def test_assessment_with_an_unreachable_name_service_says_names_were_not_checked(tmp_path, monkeypatch):
    """A refused connection is a network attempt, but the service checked no names.

    Under the default NER_PLUGIN_ON_ERROR=refuse the assessment stops with an error; under
    warn it finishes, and its report must not say that the service received the text.
    """
    from llm_shield_proxy.core.config import settings

    monkeypatch.setattr(settings, "NER_PLUGIN_ON_ERROR", "warn")
    monkeypatch.setattr(settings, "NER_PLUGIN_URL", "http://127.0.0.1:9/analyze")
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", "")
    source = tmp_path / "traffic.json"
    source.write_text(json.dumps({"input": "Patient Maria Lopez called about her results"}), encoding="utf-8")

    report = run_assessment(str(source), enable_tier2=False, enable_tier3=True)
    write_assessment_report(report, str(tmp_path / "report"))

    assert report["configuration"]["tier3_name_service"] is False
    assert report["privacy"]["network_calls_performed"] is True
    html_text = (tmp_path / "report" / "assessment.html").read_text(encoding="utf-8")
    assert "which did not answer" in html_text
    assert "service received" not in html_text
