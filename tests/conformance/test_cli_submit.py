"""`pii-leak-benchmark submit` turns a finished report into a submission.

The two things it must never do are send the report and guess the gateway's name. The
first would put a base URL and a capture hostname on a public tracker; the second would
publish the model alias a run happened to route through as the product that was measured.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from pii_leak_benchmark import submit
from pii_leak_benchmark.cli import main as cli_main

# GitHub truncates an over-long prefilled issue URL without an error, so the failure shows
# up as a half-filled form rather than as a message. This is the budget that keeps the
# citation out of the query string.
URL_BUDGET = 6000


def _operator_run(**overrides):
    report = {
        "schema": "pii-leak-benchmark/operator-run/v1",
        "verdict": "LEAK",
        "target_version": "1.2.3",
        "contract": {"harness_version": "0.3.1", "model": "gpt-4o-mini", "instrument_sha256": "ab" * 16},
        "attestation": {"run_url": "https://github.com/o/r/actions/runs/42", "repository": "o/r"},
        "generated_at": "2026-09-19T00:00:00Z",
    }
    report.update(overrides)
    return report


def _research_report():
    return {
        "schema": "pii-leak-benchmark/http-profile/v1",
        "outcome": "fail",
        "passed": False,
        "implementation": {"name": "some-gateway", "version": "0.9"},
        "metrics": {"leak_rate": {"single_chunk": 0.25, "adversarial": 0.75}},
        "generated_at": "2026-09-19T00:00:00Z",
    }


@pytest.mark.parametrize("report", [_operator_run(), _research_report()])
def test_the_body_carries_every_section_for_either_report_shape(report):
    body = submit.build_body(report, citation="CITATION")
    for heading in submit.SUBMISSION_SECTIONS:
        assert f"### {heading}" in body
    assert "CITATION" in body


def test_the_verdict_is_read_under_either_spelling():
    assert "LEAK" in submit.build_body(_operator_run())
    # The research shape files the same fact under `outcome`.
    assert "fail" in submit.build_body(_research_report())


def test_the_gateway_name_is_left_blank_rather_than_guessed():
    """An operator run records the model alias, which is not the gateway under test."""
    body = submit.build_body(_operator_run())
    gateway = body.split("### Gateway", 1)[1].split("###", 1)[0].strip()
    assert gateway == ""
    assert "gpt-4o-mini" not in body
    assert submit.build_title(_operator_run()) == "Result: "


def test_a_recorded_name_is_used_when_the_report_has_one():
    assert submit.build_title(_research_report()) == "Result: some-gateway"
    assert "some-gateway" in submit.build_body(_research_report())


def test_the_prefilled_url_stays_inside_its_budget():
    long_run = _operator_run(target_version="v" * 400)
    assert len(submit.submission_url(long_run)) < URL_BUDGET


def test_the_citation_is_not_in_the_url():
    url = submit.submission_url(_operator_run())
    body = parse_qs(urlsplit(url).query)["body"][0]
    assert "pii-leak-benchmark citation" not in body
    assert "Paste the output" in body


@pytest.mark.parametrize(
    "hostile",
    ["back`tick", "pipe|value", "line\nbreak", "</details><script>", "`" * 12],
)
def test_a_hostile_target_version_does_not_break_the_body(hostile):
    from pii_leak_benchmark.cite import build_citation

    report = _operator_run(target_version=hostile)
    citation = build_citation(report)
    body = submit.build_body(report, citation=citation)
    # Every section still readable, which is what a broken block would cost.
    for heading in submit.SUBMISSION_SECTIONS:
        assert f"### {heading}" in body
    # And the citation's own fence rule held: no line inside it opens an unterminated span.
    assert body.count("### ") == len(submit.SUBMISSION_SECTIONS)


def test_a_hostile_target_version_does_not_break_the_job_summary():
    from pii_leak_benchmark import ci

    run = {"schema": "pii-leak-benchmark/operator-run/v1",
           "contract": {"profile": "p", "duty": "restore", "seed": "a"},
           "verdict": "LEAK", "reason": "r", "target_version": "```\n</details>",
           "entities": {}, "required_checks": {}, "coverage": []}
    summary = ci.render_summary(run)
    fenced = summary.split("<details><summary><b>Citation block", 1)[1]
    opening = fenced.split("\n")[2]
    # The fence is longer than the longest backtick run inside the block it opens, which
    # is the only rule that survives a value made of backticks.
    assert opening.startswith("```")
    assert opening in fenced.split(opening, 1)[1], "the fence never closes"


def test_dry_run_writes_nothing_and_reaches_no_network(tmp_path, monkeypatch, capsys):
    report = tmp_path / "current.json"
    report.write_text(json.dumps(_operator_run()), encoding="utf-8")

    def explode(*args, **kwargs):
        raise AssertionError("submit --dry-run must not reach out")

    monkeypatch.setattr(submit.webbrowser, "open", explode)
    monkeypatch.setattr(submit.subprocess, "run", explode)

    before = sorted(path.name for path in tmp_path.iterdir())
    assert submit.main([str(report), "--dry-run"]) == 0
    assert sorted(path.name for path in tmp_path.iterdir()) == before
    assert "### Gateway" in capsys.readouterr().out


def test_print_url_opens_nothing(tmp_path, monkeypatch, capsys):
    report = tmp_path / "current.json"
    report.write_text(json.dumps(_operator_run()), encoding="utf-8")
    monkeypatch.setattr(
        submit.webbrowser, "open", lambda *a, **k: pytest.fail("nothing should open")
    )
    assert submit.main([str(report), "--print-url"]) == 0
    assert capsys.readouterr().out.startswith("https://github.com/")


def test_the_report_itself_is_never_sent(tmp_path, capsys):
    """The fields `submitting.md` tells people to redact must not leave the machine."""
    report = _operator_run()
    report["target"] = {"base_url": "https://acct-1234.gateway.example/v1"}
    report["capture"] = {"self_probe": {"advertised_url": "https://secret.tunnel.example"}}
    path = tmp_path / "current.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    submit.main([str(path), "--dry-run"])
    printed = capsys.readouterr().out
    assert "acct-1234" not in printed
    assert "secret.tunnel.example" not in printed


def test_an_unreadable_report_fails_without_a_traceback(tmp_path, capsys):
    broken = tmp_path / "current.json"
    broken.write_text("{ not json", encoding="utf-8")
    assert submit.main([str(broken)]) == 1
    assert "Could not read the report" in capsys.readouterr().err


def test_a_missing_report_names_where_it_looked(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert submit.main([]) == 1
    assert "current.json" in capsys.readouterr().err


def test_the_report_is_found_where_ci_leaves_it(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pii-check").mkdir()
    (tmp_path / "pii-check" / "current.json").write_text(
        json.dumps(_operator_run()), encoding="utf-8"
    )
    assert submit.find_report(None).as_posix().endswith("pii-check/current.json")


def test_the_subcommand_is_reachable_from_the_cli(tmp_path, capsys):
    report = tmp_path / "current.json"
    report.write_text(json.dumps(_operator_run()), encoding="utf-8")
    assert cli_main(["submit", str(report), "--dry-run"]) == 0
    assert "### Citation block" in capsys.readouterr().out


class _Outside:
    """A stand-in for `gh` and the browser that records every call, `gh auth status` included."""

    def __init__(self):
        self.calls = []
        self.posted = []
        self.opened = []
        self.signed_in = True

    def run(self, command, **kwargs):
        self.calls.append(command)
        if command[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(command, 0 if self.signed_in else 1, "", "")
        assert command[:3] == ["gh", "issue", "create"], command
        sent = dict(zip(command[3::2], command[4::2], strict=True))
        sent["body"] = Path(sent.pop("--body-file")).read_bytes().decode("utf-8")
        self.posted.append(sent)
        return subprocess.CompletedProcess(command, 0, "https://github.com/o/r/issues/1\n", "")

    def open(self, url):
        self.calls.append(url)
        self.opened.append({key: value[0] for key, value in parse_qs(urlsplit(url).query).items()})
        return True


@pytest.fixture
def outside(monkeypatch):
    stand_in = _Outside()
    monkeypatch.setattr(submit.shutil, "which", lambda name: name)
    monkeypatch.setattr(submit.subprocess, "run", stand_in.run)
    monkeypatch.setattr(submit.webbrowser, "open", stand_in.open)
    return stand_in


def _terminal(monkeypatch, *answers):
    """A terminal that gives these answers in turn, then reports the end of the input."""
    remaining = iter(answers)

    def ask(question):
        try:
            return next(remaining)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr(submit, "_has_terminal", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", ask)


def _saved(tmp_path, **overrides):
    path = tmp_path / "current.json"
    path.write_text(json.dumps({**_research_report(), **overrides}), encoding="utf-8")
    return str(path)


def _shown(printed):
    """The title, label and body of each preview in the output."""
    return [
        {
            "title": re.search(r"^Title: +(.*)$", preview, re.M).group(1),
            "label": re.search(r"^Label: +(.*)$", preview, re.M).group(1),
            "body": preview.split("--- text ---\n", 1)[1].split("--- end of text ---\n", 1)[0],
        }
        for preview in printed.split("Destination: ")[1:]
    ]


@pytest.mark.parametrize("extra", [[], ["--open-browser"]])
@pytest.mark.parametrize("answers", [["no"], [""], ["y"], ["yes please"], []])
def test_nothing_leaves_without_a_clear_yes(tmp_path, monkeypatch, outside, capsys, answers, extra):
    _terminal(monkeypatch, *answers)
    assert submit.main([_saved(tmp_path), *extra]) == 1
    assert outside.calls == []
    printed = capsys.readouterr()
    assert len(_shown(printed.out)) == 1
    assert "Nothing was sent" in printed.err


@pytest.mark.parametrize("extra", [[], ["--open-browser"]])
@pytest.mark.parametrize("stdin", [None, io.StringIO("yes\n")])
def test_without_a_terminal_nothing_leaves(tmp_path, monkeypatch, outside, capsys, stdin, extra):
    monkeypatch.setattr("sys.stdin", stdin)
    assert submit.main([_saved(tmp_path), *extra]) == 1
    assert outside.calls == []
    assert "--yes" in capsys.readouterr().err


@pytest.mark.parametrize("flag", [[], ["--yes"]])
def test_what_is_posted_is_what_was_shown(tmp_path, monkeypatch, outside, capsys, flag):
    if not flag:
        _terminal(monkeypatch, "yes")
    # A terminal acts on these characters, so a preview holding them could hide a part of itself.
    report = _saved(tmp_path, target_version="1.2\r\x1b[2K\x1b[8m-hidden \u7f51\u5173")
    assert submit.main([report, *flag]) == 0
    printed = capsys.readouterr().out
    [sent] = outside.posted
    assert _shown(printed) == [
        {"title": sent["--title"], "label": sent["--label"], "body": sent["body"]}
    ]
    assert f"Destination: {sent['--repo']}\n" in printed
    assert sent["--repo"] == f"github.com/{submit.SUBMISSION_REPO}"
    assert "public" in printed
    assert "-hidden" in sent["body"] and "\x1b" not in printed and "\r" not in sent["body"]
    assert outside.opened == []


def test_the_browser_form_holds_what_was_shown(tmp_path, monkeypatch, outside, capsys):
    _terminal(monkeypatch, "yes")
    assert submit.main([_saved(tmp_path), "--open-browser"]) == 0
    [form] = outside.opened
    form["label"] = form.pop("labels")
    assert _shown(capsys.readouterr().out) == [form]
    assert outside.posted == []


def test_the_browser_form_is_asked_about_when_gh_cannot_post(tmp_path, monkeypatch, outside, capsys):
    """The form holds a different text from the issue, so the first yes does not cover it."""
    outside.signed_in = False
    _terminal(monkeypatch, "yes", "no")
    assert submit.main([_saved(tmp_path)]) == 1
    assert outside.posted == outside.opened == []
    assert len(_shown(capsys.readouterr().out)) == 2


@pytest.mark.parametrize("mode", ["--yes", "--dry-run", "--print-url", "--open-browser"])
@pytest.mark.parametrize(
    "repo",
    ["o/r\rgithub.com/x/y", "o/r\x1b[2K", "o/r x", "o/r\n", "../r", "o/..", "h/../r", "", "o", "o/",
     "a/b/c/d", "https://github.com/o/r", "o/r?x=1", "\u043e/r"],
)
def test_a_repo_that_is_not_a_plain_name_is_refused(tmp_path, outside, capsys, repo, mode):
    assert submit.main([_saved(tmp_path), "--repo", repo, mode]) == 2
    assert outside.calls == []
    printed = capsys.readouterr()
    assert printed.out == ""
    assert "OWNER/REPO" in printed.err and "\x1b" not in printed.err


@pytest.mark.parametrize(
    ("repo", "destination"),
    [("my-org/my_repo.x", "github.com/my-org/my_repo.x"), ("ghe.example.com/o/r", "ghe.example.com/o/r")],
)
def test_the_destination_shown_is_the_one_used(tmp_path, monkeypatch, outside, capsys, repo, destination):
    assert submit.main([_saved(tmp_path), "--repo", repo, "--yes"]) == 0
    assert outside.posted[0]["--repo"] == destination
    assert f"Destination: {destination}\n" in capsys.readouterr().out

    urls = []
    monkeypatch.setattr(submit.webbrowser, "open", lambda url: urls.append(url) or True)
    assert submit.main([_saved(tmp_path), "--repo", repo, "--yes", "--open-browser"]) == 0
    assert urls[0].startswith(f"https://{destination}/issues/new?")
    assert f"Destination: {destination}\n" in capsys.readouterr().out


def test_every_line_of_the_preview_is_printable(capsys):
    hidden = "a\r\x1b[2Kb"
    submit._agreed(destination=hidden, effect=hidden, title=hidden, body=hidden + "\n", yes=True)
    printed = capsys.readouterr().out
    assert "\r" not in printed and "\x1b" not in printed


def test_dry_run_wins_over_yes(tmp_path, outside):
    assert submit.main([_saved(tmp_path), "--yes", "--dry-run"]) == 0
    assert outside.calls == []


def test_a_console_that_cannot_show_a_letter_does_not_stop_the_command(tmp_path, monkeypatch, outside):
    monkeypatch.setattr("sys.stdout", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    assert submit.main([_saved(tmp_path, target_version="\u7f51\u5173"), "--yes"]) == 0
    assert "\u7f51\u5173" in outside.posted[0]["body"]
