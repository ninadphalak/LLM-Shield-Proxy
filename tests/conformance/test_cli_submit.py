"""`pii-leak-benchmark submit` turns a finished report into a submission.

The two things it must never do are send the report and guess the gateway's name. The
first would put a base URL and a capture hostname on a public tracker; the second would
publish the model alias a run happened to route through as the product that was measured.
"""

from __future__ import annotations

import io
import json
import random
import subprocess
from urllib.parse import parse_qs, unquote_plus, urlsplit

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


GATEWAY = "Example Gateway"
SIGNED_IN = """github.com
  ✓ Logged in to github.com account old-login (keyring)
  - Active account: false
  ✓ Logged in to github.com account some-user (keyring)
  - Active account: true
"""


class _Posted(list):
    """The issues a stand-in `gh` was asked to create, as (repo, title, body)."""

    opened: list[str]


@pytest.fixture
def outside(monkeypatch):
    """A signed-in `gh` and a browser that only record what they are asked to do."""
    posted = _Posted()
    posted.opened = []

    def run(command, **kwargs):
        if command[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(command, 0, SIGNED_IN, "")
        assert command[:3] == ["gh", "issue", "create"], command
        value = {command[i]: command[i + 1] for i in range(3, len(command), 2)}
        with open(value["--body-file"], encoding="utf-8") as handle:
            posted.append((value["--repo"], value["--title"], handle.read()))
        return subprocess.CompletedProcess(command, 0, "https://github.com/o/r/issues/1\n", "")

    monkeypatch.setattr(submit.shutil, "which", lambda name: name)
    monkeypatch.setattr(submit.subprocess, "run", run)
    monkeypatch.setattr(submit.webbrowser, "open", lambda url: posted.opened.append(url) or True)
    return posted


def _save(tmp_path, report):
    path = tmp_path / "current.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return str(path)


def _terminal(monkeypatch, answer):
    monkeypatch.setattr(submit.sys.stdin, "isatty", lambda: True, raising=False)

    def ask(question):
        if answer is None:
            raise EOFError
        return answer

    monkeypatch.setattr("builtins.input", ask)


@pytest.mark.parametrize("extra", [[], ["--open-browser"]])
@pytest.mark.parametrize("answer", ["", "n", "no", "y", "yes please", None])
def test_nothing_leaves_without_a_typed_yes(tmp_path, monkeypatch, outside, answer, extra):
    _terminal(monkeypatch, answer)
    submit.main([_save(tmp_path, _operator_run()), "--name", GATEWAY, *extra])
    assert not outside
    assert not outside.opened


@pytest.mark.parametrize("extra", [[], ["--open-browser"]])
def test_without_a_terminal_it_prints_the_text_and_stops(tmp_path, monkeypatch, outside, capsys, extra):
    monkeypatch.setattr(submit.sys.stdin, "isatty", lambda: False, raising=False)
    assert submit.main([_save(tmp_path, _operator_run()), "--name", GATEWAY, *extra]) == 2
    printed = capsys.readouterr()
    assert not outside and not outside.opened
    assert f"Result: {GATEWAY}" in printed.out
    assert "--yes" in printed.err


@pytest.mark.parametrize("how", ["typed", "flag"])
def test_what_is_posted_is_what_was_shown(tmp_path, monkeypatch, outside, capsys, how):
    extra = []
    if how == "typed":
        _terminal(monkeypatch, "yes")
    else:
        extra = ["--yes"]
    assert submit.main([_save(tmp_path, _operator_run()), "--name", GATEWAY, *extra]) == 0
    printed = capsys.readouterr().out
    [(repo, title, body)] = outside
    assert repo == f"github.com/{submit.SUBMISSION_REPO}"
    assert title == f"Result: {GATEWAY}"
    assert f"Title:   {title}\n" in printed
    assert body in printed
    assert "actions/runs/42" in body
    assert f"Repo:    {submit.SUBMISSION_REPO}\n" in printed
    assert "public issue" in printed
    assert "Posted as: some-user\n" in printed


def test_dry_run_wins_over_yes(tmp_path, outside):
    assert submit.main([_save(tmp_path, _operator_run()), "--name", GATEWAY, "--yes", "--dry-run"]) == 0
    assert not outside and not outside.opened


def test_the_browser_form_is_the_text_that_was_shown(tmp_path, outside, capsys):
    path = _save(tmp_path, _operator_run())
    assert submit.main([path, "--name", GATEWAY, "--open-browser", "--yes"]) == 0
    [url] = outside.opened
    query = parse_qs(urlsplit(url).query)
    printed = capsys.readouterr().out
    assert query["title"][0] == f"Result: {GATEWAY}"
    assert query["body"][0] in printed
    assert not outside


@pytest.mark.parametrize("option", ["--name", "--tool-version"])
@pytest.mark.parametrize(
    "typed",
    [
        "https://gw.example.com/v1",
        "http://localhost:8000/v1",
        "localhost",
        "gateway:4000",
        "10.1.2.3",
        "[::1]:8000",
        "llm.corp",
        "gw.internal",
        "C:\\work\\gateway",
        "/home/me/gateway",
        "sk-abcdefghijklmnop",
    ],
)
def test_an_address_given_as_the_name_is_refused(tmp_path, outside, capsys, typed, option):
    assert submit.main([_save(tmp_path, _operator_run()), option, typed, "--yes"]) == 1
    assert not outside and not outside.opened
    assert "nothing was sent" in capsys.readouterr().err


@pytest.mark.parametrize("typed", ["LiteLLM", "LiteLLM + Presidio", "one-api dev", "Portkey (self hosted)", "\u0936\u093f\u0932\u094d\u0921 \u0917\u0947\u091f"])
def test_a_product_name_is_accepted(tmp_path, outside, typed):
    assert submit.main([_save(tmp_path, _operator_run()), "--name", typed, "--yes"]) == 0
    assert outside[0][1] == f"Result: {typed}"


def test_a_result_without_a_name_is_not_posted(tmp_path, outside, capsys):
    assert submit.main([_save(tmp_path, _operator_run()), "--yes"]) == 1
    assert not outside and not outside.opened
    assert "--name" in capsys.readouterr().err


@pytest.mark.parametrize(
    "private",
    [
        "http://localhost:8000/v1",
        "https://acct-1234.gateway.example/v1",
        "acct-1234.gateway.example",
        "gateway:4000",
        "10.20.30.40",
        "/home/someone/gateway",
        "C:\\Users\\someone\\gateway",
        "sk-abcdefghijklmnop",
    ],
)
def test_private_details_in_a_report_are_not_published(tmp_path, outside, capsys, private):
    """`selfcheck --json-out` records the gateway's address as its name."""
    report = _research_report()
    report["implementation"] = {"name": private, "version": private}
    report["contract"] = {"model": private}
    report["environment"] = {"platform": private, "python": private}
    report["attestation"] = {"run_url": private, "repository": private}
    path = _save(tmp_path, report)

    assert submit.main([path, "--name", GATEWAY, "--yes"]) == 0
    assert private not in outside[0][1] + outside[0][2]
    # Neither the prefilled links, nor the dry run, whether or not a name was given.
    capsys.readouterr()
    for extra in ([], ["--name", GATEWAY]):
        for mode in ("--dry-run", "--print-url"):
            submit.main([path, *extra, mode])
            assert private not in unquote_plus(capsys.readouterr().out)
    query = parse_qs(urlsplit(submit.submission_url(report)).query)
    assert private not in query["title"][0] + query["body"][0]


def test_ordinary_facts_are_kept(tmp_path, outside):
    report = _operator_run(target_version="v1.115.0-rc.1")
    platform = "Linux-6.6.87.2-microsoft-standard-WSL2-x86_64-with-glibc2.39"
    report["environment"] = {"platform": platform, "python": "3.12.4"}
    report["contract"]["model"] = "openai/gpt-4.1-mini"
    submit.main([_save(tmp_path, report), "--name", GATEWAY, "--yes"])
    body = outside[0][2]
    for fact in ("v1.115.0-rc.1", platform, "3.12.4", "openai/gpt-4.1-mini", "2026-09-19T00:00:00Z", "o/r"):
        assert fact in body


def test_a_report_with_no_public_run_says_it_will_not_become_a_row(tmp_path, capsys):
    report = _operator_run(attestation={"run_url": "https://git.example.com/o/r/actions/runs/7"})
    submit.main([_save(tmp_path, report), "--dry-run"])
    printed = capsys.readouterr().out
    assert "git.example.com" not in printed
    assert "will not become a row" in printed


def test_closed_stdin_posts_nothing_without_a_traceback(tmp_path, monkeypatch, outside, capsys):
    monkeypatch.setattr("sys.stdin", None)
    assert submit.main([_save(tmp_path, _operator_run()), "--name", GATEWAY]) == 2
    assert not outside and not outside.opened
    assert "Nothing was sent" in capsys.readouterr().err


@pytest.mark.parametrize("mode", ["--yes", "--dry-run", "--print-url"])
def test_a_name_the_output_encoding_cannot_show_does_not_crash(tmp_path, monkeypatch, outside, mode):
    raw = io.BytesIO()
    piped = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr("sys.stdout", piped)
    name = "\u0141\u00f3d\u017a gateway"
    assert submit.main([_save(tmp_path, _operator_run()), "--name", name, mode]) == 0
    piped.flush()
    assert b"gateway" in raw.getvalue()
    if mode == "--yes":
        assert outside[0][1] == f"Result: {name}"  # posted as typed; only the display is escaped


@pytest.mark.parametrize(
    "recorded, shown",
    [
        ("1.2.3-rc1", "1.2.3-rc1"),
        ("1.2.3+build5", "1.2.3+build5"),
        ("2026.12", "2026.12"),
        ("1.2.3", "1.2.3"),
        ("v1.80.0", "v1.80.0"),
        ("1.80.0", "1.80.0"),
        ("ghcr.io/berriai/litellm:v1.80.0", "v1.80.0"),
    ],
)
def test_a_version_that_reads_like_an_address_is_kept(tmp_path, outside, recorded, shown):
    path = _save(tmp_path, _operator_run(target_version=recorded))
    assert submit.main([path, "--name", GATEWAY, "--yes"]) == 0
    section = outside[0][2].split("### Version and configuration", 1)[1].split("###", 1)[0]
    assert section.strip() == shown
    # Typed, the registry host of an image reference is refused; the version itself is accepted.
    assert submit.main([path, "--name", GATEWAY, "--tool-version", shown, "--yes"]) == 0


@pytest.mark.parametrize("address", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "1.80.0.1"])
@pytest.mark.parametrize("where", ["target_version", "implementation.version", "--tool-version"])
def test_an_ip_address_in_a_version_field_is_not_published(tmp_path, outside, capsys, address, where):
    report = _operator_run()
    extra = ["--name", GATEWAY]
    if where == "--tool-version":
        extra += [where, address]
    elif where == "target_version":
        report["target_version"] = address
    else:
        del report["target_version"]
        report["implementation"] = {"version": address}
    path = _save(tmp_path, report)
    expected = 1 if where == "--tool-version" else 0

    for mode in ("--dry-run", "--print-url", "--yes"):
        assert submit.main([path, *extra, mode]) == expected
        shown = capsys.readouterr()
        assert address not in unquote_plus(shown.out + shown.err)
        if expected:
            assert "a network address" in shown.err
        else:
            assert "was left out" in shown.out + shown.err
    assert address not in "".join(part for call in outside for part in call)
    assert bool(outside) is not bool(expected)
    if where != "--tool-version":
        assert address not in unquote_plus(submit.submission_url(report))


@pytest.mark.parametrize(
    "option, typed",
    [
        ("--name", "gw-prod.mycompany.io"),
        ("--tool-version", "gw1.mycompany.io"),
        ("--name", "llama.cpp"),
        ("--name", "one-api.dev"),
    ],
)
def test_a_typed_value_that_reads_like_a_host_name_is_refused(tmp_path, outside, capsys, option, typed):
    path = _save(tmp_path, _operator_run())
    for mode in ("--print-url", "--dry-run", "--yes"):
        assert submit.main([path, "--name", GATEWAY, option, typed, mode]) == 1
        shown = capsys.readouterr()
        assert shown.out == "" and typed not in shown.err
        [line] = shown.err.splitlines()
        if option == "--name":
            assert "only letters, digits, spaces" in line and "with a space" in line
        else:
            assert "host name" in line
    assert not outside and not outside.opened


@pytest.mark.parametrize(
    "version",
    [
        "1.2.3-gw.mycompany.io",
        "1.2.3-10.0.0.1",
        "1.2.3+build.abc",
        "v10.0.0.1",
        "10.0.0.1-rc1",
        "ghcr.io/berriai/litellm:latest",
        "ghcr.io/berriai/litellm:10.0.0.1",
    ],
)
@pytest.mark.parametrize("where", ["target_version", "implementation.version", "--tool-version"])
def test_a_version_with_more_in_it_is_not_published(tmp_path, outside, capsys, version, where):
    report = _operator_run()
    extra = ["--name", GATEWAY]
    if where == "--tool-version":
        extra += [where, version]
    elif where == "target_version":
        report["target_version"] = version
    else:
        del report["target_version"]
        report["implementation"] = {"version": version}
    path = _save(tmp_path, report)
    expected = 1 if where == "--tool-version" else 0

    for mode in ("--dry-run", "--print-url", "--yes"):
        assert submit.main([path, *extra, mode]) == expected
        shown = capsys.readouterr()
        assert version not in unquote_plus(shown.out + shown.err)
        assert expected or "was left out" in shown.out + shown.err
    assert version not in "".join(part for call in outside for part in call)
    assert bool(outside) is not bool(expected)


def test_the_accepted_version_shape_holds_no_host_address_path_or_key():
    pick = random.Random(452)
    pieces = ["0", "1", "10", "255", ".", "-", "+", "v", "a", "io", "gw", "AKIA", "eyJ", "sk", "ghp",
              "IOSFODNN7EXAMPLE", "_", ":", "/", "local", "corp"]
    accepted = set()
    while len(accepted) < 5000:
        text = pick.choice(["", "v", "1"]) + "".join(pick.choices(pieces, k=pick.randint(1, 9)))
        if submit._VERSION.fullmatch(text):
            accepted.add(text)
    for text in accepted:
        # No dot after a letter, so no label of a dotted name holds one.
        assert "." not in text.lstrip("v").lstrip("0123456789.")
        for pattern in (submit._URL, submit._QUAD, submit._HOST_PORT, submit._HOST, submit._FILE_PATH,
                        submit._KEY):
            assert not pattern.search(text), text


@pytest.mark.parametrize("address", ["::1", "fe80::1", "fd00::1", "2001:db8::1", "fd00::1/64"])
def test_an_ipv6_address_is_not_published(tmp_path, outside, capsys, address):
    path = _save(tmp_path, _operator_run())
    for option in ("--name", "--tool-version"):
        assert submit.main([path, "--name", GATEWAY, option, address, "--yes"]) == 1
    assert not outside and not outside.opened
    report = _research_report()
    report["implementation"] = {"name": address, "version": address}
    report["contract"] = {"model": f"via {address}"}
    report["environment"] = {"platform": address}
    path = _save(tmp_path, report)
    capsys.readouterr()
    for mode in ("--dry-run", "--print-url"):
        assert submit.main([path, mode]) == 0
        shown = capsys.readouterr()
        assert address not in unquote_plus(shown.out + shown.err)
        assert "was left out" in shown.out + shown.err
    assert submit.main([path, "--name", GATEWAY, "--yes"]) == 0
    assert address not in outside[0][1] + outside[0][2]
    assert address not in unquote_plus(submit.submission_url(report))


def test_the_accepted_name_shape_holds_no_address_or_path():
    pick = random.Random(452)
    pieces = list("abZ019 -_+().:/\\@=%[]") + ["gw", "\u00e9", "\u0936\u093f", "::", "fe80", "\uff0e"]
    accepted = set()
    while len(accepted) < 5000:
        text = "".join(pick.choices(pieces, k=pick.randint(1, 12)))
        if submit._is_name(text):
            accepted.add(text)
    assert not [text for text in accepted if set(text) & set(".:/\\@=\uff0e")]
