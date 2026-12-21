"""Run gateway checks with a control, optional baseline, and actionable CI artifacts."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess  # nosec B404 - explicit operator process lifecycle
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from . import __version__, explain
from .artifact import write_json_artifact
from .operator_profile import PROFILE_VERSION, coverage, seeded_fixture
from .provenance import build_attestation
from .selfcheck import (
    VERDICT_CHECK_FAILED,
    VERDICT_CLEAN,
    VERDICT_LEAK,
    VERDICT_NOT_MEASURED,
    build_parser,
    verdict_for,
)

# How much of a gateway's startup output is kept when it fails to start: the tail, because
# the reason is at the end, and bounded, because the file is uploaded with the reports.
STARTUP_LOG_TAIL_BYTES = 64 * 1024


def instrument_digest() -> str:
    digest = hashlib.sha256()
    for source in sorted(Path(__file__).parent.glob("*.py")):
        digest.update(source.name.encode())
        digest.update(source.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()


def measured_entities(report: dict[str, Any]) -> dict[str, str]:
    boundary = report["checks"]["configured_upstream_boundary"]
    leaked = set(boundary["leaked_entity_types"]) | set(boundary["unattributed_leaked_entity_types"])
    correlated = bool(boundary["correlated_requests"])
    complete = correlated and not (boundary["uninspectable_requests"] or boundary["unattributed_uninspectable_requests"])
    return {entity: "leak" if correlated and entity in leaked else "contained" if complete else "not measured"
            for entity in sorted(report["fixture"]["formats"])}


def compare(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    if baseline.get("schema") != "pii-leak-benchmark/operator-run/v1" or baseline.get("contract") != current["contract"]:
        raise ValueError("Baseline is incompatible: use the same harness, profile, seed, model, iterations and duty")
    for run in (baseline, current):
        if run.get("verdict") == VERDICT_NOT_MEASURED or "not measured" in run.get("entities", {}).values():
            raise ValueError("Cannot compare an unmeasured run")
    if set(baseline["entities"]) != set(current["entities"]):
        raise ValueError("Baseline coverage differs")
    regressions, improvements = [], []
    for entity, state in current["entities"].items():
        before = baseline["entities"][entity]
        if state == "leak" and before == "contained":
            regressions.append(entity)
        elif state == "contained" and before == "leak":
            improvements.append(entity)
    for check, passed in current["required_checks"].items():
        previous = baseline.get("required_checks", {}).get(check)
        if previous is None:
            raise ValueError("Baseline check inventory differs")
        if previous and not passed:
            regressions.append(check)
        elif not previous and passed:
            improvements.append(check)
    return {"status": "regression" if regressions else "no regression",
            "regressions": regressions, "improvements": improvements,
            "baseline_version": baseline["target_version"], "current_version": current["target_version"]}


def _cell(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_submission(run: dict[str, Any]) -> list[str]:
    """Render the publishable result section of the summary.
    Link and headings are sourced from `submit` to ensure consistency.
    """
    from .cite import build_citation
    from .submit import submission_url

    citation = build_citation(run).rstrip("\n")
    # Ensure Markdown fence length exceeds any internal backtick run.
    longest = max((len(run_of) for run_of in re.findall(r"`+", citation)), default=0)
    fence = "`" * max(3, longest + 1)
    return [
        "",
        "## Publish this result",
        "",
        "The reports for this run were uploaded as a build artifact on this Actions run: "
        "`summary.md`, `current.json`, `current.raw.json` and `pii-leak-badge.json`.",
        "",
        "<details><summary><b>Citation block, for pasting into a submission</b></summary>",
        "",
        fence,
        citation,
        fence,
        "",
        "</details>",
        "",
        f"[Add this result to the benchmark results wall]({submission_url(run)})",
        "",
        "That link opens a prefilled issue on the results wall. Paste the block above into "
        "it and fill in the gateway name and licence, which a run cannot know. Send the "
        "result whatever it says: a leak is as worth publishing as a pass, and a run from "
        "a branch or a fork gets a row like any other.",
    ]


def render_summary(run: dict[str, Any], baseline: dict[str, Any] | None = None, *,
                   submission: bool = True) -> str:
    lines = ["# PII Leak Benchmark", "", f"**{run['verdict']}**", "", run["reason"], ""]
    if "contract" not in run:
        lines.extend(["Fix the setup error and rerun. An incomplete check cannot pass CI.", ""])
        return "\n".join(lines)
    contract = run["contract"]
    lines.extend([f"Profile: `{contract['profile']}` | Duty: `{contract['duty']}` | Seed: `{_cell(contract['seed'])}`", "",
                  "| Data type | Baseline | Current | Next step |", "| :--- | :--- | :--- | :--- |"])
    for entity, state in run["entities"].items():
        before = baseline["entities"].get(entity, "not run") if baseline else "not run"
        next_step = ("Enable or repair request redaction for this format." if state == "leak" else
                     "Check upstream routing, credentials and capture reachability." if state == "not measured" else
                     "No leak observed for this test shape.")
        lines.append(f"| {_cell(entity)} | {_cell(before)} | {_cell(state)} | {next_step} |")
    findings = run.get("findings") or []
    if findings:
        # Format as fenced text blocks to preserve alignment (tables would reflow).
        # Shows placeholder shapes instead of actual specimens for privacy.
        lines.extend(["", "## What leaked, and why it matters", "", "```"])
        for item in findings:
            lines.extend(str(line) for line in item.get("display", []))
            lines.append("")
        lines.extend(["```", "",
                      "Values are shown as shapes and are deliberately absent from every artifact here. "
                      "To see the values themselves, run `pii-leak-benchmark selfcheck` against the same "
                      "gateway on your own machine: it prints them to your terminal and nowhere else."])
    lines.extend(["", "## Required behavior", ""])
    for check, passed in run["required_checks"].items():
        lines.append(f"- `{check}`: {'pass' if passed else 'FAIL'}")
    if run.get("detection"):
        from .detection import render_summary as render_detection

        lines.extend([""] + render_detection(run["detection"]))
    if run.get("comparison"):
        comp = run["comparison"]
        lines.extend(["", f"**Comparison: {comp['status']}**", "",
                      "New failures: " + (", ".join(comp["regressions"]) or "none"),
                      "", "Improvements: " + (", ".join(comp["improvements"]) or "none")])
    lines.extend(["", "## What to do next", ""])
    if run["verdict"] == VERDICT_NOT_MEASURED:
        lines.append("Verify the gateway sends this model's requests to the capture URL. Check readiness, routing and authentication.")
    elif run["verdict"] == VERDICT_CHECK_FAILED:
        lines.append("No upstream leak was observed. Check response restoration and SSE framing. Select the anonymize duty only for an intentionally one-way gateway.")
    elif run["verdict"] == VERDICT_LEAK:
        lines.append("Inspect the entity rows above. Reproduce with the same seed after fixing the request redaction policy.")
    else:
        lines.append("Keep this run as a baseline. Run broader response-injection and fragmentation profiles separately.")
    lines.extend(["", "## Coverage limits", "",
                  "Only the listed synthetic formats were tested. No statement is made about other formats, response-injected secrets, logs, storage or other outbound destinations."])
    fixed = [item["entity"] for item in run["coverage"] if item["variation"] == "fixed synthetic specimen"]
    if fixed:
        lines.append("Credential checks use fixed examples: " + ", ".join(fixed) + ". Passing these examples does not establish general credential detection.")
    lines.extend(["", "A no-regression result can still contain existing leaks. Current failures always fail this job.", ""])
    if submission:
        lines.extend(render_submission(run))
    lines.append("")
    return "\n".join(lines)


def _exit_hint(code: int) -> str:
    """What a shell exit code says about a startup command that died at once."""
    if code == 126:
        return (" (126 means the command exists but is not executable; a script committed from Windows"
                " loses its mode, `git update-index --chmod=+x <script>` restores it)")
    if code == 127:
        return " (127 means the command was not found; check the path and that it is installed on this machine)"
    return ""


@contextlib.contextmanager
def gateway(command: str | None, url: str, env: dict[str, str], timeout: float,
            log_path: Path | None = None) -> Iterator[None]:
    """Start the gateway, wait for its port, stop it afterwards.

    The gateway's own output is captured in a temporary file outside the reports directory
    and published to `log_path` only when the gateway failed to start, that is, before the
    first fixture was sent. A gateway that came up may log the request bodies it saw, and
    the reports directory is uploaded as a build artifact, so what it printed once
    measurement began is discarded with the temporary file. Never the console either: in
    CI the console is the job log, and a gateway can print the upstream URL it was handed.
    """
    process = None
    log_handle = None
    scratch: Path | None = None

    def publish_startup_output() -> str:
        """Copy the tail of what the gateway printed to `log_path`; return the sentence for the message."""
        if log_path is None or scratch is None:
            # Not kept unless asked: the reports directory is uploaded as a build artifact,
            # and a crashing command may print the secrets it was given (review).
            return (" What it printed is not kept unless you pass --startup-log (Action input"
                    " startup-log: 'true'); the file then sits with the reports, which are uploaded.")
        if log_handle is not None:
            log_handle.flush()
        # Read only the tail. A command that never opens its port but keeps printing for the
        # whole readiness window can grow the scratch file without limit; the memory this
        # takes must not depend on that (review).
        with open(scratch, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - STARTUP_LOG_TAIL_BYTES))
            data = handle.read(STARTUP_LOG_TAIL_BYTES)
        log_path.write_bytes(data)
        return f" What it printed before that is in {log_path.name} next to the reports."

    try:
        parsed = urlsplit(url)
        if url != "capture://self":
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError("Use an HTTP(S) target URL without embedded credentials, query or fragment")
            if command:
                try:
                    with socket.create_connection((parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)), timeout=0.5):
                        occupied = True
                except OSError:
                    occupied = False
                if occupied:
                    raise ValueError("Managed gateway port is already occupied; stop it or choose another port")
        if command:
            options: dict[str, Any] = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}
            if log_path is not None:
                fd, name = tempfile.mkstemp(prefix="pii-leak-benchmark-gateway-", suffix=".log")
                scratch = Path(name)
                log_handle = os.fdopen(fd, "wb")
            sink: Any = log_handle if log_handle is not None else subprocess.DEVNULL
            process = subprocess.Popen(command, shell=True, env=env, stdout=sink, stderr=subprocess.STDOUT, **options)  # nosec B602 - explicit operator startup command
        if url != "capture://self":
            until = time.monotonic() + timeout
            while True:
                if process and process.poll() is not None:
                    where = publish_startup_output()
                    raise ValueError(f"Gateway startup command exited with code {process.returncode}{_exit_hint(process.returncode)}.{where}")
                try:
                    with socket.create_connection((parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)), timeout=1):
                        break
                except OSError:
                    if time.monotonic() >= until:
                        if process:
                            where = publish_startup_output()
                            raise ValueError(f"Gateway started but nothing answered at {url} within {timeout:g} s. Check the"
                                             " port in --target-base-url against the one it listens on; --readiness-timeout"
                                             f" lengthens the wait.{where}") from None
                        raise ValueError(f"Nothing answered at {url} within {timeout:g} s and no --start-command was given."
                                         " Start your gateway first, or pass --start-command so this check starts it;"
                                         " --readiness-timeout lengthens the wait") from None
                    time.sleep(0.2)
        yield
    finally:
        if log_handle is not None:
            log_handle.close()
        if process:
            if os.name == "nt":
                if process.poll() is None:
                    taskkill = shutil.which("taskkill")
                    if taskkill is None:
                        process.terminate()
                    else:
                        subprocess.run([taskkill, "/PID", str(process.pid), "/T", "/F"], capture_output=True, check=False)  # nosec B603 - only the process created above
            else:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait(timeout=5)
        if scratch is not None:
            # After the process is gone: Windows refuses to unlink a file another process holds.
            with contextlib.suppress(OSError):
                scratch.unlink()


EPILOG = """\
Key arguments:
  --start-command   Command to start your gateway in the foreground.
  --upstream-env    Environment variable for upstream URL (default: BENCHMARK_UPSTREAM_BASE_URL).

A negative control runs first. If it does not report LEAK, the run is not trusted.

Baselines:
  --baseline-base-url URL   Measure live previous version.
  --baseline-report PATH    Reuse stored current.json.

Exit status:
  0: CLEAN
  1: LEAK / CHECK FAILED
  2: NOT MEASURED
"""


def main(argv: list[str] | None = None) -> int:
    from .cli import headers_from_args
    from .http_profile import capture_session, run_http_conformance

    parser = build_parser("pii-leak-benchmark ci")
    parser.description = "Check a gateway, compare an optional previous version, and write a CI summary."
    # Use CI-specific epilog since selfcheck assumes manual gateway config.
    parser.epilog = EPILOG
    parser.add_argument("--out", default="pii-check", help="Fresh artifact directory")
    parser.add_argument("--seed", default="gateway-ci-v1", help="Identical fixtures across baseline and current")
    parser.add_argument("--target-version", default="current")
    parser.add_argument("--start-command", help="Optional foreground gateway command; stopped after the run")
    parser.add_argument("--upstream-env", help="Gateway environment variable to receive the capture /v1 URL")
    parser.add_argument("--readiness-timeout", type=float, default=60)
    parser.add_argument("--startup-log", action="store_true",
                        help="When the start command fails to start, keep the tail of what it printed as "
                             "<label>.gateway.log next to the reports. Off by default: the reports are "
                             "uploaded, and a crashing command may print the secrets it was given.")
    baseline_group = parser.add_mutually_exclusive_group()
    baseline_group.add_argument("--baseline-report", help="Previous current.json from this command")
    baseline_group.add_argument("--baseline-base-url", help="Live previous gateway's /v1 URL")
    parser.add_argument("--baseline-start-command")
    parser.add_argument("--baseline-version", default="baseline")
    parser.add_argument("--detection", action="store_true",
                        help="Also send the 1,159-text detection test set through each gateway and record how "
                             "many labeled values it kept from the provider. Adds about a request per text; "
                             "the verdict and exit code do not change.")
    args = parser.parse_args(argv)
    if args.json_out:
        parser.error("use --out; this command writes raw and operator reports together")
    if args.baseline_start_command and not args.baseline_base_url:
        parser.error("--baseline-start-command requires --baseline-base-url")
    if args.readiness_timeout <= 0 or not 0 < args.capture_port < 65536:
        parser.error("readiness timeout must be positive and capture port must be 1..65535")
    if args.upstream_env and (not args.upstream_env.replace("_", "a").isalnum() or args.upstream_env[0].isdigit()):
        parser.error("invalid upstream environment variable name")
    out = Path(args.out).resolve()
    if out.exists() and any(out.iterdir()):
        parser.error("artifact directory must be empty; choose a new --out")
    out.mkdir(parents=True, exist_ok=True)
    credentials = args.profile == "pii-secrets-v1" and not args.no_credentials
    profile = "pii-secrets-v1" if credentials else "pii-v1"
    fixture, nonce = seeded_fixture(args.seed, credentials)
    contract = {"profile": profile, "workload_version": PROFILE_VERSION, "duty": args.duty,
                "seed": args.seed, "model": args.target_model, "iterations": args.iterations,
                "harness_version": __version__, "instrument_sha256": instrument_digest(),
                "fixture_sha256": hashlib.sha256(json.dumps([fixture, nonce], sort_keys=True).encode()).hexdigest()}
    base_env = dict(os.environ)
    baseline = None
    run: dict[str, Any] = {"schema": "pii-leak-benchmark/operator-run/v1", "verdict": VERDICT_NOT_MEASURED,
                           "reason": "Run did not complete."}
    exit_code = 2

    def measure(url: str, command: str | None, label: str, version: str) -> dict[str, Any]:
        # Start capture before gateway to handle gateways that check upstream on boot.
        # Use fresh sessions to prevent cross-contamination.
        with capture_session(
            capture_host=args.capture_host, capture_port=args.capture_port,
            capture_public_url=args.capture_public_url,
            capture_token=os.getenv("CONFORMANCE_CAPTURE_TOKEN") or args.capture_token,
            timeout_seconds=args.timeout_seconds,
        ) as capture:
            # Pass the actual bound capture address.
            env = dict(base_env)
            env["BENCHMARK_UPSTREAM_BASE_URL"] = capture.advertised_base_url
            if args.upstream_env:
                env[args.upstream_env] = capture.advertised_base_url
            with gateway(command, url, env, args.readiness_timeout,
                         log_path=out / f"{label}.gateway.log" if command and args.startup_log else None):
                report = run_http_conformance(
                    url, api_key=args.target_api_key, model=args.target_model,
                    iterations=args.iterations, timeout_seconds=args.timeout_seconds,
                    session=capture, extra_headers=headers_from_args(args),
                    include_credentials=credentials, fixture_seed=args.seed,
                    implementation_version=version,
                )
                detection = None
                if args.detection:
                    # Same gateway, same capture, after the check above has read its records:
                    # the detection run reads only what arrives while each of its own texts is
                    # in flight, so neither measurement sees the other's traffic.
                    from .detection import run_detection

                    detection = run_detection(
                        url, session=capture, api_key=args.target_api_key, model=args.target_model,
                        timeout_seconds=args.timeout_seconds, extra_headers=headers_from_args(args),
                    )
        write_json_artifact(out / f"{label}.raw.json", report, indent=2)
        verdict, reason = verdict_for(report, duty=args.duty)
        # Build findings without specimens to prevent accidental artifact leakage.
        findings = [
            explain.published_dict(f)
            for f in explain.findings_from_report(report, seed=args.seed, duty=args.duty)
        ]
        ignored = {"response_fidelity", "fragmentation_safety"} if args.duty == "anonymize" else set()
        # Attestation is gathered centrally via `provenance`.
        attestation = build_attestation()
        return {"schema": "pii-leak-benchmark/operator-run/v1", "contract": contract,
                "verdict": verdict, "reason": reason, "target_version": version,
                **({"attestation": attestation} if attestation else {}),
                "generated_at": report["generated_at"], "entities": measured_entities(report),
                "required_checks": {name: check["passed"] for name, check in report["checks"].items() if name not in ignored},
                "findings": findings,
                "coverage": coverage(report["fixture"]["formats"]),
                **({"detection": detection} if detection is not None else {})}

    try:
        floor = run_http_conformance("capture://self", capture_port=0, iterations=1,
                                     include_credentials=credentials, fixture_seed=args.seed)
        write_json_artifact(out / "control.raw.json", floor, indent=2)
        if verdict_for(floor)[0] != VERDICT_LEAK or any(state != "leak" for state in measured_entities(floor).values()):
            raise ValueError("Negative control did not detect every fixture type; no gateway verdict can be trusted")
        if args.baseline_report:
            baseline = json.loads(Path(args.baseline_report).read_text(encoding="utf-8"))
        elif args.baseline_base_url:
            baseline = measure(args.baseline_base_url, args.baseline_start_command, "baseline", args.baseline_version)
        if baseline:
            write_json_artifact(out / "baseline.json", baseline, indent=2)
        run = measure(args.target_base_url, args.start_command, "current", args.target_version)
        if baseline:
            run["comparison"] = compare(baseline, run)
        exit_code = 0 if run["verdict"] == VERDICT_CLEAN else 2 if run["verdict"] == VERDICT_NOT_MEASURED else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        # Suppress echoing of startup commands or credential-bearing URLs.
        run["verdict"] = VERDICT_NOT_MEASURED
        run["reason"] = "Setup or comparison failed: " + str(exc)
    try:
        write_json_artifact(out / "current.json", run, indent=2)
        # A workflow that uploads its own bundle writes its own submission section.
        submission = os.getenv("BENCHMARK_SUBMISSION_SECTION", "true").strip().lower() != "false"
        summary = render_summary(run, baseline, submission=submission)
        (out / "summary.md").write_text(summary, encoding="utf-8")
        if os.getenv("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
                handle.write(summary + "\n")
        print(summary)
        print(f"Reports: {out}")
    except (OSError, ValueError, KeyError) as exc:
        print(f"NOT MEASURED: could not write the result ({type(exc).__name__}).", file=sys.stderr)
        return 2
    return exit_code
