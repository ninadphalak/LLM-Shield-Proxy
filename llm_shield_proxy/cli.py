"""Compliance & Administrative CLI for LLM-Shield-Proxy.

Provides operator-facing subcommands that do not launch the ASGI server, such
as bundling auditor-ready compliance packs from WORM audit evidence and OSCAL
assessment artifacts.
"""

from __future__ import annotations

import argparse
import http.client
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlencode, urlsplit


def build_compliance_report_parser() -> argparse.ArgumentParser:
    # Deferred: compliance.report pulls the proxy's crypto stack, and the HTTP
    # conformance profile in this same module must stay installable without it.
    from llm_shield_proxy.compliance.report import SUPPORTED_FRAMEWORKS

    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy compliance-report",
        description="Generate a compliance evidence pack (OSCAL + audit verification + checksums).",
    )
    parser.add_argument(
        "--framework",
        required=True,
        choices=SUPPORTED_FRAMEWORKS,
        help="Compliance framework narrative to target.",
    )
    parser.add_argument(
        "--out",
        default="./compliance_pack.zip",
        help="Output .zip path for the compliance pack (default: %(default)s).",
    )
    parser.add_argument(
        "--audit-log",
        default=None,
        help="Path to a hash-chained audit JSONL file. Omit to skip audit evidence.",
    )
    parser.add_argument(
        "--oscal-file",
        default=None,
        help=(
            "Path to a persisted OSCAL JSON/JSONL artifact (e.g. from the GRC sidecar file transport). "
            "Omit to generate an empty OSCAL shell."
        ),
    )
    parser.add_argument(
        "--pubkey-file",
        default=None,
        help="PEM file with the proxy's published Ed25519 audit public key (GET /api/v1/audit/pubkey), "
        "used to verify audit receipt signatures. Without it the audit log is not verified and the exit code is 1.",
    )
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help=(
            "Exit 0 when the audit log's hash chain is continuous but no --pubkey-file is given to check "
            "its signatures. The pack still says the log is not verified."
        ),
    )
    return parser


def compliance_report_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_compliance_report_parser()
    args = parser.parse_args(argv)

    from llm_shield_proxy.compliance.report import (
        CHAIN_CONTINUITY_ONLY,
        CHAIN_NOT_CHECKED,
        CHAIN_VERIFIED,
        describe_audit_chain,
        generate_compliance_pack,
    )

    result = generate_compliance_pack(
        framework=args.framework,
        out_path=args.out,
        audit_log_path=args.audit_log,
        oscal_file_path=args.oscal_file,
        pubkey_file_path=args.pubkey_file,
    )

    audit_summary = result["audit_summary"]
    oscal_summary = result["oscal_summary"]

    print(f"Compliance pack written to {result['out_path']}")
    print(f"  Framework:        {args.framework.upper()}")
    print(f"  Audit events:     {audit_summary['total_events']}")
    print(f"  Audit chain:      {describe_audit_chain(audit_summary)}")
    print(f"  OSCAL results:    {oscal_summary['result_count']}")
    print(f"  Integrity files:  {len(result['checksums'])}")

    # A mistyped --audit-log or --oscal-file path used to exit 0 with a pack that read as if
    # no file was asked for. The operator named the file, so a pack without it is a failed run.
    missing = [
        summary["error"]
        for given, summary in ((args.audit_log, audit_summary), (args.oscal_file, oscal_summary))
        if given and summary.get("error")
    ]
    if missing:
        for error in missing:
            print(f"  Error:            {error}", file=sys.stderr)
        return 1
    status = audit_summary["chain_status"]
    if status in (CHAIN_VERIFIED, CHAIN_NOT_CHECKED):
        return 0
    if status == CHAIN_CONTINUITY_ONLY and not audit_summary["signature_checked"]:
        if args.allow_unsigned:
            return 0
        print(
            "FAILED: the audit log's hash chain is continuous, but its signatures were not verified. "
            "Supply --pubkey-file, or --allow-unsigned to accept continuity only.",
            file=sys.stderr,
        )
    return 1


def build_assess_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy assess",
        description="Assess JSON/JSONL traffic locally and emit aggregate, privacy-safe reports.",
    )
    parser.add_argument("--input", required=True, help="JSON or JSONL file containing representative requests.")
    parser.add_argument("--out", default="./assessment", help="Output directory (default: %(default)s).")
    parser.add_argument(
        "--disable-tier2",
        action="store_true",
        help="Disable Shannon-entropy secret detection for this assessment.",
    )
    parser.add_argument(
        "--enable-tier3",
        action="store_true",
        help=(
            "Enable the configured Tier 3 name detection: the local ONNX model (ONNX_MODEL_PATH) "
            "and/or your name-detection service (NER_PLUGIN_URL), which then receives the records' "
            "text. No model is downloaded automatically."
        ),
    )
    parser.add_argument(
        "--assessment-plan-href",
        default=None,
        help="URI reference to the OSCAL Assessment Plan governing this assessment.",
    )
    return parser


def assess_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_assess_parser().parse_args(argv)
    from llm_shield_proxy.assessment import run_assessment, write_assessment_report
    from llm_shield_proxy.core.config import settings
    from llm_shield_proxy.engines.pii_engine import NameModelFailed

    if args.enable_tier3 and not settings.NER_PLUGIN_URL and not (settings.ENABLE_TIER3_ONNX_NER and settings.ONNX_MODEL_PATH):
        print(
            "Names are not looked for: --enable-tier3 needs ENABLE_TIER3_ONNX_NER=true with ONNX_MODEL_PATH, "
            "or NER_PLUGIN_URL.",
            file=sys.stderr,
        )
    try:
        report = run_assessment(
            args.input,
            enable_tier2=not args.disable_tier2,
            enable_tier3=args.enable_tier3,
            assessment_plan_href=args.assessment_plan_href,
        )
        paths = write_assessment_report(report, args.out)
    except NameModelFailed as exc:
        print(f"Assessment failed: the local name model (ONNX_MODEL_PATH) failed ({exc}).", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Assessment failed: {exc}", file=sys.stderr)
        return 2

    print(f"Assessment written to {Path(args.out).resolve()}")
    print(f"  Records:          {report['source']['records']}")
    print(f"  Records flagged:  {report['findings']['records_with_findings']}")
    print(f"  Findings:         {report['findings']['total']}")
    print("  Source content:   not persisted")
    for artifact, path in sorted(paths.items()):
        print(f"  {artifact.upper():<16} {path}")
    return 0


def _add_files(parser: argparse.ArgumentParser, name: str, text: str, required: bool = False) -> None:
    """An option that takes one or more files, and can be given again."""
    parser.add_argument(name, nargs="+", action="extend", required=required, help=text)


def build_audit_verify_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy audit-verify",
        description="Verify a hash-chained, Ed25519-signed audit JSONL file.",
    )
    _add_files(parser, "--audit-log", "Audit JSONL path. Give all files of a rotated log, in any order.", required=True)
    _add_files(parser, "--pubkey-file", "Ed25519 public-key PEM path. Give one per key when the signing key changed.")
    _add_files(parser, "--checkpoint", "Signed checkpoint the logs must continue from, or contain.")
    _add_files(parser, "--checkpoint-pubkey-file", "Checkpoint-signing public-key PEM path.")
    parser.add_argument("--json-out", default=None, help="Optional path for the machine-readable verification summary.")
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help=(
            "Exit 0 on hash continuity alone, without signature verification. "
            "Continuity is not authenticity: the record hash is an unkeyed SHA-256 "
            "that anyone can recompute over records they wrote themselves."
        ),
    )
    return parser


def _read_texts(paths: Optional[Sequence[str]]) -> List[str]:
    return [Path(path).read_text(encoding="utf-8") for path in paths or ()]


# What a file given to an audit command can raise; each ends in one line and exit code 2.
_INPUT_ERRORS = (OSError, TypeError, ValueError, RecursionError)


def _input_problem(exc: BaseException) -> str:
    from llm_shield_proxy.compliance.report import printable

    return "the JSON in a file is nested too deeply" if isinstance(exc, RecursionError) else printable(exc)


def _print_audit_summary(result: Dict[str, Any]) -> None:
    from llm_shield_proxy.compliance.report import describe_audit_chain, describe_chain_breaks, printable

    print(f"Audit events:       {result['total_events']}")
    print(f"Audit chain:        {describe_audit_chain(result)}")
    print(f"Authenticity:       {'verified' if result['authenticity_verified'] else 'NOT VERIFIED'}")
    print(f"Integrity issues:   {len(result['chain_breaks'])}")
    for line in describe_chain_breaks(result):
        print(f"  {line}")
    print(f"Unsigned events:    {result['unsigned_events']}")
    if result["signature_checked"]:
        print(f"Valid signatures:   {result['signatures_valid']}")
        print(f"Invalid signatures: {result['signatures_invalid']}")
        print(f"Unknown key:        {result['signatures_unverified']}")
    # Deleting a suffix leaves a shorter but internally consistent chain. Print the
    # terminal state so it can be compared against an independently held anchor,
    # which is the only way truncation is detectable.
    print(f"Terminal sequence:  {result['last_sequence']}")
    print(f"Terminal hash:      {printable(result['terminal_hash'])}")
    print(f"Chain ids:          {printable(', '.join(result['chain_ids_seen'])) or '(none)'}")
    if len(result["signing_keys"]) > 1:
        for key in result["signing_keys"][:10]:
            print(f"Signing key:        {key['fingerprint']} from line {key['first_line']}")
    if result["unsigned_events"] and result["signature_checked"]:
        print(
            f"WARNING: {result['unsigned_events']} record(s) carry no signature.",
            file=sys.stderr,
        )


def audit_verify_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_audit_verify_parser()
    args = parser.parse_args(argv)
    if args.checkpoint and not args.checkpoint_pubkey_file:
        parser.error("--checkpoint needs --checkpoint-pubkey-file")
    from llm_shield_proxy.compliance.evidence import load_checkpoint_links
    from llm_shield_proxy.compliance.report import set_audit_chain_status, verify_audit_logs

    try:
        links = load_checkpoint_links(args.checkpoint or (), _read_texts(args.checkpoint_pubkey_file))
        results = verify_audit_logs(args.audit_log, _read_texts(args.pubkey_file), links)
    except _INPUT_ERRORS as exc:
        print(f"Audit verification failed: {_input_problem(exc)}", file=sys.stderr)
        return 2
    continuous = all(result["chain_valid"] is True for result in results)
    authentic = all(result["authenticity_verified"] for result in results)
    for result in results:
        set_audit_chain_status(result)

    if args.json_out:
        import json

        destination = Path(args.json_out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        # `chain_valid` is true only for verified logs, in both forms.
        summary = results[0] if len(results) == 1 else {"chain_valid": continuous and authentic, "files": results}
        destination.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    for result in results:
        if len(results) > 1:
            print(f"File:               {Path(result['source_path']).name}")
        _print_audit_summary(result)
    unnamed = set(links) - {chain for result in results for chain in result["chain_ids_seen"]}
    if unnamed:
        print(f"NOTE: no file was given for {len(unnamed)} other chain(s) the checkpoint names.", file=sys.stderr)
    if not args.pubkey_file:
        print(
            "WARNING: no --pubkey-file supplied. Hash continuity alone is not evidence of "
            "authenticity; anyone can recompute an unkeyed hash chain over records they "
            "wrote themselves. This result attests internal consistency only.",
            file=sys.stderr,
        )
    print(
        "NOTE: records deleted from the END of a chain leave a shorter chain that is still continuous. "
        "Compare the terminal sequence and hash above against an independently held "
        "anchor to detect truncation, or give a signed checkpoint with --checkpoint.",
        file=sys.stderr,
    )

    if not continuous:
        return 1
    # Exit 0 is what automation reads. It must mean the log was verified against a
    # key, not merely that it is self-consistent.
    if authentic or args.allow_unsigned:
        return 0
    print(
        "FAILED: continuity holds but authenticity was not established. Supply "
        "--pubkey-file to verify signatures, or --allow-unsigned to accept a "
        "consistency-only result.",
        file=sys.stderr,
    )
    return 1


def build_audit_checkpoint_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy audit-checkpoint",
        description="Verify worker audit chains and create one signed terminal-state checkpoint.",
    )
    _add_files(parser, "--audit-log", "Audit JSONL path. Give every closed file of every worker.", required=True)
    _add_files(parser, "--audit-pubkey-file", "Audit public-key PEM. Give one per key if it changed.", required=True)
    _add_files(parser, "--previous-checkpoint", "Earlier checkpoint, for files that continue one not given here.")
    _add_files(parser, "--checkpoint-pubkey-file", "Its public key. Default: that of --signing-key-file.")
    parser.add_argument(
        "--signing-key-file",
        required=True,
        help="Operator-controlled Ed25519 private key used only to sign the checkpoint manifest.",
    )
    parser.add_argument("--out", default="./audit-checkpoint.json", help="Checkpoint output path.")
    return parser


def audit_checkpoint_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_audit_checkpoint_parser().parse_args(argv)
    from llm_shield_proxy.compliance.evidence import (
        build_audit_checkpoint,
        load_checkpoint_links,
        load_ed25519_private_key_file,
        public_key_pem,
        write_audit_checkpoint,
    )

    try:
        audit_public_keys = _read_texts(args.audit_pubkey_file)
        checkpoint_key = load_ed25519_private_key_file(args.signing_key_file)
        checkpoint_public_keys = _read_texts(args.checkpoint_pubkey_file) or [public_key_pem(checkpoint_key)]
        links = load_checkpoint_links(args.previous_checkpoint or (), checkpoint_public_keys)
        checkpoint = build_audit_checkpoint(args.audit_log, audit_public_keys, checkpoint_key, links)
        destination = write_audit_checkpoint(checkpoint, args.out)
    except _INPUT_ERRORS as exc:
        print(f"Audit checkpoint failed: {_input_problem(exc)}", file=sys.stderr)
        return 2

    print(f"Audit checkpoint written to {destination}")
    print(f"  Worker chains: {checkpoint['total_chains']}")
    print(f"  Audit events:  {checkpoint['total_events']}")
    print(f"  Manifest hash: {checkpoint['manifest_hash']}")
    return 0


def build_checkpoint_verify_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy audit-checkpoint-verify",
        description="Verify a signed audit terminal-state checkpoint.",
    )
    parser.add_argument("--checkpoint", required=True, help="Checkpoint JSON path.")
    parser.add_argument("--pubkey-file", required=True, help="Checkpoint-signing public-key PEM path.")
    _add_files(parser, "--audit-log", "The files it covers. A missing, changed or extra one is an error.")
    return parser


def checkpoint_verify_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_checkpoint_verify_parser().parse_args(argv)
    from llm_shield_proxy.compliance.evidence import (
        compare_logs_with_checkpoint,
        read_audit_checkpoint,
        verify_audit_checkpoint,
    )
    from llm_shield_proxy.compliance.report import printable

    problems: List[str] = []
    try:
        checkpoint = read_audit_checkpoint(args.checkpoint)
        public_key = Path(args.pubkey_file).read_text(encoding="utf-8")
        result = verify_audit_checkpoint(checkpoint, public_key)
        if result["valid"] and args.audit_log:
            problems = compare_logs_with_checkpoint(checkpoint, args.audit_log)
    except _INPUT_ERRORS as exc:
        print(f"Checkpoint verification failed: {_input_problem(exc)}", file=sys.stderr)
        return 2

    print(f"Checkpoint valid: {result['valid']}")
    print(f"Worker chains:    {result['chains']}")
    for problem in problems:
        print(f"  {printable(problem)}")
    if not result["valid"]:
        return 1
    if not args.audit_log:
        print("NOTE: the log files were not compared. Give them with --audit-log.", file=sys.stderr)
        return 0
    print(f"Log files:        {'do not match' if problems else 'match'} the checkpoint")
    return 1 if problems else 0


def build_benchmark_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy benchmark",
        description=(
            "Run this proxy's LOCAL in-process conformance profile and microbenchmarks. "
            "To measure a gateway over HTTP -- this one or any other -- use the neutral "
            "harness: pip install pii-leak-benchmark."
        ),
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=2_000,
        help="Measured iterations (default: %(default)s).",
    )
    parser.add_argument(
        "--json-out",
        default="./CONFORMANCE_LATEST.json",
        help="Machine-readable result path (default: %(default)s).",
    )
    # Kept only to answer the person who types the old command. The HTTP profile is a
    # separate, gateway-independent distribution.
    parser.add_argument("--target-base-url", default=None, help=argparse.SUPPRESS)
    return parser


_HTTP_PROFILE_MOVED = """The endpoint-neutral HTTP profile is now its own distribution, so that measuring a
gateway never means installing one:

    pip install pii-leak-benchmark
    pii-leak-benchmark --target-base-url {url}

`llm-shield-proxy benchmark` runs this proxy's local in-process profile only."""


def benchmark_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_benchmark_parser().parse_args(argv)

    if args.target_base_url:
        print(_HTTP_PROFILE_MOVED.format(url=args.target_base_url), file=sys.stderr)
        return 2

    # The conformance harness is an offline test tool. Disable only configured
    # OpenTelemetry export before importing PIIEngine/tracing; do not alter the
    # product's anonymous usage tracking setting.
    from llm_shield_proxy.core.config import settings

    settings.TELEMETRY_ENABLED = False
    settings.TELEMETRY_ENDPOINT_URL = None

    # The stream-digest receipt HMACs with SHIELD_ENCRYPTION_KEY and fails closed when it
    # is unset -- correct for a serving process, and it made this command unrunnable on a
    # fresh install. `llm-shield-proxy benchmark` has been exiting 2 with "SHIELD_ENCRYPTION_KEY
    # is required for the stream digest receipt" since 2026-08-30, including in this
    # repository's own public benchmark workflow, and the documented reproduction steps did
    # not work for anyone who had not already configured a key.
    #
    # This process serves no traffic: it measures the engines in memory and exits. So it
    # supplies an ephemeral evaluation-only key and says so, exactly as the audit signing key
    # already does. A configured key is still used when one is present, and nothing here
    # relaxes the requirement on any serving path.
    if not settings.SHIELD_ENCRYPTION_KEY:
        import secrets

        settings.SHIELD_ENCRYPTION_KEY = secrets.token_urlsafe(32)
        print(
            "SHIELD_ENCRYPTION_KEY is unset; generated an ephemeral evaluation-only key for "
            "this offline profile. Receipts from this run are not verifiable against a stable "
            "key, and no serving path accepts a generated key.",
            file=sys.stderr,
        )

    from llm_shield_proxy.conformance import run_conformance, write_conformance_report

    try:
        report = run_conformance(args.iterations)
        destination = write_conformance_report(report, args.json_out)
    except (OSError, ValueError) as exc:
        print(f"Benchmark failed: {exc}", file=sys.stderr)
        return 2

    print(f"Conformance report written to {destination}")
    print(f"  Passed:       {report['passed']}")
    print(f"  Checks:       {len(report['checks'])}")
    print(f"  Iterations:   {report['microbenchmarks']['iterations']}")
    print("  Timing scope: local in-process operations only")
    return 0 if report["passed"] else 1


# ---- Security announcements and the adopters list -------------------------------------
#
# The only commands in this package that can send anything to this project. They run
# only when a person types them, send nothing but the email address that person typed,
# and ask first. The proxy itself never contacts this project.

# The list's signup URL. Keep it equal to SECURITY_LIST_FORM_URL in
# website/docusaurus.config.ts: both are the one signup URL, and a test checks they match.
# Empty means no list is set up, and `subscribe` prints the other routes instead.
SECURITY_LIST_SIGNUP_URL = "https://buttondown.com/api/emails/embed-subscribe/ninadphalak"

SECURITY_ANNOUNCEMENTS_PAGE = "https://llmshieldproxy.com/docs/security-announcements"
RELEASES_FEED = "https://github.com/ninadphalak/LLM-Shield-Proxy/releases.atom"
REPOSITORY_URL = "https://github.com/ninadphalak/LLM-Shield-Proxy"
ADOPTERS_FILE_URL = "https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/ADOPTERS.md"
ADOPTERS_FORM_URL = "https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=i-run-it.yml"

_SUBSCRIBE_TIMEOUT_SECONDS = 15
_TRUE_VALUES = {"1", "true", "yes", "on"}


def _no_signup_routes() -> str:
    return (
        f"Sign up in a browser, or see every route: {SECURITY_ANNOUNCEMENTS_PAGE}\n"
        "\n"
        "Without any account, add this feed to a feed reader:\n"
        f"  {RELEASES_FEED}\n"
        "\n"
        "With a GitHub account:\n"
        f"  1. Open {REPOSITORY_URL}\n"
        "  2. Select Watch, then Custom.\n"
        "  3. Tick Releases, then select Apply."
    )


def _air_gapped() -> bool:
    """True when this install is set to make no outside calls, or when that cannot be told."""
    if os.environ.get("AIR_GAPPED_MODE", "").strip().lower() in _TRUE_VALUES:
        return True
    try:
        from llm_shield_proxy.core.config import settings
    except Exception:  # noqa: BLE001 - an unreadable configuration must not lead to a network call
        return True
    return bool(settings.AIR_GAPPED_MODE)


def _signup_url_is_usable(url: str) -> bool:
    """An https URL, or plain http to this machine only (a local test list)."""
    parsed = urlsplit(url)
    if not parsed.hostname or parsed.username or parsed.password:
        return False
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1")


def _looks_like_email(address: str) -> bool:
    if not address or len(address) > 254 or address.count("@") != 1:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in address):
        return False
    local, _, domain = address.partition("@")
    return bool(local) and "." in domain.strip(".") and not domain.startswith(".")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Treat a redirect as the answer: following it would make a second request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def build_subscribe_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy subscribe",
        description=(
            "Sign up for LLM-Shield-Proxy security announcements. Sends only the email address "
            "you give, after showing it and asking. The list sends a confirmation mail first."
        ),
    )
    parser.add_argument("email", nargs="?", default=None, help="Your email address. Asked for if omitted.")
    parser.add_argument("--yes", action="store_true", help="Send without asking for confirmation.")
    return parser


def subscribe_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_subscribe_parser().parse_args(argv)
    url = SECURITY_LIST_SIGNUP_URL.strip()

    if _air_gapped():
        print("AIR_GAPPED_MODE is on, so this command sends nothing.\n")
        print(_no_signup_routes())
        return 0
    if not url:
        print("This version has no email list to sign up to.\n")
        print(_no_signup_routes())
        return 0
    if not _signup_url_is_usable(url):
        print(f"The signup URL in this version is not an https URL: {url!r}. Nothing was sent.\n", file=sys.stderr)
        print(_no_signup_routes(), file=sys.stderr)
        return 2

    interactive = sys.stdin.isatty()
    address = args.email
    if address is None:
        if not interactive:
            print("Give the address: llm-shield-proxy subscribe you@example.org", file=sys.stderr)
            return 2
        try:
            address = input("Email address: ")
        except EOFError:
            address = ""
    address = address.strip()
    if not _looks_like_email(address):
        print(f"That does not look like an email address: {address!r}. Nothing was sent.", file=sys.stderr)
        return 2

    body = urlencode({"email": address}).encode("ascii")
    print("This will send:")
    print(f"  to:   POST {url}")
    print(f"  body: {body.decode('ascii')}")
    print("Nothing else: no version, no install id, no configuration.")
    print("The list provider sees your IP address, as with any web request.")

    if not args.yes:
        if not interactive:
            print("Not sent. Run again with --yes to send without a prompt.", file=sys.stderr)
            return 1
        try:
            answer = input("Send it? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("Not sent.")
            return 1

    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        # A fixed User-Agent: the default one names the Python version.
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "llm-shield-proxy"},
    )
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=_SUBSCRIBE_TIMEOUT_SECONDS) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        print(f"Could not reach the list: {exc.__class__.__name__}. Nothing was confirmed.\n", file=sys.stderr)
        print(_no_signup_routes(), file=sys.stderr)
        return 1

    if 200 <= status < 400:
        print("Sent. Check your inbox and confirm: nothing else is sent until you do.")
        return 0
    print(f"The list answered HTTP {status}. The signup may not have worked.\n", file=sys.stderr)
    print(_no_signup_routes(), file=sys.stderr)
    return 1


def build_adopters_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy adopters",
        description="Show how to add yourself to the public list of people who run LLM-Shield-Proxy.",
    )
    parser.add_argument("--open", action="store_true", help="Open the form in your web browser.")
    return parser


def adopters_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_adopters_parser().parse_args(argv)
    print("Add yourself to the list of people who run LLM-Shield-Proxy. One line, can be anonymous.")
    print(f"  form:         {ADOPTERS_FORM_URL}")
    print(f"  pull request: {ADOPTERS_FILE_URL}")
    if args.open:
        import webbrowser

        if not webbrowser.open(ADOPTERS_FORM_URL):
            print("Could not open a browser. Use the form link above.", file=sys.stderr)
            return 1
    return 0


def demo_main(argv: Optional[Sequence[str]] = None) -> int:
    from llm_shield_proxy.demo import demo_main as run_demo

    return run_demo(argv)


def redact_main(argv: Optional[Sequence[str]] = None) -> int:
    from llm_shield_proxy.demo import redact_main as run_redact

    return run_redact(argv)


def build_check_policies_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy check-policies",
        description=(
            "Read a policies file as the proxy's start does, and say whether the start would accept it. "
            "Starts no server and sends nothing. Exit status 0: accepted, 2: not accepted or not found."
        ),
    )
    parser.add_argument("file", nargs="?", metavar="FILE", help="The policies file (default: POLICIES_FILE_PATH).")
    return parser


def check_policies_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_check_policies_parser().parse_args(argv)
    from llm_shield_proxy.core.config import settings
    from llm_shield_proxy.core.policy_file import exists
    from llm_shield_proxy.core.startup_checks import EXIT_BAD_SETTING, settings_file_refusal

    # The settings decide how the file is read (SHIELD_FAILURE_MODE), so a rejected settings file ends it here too.
    refusal = settings_file_refusal(settings)
    if refusal:
        print(refusal, file=sys.stderr)
        return EXIT_BAD_SETTING
    if args.file is not None:
        settings.POLICIES_FILE_PATH = args.file
    path = settings.POLICIES_FILE_PATH
    if not exists(path):  # the start accepts this at the default path; a check has nothing to read
        where = f"at {os.path.abspath(path)}" if path else "named"
        print(f"No policies file {where}, so nothing was checked. Give its path, or set POLICIES_FILE_PATH.", file=sys.stderr)
        return EXIT_BAD_SETTING

    refusal, warnings = settings.load_policies_at_start()
    if refusal:
        print(refusal, file=sys.stderr)
        return EXIT_BAD_SETTING
    from llm_shield_proxy.engines.document_scan import reader_problem

    print(f"OK: {os.path.abspath(path)}")
    # The PDF reader is a matter of this installation, not of the file, so it does not fail the check.
    for line in filter(None, [*warnings, reader_problem()]):
        print(line)
    return 0


DELETE_KEY_ENV = "LLM_SHIELD_PROXY_API_KEY"


def build_delete_values_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy delete-values",
        description=(
            "Ask a running proxy to delete the real values it stores to restore replies: those of one session, "
            "or of the turns of one Responses API conversation. The client key that stored them is read from "
            f"the environment ({DELETE_KEY_ENV}). Exit status 0: deleted, 1: nothing was stored under that id, "
            "2: the proxy did not answer or refused."
        ),
    )
    parser.add_argument("--session-id", metavar="ID", help="The X-Session-ID that the application sent.")
    parser.add_argument(
        "--response-id", metavar="ID", help="The id of the last reply of the conversation. The turns before it go too."
    )
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="The proxy's address (default: %(default)s).")
    parser.add_argument(
        "--key-env", default=DELETE_KEY_ENV, metavar="NAME", help="Read the client key from this variable (default: %(default)s)."
    )
    parser.add_argument("--json", action="store_true", help="Print the proxy's answer as JSON.")
    return parser


def delete_values_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_delete_values_parser()
    args = parser.parse_args(argv)
    if not args.session_id and not args.response_id:
        parser.error("give --session-id, --response-id or both")
    import json

    import httpx

    key = os.environ.get(args.key_env, "").strip()
    headers = {**({"Authorization": f"Bearer {key}"} if key else {}), **({"X-Session-ID": args.session_id} if args.session_id else {})}
    url = args.url.rstrip("/") + "/v1/guard/delete"
    try:
        # Not through HTTP(S)_PROXY: the session id and the key are for this proxy only.
        with httpx.Client(trust_env=False, timeout=30) as client:
            answer = client.post(url, headers=headers, json={"response_id": args.response_id} if args.response_id else {})
        content = answer.json()
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        # Type name only: the message of an error can quote a header.
        print(f"No usable answer from {url} ({type(exc).__name__}). Nothing is known to be deleted.", file=sys.stderr)
        return 2
    if answer.status_code != 200 or not isinstance(content, dict) or "session_deleted" not in content:
        error = content.get("error") if isinstance(content, dict) else None
        reason = error.get("message") if isinstance(error, dict) else ""
        print(f"The proxy answered HTTP {answer.status_code}. {reason}".rstrip(), file=sys.stderr)
        if answer.status_code == 401:
            print(f"Set {args.key_env} to the client key that the application uses.", file=sys.stderr)
        elif answer.status_code == 404:
            print("The proxy at this address has no delete route. It can be of an earlier version.", file=sys.stderr)
        return 2
    turns = content.get("turns_deleted", 0)
    if args.json:
        print(json.dumps(content))
    else:
        if args.session_id:
            print("Session: deleted." if content["session_deleted"] else "Session: nothing was stored under this id for this key.")
        if args.response_id:
            print(f"Conversation turns deleted: {turns}.")
    return 0 if (content["session_deleted"] or not args.session_id) and (turns or not args.response_id) else 1


def agent_main(argv: Optional[Sequence[str]] = None) -> int:
    from llm_shield_proxy.coding_agent import agent_main as run_agent

    return run_agent(argv)


# Every subcommand: its name, one line of help and its entry point. The dispatcher, the
# --help list and the server's --help all read this table, so a new subcommand added here
# cannot be left out of the help.
SUBCOMMANDS: Dict[str, Tuple[str, Callable[[Optional[Sequence[str]]], int]]] = {
    "demo": ("see a request redacted and restored, with no provider key", demo_main),
    "redact": ("print a text as the provider would receive it", redact_main),
    "agent": ("run Claude Code or Codex CLI through the proxy", agent_main),
    "benchmark": ("run the local in-process conformance profile", benchmark_main),
    "assess": ("offline aggregate-only pilot assessment", assess_main),
    "audit-verify": ("verify a WORM audit log", audit_verify_main),
    "audit-checkpoint": ("checkpoint and sign closed audit chains", audit_checkpoint_main),
    "audit-checkpoint-verify": ("verify a signed checkpoint", checkpoint_verify_main),
    "check-policies": ("check a policies file as the start does", check_policies_main),
    "delete-values": ("delete the stored values of one session", delete_values_main),
    "compliance-report": ("build a compliance evidence pack", compliance_report_main),
    "subscribe": ("sign up for security announcements (asks first)", subscribe_main),
    "adopters": ("how to add yourself to the list of users", adopters_main),
}
OPERATOR_COMMANDS = tuple(SUBCOMMANDS)


def subcommand_help() -> str:
    """The subcommand list for --help, one line each."""
    lines = ["Subcommands:"]
    lines += [f"  {name:<25} {text}" for name, (text, _) in SUBCOMMANDS.items()]
    lines.append("")
    lines.append("Run `llm-shield-proxy <subcommand> --help` for a subcommand's options.")
    return "\n".join(lines)


_OPERATOR_HELP = f"""llm-shield-proxy: streaming privacy gateway

{subcommand_help()}

Anything else is passed to the server entry point: `llm-shield-proxy --host 0.0.0.0
--port 8000`.

To measure a streaming gateway -- this one or any other OpenAI-compatible one -- for
raw personal data reaching its upstream, use the neutral harness. It is a separate
distribution so that measuring a gateway never means installing one:

    pip install pii-leak-benchmark
    pii-leak-benchmark --target-base-url http://127.0.0.1:8000/v1
"""


def _help_with_default_settings(argv: Sequence[str]) -> int:
    """The help, when a setting is not valid: with the built-in defaults, away from the settings files."""
    import tempfile

    from llm_shield_proxy.demo import _pop_settings, _setting_names

    start_dir, removed = os.getcwd(), _pop_settings(_setting_names())
    try:
        with tempfile.TemporaryDirectory(prefix="llm-shield-help-") as empty:
            os.chdir(empty)
            try:
                return _dispatch(argv)
            except ValueError:  # the .env file beside the package
                print(_OPERATOR_HELP)
                return 0
            finally:
                os.chdir(start_dir)
    finally:
        os.environ.update(removed)


def main() -> int:
    """Console entry for `llm-shield-proxy`. A rejected setting is one line, and never stops the help."""
    argv = sys.argv[1:]
    try:
        return _dispatch(argv)
    except ValueError as exc:
        # A setting pydantic rejected while the settings loaded: one line per setting,
        # never the value and never a traceback. (ValidationError is a ValueError.)
        from llm_shield_proxy.core.startup_checks import EXIT_BAD_SETTING, validation_error_lines

        if getattr(exc, "title", "") != "Settings" or not hasattr(exc, "errors"):
            raise
        # After a subcommand only its first argument counts: a later one can be for the agent it runs.
        if {"-h", "--help"} & set(argv[1:2] if argv and argv[0] in OPERATOR_COMMANDS else argv):
            return _help_with_default_settings(argv)
        for line in validation_error_lines(exc):
            print(line, file=sys.stderr)
        return EXIT_BAD_SETTING


def _dispatch(argv: Sequence[str]) -> int:
    """Run the subcommand or the server.

    Dispatches operator subcommands BEFORE importing the ASGI entry point, because
    `api/cli.py` imports uvicorn and the settings model at module scope. The gateway
    stack is part of the default install again, so that import normally succeeds; the
    fallback below exists for a partial environment, not for a supported one.
    """
    if argv and argv[0] in OPERATOR_COMMANDS:
        return operator_main(argv)
    try:
        from llm_shield_proxy.api.cli import main as serve_main
    except ImportError:
        # Explain rather than emit a traceback; `--help` still answers, which is what
        # a broken environment is most likely to be asked.
        if not argv or argv[0] in ("-h", "--help"):
            print(_OPERATOR_HELP)
            return 0
        print(
            "This command needs the gateway stack, which is missing from this "
            "environment.\nReinstall it with:  pip install llm-shield-proxy",
            file=sys.stderr,
        )
        return 2
    serve_main()
    return 0


def operator_main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = list(argv if argv is not None else sys.argv[1:])
    if not arguments:
        print(f"Expected a subcommand: {', '.join(OPERATOR_COMMANDS)}", file=sys.stderr)
        return 2
    command, command_args = arguments[0], arguments[1:]
    if command in SUBCOMMANDS:
        from llm_shield_proxy.core.startup_checks import EXIT_BAD_SETTING, StartupRefusal, report_load_problems

        report_load_problems()  # a skipped settings or patterns file is named, as on 1.8.0
        try:
            return SUBCOMMANDS[command][1](command_args)
        except StartupRefusal as refused:
            # Raised while the engine loads (an audit signing key): one line, as at start-up.
            print(str(refused), file=sys.stderr)
            return EXIT_BAD_SETTING
    print(f"Unknown operator subcommand: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    # `python -m llm_shield_proxy.cli <subcommand>` goes through the same dispatcher as
    # the console script, so the two cannot drift.
    sys.exit(main())
