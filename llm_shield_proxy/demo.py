"""`llm-shield-proxy demo` and `llm-shield-proxy redact`: see the proxy work with no provider key.

`demo` starts the real proxy app and a stub provider on 127.0.0.1, in this process, on free
ports, and sends one chat request through the proxy over HTTP, as an application would. It
uses the built-in default settings, not the ones in this folder or the environment, so it
shows what a fresh install catches. Nothing leaves this machine and no file is written
outside a temporary folder, which is removed at the end.

`redact` runs the proxy's own redaction call on one text and prints the result. It reads
the settings the proxy would read when started from this folder. It starts no server.

Both print values only to this terminal. Neither writes a log line with a value in it.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import contextlib
import importlib.util
import io
import json
import logging
import os
import secrets
import socket
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Set, Tuple

QUICK_START_URL = "https://llmshieldproxy.com/docs/proxy"
NAMES_OFF_LINE = (
    "Not caught: people's names. The name model is off (it is off by default), so names reach "
    "the provider unchanged."
)
# Most characters `--text` and `redact` accept: the demo is a look, not a load test.
MAX_TEXT_CHARS = 20_000
TIMED_REQUESTS = 5

EXIT_OK = 0
EXIT_CHECK_FAILED = 1
EXIT_COULD_NOT_RUN = 2


def sample_values() -> List[Tuple[str, str]]:
    """The values in the built-in sample and their types. The key is built at run time."""
    return [
        ("EMAIL", "jane.doe@example.com"),
        ("PHONE", "+1 415 555 0123"),
        ("CREDIT_CARD", "4111 1111 1111 1111"),
        ("AWS_API_KEY", "AKIA" + "IOSFODNN7" + "EXAMPLE"),
    ]


def sample_text() -> str:
    """The built-in sample, holding every value of sample_values()."""
    email, phone, card, key = (value for _type, value in sample_values())
    return f"Please reply to {email} or call {phone}. My card is {card} and the deploy key is {key}."


def _quiet_logging() -> None:
    """Warnings the app logs at start-up are for a server operator, not for this command."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(logging.ERROR)
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.ERROR)


def _setting_names() -> Set[str]:
    """The names of the proxy's settings, read from the source of the settings model.

    Read without importing the model: the import reads and checks the environment, so a
    setting the demo does not use could stop it.
    """
    spec = importlib.util.find_spec("llm_shield_proxy.core.config")
    if spec is None or not spec.origin or not spec.origin.endswith(".py"):
        return set()
    tree = ast.parse(Path(spec.origin).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Settings":
            return {
                stmt.target.id.upper()
                for stmt in node.body
                if isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and not stmt.target.id.startswith("_")
            }
    return set()


def _pop_settings(names: Set[str]) -> Dict[str, str]:
    return {key: os.environ.pop(key) for key in list(os.environ) if key.upper() in names}


def _use_default_settings(overrides: Dict[str, Any], removed: Dict[str, str]) -> None:
    """Replace the live settings with the built-in defaults plus `overrides`.

    The environment's proxy settings are taken out of this process's environment and put
    in `removed`, so nothing that reads the environment later sees them either. They are
    taken out before the settings model is first imported, so one that is not valid cannot
    stop the demo.
    """
    removed.update(_pop_settings(_setting_names()))
    from llm_shield_proxy.core import config

    removed.update(_pop_settings({name.upper() for name in config.Settings.model_fields}))
    fresh = config.Settings(_env_file=None, **overrides)  # type: ignore[call-arg]
    config._global_settings.use_settings_of(fresh)


def _local_no_proxy() -> None:
    """Requests to 127.0.0.1 must not go through an HTTP proxy set in the environment."""
    current = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    extra = "127.0.0.1,localhost"
    os.environ["NO_PROXY"] = f"{current},{extra}" if current else extra


def _printable_output() -> None:
    """Show a character the terminal's encoding lacks as `?` instead of stopping the command."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")


def _print_validation_error(error: ValueError) -> None:
    from llm_shield_proxy.core.startup_checks import validation_error_lines

    for line in validation_error_lines(error):
        print(line, file=sys.stderr)


def _bind_free_port() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    return sock


def _content_of(payload: Any) -> str:
    """The text of the last user message in a chat request body."""
    try:
        content = payload["messages"][-1]["content"]
    except (KeyError, IndexError, TypeError):
        return ""
    return content if isinstance(content, str) else json.dumps(content)


def _stub_provider(received: List[bytes]) -> Any:
    """A provider that answers with the text it was sent, so the reply holds the stand-ins."""
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, StreamingResponse
    from starlette.routing import Route

    async def chat(request: Request) -> Any:
        body = await request.body()
        received.append(body)
        payload = json.loads(body)
        reply = "The provider read: " + _content_of(payload)
        if not payload.get("stream"):
            message = {"role": "assistant", "content": reply}
            return JSONResponse(
                {
                    "id": "chatcmpl-demo",
                    "object": "chat.completion",
                    "created": 0,
                    "model": "demo",
                    "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                }
            )

        async def events() -> AsyncIterator[str]:
            # Small pieces, so a stand-in is split across stream events.
            for start in range(0, len(reply), 7):
                delta = {"content": reply[start : start + 7]}
                chunk = {"id": "chatcmpl-demo", "object": "chat.completion.chunk", "created": 0,
                         "model": "demo", "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
                yield f"data: {json.dumps(chunk)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(events(), media_type="text/event-stream")

    return Starlette(routes=[Route("/v1/chat/completions", chat, methods=["POST"])])


async def _start(app: Any, sock: socket.socket) -> Tuple[Any, "asyncio.Task[None]"]:
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, log_config=None, log_level="error", access_log=False, lifespan="on"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started and not task.done():
        await asyncio.sleep(0.02)
    return server, task


def _error_message(response: Any) -> str:
    """The proxy's own error text. It names a setting, never a value from the request."""
    try:
        return str(response.json()["error"]["message"])
    except (ValueError, KeyError, TypeError):
        return "no error message"


def _reached(value: str, bodies: List[bytes]) -> bool:
    """Whether `value` is in what the provider received, raw or decoded, or as its digits alone."""
    texts = [body.decode("utf-8", "replace") for body in bodies]
    texts += [_content_of(json.loads(body)) for body in bodies]
    forms = {value}
    digits = "".join(ch for ch in value if ch.isdigit())
    if len(digits) >= 8:
        forms.add(digits)
    return any(form in text for form in forms for text in texts)


def _reply_text(response: Any, stream: bool) -> str:
    if not stream:
        return str(response.json()["choices"][0]["message"].get("content") or "")
    pieces: List[str] = []
    for line in response.text.splitlines():
        if not line.startswith("data:") or line.strip() == "data: [DONE]":
            continue
        try:
            choices = json.loads(line[5:]).get("choices") or [{}]
        except ValueError:
            continue
        pieces.append(str((choices[0].get("delta") or {}).get("content") or ""))
    return "".join(pieces)


async def _run(text: str, stream: bool, client_key: str, received: List[bytes],
               proxy_sock: socket.socket, stub_sock: socket.socket) -> Dict[str, Any]:
    import httpx

    stub_server, stub_task = await _start(_stub_provider(received), stub_sock)
    from llm_shield_proxy.api.main import app as proxy_app

    proxy_server, proxy_task = await _start(proxy_app, proxy_sock)
    try:
        if not proxy_server.started or not stub_server.started:
            raise RuntimeError("the proxy did not start")
        proxy_url = "http://127.0.0.1:%d/v1/chat/completions" % proxy_sock.getsockname()[1]
        stub_url = "http://127.0.0.1:%d/v1/chat/completions" % stub_sock.getsockname()[1]
        body = {"model": "demo", "stream": stream, "messages": [{"role": "user", "content": text}]}
        headers = {"Authorization": f"Bearer {client_key}"}
        async with httpx.AsyncClient(trust_env=False, timeout=30) as client:
            response = await client.post(proxy_url, json=body, headers=headers)
            if response.status_code != 200:
                raise RuntimeError(f"the proxy answered HTTP {response.status_code}: {_error_message(response)}")
            result: Dict[str, Any] = {
                "provider_received": _content_of(json.loads(received[-1])),
                "app_got": _reply_text(response, stream),
            }
            through_proxy = list(received)

            async def timed(url: str) -> float:
                started = time.perf_counter()
                (await client.post(url, json=body, headers=headers)).raise_for_status()
                return (time.perf_counter() - started) * 1000

            direct = [await timed(stub_url) for _ in range(TIMED_REQUESTS)]
            first_timed = len(received)
            proxied = [await timed(proxy_url) for _ in range(TIMED_REQUESTS)]
            through_proxy += received[first_timed:]
        # Only what came through the proxy is checked: the timing baseline went to the stub direct.
        result["provider_bodies"] = through_proxy
        result["added_ms"] = round(max(0.0, statistics.median(proxied) - statistics.median(direct)), 1)
        return result
    except httpx.HTTPError as exc:
        raise RuntimeError(f"a request on this machine failed ({type(exc).__name__})") from None
    finally:
        for server in (proxy_server, stub_server):
            server.should_exit = True
        await asyncio.gather(proxy_task, stub_task, return_exceptions=True)


def build_demo_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy demo",
        description=(
            "Send one chat request through the proxy to a stub provider on this machine, and show "
            "what the app sent, what the provider received and what the app got back. Uses the "
            "default settings. Needs no provider key and sends nothing off this machine. "
            "Exit status 0 means every value in the sample was replaced and restored; with "
            "--text, every value the defaults found."
        ),
    )
    parser.add_argument("--text", default=None, help="Your own sentence to send instead of the sample.")
    parser.add_argument("--stream", action="store_true", help="Ask for a streamed reply.")
    parser.add_argument("--json", action="store_true", help="Print one JSON object instead of text.")
    return parser


def demo_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_demo_parser().parse_args(argv)
    _printable_output()
    text = sample_text() if args.text is None else args.text
    if not text.strip() or len(text) > MAX_TEXT_CHARS:
        print(f"Give a --text of 1 to {MAX_TEXT_CHARS} characters.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN

    out = sys.stdout
    _quiet_logging()
    _local_no_proxy()
    client_key = "demo-client-" + secrets.token_hex(8)
    proxy_sock, stub_sock = _bind_free_port(), _bind_free_port()
    received: List[bytes] = []
    start_dir = os.getcwd()
    removed: Dict[str, str] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="llm-shield-demo-") as work_dir:
            # The proxy reads policies.yaml and watches for settings files in its working folder.
            os.chdir(work_dir)
            try:
                _use_default_settings({
                    "VALID_VIRTUAL_KEYS": client_key,
                    "UPSTREAM_BASE_URL": "http://127.0.0.1:%d" % stub_sock.getsockname()[1],
                    "UPSTREAM_API_KEY": "demo-provider-" + secrets.token_hex(8),
                    "ENABLE_EXT_PROC": False,
                    "ANONYMOUS_USAGE_TRACKING": False,
                    "TELEMETRY_ENABLED": False,
                }, removed)
                # The app prints its start-up block and audit records to stdout: keep them
                # out of this command's output.
                with contextlib.redirect_stdout(io.StringIO()):
                    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, pii_engine

                    # Charged to a scan budget of its own, as request text is.
                    found = pii_engine.detect_spans(normalize_and_desmuggle(text))
                    result = asyncio.run(_run(text, args.stream, client_key, received, proxy_sock, stub_sock))
                    names_on = pii_engine.name_redaction_active
            finally:
                os.chdir(start_dir)
    except (RuntimeError, OSError) as exc:
        print(f"The demo could not run: {exc}.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    except ValueError as exc:
        # A setting in the environment or a .env file that the settings model rejects while
        # it loads, before the demo can set the defaults: one line per setting, no value.
        if not hasattr(exc, "errors"):
            raise
        _print_validation_error(exc)
        return EXIT_COULD_NOT_RUN
    finally:
        os.environ.update(removed)
        proxy_sock.close()
        stub_sock.close()

    # The sample's values are known, so each is checked by itself: a broken default pattern
    # must fail the demo, not shorten the list it checks. For the user's own text only what
    # the defaults found can be checked.
    if args.text is None:
        expected = sample_values()
    else:
        expected = [(entity_type, value) for _start_at, _end, entity_type, value in found]
    checks = []
    for entity_type, value in expected:
        checks.append({
            "type": entity_type,
            "absent_at_provider": not _reached(value, result["provider_bodies"]),
            "restored": value in result["app_got"],
        })
    passed = all(c["absent_at_provider"] and c["restored"] for c in checks)

    report = {
        "app_sent": text,
        "provider_received": result["provider_received"],
        "app_got": result["app_got"],
        "stream": args.stream,
        "values": checks,
        "names_detected": names_on,
        "added_ms_median": result["added_ms"],
        "timed_requests": TIMED_REQUESTS,
        "passed": passed,
        "next": QUICK_START_URL,
    }
    if args.json:
        print(json.dumps(report, indent=2), file=out)
        return EXIT_OK if passed else EXIT_CHECK_FAILED

    print(_human_report(report), file=out)
    return EXIT_OK if passed else EXIT_CHECK_FAILED


def _human_report(report: Dict[str, Any]) -> str:
    lines = [
        "Your app sent:",
        f"  {report['app_sent']}",
        "",
        "The provider received:",
        f"  {report['provider_received']}",
        "",
        "Your app got back" + (" (streamed):" if report["stream"] else ":"),
        f"  {report['app_got']}",
        "",
    ]
    checks = report["values"]
    if not checks:
        lines.append("The default settings caught nothing in this text, so it was sent unchanged.")
    for check in checks:
        if check["absent_at_provider"] and check["restored"]:
            lines.append(f"  {check['type']:<14} replaced before the provider, restored for the app")
        else:
            lines.append(f"  {check['type']:<14} CHECK FAILED: {'reached the provider' if not check['absent_at_provider'] else 'not restored'}")
    if not report["names_detected"]:
        lines.append(NAMES_OFF_LINE)
    lines.append(
        f"Time the proxy added: {report['added_ms_median']} ms per request "
        f"(median of {report['timed_requests']} requests, this machine, local stub provider)."
    )
    lines.append(f"Next: put it in front of your provider, see {report['next']}")
    return "\n".join(lines)


# ---- redact ---------------------------------------------------------------------------


class _CountingVault:
    """Counts each value the engine replaces, by type; the vault mints the stand-in."""

    def __init__(self, vault: Any) -> None:
        self._vault = vault
        self.counts: Dict[str, int] = {}

    def get_or_create_token(self, original_val: str, entity_type: str) -> str:
        self.counts[entity_type] = self.counts.get(entity_type, 0) + 1
        return self._vault.get_or_create_token(original_val, entity_type)


def build_redact_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy redact",
        description=(
            "Print TEXT as the provider would receive it, and what was found by type. Uses the "
            "settings the proxy reads when started from this folder. Starts no server and needs "
            "no key. Reads standard input when TEXT is not given."
        ),
    )
    parser.add_argument("text", nargs="?", default=None, help="The text to redact.")
    parser.add_argument("--json", action="store_true", help="Print one JSON object instead of text.")
    return parser


def _vault_for_default_mode() -> Any:
    """The vault the proxy uses for a request with no masking-mode header."""
    from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
    from llm_shield_proxy.engines.masking import HmacVault, MaskingMode, ScrubVault, resolve_masking_mode
    from llm_shield_proxy.engines.vault import Vault

    mode = resolve_masking_mode(None)
    if mode == MaskingMode.STATELESS_CRYPTO:
        return StatelessCryptoVault("redact-command", None)
    if mode == MaskingMode.SCRUB:
        return ScrubVault()
    if mode == MaskingMode.HMAC:
        return HmacVault()
    return Vault(virtual_key_id="redact-command", synthetic=mode != MaskingMode.STRUCTURAL_TAG)


def redact_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_redact_parser().parse_args(argv)
    _printable_output()
    text = args.text if args.text is not None else sys.stdin.read(MAX_TEXT_CHARS + 1)
    if len(text) > MAX_TEXT_CHARS:
        print(f"The text is longer than {MAX_TEXT_CHARS} characters.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN

    _quiet_logging()
    try:
        from llm_shield_proxy.core.config import settings
    except ValueError as exc:
        # As the proxy's start-up does: one line per setting, never a value or a traceback.
        if not hasattr(exc, "errors"):
            raise
        _print_validation_error(exc)
        return EXIT_COULD_NOT_RUN
    from llm_shield_proxy.core.startup_checks import settings_file_refusal

    refusal = settings_file_refusal(settings)
    if refusal:
        print(refusal, file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    from llm_shield_proxy.engines.pii_engine import pii_engine

    # The same rule as the proxy's start-up: custom patterns that did not load stop it.
    problem = pii_engine.custom_regex_problem
    if problem and settings.CUSTOM_REGEX_ON_ERROR != "warn":
        print(f"{problem} Fix the file, or set CUSTOM_REGEX_ON_ERROR=warn to go on without it.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    if problem:
        print(f"{problem} Going on without the patterns that did not load (CUSTOM_REGEX_ON_ERROR=warn).", file=sys.stderr)
    if pii_engine.name_model_problem:
        print(pii_engine.name_model_problem, file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    # REDACTION_ALLOW_VALUES and REDACTION_DISABLED_TYPES apply here as in the proxy.
    from llm_shield_proxy.core.startup_checks import redaction_choices_check

    refusal, warning = redaction_choices_check(settings, pii_engine)
    if refusal:
        print(refusal, file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    if warning:
        print(warning, file=sys.stderr)

    vault = _CountingVault(_vault_for_default_mode())
    # The proxy's call for one text, with the profile a key without its own profile gets.
    from llm_shield_proxy.engines.pii_engine import NameModelFailed, ScanBudgetExceeded, scan_limit_setting

    try:
        # Charged to PAYLOAD_MAX_SCAN_CHARS, as the proxy charges a request.
        redacted = pii_engine.redact_text(text, vault, active_profile=pii_engine.get_profile("redact-command"))  # type: ignore[arg-type]
    except ScanBudgetExceeded as exc:
        print(f"The text is longer than {scan_limit_setting(exc.limit)}={exc.limit} allows one request to scan.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    except NameModelFailed as exc:
        print(f"The local name model (ONNX_MODEL_PATH) failed ({exc}), so nothing was redacted.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    names_on = pii_engine.name_redaction_active

    if args.json:
        print(json.dumps({"text": redacted, "found": vault.counts, "names_detected": names_on}, indent=2))
        return EXIT_OK
    print(redacted)
    print()
    if vault.counts:
        print(f"{'Found':<20} Count")
        for entity_type, count in sorted(vault.counts.items()):
            print(f"{entity_type:<20} {count}")
    else:
        print("Nothing found.")
    if not names_on:
        print(NAMES_OFF_LINE)
    files = settings.settings_files_read
    print(f"Settings files read: {', '.join(files) if files else 'none (defaults)'}")
    return EXIT_OK
