"""CLI Entrypoint for LLM-Shield-Proxy."""

from __future__ import annotations

import argparse
import asyncio
import inspect
import os
import sys
import traceback

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())  # type: ignore

import uvicorn

from llm_shield_proxy.core.config import settings


def main() -> None:
    """Parses command-line arguments and launches the Uvicorn server (or a subcommand)."""
    from llm_shield_proxy.cli import OPERATOR_COMMANDS, operator_main, subcommand_help

    if len(sys.argv) > 1 and sys.argv[1] in OPERATOR_COMMANDS:
        sys.exit(operator_main(sys.argv[1:]))

    parser = argparse.ArgumentParser(
        prog="llm-shield-proxy",
        description="LLM-Shield-Proxy: streaming privacy transformation proxy",
        # The subcommands, so `--help` shows them as well as the server options.
        epilog=subcommand_help(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--host",
        type=str,
        default=settings.HOST,
        help=f"Socket host to bind (default: {settings.HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=settings.PORT,
        help=f"Socket port to bind (default: {settings.PORT})",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=settings.WORKERS,
        help=f"Number of worker processes (default: {settings.WORKERS})",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload for development",
    )
    log_levels = ["critical", "error", "warning", "info", "debug", "trace"]
    parser.add_argument(
        "--log-level",
        type=str,
        default=settings.LOG_LEVEL.lower(),
        choices=log_levels,
        help=f"Logging level (default: {settings.LOG_LEVEL.lower()})",
    )
    parser.add_argument(
        "--tls-cert-file",
        type=str,
        default=settings.TLS_CERT_FILE,
        help="Path to server public certificate for inbound TLS",
    )
    parser.add_argument(
        "--tls-key-file",
        type=str,
        default=settings.TLS_KEY_FILE,
        help="Path to server private key for inbound TLS",
    )
    parser.add_argument(
        "--client-ca-file",
        type=str,
        default=settings.CLIENT_CA_FILE,
        help="Path to CA bundle to verify inbound mTLS clients",
    )
    parser.add_argument(
        "--ca-bundle-file",
        type=str,
        default=settings.CA_BUNDLE_FILE,
        help="Path to custom CA bundle for outbound upstream verification",
    )
    parser.add_argument(
        "--insecure-skip-verify",
        action="store_true",
        default=settings.INSECURE_SKIP_VERIFY,
        help="Bypass outbound upstream certificate validation",
    )

    args = parser.parse_args()
    if args.log_level not in log_levels:  # LOG_LEVEL: argparse checks the option only
        words = ", ".join(f"'{level}'" for level in log_levels[:-1])
        print(
            f"Setting LOG_LEVEL is not valid: Input should be {words} or '{log_levels[-1]}'. "
            "Fix LOG_LEVEL in the environment or the .env file, or unset it to use the default.",
            file=sys.stderr,
        )
        sys.exit(2)

    kwargs = {
        "host": args.host,
        "port": args.port,
        "workers": args.workers,
        "reload": args.reload,
        "log_level": args.log_level,
    }

    if args.tls_cert_file and args.tls_key_file:
        kwargs["ssl_certfile"] = args.tls_cert_file
        kwargs["ssl_keyfile"] = args.tls_key_file
        if args.client_ca_file:
            kwargs["ssl_ca_certs"] = args.client_ca_file
            import ssl
            kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED

    from llm_shield_proxy.core import startup_checks
    from llm_shield_proxy.core.startup_checks import (
        EXIT_BAD_SETTING,
        SHARED_STATE_WARN_HINT,
        URL_CHECK_WARN_HINT,
        StartupRefusal,
        refusal_before_workers,
        refused_at_startup,
        settings_file_refusal,
        shared_state_problem,
        url_setting_problems,
    )
    from llm_shield_proxy.engines.onnx_names import WORKER_PROCESSES

    # For the start-up summary the app logs (one worker: the app runs in this process).
    bind_host = f"[{args.host}]" if ":" in args.host else args.host
    scheme = "https" if "ssl_certfile" in kwargs else "http"
    startup_checks.LISTEN_ADDRESS = f"{scheme}://{bind_host}:{args.port}"

    # A config.yaml or parent-folder .env the load at import rejected (see Settings.reload).
    refusal = settings_file_refusal(settings)
    if refusal:
        print(refusal, file=sys.stderr)
        sys.exit(EXIT_BAD_SETTING)

    problems = url_setting_problems(settings)
    if problems:
        # STARTUP_URL_CHECK=warn: name the problem and start anyway, as 1.8.0 did; requests
        # that need the URL fail when they use it.
        warn_only = settings.STARTUP_URL_CHECK == "warn"
        for problem in problems:
            if warn_only:
                print(f"Warning: {problem}", file=sys.stderr)
            else:
                print(f"{problem} {URL_CHECK_WARN_HINT}", file=sys.stderr)
        if not warn_only:
            sys.exit(EXIT_BAD_SETTING)

    shared_state = shared_state_problem(settings, workers=args.workers)
    if shared_state and settings.SHARED_STATE_CHECK == "refuse":
        print(f"{shared_state} {SHARED_STATE_WARN_HINT}", file=sys.stderr)
        sys.exit(EXIT_BAD_SETTING)
    if args.workers > 1 and not settings.REDIS_URL:
        # Each worker keeps its own vault: a restore that reaches another worker finds no
        # values and the reply keeps the stand-ins. Started anyway, as 1.8.0 did. The app's
        # start-up check warns about EXPECTED_REPLICAS on its own.
        print(
            f"WARNING: {args.workers} worker processes and no REDIS_URL. Each worker keeps its own "
            "stored values, so a reply restored by another worker keeps the stand-ins. Set REDIS_URL "
            "so all workers share one store.",
            file=sys.stderr,
        )

    if args.workers > 1 or args.reload:
        inbound_tls = (args.tls_cert_file, args.tls_key_file, args.client_ca_file) if "ssl_certfile" in kwargs else ()
        refusal = refusal_before_workers(settings, inbound_tls)
        if refusal:
            print(refusal, file=sys.stderr)
            sys.exit(EXIT_BAD_SETTING)

    # SIGTERM drain: uvicorn waits this long for open requests and streams, then cancels
    # them, so a stream that never ends cannot hold the process. The app ends its streams
    # with an error event shortly before (see main.lifespan). Older uvicorn releases do
    # not have the option; they keep their own behaviour.
    if "timeout_graceful_shutdown" in inspect.signature(uvicorn.Config).parameters and settings.DRAIN_TIMEOUT_SECONDS > 0:
        kwargs["timeout_graceful_shutdown"] = settings.DRAIN_TIMEOUT_SECONDS

    # uvicorn runs several workers in processes of their own, and one process with --reload.
    os.environ[WORKER_PROCESSES] = "1" if args.reload else str(args.workers)
    try:
        uvicorn.run("llm_shield_proxy.api.main:app", **kwargs)
    except StartupRefusal as refused:
        # Raised while the app module loads (an audit setting, for example): the same one
        # line as a refusal in the app's start-up. The traceback only at debug level.
        if args.log_level in ("debug", "trace"):
            traceback.print_exc()
        print(str(refused), file=sys.stderr)
        sys.exit(EXIT_BAD_SETTING)
    except SystemExit:
        # The app refused to start and the server has printed the one line saying why.
        if refused_at_startup():
            sys.exit(EXIT_BAD_SETTING)
        raise
    finally:
        os.environ.pop(WORKER_PROCESSES, None)


if __name__ == "__main__":
    main()
