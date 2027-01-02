"""LLM-Shield Proxy application gateway.

Redacts protected values from requests and rehydrates them in responses.
"""

from __future__ import annotations

import asyncio
import functools
import random
import sys
import threading

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())  # type: ignore

import datetime
import email.utils
import ipaddress
import json
import logging
import math
import os
import re
import socket
import ssl
import time
import uuid
from collections import OrderedDict
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Callable, Coroutine, Dict, Iterator, List, Optional, Set, Tuple, Union
from urllib.parse import ParseResult, urlparse

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response, WebSocket
from fastapi.responses import JSONResponse, StreamingResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from llm_shield_proxy.adapters.anthropic_adapter import AnthropicAdapter, ToolConversionError, refusal_message
from llm_shield_proxy.adapters.provider_factory import is_anthropic_host, resolve_provider
from llm_shield_proxy.api import (
    bedrock_sigv4,
    earlier_turns,
    file_upload,
    previous_turns,
    provider_routes,
    session_vaults,
    stored_replies,
    upstream_io,
    websocket_refusal,
)
from llm_shield_proxy.api.cors import apply_cors_headers, preflight_response
from llm_shield_proxy.api.guard_router import guard_router, key_header_for_log, note_refused_key
from llm_shield_proxy.api.health import health_router
from llm_shield_proxy.api.mcp_router import mcp_router, warn_if_mcp_policy_is_empty_at_startup
from llm_shield_proxy.api.upstream_credential import (
    KEY_HEADERS,
    VIRTUAL_KEY_HEADER,
    carries_claude_login,
    no_usable_login_message,
    provider_key_header,
    put_provider_key,
)
from llm_shield_proxy.api.upstream_io import client_api_format, error_body
from llm_shield_proxy.api.webhook import webhook_router
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import LOADED_FOR_PYTHON_CALL, request_policy_ctx, settings
from llm_shield_proxy.core.startup_checks import (
    StartupRefusal,
    StartupRefusalReporter,
    check_before_serving,
    extra_providers_refusal,
    on_egress_gateway,
    startup_summary,
)
from llm_shield_proxy.engines import query_scan, request_scan, url_scan
from llm_shield_proxy.engines.header_scan import is_credential_header
from llm_shield_proxy.engines.pii_engine import (
    pii_engine,
    request_scan_budget,
)
from llm_shield_proxy.engines.request_scan import CLIENT_SHAPE_ERRORS
from llm_shield_proxy.engines.vault import VaultStore, vault_store
from llm_shield_proxy.middleware.fresh_request import FreshRequest
from llm_shield_proxy.observability.audit import AuditLogger, audit_router, route_rule_ctx, upstream_provider_ctx
from llm_shield_proxy.observability.hpack_log_guard import silence_hpack_logs
from llm_shield_proxy.observability.log_safety import (
    error_frames,
    install_error_type_filter,
    install_httpx_url_filter,
    url_origin,
)
from llm_shield_proxy.observability.metrics import (
    llm_shield_latency_seconds_bucket,
    llm_shield_requests_total,
    llm_shield_sse_active_streams,
)
from llm_shield_proxy.observability.telemetry_dispatcher import dispatch_telemetry
from llm_shield_proxy.observability.tracing import framework_telemetry_off, propagator, tracer
from llm_shield_proxy.observability.usage_meter import UsageMeter, usage_format
from llm_shield_proxy.security.canary import body_holds_canary, json_holds_canary, reply_may_be_text
from llm_shield_proxy.security.circuit_breaker import (
    CircuitBreakerTrippedException,
    StreamAnswer,
    breaker_applies,
    digest_key,
    record_breaker_step,
    record_step_answered,
)
from llm_shield_proxy.security.credentials import match_configured_key, secrets_equal
from llm_shield_proxy.security.egress_guard import check_authority, is_public_ip, port_is_plain

# Re-exported: existing importers of these names from main keep working.
from llm_shield_proxy.security.key_fingerprint import (
    _get_vkid_from_hash as _get_vkid_from_hash,
)
from llm_shield_proxy.security.key_fingerprint import (
    get_virtual_key_id as get_virtual_key_id,
)
from llm_shield_proxy.security.tool_rbac import (
    BasePolicyResolver,
    BoundedLockMap,
    build_policy_resolver,
)
from llm_shield_proxy.security.watermark import generate_watermark_text
from llm_shield_proxy.streaming.json_rpc import json_rpc_restorer
from llm_shield_proxy.streaming.logprobs import LOGPROB_KEYS, token_text
from llm_shield_proxy.streaming.native_formats import (
    OLLAMA,
    native_reply_format,
    native_reply_shaped,
    native_reply_streams,
    rehydrate_native_stream,
    restore_native_reply,
)
from llm_shield_proxy.streaming.provider_values import ROOT, Place, reply_place
from llm_shield_proxy.streaming.reply_restore import ReplyTooDeep, check_reply_depth, restore_reply
from llm_shield_proxy.streaming.reply_scan import ReplyScanFailed
from llm_shield_proxy.streaming.streaming import (
    CanaryTripped,
    StreamCapacityExceeded,
    redact_model_originated_text,
    redact_model_originated_tree,
    rehydrate_sse_stream,
    sealed_keys,
)

if LOADED_FOR_PYTHON_CALL:
    # The settings were loaded without the environment, and the session store and the detectors were made
    # from them. Serving on that would leave out the operator's keys, Redis and patterns.
    raise RuntimeError(
        "The proxy cannot start in a process that made a llm_shield_proxy.Shield first, because its settings were "
        "not read. Run the proxy in a process of its own, or import llm_shield_proxy.api.main before the first Shield()."
    )

logger = logging.getLogger(__name__)
# httpx logs each provider call with its full URL; keep the origin only.
install_httpx_url_filter()
install_error_type_filter()

# hpack logs decoded header values (the :path query and x-goog-api-key) at DEBUG.
silence_hpack_logs()

APP_VERSION = "1.17.0"


class AppState:
    is_draining: bool = False
    # Set when SIGTERM or SIGINT arrives, before uvicorn starts its drain: /readyz answers 503.
    shutdown_requested: bool = False
    active_requests: int = 0
    active_requests_lock: threading.Lock = threading.Lock()
    shutdown_event: Optional[asyncio.Event] = None
    background_tasks: Set[asyncio.Task] = set()

    def spawn_background_task(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task:
        """Schedule a fire-and-forget task, keeping a strong reference to prevent garbage collection."""
        task = asyncio.create_task(coro)
        self.background_tasks.add(task)
        task.add_done_callback(self.background_tasks.discard)
        return task


app_state = AppState()


_SAFE_REQUEST_ID_PATTERN = re.compile(r"^[a-zA-Z0-9\-_.:]{1,64}$")


def _is_safe_ip(ip_str: str) -> bool:
    """Check if IP is public using the shared egress denylist to prevent SSRF."""
    return is_public_ip(ip_str)


async def _resolve_and_validate_hostname(hostname: str) -> tuple[bool, Optional[str]]:
    """Async DNS resolution via executor."""
    if not hostname:
        return False, None
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.run_in_executor(None, socket.getaddrinfo, hostname, None)
    except (OSError, UnicodeError):  # UnicodeError: an empty or too long label
        return False, None

    if not infos:
        return False, None

    resolved_ip = None
    for family, _, _, _, sockaddr in infos:
        ip_candidate = str(sockaddr[0])
        if not _is_safe_ip(ip_candidate):
            return False, None
        if resolved_ip is None:
            resolved_ip = ip_candidate

    return True, resolved_ip


async def _resolve_internal_hostname(hostname: str) -> Optional[str]:
    """Async DNS resolution for trusted internal gateways. Raises the resolver's error."""
    if not hostname:
        return None
    loop = asyncio.get_running_loop()
    infos = await loop.run_in_executor(None, socket.getaddrinfo, hostname, None)

    if not infos:
        return None

    # Return the first resolved IP without SSRF restriction
    for family, _, _, _, sockaddr in infos:
        ip_candidate = str(sockaddr[0])
        return ip_candidate
    return None


async def _egress_gateway_base(setting: str, url: str) -> Optional[Tuple[str, str, Optional[str]]]:
    """How AIR_GAPPED_MODE dials a URL on the egress gateway: (base URL, Host header, TLS name).

    The base names the gateway's resolved address, so nothing resolves the name again. None,
    with one warning naming `setting`, when the name does not resolve: it is then not dialled. The
    gateway may be on a private address. A user and password in the URL stay in the base, for
    httpx to send as Basic authorization, and out of the Host header.
    """
    parsed = urlparse(url)
    user, at, host = parsed.netloc.rpartition("@")
    reason = "no address"
    try:
        resolved_ip = await _resolve_internal_hostname(parsed.hostname or "")
    except (OSError, UnicodeError) as exc:
        resolved_ip, reason = None, type(exc).__name__
    if not resolved_ip:
        logger.warning("The host name in %s did not resolve (%s); it is not called", setting, reason)
        return None
    ip_str = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
    port_str = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{user}{at}{ip_str}{port_str}{parsed.path}", host, parsed.hostname


def _parse_client_base_url(value: str) -> Optional[ParseResult]:
    """A client's base URL, parsed, or None when its host or port is malformed."""
    try:
        parsed = urlparse(value)
        parsed.port  # parses the port; a malformed one raises here, not later
        check_authority(parsed.netloc)
        if "[" in parsed.netloc:
            ipaddress.IPv6Address(parsed.hostname or "")  # not RFC 3986's `v1.x`
        if not port_is_plain(parsed.netloc):
            return None
    except ValueError:
        return None
    # The host goes into the Host header, which takes ASCII only (an IDN in its punycode form).
    return parsed if parsed.netloc.isascii() else None


def _refused_destination(status_code: int, message: str, error_type: str = "security_error") -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": {"message": message, "type": error_type}})


async def _client_destination(
    header: str, value: str, kind: str, egress_gateway_url: Optional[str]
) -> Union[Tuple[ParseResult, str], JSONResponse]:
    """A base URL the client sent in `header`: (the parsed URL, its origin on the checked address).

    Or the refusal, which never repeats the value. The origin names the resolved IP, so nothing
    resolves the name again. `kind` ("upstream", "fallback") is the word the 403 uses.
    """
    if egress_gateway_url:
        return _refused_destination(
            403,
            f"{header} is not available: with AIR_GAPPED_MODE on, every request goes "
            "through the egress gateway. Remove the header.",
        )
    parsed = _parse_client_base_url(value)
    if parsed is None or parsed.scheme not in ("http", "https") or not parsed.hostname:
        return _refused_destination(403, f"Forbidden {kind} hostname")
    if "@" in parsed.netloc:
        return _refused_destination(
            400, f"{header} may not contain a user name or password (user:password@host).", "invalid_request_error"
        )
    is_safe, resolved_ip = await _resolve_and_validate_hostname(parsed.hostname)
    if not is_safe or not resolved_ip:
        return _refused_destination(403, f"Forbidden {kind} hostname")
    ip_str = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
    port_str = f":{parsed.port}" if parsed.port else ""
    return parsed, f"{parsed.scheme}://{ip_str}{port_str}"


def build_upstream_client() -> httpx.AsyncClient:
    """Construct the shared upstream HTTP client. Centralized to prevent HTTP/2 downgrade bugs."""
    verify: bool | str | ssl.SSLContext = True
    if settings.INSECURE_SKIP_VERIFY:
        verify = False
    elif settings.CA_BUNDLE_FILE:
        verify = settings.CA_BUNDLE_FILE
    elif settings.ENABLE_MTLS and settings.SSL_CA_BUNDLE_PATH:
        verify = settings.SSL_CA_BUNDLE_PATH

    cert = None
    if settings.OUTBOUND_CLIENT_CERT and settings.OUTBOUND_CLIENT_KEY:
        cert = (settings.OUTBOUND_CLIENT_CERT, settings.OUTBOUND_CLIENT_KEY)
    elif settings.ENABLE_MTLS and settings.SSL_CLIENT_CERT_PATH and settings.SSL_CLIENT_KEY_PATH:
        cert = (settings.SSL_CLIENT_CERT_PATH, settings.SSL_CLIENT_KEY_PATH)

    # httpx 0.28 returns early when `verify` is a path and never loads `cert`, so a CA
    # bundle plus a client certificate connected without presenting the certificate and
    # the upstream's mTLS check refused it. Build the context here so both always apply,
    # and so the direct and any proxy transports share the same one.
    if isinstance(verify, str):
        if os.path.isdir(verify):
            context = ssl.create_default_context(capath=verify)
        else:
            context = ssl.create_default_context(cafile=verify)
        if cert is not None:
            context.load_cert_chain(*cert)
        verify, cert = context, None

    return httpx.AsyncClient(
        timeout=httpx.Timeout(
            timeout=settings.HTTP_TIMEOUT_SECONDS,
            connect=settings.HTTP_CONNECT_TIMEOUT_SECONDS,
        ),
        limits=httpx.Limits(
            max_keepalive_connections=settings.HTTP_MAX_KEEPALIVE_CONNECTIONS,
            max_connections=settings.HTTP_MAX_CONNECTIONS,
        ),
        http2=True,
        verify=verify,
        cert=cert,
    )


# The gRPC libraries the Envoy ext_proc listener needs. They are the `ext-proc` extra,
# not base dependencies: betterproto 2 exists only as pre-releases, and uv never takes a
# pre-release for a dependency of a dependency, so a plain `uv pip install
# llm-shield-proxy` backtracked to an old release that did not need it.
_EXT_PROC_MODULES = frozenset({"grpclib", "betterproto"})

# What happened to the listener at startup: running, disabled, not_installed or not_started.
# Reported by /healthz, /readyz and the llm_shield_ext_proc_listener metric.
EXT_PROC_STATES = ("running", "disabled", "not_installed", "not_started")
_ext_proc_state = {"state": "disabled"}


def _set_ext_proc_state(state: str) -> None:
    from llm_shield_proxy.observability.metrics import llm_shield_ext_proc_listener

    _ext_proc_state["state"] = state
    for name in EXT_PROC_STATES:
        llm_shield_ext_proc_listener.labels(state=name).set(1 if name == state else 0)


def ext_proc_state() -> str:
    """The listener's state at startup, for the health endpoints."""
    return _ext_proc_state["state"]


# The socket path the image prepares (Dockerfile: mkdir /var/run/llm-shield).
_DEFAULT_EXT_PROC_SOCK_PATH = "/var/run/llm-shield/ext_proc.sock"
_EXT_PROC_FIX = (
    "Install the listener's libraries with pip install 'llm-shield-proxy[ext-proc]' "
    "(uv: also name \"betterproto>=2.0.0b6\"), or set ENABLE_EXT_PROC=false if no Envoy uses it."
)


def _ext_proc_explicitly_configured() -> bool:
    """The operator set an ext_proc setting: ENABLE_EXT_PROC or EXT_PROC_SOCK_PATH."""
    return bool({"ENABLE_EXT_PROC", "EXT_PROC_SOCK_PATH"} & set(settings.model_fields_set))


def _host_prepared_for_ext_proc() -> bool:
    """The default socket's directory already exists, as in the container image."""
    path = settings.EXT_PROC_SOCK_PATH
    return path == _DEFAULT_EXT_PROC_SOCK_PATH and os.path.isdir(os.path.dirname(path))


def _load_ext_proc() -> Any:
    """The ext_proc server entry point, or None when its libraries are not installed.

    Missing libraries are a startup error when a setting asks for the listener
    (ENABLE_EXT_PROC or EXT_PROC_SOCK_PATH, as the Helm chart and the Envoy examples set).
    Otherwise ENABLE_EXT_PROC is only on by default and a plain `pip install` must still
    start: the state is then reported on /healthz, /readyz and the
    llm_shield_ext_proc_listener metric, and in the start-up summary, with a WARNING when the
    default socket directory exists. That directory is not a setting: up to 1.8.0 it also
    stopped the start, and a directory left by an earlier run refused a plain pip install.
    It is named in the warning.
    """
    try:
        from llm_shield_proxy.api.grpc_service import serve_ext_proc
    except ModuleNotFoundError as exc:
        missing = (exc.name or "").split(".")[0]
        if missing not in _EXT_PROC_MODULES:
            raise
        if _ext_proc_explicitly_configured():
            raise StartupRefusal(
                f"The Envoy ext_proc listener is configured but its gRPC library {missing} is not "
                f"installed. {_EXT_PROC_FIX}"
            ) from exc
        _set_ext_proc_state("not_installed")
        if not _host_prepared_for_ext_proc():
            # Nothing asks for the listener, and most installs serve HTTP only (LiteLLM's
            # guardrail calls /v1/guard/*), so it is a line of the start-up summary, not a
            # warning. /healthz, /readyz and the metric still report not_installed.
            return None
        logger.warning(
            "Envoy ext_proc listener off: ENABLE_EXT_PROC is on by default but its "
            "gRPC library %s is not installed. The HTTP proxy is unaffected. %s The socket "
            "directory %s exists (an earlier run or a container may have made it); if Envoy uses "
            "it, set ENABLE_EXT_PROC=true to make this a startup error.",
            missing,
            _EXT_PROC_FIX,
            os.path.dirname(settings.EXT_PROC_SOCK_PATH),
        )
        return None
    return serve_ext_proc


async def _start_ext_proc(serve_ext_proc: Any, sock_path: str) -> Any:
    import os

    if os.name == "nt":
        return await serve_ext_proc(sock_path)

    sock_dir = os.path.dirname(sock_path)
    # SECURITY: Restrict socket parent dir to proxy/envoy group with sticky bit (1770)
    os.makedirs(sock_dir, mode=0o1770, exist_ok=True)
    os.chmod(sock_dir, 0o1770)  # nosec B103 noqa: S103

    if os.path.exists(sock_path):
        os.unlink(sock_path)

    # SECURITY: Use umask to prevent TOCTOU privilege escalation during socket creation.
    old_umask = os.umask(0o117)  # Inverts to 0o660
    try:
        return await serve_ext_proc(sock_path)
    finally:
        os.umask(old_umask)


def warn_if_no_client_can_authenticate() -> None:
    """Say at startup that every request will 401, instead of leaving it to the first caller."""
    if (
        settings.valid_virtual_keys_set
        or settings.ENABLE_OPEN_BYOK_PASSTHROUGH
        or settings.OVERRIDE_CLIENT_AUTH
    ):
        return
    logger.warning(
        "VALID_VIRTUAL_KEYS is empty, so every proxied request will be rejected with 401. "
        "Set VALID_VIRTUAL_KEYS to a comma-separated list of client keys and send one as "
        "the bearer token."
    )


# Streams and requests still open this many seconds before DRAIN_TIMEOUT_SECONDS ends are
# stopped by the proxy, so their clients get an error event or a 503 rather than a cut
# connection when uvicorn cancels what is left.
_DRAIN_STOP_MARGIN_SECONDS = 2.0


def _begin_drain(loop: asyncio.AbstractEventLoop) -> None:
    """SIGTERM or SIGINT arrived: report not ready, and plan the end of open exchanges."""
    if app_state.shutdown_requested:
        return
    app_state.shutdown_requested = True
    if settings.DRAIN_TIMEOUT_SECONDS <= 0:
        return  # no drain limit: open exchanges run to their end
    delay = max(0.0, settings.DRAIN_TIMEOUT_SECONDS - _DRAIN_STOP_MARGIN_SECONDS)

    def stop_open_exchanges() -> None:
        stopped = upstream_io.stop_all_exchanges()
        if stopped:
            logger.warning("Drain time is up: stopped %d open upstream exchange(s) with an error", stopped)

    loop.call_soon_threadsafe(loop.call_later, delay, stop_open_exchanges)


def _watch_for_shutdown_signals(loop: asyncio.AbstractEventLoop) -> None:
    """Runs `_begin_drain` when SIGTERM or SIGINT arrives, then the server's own handler.

    uvicorn installs Python-level handlers for both signals before the app starts and
    restores the originals when it exits; this wraps them. Off the main thread, or when
    the current handler is not a Python function, nothing is changed.
    """
    import signal

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            previous = signal.getsignal(signum)
        except ValueError:
            return
        if not callable(previous):
            continue

        def on_signal(received: int, frame: Any, previous: Any = previous) -> None:
            _begin_drain(loop)
            previous(received, frame)

        try:
            signal.signal(signum, on_signal)
        except ValueError:  # not the main thread
            return


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Manage app lifecycle, HTTP pools, and background watchers."""
    import os

    app_state.is_draining = False
    app_state.shutdown_requested = False
    app_state.shutdown_event = asyncio.Event()

    # A settings file rejected at import, custom patterns that did not load: stop here.
    check_before_serving(settings)

    # Snapshot ENABLE_EXT_PROC to prevent mid-startup race conditions from hot reloads.
    enable_ext_proc = settings.ENABLE_EXT_PROC
    if not enable_ext_proc:
        _set_ext_proc_state("disabled")
    serve_ext_proc = _load_ext_proc() if enable_ext_proc else None
    if serve_ext_proc is None:
        enable_ext_proc = False
    from llm_shield_proxy.security.fips_kat import run_fips_kat_self_test
    from llm_shield_proxy.security.vault_client import vault_provider

    if not run_fips_kat_self_test():
        if settings.FIPS_STRICT_MODE:
            logging.getLogger("llm_shield.audit").critical(
                "FIPS 140-3 Cryptographic Integrity Self-Test Failed. Halting."
            )
            raise StartupRefusal(
                "The FIPS 140-3 cryptographic self-test failed, and FIPS_STRICT_MODE is on. "
                "Reinstall the cryptography package and its OpenSSL, then start again."
            )
        else:
            logging.getLogger("llm_shield.audit").critical(
                "FIPS 140-3 KAT Failed, but FIPS_STRICT_MODE=False. Continuing."
            )

    AuditLogger.log_startup_event()

    warn_if_no_client_can_authenticate()

    if settings.TELEMETRY_ENDPOINT_URL and not settings.TELEMETRY_ENABLED:
        # uvicorn.error has a handler under the default log config; this module's logger does not.
        logging.getLogger("uvicorn.error").info(
            "TELEMETRY_ENDPOINT_URL is set but TELEMETRY_ENABLED is false: nothing is sent to it. "
            "Set TELEMETRY_ENABLED=true to send traces and usage counts there."
        )

    if settings.SHIELD_FAILURE_MODE == "FAIL_OPEN":
        from_profile = "SHIELD_FAILURE_MODE" not in settings.model_fields_set
        source = f"SHIELD_PROFILE={settings.SHIELD_PROFILE}" if from_profile else "SHIELD_FAILURE_MODE"
        logger.warning(
            "WARNING: FAIL_OPEN is on (%s). When the scan of a request fails, the request gets one simpler scan "
            "and is forwarded. If that scan fails too, the request is refused with HTTP 503. When the scan of a "
            "reply fails, the reply is sent on unscanned. Personal data can reach the provider or the client.",
            source,
        )

    if settings.ENABLE_VAULT_SECRETS:
        try:
            await vault_provider.fetch_secrets()
            vault_provider.start_background_refresh()
        except Exception as e:
            # The client's own setting errors are fixed texts; for anything else only the type,
            # as the client logs it, so no reply from Vault is printed.
            reason = type(e).__name__
            if isinstance(e, ValueError):
                reason += ": " + " ".join(str(e).split())
            raise StartupRefusal(
                f"Could not load the secrets from Vault at start-up ({reason}). "
                "Fix the VAULT_ settings, or set ENABLE_VAULT_SECRETS=false if Vault is not used."
            ) from e
        refusal = extra_providers_refusal(settings, vault_was_read=True)
        if refusal:
            raise StartupRefusal(refusal)

    # Checked again here for a list that came from Vault. One in the settings was checked when it was read.
    from llm_shield_proxy.engines import stored_values

    if refusal := stored_values.refusal():
        raise StartupRefusal(refusal)

    # A published or trivial SHIELD_ENCRYPTION_KEY stops startup (after Vault secrets load,
    # which can supply the key).
    from llm_shield_proxy.engines.crypto_vault import enforce_encryption_key_policy

    enforce_encryption_key_policy()

    if settings.WORKERS > 1:
        logger.warning(
            "SIGTERM graceful drain (active_requests counter) is process-local "
            "and does not coordinate across %d worker processes. "
            "For multi-worker drain, use an external load balancer health check.",
            settings.WORKERS,
        )

    app.state.http_client = build_upstream_client()
    mcp_note = await warn_if_mcp_policy_is_empty_at_startup(app)

    shutdown_ev = app_state.shutdown_event

    async def _apply_changed_settings_files() -> None:
        try:
            # Read and checked off the event loop, put in force on it between two steps of any request.
            change = await asyncio.to_thread(settings.read_changed_files)
            if change is not None:
                settings.apply_changed_files(change)
        except Exception as e:
            logger.error("Settings reload task error: %s", type(e).__name__)

    async def _watch_policies() -> None:
        while not app_state.is_draining:
            # First, so a policies file is judged under the settings now in force.
            await _apply_changed_settings_files()
            try:
                # Off the loop: a durable audit mode waits for the disk to record a change.
                await asyncio.to_thread(settings.reload_policies)
            except Exception as e:
                logger.error("Policy reload task error: %s", type(e).__name__)
            try:
                await asyncio.wait_for(shutdown_ev.wait(), timeout=settings.POLICIES_RELOAD_INTERVAL_SECONDS)
            except asyncio.TimeoutError:
                pass

    # Once before the first request: a file saved while this worker was starting counts already.
    await _apply_changed_settings_files()
    policy_watch_task = asyncio.create_task(_watch_policies())

    # Move in-memory vault eviction off the request hot path.
    vault_eviction_task = None
    if isinstance(vault_store, VaultStore) and shutdown_ev is not None:
        vault_eviction_task = asyncio.gather(
            vault_store.run_eviction_loop(settings.POLICIES_RELOAD_INTERVAL_SECONDS, shutdown_ev),
            previous_turns.memory_store.run_eviction_loop(settings.POLICIES_RELOAD_INTERVAL_SECONDS, shutdown_ev),
        )

    # Start gRPC ext_proc server in background
    grpc_server = None
    sock_path = settings.EXT_PROC_SOCK_PATH

    if enable_ext_proc and serve_ext_proc is not None:
        try:
            grpc_server = await _start_ext_proc(serve_ext_proc, sock_path)
            _set_ext_proc_state("running")
        except OSError as exc:
            # The default is on, and its socket lives in /var/run, which only the container
            # image creates. A plain `pip install` run as a normal user died here before
            # serving a request. An operator who set ENABLE_EXT_PROC or EXT_PROC_SOCK_PATH
            # still gets the error.
            if _ext_proc_explicitly_configured():
                raise StartupRefusal(
                    f"The Envoy ext_proc listener could not start at {sock_path} ({type(exc).__name__}). "
                    "Set EXT_PROC_SOCK_PATH to a path this user can write, or ENABLE_EXT_PROC=false "
                    "if no Envoy uses it."
                ) from exc
            _set_ext_proc_state("not_started")
            logger.warning(
                "Envoy ext_proc listener not started (%s at %s). The HTTP proxy is unaffected. "
                "Set EXT_PROC_SOCK_PATH to a writable path to use it, or ENABLE_EXT_PROC=false "
                "to silence this.",
                type(exc).__name__,
                sock_path,
            )

    _watch_for_shutdown_signals(asyncio.get_running_loop())

    # Logged last, after every check that can refuse the start (the encryption key, Vault, the
    # ext_proc listener), so a refused start ends with the refusal. Through the server's logger:
    # the app's own have no handler.
    logging.getLogger("uvicorn.error").info("%s", startup_summary(settings, pii_engine, mcp_note))

    yield

    app_state.is_draining = True
    if shutdown_ev is not None and app_state.active_requests > 0:
        try:
            await asyncio.wait_for(shutdown_ev.wait(), timeout=settings.DRAIN_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            logger.error("Draining timeout reached. Forcefully shutting down.")

    policy_watch_task.cancel()
    try:
        await policy_watch_task
    except asyncio.CancelledError:
        pass

    if vault_eviction_task is not None:
        vault_eviction_task.cancel()
        try:
            await vault_eviction_task
        except asyncio.CancelledError:
            pass

    await app.state.http_client.aclose()

    from llm_shield_proxy.security.vault_client import vault_provider

    await vault_provider.aclose()

    # Cleanly close gRPC server
    if settings.ENABLE_EXT_PROC and grpc_server:
        grpc_server.close()
        await grpc_server.wait_closed()
        if os.path.exists(sock_path):
            os.unlink(sock_path)

    from llm_shield_proxy.engines.crypto_vault import zeroize_crypto_material
    zeroize_crypto_material()
    logger.info("Zeroized cryptographic keys and AES-GCM material.")


app = FastAPI(
    title="LLM-Shield Proxy",
    description="Streaming privacy transformation proxy for OpenAI-compatible traffic",
    version=APP_VERSION,
    lifespan=lifespan,
    # The proxy has its own spans; the framework's would hold the raw path and query.
    **framework_telemetry_off(FastAPI),
)
# A start-up refusal is reported as one line instead of a traceback.
app.add_middleware(StartupRefusalReporter)


class StoreErrorResponder:
    """Answers a session-store error with `session_store_exception_handler`.

    Not an `app.exception_handler`: that takes the error class when the app is built, and
    redis is loaded only when there is a Redis store."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def noting_the_start(message: Any) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, receive, noting_the_start)
        except session_vaults.store_errors() as exc:
            if started:
                raise RuntimeError("The session store failed after the response had started.") from exc
            await (await session_store_exception_handler(Request(scope), exc))(scope, receive, send)


app.add_middleware(StoreErrorResponder)


app.include_router(health_router)
# Off unless asked for. It used to be mounted on every install, unauthenticated unless
# K8S_WEBHOOK_AUTH_TOKEN was set, on a proxy that binds 0.0.0.0 by default.
if settings.ENABLE_K8S_WEBHOOK:
    app.include_router(webhook_router)
    if not settings.K8S_WEBHOOK_AUTH_TOKEN:
        logger.warning(
            "K8s mutating webhook is enabled without K8S_WEBHOOK_AUTH_TOKEN; restrict "
            "/v1/k8s/mutate to the API server with network policy or set the token."
        )
app.include_router(audit_router)
app.include_router(mcp_router)
# Must precede the catch-all `/{path:path}` below to avoid swallowing routes.
app.include_router(guard_router)


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


def apply_security_headers(response: Response, request_id: Optional[str] = None) -> Response:
    """Stamp security headers and correlation ID. Called by both middleware and exception handlers."""
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    if request_id:
        # A provider's own request id (forwarded with its reply) moves to X-Upstream-Request-ID:
        # X-Request-ID stays the proxy's id, which the audit log records. An id holding a
        # provider key the proxy is configured with is dropped.
        provider_id = response.headers.get("x-request-id")
        if (
            provider_id
            and provider_id != request_id
            and _SAFE_REQUEST_ID_PATTERN.fullmatch(provider_id)
            and not any(secret in provider_id for secret in _sent_credentials(None))
        ):
            response.headers["X-Upstream-Request-ID"] = provider_id
        response.headers["X-Request-ID"] = request_id
    return response


@app.middleware("http")
async def security_and_tracing_middleware(request: Request, call_next: Any) -> Response:
    """Attach request IDs and enterprise security headers."""
    if app_state.is_draining:
        return _with_cors(request, JSONResponse(
            status_code=429,
            content={"error": {"message": "Service Unavailable: Pod Draining", "type": "server_error"}},
            headers={"Retry-After": "5"}
        ))

    with app_state.active_requests_lock:
        app_state.active_requests += 1
    try:
        raw_id = request.headers.get("x-request-id", "")
        request_id = raw_id if (raw_id and _SAFE_REQUEST_ID_PATTERN.match(raw_id)) else str(uuid.uuid4())
        request.state.request_id = request_id

        # One scan budget for everything this request sends through the detectors,
        # whichever route handles it. Work handed to a thread shares it when the
        # context goes with it (asyncio.to_thread, contextvars.copy_context().run).
        with request_scan_budget():
            response: Response = await call_next(request)
        return _with_cors(request, apply_security_headers(response, request_id))
    finally:
        # Lock prevents TOCTOU race on `active_requests` during drain.
        with app_state.active_requests_lock:
            app_state.active_requests -= 1
            if app_state.is_draining and app_state.active_requests == 0 and app_state.shutdown_event is not None:
                app_state.shutdown_event.set()


# The access-log filter reads the request's scanned target from its state, and what
# the request sent as written is kept until its reply, streamed or not, has been sent.
app.add_middleware(url_scan.LogStateMiddleware)
# Outermost layer.
app.add_middleware(FreshRequest)


def _route_paths(routes: Any) -> Iterator[str]:
    for route in routes:
        included = getattr(route, "original_router", None)  # a router included without a prefix
        yield from _route_paths(included.routes) if included is not None else [getattr(route, "path", "{")]


@functools.lru_cache(maxsize=1)
def _fixed_paths() -> frozenset:
    """The app's route paths without a parameter (`/health`): written as sent in log lines."""
    return frozenset(path for path in _route_paths(app.routes) if "{" not in path)


@functools.lru_cache(maxsize=1)
def _own_pages() -> frozenset:
    """The app's fixed paths outside its two client APIs: metrics, health, docs, audit key, webhook."""
    return frozenset(p for p in _fixed_paths() if p.rstrip("/") != "/v1/mcp" and not p.startswith("/v1/guard/"))


def _with_cors(request: Request, response: Response) -> Response:
    """CORS headers for the routes a client calls with a key, never for the proxy's own pages."""
    return apply_cors_headers(request, response, _own_pages())


# The ASGI server's access line names the request target as sent; it is written scanned.
logging.getLogger("uvicorn.access").addFilter(url_scan.AccessLogPathFilter(_fixed_paths))


def _request_state(request: Any) -> Any:
    """The ASGI scope's state of a request; None for an object without a scope."""
    scope = getattr(request, "scope", None)
    return scope.get("state") if isinstance(scope, dict) else None


def _logged_path(request: Request) -> str:
    """The request path (no query) as a log line or record outside the scan names it. An
    object without an ASGI scope (a handler called directly, not by the server) never went
    through the URL scan or the access log; its path is named as given."""
    path = str(getattr(getattr(request, "url", None), "path", ""))
    if not isinstance(getattr(request, "scope", None), dict):
        return path
    return url_scan.logged_target(_request_state(request), path, _fixed_paths()).partition("?")[0]


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Sanitized global exception handler preventing raw PII or stack trace leaks."""
    request_id = getattr(request.state, "request_id", None) or "n/a"
    logged_path = _logged_path(request)
    logger.error(
        "Unhandled exception on %s %s (request_id=%s, exception_type=%s)\n%s",
        request.method,
        logged_path,
        request_id,
        type(exc).__name__,
        error_frames(exc),
    )
    await AuditLogger.write_off_loop(
        functools.partial(
            AuditLogger.log_unhandled_exception,
            request_id=request_id,
            path=logged_path,
            method=request.method,
            exc=exc,
        )
    )
    response = JSONResponse(
        status_code=500,
        content={"error": {"message": "Internal Server Error", "type": "server_error"}},
    )
    # Don't echo placeholder request ID.
    return _with_cors(request, apply_security_headers(response, request_id if request_id != "n/a" else None))


async def session_store_exception_handler(request: Request, exc: BaseException) -> Response:
    """A session-store failure outside the vault load (for example the agent breaker's
    state): HTTP 503 in the client's API shape, never a bare 500. A gate that needs the
    store denies when the store fails."""
    logger.error("Session store failure on %s (%s)", _logged_path(request), type(exc).__name__)
    response = JSONResponse(
        status_code=503,
        content=session_vaults.store_unavailable_body(client_api_format(request.url.path)),
    )
    return apply_security_headers(response, getattr(request.state, "request_id", None))


def get_http_client(request: Request) -> httpx.AsyncClient:
    """Retrieve or lazily initialize the shared AsyncClient."""
    client = getattr(request.app.state, "http_client", None)
    if client is None or getattr(client, "is_closed", False):
        client = build_upstream_client()
        request.app.state.http_client = client
    return client



# Provider error relay. The request that reached the provider was already redacted, so a
# provider message that quotes it carries stand-ins, not the caller's values. What it can
# carry is the credential the proxy itself attached, which is why every header value sent
# upstream is removed literally before anything else, and the text then goes through the
# PII engine one-way. Nothing here is logged.
_UPSTREAM_ERROR_GENERIC = "Failed to communicate with upstream provider."
_UPSTREAM_ERROR_MAX_BODY_BYTES = 64 * 1024
_UPSTREAM_ERROR_MAX_MESSAGE_CHARS = 512
# What the PII engine is given to scrub: the output is cut at 512 characters, so nothing past
# this prefix can appear in it, and a 64 KiB HTML error page never reaches the detectors.
_UPSTREAM_ERROR_MAX_SCRUB_CHARS = 2048
_CREDENTIAL_HEADERS = KEY_HEADERS


def _sent_credentials(sent_headers: Optional[Dict[str, Any]]) -> List[str]:
    """Every secret the proxy may have attached to the upstream request, longest first."""
    values: List[str] = []
    for name in _CREDENTIAL_HEADERS:
        value = (sent_headers or {}).get(name)
        if isinstance(value, str) and value.strip():
            bare = value.strip()
            values.append(bare)
            if bare.lower().startswith("bearer "):
                values.append(bare[7:].strip())
    # Under BEDROCK_AUTH=sigv4 no key is sent: the AWS session token and access key the proxy
    # signs with are removed instead (the signature itself is good for that one request only).
    for configured in (settings.UPSTREAM_API_KEY, settings.FALLBACK_API_KEY, settings.OPENAI_API_KEY,
                       settings.GEMINI_API_KEY, settings.ANTHROPIC_API_KEY, getattr(settings, "DEEPSEEK_API_KEY", None),
                       *provider_routes.named_provider_keys(), *bedrock_sigv4.secrets_in_use()):
        if isinstance(configured, str) and configured.strip():
            values.append(configured.strip())
    return sorted({v for v in values if len(v) >= 4}, key=len, reverse=True)


async def _scrub_provider_text(text: str, sent_headers: Optional[Dict[str, Any]]) -> str:
    """Removes the proxy's own credentials, redacts PII one-way, caps the length.

    The engine runs in the executor like every other engine call on this path: a detection
    cascade (and a Tier 3 model forward pass, when enabled) must not block the event loop
    and the SSE streams on it.
    """
    from llm_shield_proxy.engines.masking import ScrubVault

    cleaned = text[:_UPSTREAM_ERROR_MAX_SCRUB_CHARS]
    for secret in _sent_credentials(sent_headers):
        cleaned = cleaned.replace(secret, "[REDACTED]")
    try:
        # In the request's context (asyncio.to_thread), so a role's settings apply here too.
        cleaned = await asyncio.to_thread(
            # A provider's error text, not request text: capped above, not charged.
            functools.partial(pii_engine.redact_text, cleaned, ScrubVault(), restorable=False, metered=False),  # type: ignore[arg-type]
        )
    except Exception:  # noqa: BLE001  # the relay must never fail the error response itself
        return _UPSTREAM_ERROR_GENERIC
    return _cut_provider_message(" ".join(cleaned.split()))


def _cut_provider_message(text: str) -> str:
    """At most _UPSTREAM_ERROR_MAX_MESSAGE_CHARS characters, and a marker when it was longer."""
    if len(text) <= _UPSTREAM_ERROR_MAX_MESSAGE_CHARS:
        return text
    return text[:_UPSTREAM_ERROR_MAX_MESSAGE_CHARS].rstrip() + " [truncated]"


def _provider_error_object(raw: bytes) -> Any:
    """The provider's error body as JSON (the first item of Google's one-element list), or None."""
    try:
        parsed: Any = jsonio.loads(raw)
    except Exception:  # noqa: BLE001
        return None
    return parsed[0] if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) else parsed


def _provider_error_fields(raw: bytes) -> Tuple[Optional[str], Dict[str, Any]]:
    """The provider's message plus its type/code/param, from the shapes providers use.

    OpenAI and DeepSeek: ``{"error": {"message", "type", "code", "param"}}``. Anthropic:
    ``{"type": "error", "error": {"type", "message"}}``. Google: a one-element list around
    ``{"error": {"code", "message", "status"}}``. Anything else: the body as text.
    """
    text = raw.decode("utf-8", "replace")
    parsed = _provider_error_object(raw)
    error = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(error, str):
        return error, {}
    if isinstance(error, dict):
        message = error.get("message")
        details = {
            key: error[key]
            for key in ("type", "code", "param", "status")
            if key in error and isinstance(error[key], (str, int)) and error[key] not in ("", None)
        }
        return (message if isinstance(message, str) else None), details
    if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
        return parsed["message"], {}
    stripped = text.strip()
    return (stripped or None), {}


async def _read_error_body(upstream_res: Optional[httpx.Response]) -> Optional[bytes]:
    """At most 64 KiB of a provider error body; None when there is none or it cannot be read.

    Read in pieces and stopped at the cap, never `aread()`: a provider (or a client-steered
    override target) that answers an error with a huge body must not be buffered whole on
    the event loop. The rest of the body is left unread and the caller closes the stream.
    """
    if upstream_res is None:
        return None
    try:
        if upstream_res.is_stream_consumed or upstream_res.is_closed:
            return upstream_res.content[:_UPSTREAM_ERROR_MAX_BODY_BYTES] or None
        pieces: List[bytes] = []
        total = 0
        # aiter_bytes, not aiter_raw: providers and their CDNs gzip error bodies too, and the
        # raw wire bytes would decode to replacement characters, not the reason.
        async for piece in upstream_res.aiter_bytes(chunk_size=8192):
            pieces.append(piece)
            total += len(piece)
            if total >= _UPSTREAM_ERROR_MAX_BODY_BYTES:
                break
    except Exception:  # noqa: BLE001  # a body that cannot be read leaves the generic message
        return None
    return b"".join(pieces)[:_UPSTREAM_ERROR_MAX_BODY_BYTES] or None


# The provider's retry signal on an error reply, so the client's own backoff sees it. An
# allow-list: set-cookie, hop-by-hop and every other provider header stay behind. A value
# must be 1 to 128 characters of letters, digits, space and _ . , : ; = / + - (so an e-mail
# address or a long text is dropped), and a value holding a credential the proxy sent is
# dropped too. Values are not scanned for personal data: short free text passes.
_UPSTREAM_RETRY_HEADERS = frozenset({"retry-after", "retry-after-ms", "x-should-retry", "request-id", "x-request-id"})
_UPSTREAM_RETRY_HEADER_PREFIXES = ("x-ratelimit-", "anthropic-ratelimit-")
_UPSTREAM_HEADER_VALUE = re.compile(r"[A-Za-z0-9 _.,:;=/+\-]{1,128}")


def _upstream_retry_headers(upstream_headers: Any, sent_headers: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """The provider's retry-after, x-should-retry, rate-limit and request-id headers."""
    if upstream_headers is None or settings.HIDE_UPSTREAM_RATE_LIMIT_HEADERS:
        return {}
    secrets = _sent_credentials(sent_headers)
    kept: Dict[str, str] = {}
    for name, value in upstream_headers.items():
        lowered = name.lower()
        if lowered not in _UPSTREAM_RETRY_HEADERS and not lowered.startswith(_UPSTREAM_RETRY_HEADER_PREFIXES):
            continue
        if _UPSTREAM_HEADER_VALUE.fullmatch(value) and not any(secret in value for secret in secrets):
            kept[lowered] = value
    return kept


_RATE_LIMIT_STATUSES = frozenset({429, 529})
# A retry-after longer than this goes back to the client instead of holding the request open.
_MAX_RETRY_AFTER_SECONDS = 60.0
# The same for a 408 or 5xx, which is retried by default. Each wait is at most 10 s, so
# with MAX_RETRIES=3 a request can wait up to 30 s per provider (60 s with a fallback).
# A longer retry-after is left to the client's own backoff.
_MAX_SERVER_ERROR_RETRY_AFTER_SECONDS = 10.0


def _retry_after_seconds(headers: Any) -> Optional[float]:
    """The provider's retry-after-ms, else its retry-after (seconds or an HTTP date), in seconds."""
    for name, scale in (("retry-after-ms", 0.001), ("retry-after", 1.0)):
        raw = (headers.get(name) or "").strip()
        if not raw:
            continue
        try:
            value = float(raw) * scale
        except ValueError:
            if name != "retry-after":
                continue
            try:
                when = email.utils.parsedate_to_datetime(raw)
            except (TypeError, ValueError, IndexError, OverflowError):
                return None
            if when.tzinfo is None:
                when = when.replace(tzinfo=datetime.timezone.utc)
            value = (when - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        if math.isfinite(value):
            return max(0.0, value)
    return None


def _retry_delay(err: Exception, attempt: int, max_retries: int) -> Optional[float]:
    """Seconds to wait before trying the same provider again, or None to stop trying it.

    A 429 or 529 is not retried unless RETRY_ON_RATE_LIMIT is on: the client gets the
    provider's retry headers and backs off itself. When it is on, the wait is at least the
    provider's retry-after, and a retry-after over 60 s ends the retries. Any other 4xx but
    408 is not retried: the same request gets the same answer. A 408 or 5xx is retried
    unless the provider sent x-should-retry: false, and each wait is at least its
    retry-after; a retry-after over 10 s ends the retries. A connection error is retried
    with backoff, and so is a timeout before the request was sent (connecting, or waiting
    for a free connection). Once sending has started, a request that used up its own time
    limit is not retried: the wait would start again, and the provider may be working on it
    and bill each one. (A timeout before that limit is a lost connection, see upstream_io.)
    Failover to the fallback provider is decided by the caller.
    """
    if attempt >= max_retries or isinstance(err, (httpx.ReadTimeout, httpx.WriteTimeout)):
        return None
    # Security Note: random.uniform is used for backoff jitter, not cryptographic operations
    backoff = min(5.0, 0.5 * (2 ** attempt)) * random.uniform(0.5, 1.0)  # nosec B311 noqa: S311
    if not isinstance(err, httpx.HTTPStatusError):
        return backoff
    status = err.response.status_code
    cap = _MAX_RETRY_AFTER_SECONDS
    if status in _RATE_LIMIT_STATUSES:
        if not settings.RETRY_ON_RATE_LIMIT:
            return None
    elif status < 500 and status != 408:
        return None
    elif err.response.headers.get("x-should-retry", "").strip().lower() == "false":
        return None
    else:
        cap = _MAX_SERVER_ERROR_RETRY_AFTER_SECONDS
    wait = _retry_after_seconds(err.response.headers)
    if wait is None:
        return backoff
    return max(backoff, wait) if wait <= cap else None


# OpenRouter's rate-limit members. The reset time, 13 digits, would be read as a phone number.
_RATE_LIMIT_MEMBERS = frozenset({"X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"})


async def _add_provider_members(content: Dict[str, Any], raw: bytes, sent_headers: Optional[Dict[str, Any]]) -> None:
    """Every other member of the provider's error body, where the provider has it: beside
    `error` and inside it (OpenRouter's `metadata`, Google's `details`, Anthropic's `request_id`).

    A member the proxy's error body already has is not replaced. The credentials the proxy sent
    are removed and personal data is redacted, as in the message; no stand-in is restored.
    `id`, `model`, `type` and similar keys are not scanned, as in a normal reply. Nothing is
    added when a step here fails, the scan included, when the members are nested too deep or
    when they hold the canary. Their size is bounded by the 64 KiB read of the body.
    """
    from llm_shield_proxy.engines.masking import ScrubVault

    body = _provider_error_object(raw)
    if not isinstance(body, dict):
        return
    inner = body.get("error")
    error = {k: v for k, v in inner.items() if k not in content["error"]} if isinstance(inner, dict) else {}
    added: Any = [{k: v for k, v in body.items() if k not in content}, error]
    try:
        text = jsonio.dumps(added).decode()
        for secret in _sent_credentials(sent_headers):
            text = text.replace(jsonio.dumps(secret).decode()[1:-1], "[REDACTED]")
        added = jsonio.loads(text)
        check_reply_depth(added)
        if await _reply_holds_canary(json_holds_canary, added):
            return
        scan = functools.partial(redact_model_originated_tree, raise_on_error=True)
        beside, error = await asyncio.to_thread(scan, added, ScrubVault(), _RATE_LIMIT_MEMBERS)  # type: ignore[arg-type]
    except Exception as exc:  # noqa: BLE001  # members that were not checked never reach the client
        logger.warning("Members of a provider error left out (%s)", type(exc).__name__)
        return
    if isinstance(beside.get("message"), str):  # a body with no `error` object has its message here
        beside["message"] = _cut_provider_message(beside["message"])
    content.update(beside)
    content["error"].update(error)


async def _upstream_error_response(
    raw: Optional[bytes],
    status_code: int,
    sent_headers: Optional[Dict[str, Any]],
    client_format: str = "openai",
    no_reply_message: Optional[str] = None,
    upstream_headers: Any = None,
) -> JSONResponse:
    """The client's view of a provider error: the status, and the provider's reason, scrubbed.

    In the client's API shape (`client_format`). `no_reply_message` replaces the generic
    message when the provider sent no reply at all (refused, timed out, reset).
    `upstream_headers` are the provider's reply headers; their retry signal is passed on.
    """
    content: Dict[str, Any] = upstream_io.error_body(
        client_format, no_reply_message or _UPSTREAM_ERROR_GENERIC, "upstream_error", status_code
    )
    headers = _upstream_retry_headers(upstream_headers, sent_headers)
    if not raw or not settings.RELAY_UPSTREAM_ERROR_MESSAGES:
        return JSONResponse(status_code=status_code, content=content, headers=headers)
    message, details = _provider_error_fields(raw)
    if message:
        scrubbed = await _scrub_provider_text(message, sent_headers)
        content["error"]["message"] = f"Upstream provider answered HTTP {status_code}: {scrubbed}"
    upstream: Dict[str, Any] = {}
    if details:
        for key, value in details.items():
            upstream[key] = await _scrub_provider_text(value, sent_headers) if isinstance(value, str) else value
        content["error"]["upstream"] = upstream
    if not settings.UPSTREAM_ERROR_GENERIC_TYPE:
        # A type is always text; a number in its place stays under `upstream`.
        content["error"].update({k: v for k, v in upstream.items() if k != "type" or isinstance(v, str)})
        await _add_provider_members(content, raw, sent_headers)
    return JSONResponse(status_code=status_code, content=content, headers=headers)

class UnsafeUpstreamPath(ValueError):
    """The client's path would leave the operator's base path or smuggle a query."""


def _check_client_path(path: str) -> None:
    """Rejects a decoded catch-all path that is not a plain path under the base.

    The ASGI server has already percent-decoded it, so `%3f`, `%23` and `%2e%2e` arrive
    as `?`, `#` and `..`; httpx would then treat them as a query, a fragment and dot
    segments, reaching routes outside a path-scoped UPSTREAM_BASE_URL with the proxy key.
    """
    from urllib.parse import unquote

    if any(ch in path for ch in "?#\\") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise UnsafeUpstreamPath(path)
    for segment in path.split("/"):
        # A second decoding layer too: an upstream that decodes again must not see `..`.
        if unquote(segment) in (".", "..") or segment in (".", ".."):
            raise UnsafeUpstreamPath(path)
    if any(ch in unquote(path) for ch in "?#"):
        raise UnsafeUpstreamPath(path)


# The proxy's own route families. The catch-all serves no path under one of them, whether the
# family's routes are mounted (/v1/k8s is off by default) or not.
_OWN_V1_FAMILIES = frozenset({"mcp", "guard", "k8s"})
_OWN_ROOTS = frozenset({"health", "healthz", "livez", "readyz", "metrics", "docs", "redoc", "openapi.json"})
_NO_ROUTE_MESSAGE = (
    "The proxy has no route at this path and method. Paths under its own routes (/v1/mcp, /v1/guard, /v1/k8s, "
    "/api/v1/audit, health, metrics and docs pages) are not sent to the provider."
)


def _is_own_path(path: str) -> bool:
    """Whether a catch-all path lies under one of the proxy's own route families.

    Read as loosely as a client can miswrite it: any letter case, doubled slashes, `;` parameters,
    more percent-encoding, and for /v1/... any prefix, such as the /v1 of a base URL (/v1/v1/mcp).
    """
    from urllib.parse import unquote

    for _ in range(4):
        path = unquote(path)
    names = [segment.partition(";")[0].strip() for segment in path.lower().split("/")]
    names = [name for name in names if name]
    return (
        any(first == "v1" and second in _OWN_V1_FAMILIES for first, second in zip(names, names[1:]))
        or names[:3] == ["api", "v1", "audit"]
        or (bool(names) and names[0] in _OWN_ROOTS)
    )


def uses_anthropic_adapter(target_provider: Optional[str], path: str) -> bool:
    """True when the request is converted from the OpenAI format into the Messages format.

    Only an OpenAI chat-completions call is. A native Messages call (`v1/messages`,
    `v1/messages/count_tokens`) is already in the provider's format and goes up as it came,
    after redaction. ANTHROPIC_ADAPTER_ALL_ROUTES converts every route, as 1.8.0 did.
    """
    if target_provider != "anthropic":
        return False
    return settings.ANTHROPIC_ADAPTER_ALL_ROUTES or provider_routes.is_openai_chat_path(path)


def _remove_credentials(headers: Dict[str, Any]) -> None:
    """Every header that holds a credential, by its name: the key headers, cookies, X-Auth-Token and the like."""
    for name in [name for name in headers if name in KEY_HEADERS or is_credential_header(name)]:
        del headers[name]


def _move_bearer_to_x_api_key(headers: Dict[str, Any]) -> None:
    """Moves a bearer credential into `x-api-key`. A caller's own `x-api-key` stays when there is none."""
    bearer = headers.get("authorization", "").replace("Bearer ", "").strip()
    if bearer:
        headers["x-api-key"] = bearer
    headers.pop("authorization", None)


def _prepare_native_anthropic_headers(
    headers: Dict[str, Any], target_provider: Optional[str], keep_bearer: bool = False
) -> None:
    """Credential and version headers for a native Messages request bound for Anthropic.

    A bearer credential (the proxy's injected key, or a caller's own) moves into
    `x-api-key`, as on the converted route. The client's own `anthropic-version` is kept,
    since its body is written for that version; ANTHROPIC_API_VERSION fills in a missing one.
    Any other provider's headers are left as they are. `keep_bearer` is for a claude.ai login,
    which Anthropic reads from `Authorization` only.
    """
    if target_provider != "anthropic":
        return
    if not keep_bearer:
        _move_bearer_to_x_api_key(headers)
    if not headers.get("anthropic-version"):
        headers["anthropic-version"] = settings.ANTHROPIC_API_VERSION


def sends_messages_format(path: str, converted: bool) -> bool:
    """True when the body goes up in the Anthropic Messages format as the client sent it.

    That is a native `v1/messages` or `v1/messages/count_tokens` call, to Anthropic or to
    a gateway that speaks the same format. A request the adapter converts is not: the
    adapter builds the system field from the system messages.
    """
    route = path.strip("/")
    return not converted and (route.endswith("v1/messages") or route.endswith("v1/messages/count_tokens"))


def _add_canary(payload: Dict[str, Any], directive: str, messages_format: bool) -> None:
    """Puts the canary directive into the request body's system prompt.

    A Messages-format body takes it in its top-level system prompt and never in
    `messages`, which accepts only user and assistant roles: a string grows, a list of
    blocks gets one more text block (earlier blocks and their cache marks stay as they
    are), and a body with messages and no system prompt gets one. Any other body takes it
    as before: at the end of a leading string system message, or as a new one in front.
    A body with neither messages nor system (a legacy completions prompt) is left alone.
    """
    system = payload.get("system")
    if messages_format:
        if isinstance(system, str):
            payload["system"] = system + directive
        elif isinstance(system, list):
            system.append({"type": "text", "text": directive})
        elif system is None and isinstance(payload.get("messages"), list):
            payload["system"] = directive
        return
    if "messages" in payload and isinstance(payload["messages"], list):
        first = payload["messages"][0] if payload["messages"] else None
        if isinstance(first, dict) and first.get("role") == "system" and isinstance(first.get("content"), str):
            payload["messages"][0]["content"] += directive
        else:
            payload["messages"].insert(0, {"role": "system", "content": directive})
    elif "system" in payload:
        if isinstance(system, str):
            payload["system"] += directive
        elif isinstance(system, list):
            system.append({"type": "text", "text": directive})


def adds_stream_options(path: str, metering: bool) -> bool:
    """True when FinOps metering adds `stream_options.include_usage` to a streamed request.

    Only the OpenAI completions APIs (chat and legacy) define that field. The Anthropic
    Messages API answers an unknown field with 400; the OpenAI Responses API defines
    `stream_options` with `include_obfuscation` only. FINOPS_STREAM_OPTIONS_ALL_ROUTES adds
    it everywhere, as 1.8.0 did.
    """
    if not metering:
        return False
    return settings.FINOPS_STREAM_OPTIONS_ALL_ROUTES or path.strip("/").endswith("completions")


def _with_query(url: str, pairs: List[Tuple[str, Optional[str]]]) -> str:
    """The upstream URL with the query pairs the request scan allowed, bytes as sent.

    Only the request itself carries the query: retry and failover records, and log lines,
    name the URL without it.
    """
    query = query_scan.query_string(pairs)
    return f"{url}?{query}" if query else url


def _attempt_error(err: Exception) -> str:
    if isinstance(err, httpx.HTTPStatusError):
        return f"HTTP {err.response.status_code}"
    return type(err).__name__


async def _sign_for_bedrock(req: httpx.Request, aws_sign: bool) -> None:
    """Signs a built upstream request with the proxy's AWS credentials, when it is due one.

    Called on every attempt, after the body is final, so a retry gets a fresh signature and a
    failover to a host that is not the operator's Bedrock host gets none (see bedrock_sigv4).
    Raises bedrock_sigv4.SigningUnavailable (an httpx.RequestError) when it cannot sign.
    """
    if aws_sign and bedrock_sigv4.should_sign(req):
        await bedrock_sigv4.sign(req)


def upstream_wire_path(raw_path: Optional[bytes], path: str) -> Optional[str]:
    """`path` with each `/` the client sent encoded (`%2F`) kept encoded, or None.

    The ASGI server decodes the catch-all path, so a Bedrock model ID that is an ARN
    (`arn:...:inference-profile%2Fus.anthropic...`) arrives with a real `/` and would reach
    the provider as two path segments. Only `%2F` is restored: every other character goes
    out as it does without this. None when the raw path does not decode to `path` (the
    caller then uses `path` as before).
    """
    from urllib.parse import unquote

    if not raw_path:
        return None
    try:
        raw = raw_path.decode("ascii")
    except UnicodeDecodeError:
        return None
    if "%2f" not in raw.lower():
        return None
    segments = raw.lstrip("/").split("/")
    if "/".join(unquote(segment) for segment in segments) != path.lstrip("/"):
        return None
    return "/".join(unquote(segment).replace("/", "%2F") for segment in segments)


def build_target_url(
    upstream_base: str, path: str, wire_path: Optional[str] = None, keep_path: bool = False
) -> str:
    """Construct sanitized upstream target URL, resolving provider-specific pathing.

    Raises UnsafeUpstreamPath for a path with `?`, `#`, a backslash, a control
    character or a dot segment, so the result always stays under `upstream_base`.
    The checks run on the decoded `path`; `wire_path` (see upstream_wire_path), when
    given, is what goes on the wire. `keep_path`: the path chose the provider, so it is that
    provider's own and nothing is taken off it.
    """
    _check_client_path(path)
    base = upstream_base.rstrip("/")
    p = (wire_path or path).lstrip("/")
    if p.startswith("v1/") and not keep_path:
        if base.endswith("/v1"):
            p = p[3:]
        elif "generativelanguage" in base and not (_is_gemini_native_route(p) and _base_has_no_version(base)):
            # An OpenAI SDK sends /v1/...; Google's OpenAI-compatible endpoint has no v1/.
            p = p[3:]
    return f"{base}/{p}"


def _upstream_target(upstream_base: str, path: str, raw_path: Optional[bytes], keep_path: bool = False) -> str:
    """build_target_url for the path as it is now, with an encoded `/` kept encoded.

    Worked out on every call from the current `path`: once the path scan has redacted
    something, the raw path no longer decodes to `path`, so the redacted `path` is used.
    """
    wire_path = upstream_wire_path(raw_path, path)
    if wire_path is None and not keep_path:
        return build_target_url(upstream_base, path)
    return build_target_url(upstream_base, path, wire_path, keep_path)


def _is_gemini_native_route(p: str) -> bool:
    """True for a Gemini API method call or a models list or get. `p` starts with "v1/".
    False when a version follows v1/ (a client base URL ending in /v1): v1/ is then the proxy's."""
    parts = p.split("/")
    if parts[1][:1] == "v" and parts[1][1:2].isdigit():
        return False
    name, colon, method = parts[-1].rpartition(":")
    if colon:
        return bool(name) and method in provider_routes.GEMINI_NATIVE_METHODS
    return parts[1] == "models" and len(parts) <= 3


def _base_has_no_version(base: str) -> bool:
    """True when the base URL's path names no API version (v1, v1beta, ...) and no openai
    segment: the client's path then carries the version. A base such as .../v1beta keeps
    taking v1/ off, as before."""
    segments = urlparse(base).path.split("/")
    return "openai" not in segments and not any(s[:1] == "v" and s[1:2].isdigit() for s in segments)


_BODY_DEADLINE_DETAIL = (
    "Request Timeout: the request body did not arrive within REQUEST_BODY_TIMEOUT_SECONDS ({limit:g} s)"
)


async def read_body_with_limit(request: Request, limit: Optional[int] = None) -> bytes:
    """Read request body stream enforcing max memory payload limits."""
    max_limit = limit or settings.MAX_PAYLOAD_SIZE_BYTES
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid Content-Length header")
        if declared_length < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header")
        if declared_length > max_limit:
            raise ValueError("Payload Too Large")

    body_bytes = bytearray()
    cumulative_size = 0

    # 5 s for each piece, and REQUEST_BODY_TIMEOUT_SECONDS for the whole body: a client
    # that sends one byte every 4 s passes the first check for ever.
    total = settings.REQUEST_BODY_TIMEOUT_SECONDS
    deadline = time.monotonic() + total if total and total > 0 else None
    stream_iter = request.stream()
    while True:
        wait = 5.0
        if deadline is not None:
            wait = min(wait, deadline - time.monotonic())
            if wait <= 0:
                raise HTTPException(status_code=408, detail=_BODY_DEADLINE_DETAIL.format(limit=total))
        try:
            async with asyncio.timeout(wait):
                try:
                    chunk = await anext(stream_iter)
                except StopAsyncIteration:
                    break

            chunk_len = len(chunk)
            if cumulative_size + chunk_len > max_limit:
                raise ValueError("Payload Too Large")
            body_bytes.extend(chunk)
            cumulative_size += chunk_len
        except TimeoutError:
            if deadline is not None and time.monotonic() >= deadline:
                raise HTTPException(status_code=408, detail=_BODY_DEADLINE_DETAIL.format(limit=total))
            raise HTTPException(status_code=408, detail="Request Timeout: Slowloris prevention")

    return bytes(body_bytes)


# -----------------------------------------------------------------------------
# Observability Endpoints
# -----------------------------------------------------------------------------


@app.get("/metrics", tags=["Observability"])
async def metrics_endpoint(request: Request) -> Response:
    """Prometheus metrics endpoint with optional token security."""
    if settings.METRICS_BEARER_TOKEN:
        auth_header = request.headers.get("authorization", "")
        token = auth_header.replace("Bearer ", "").strip()
        if not secrets_equal(token, settings.METRICS_BEARER_TOKEN):
            return JSONResponse(status_code=401, content={"error": "Unauthorized"})

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


async def get_policy_resolver(request: Request) -> BasePolicyResolver:
    """Dependency provider for the active Pluggable RBAC Engine."""
    if not hasattr(request.app.state, "rbac_state"):
        request.app.state.rbac_state = {
            "cache": OrderedDict(),
            "cache_lock": asyncio.Lock(),
            "inflight_locks": BoundedLockMap(maxsize=1000),
            "background_tasks": set()
        }
    shared_state = request.app.state.rbac_state

    redis_client = vault_store.async_client if hasattr(vault_store, "async_client") else None
    return build_policy_resolver(get_http_client(request), shared_state, redis_client)


# -----------------------------------------------------------------------------
# Proxy Catch-All Gateway Routing
# -----------------------------------------------------------------------------

INVALID_PROXY_KEY_MESSAGE = (
    "Invalid Proxy API Key. Send a key listed in the proxy's VALID_VIRTUAL_KEYS setting."
)

PROVIDER_KEY_MAP: Dict[str, str] = {
    "api.openai.com": "OPENAI_API_KEY",
    "generativelanguage.googleapis.com": "GEMINI_API_KEY",
    "api.anthropic.com": "ANTHROPIC_API_KEY",
    "api.deepseek.com": "DEEPSEEK_API_KEY",
}


def _provider_specific_key(hostname: str) -> Optional[str]:
    """The key configured for one known provider host, without the UPSTREAM_API_KEY fallback."""
    from llm_shield_proxy.security.vault_client import vault_provider

    attr_name = PROVIDER_KEY_MAP.get(hostname)
    if not attr_name:
        return None
    if settings.ENABLE_VAULT_SECRETS:
        key = vault_provider.get_secret(attr_name)
        if key:
            return key
    return getattr(settings, attr_name, None) or None


_DEFAULT_PORTS = {"https": 443, "http": 80}


def _client_destination_is_bound(host: str, scheme: Optional[str], port: Optional[int]) -> bool:
    """Whether a caller-picked scheme and port may carry a proxy key to `host`.

    A provider key must cross the network over TLS to the provider's authenticated
    endpoint: `http://api.openai.com` (or an odd port) would put it on the wire in clear.
    The configured upstream host may use exactly the scheme and port the operator set.
    """
    if scheme is None:
        return True  # caller did not supply a URL (legacy hostname-only check)
    scheme = scheme.lower()
    effective_port = port or _DEFAULT_PORTS.get(scheme)
    configured = urlparse(settings.UPSTREAM_BASE_URL)
    configured_host = (configured.hostname or "").lower().rstrip(".")
    if configured_host and host == configured_host:
        configured_scheme = (configured.scheme or "https").lower()
        try:
            configured_port = configured.port or _DEFAULT_PORTS.get(configured_scheme)
        except ValueError:
            return False
        if scheme == configured_scheme and effective_port == configured_port:
            return True
    return scheme == "https" and effective_port == 443


def proxy_key_for_client_chosen_host(
    hostname: Optional[str],
    scheme: Optional[str] = None,
    port: Optional[int] = None,
) -> Optional[str]:
    """The proxy-held key a host named by the CLIENT may receive, or None for none.

    X-Upstream-Base-Url and X-Shield-Fallback-Url let a caller pick the destination. A
    virtual key exists so callers never hold the provider key, so a caller-picked host
    gets a proxy-held key only when it is a known provider's own API host (that
    provider's key and nothing else) or the operator's configured upstream host.
    Anything else gets no key: the IP pinning stops SSRF to internal hosts, not a key
    being handed to a public host the caller runs.

    When the caller's `scheme` (and `port`) are given, the key is also bound to them:
    https on 443, or exactly the configured upstream's own scheme and port.
    """
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return None
    if not _client_destination_is_bound(host, scheme, port):
        return None
    configured = (urlparse(settings.UPSTREAM_BASE_URL).hostname or "").lower().rstrip(".")
    if configured and host == configured:
        # The host the proxy sends to anyway, with the key it would use anyway.
        return resolve_upstream_key(host)
    if host in PROVIDER_KEY_MAP:
        return _provider_specific_key(host)
    return None


def _replace_upstream_credential(headers: Dict[str, Any], key: str, host: Optional[str], url: str) -> None:
    """Puts `key` on a request as the ONLY credential, in the header `host` reads.

    A failover switches provider. Replacing only `authorization` left the first
    provider's key in `x-api-key` (the Anthropic adapter's header), so it went to the
    fallback as well.
    """
    for name in _CREDENTIAL_HEADERS:
        headers.pop(name, None)
    if is_anthropic_host(host):
        headers["x-api-key"] = key
    else:
        put_provider_key(headers, key, provider_key_header(host, urlparse(url).path))


def resolve_upstream_key(hostname: str) -> Optional[str]:
    """Resolve centralized enterprise provider key."""
    from llm_shield_proxy.security.vault_client import vault_provider

    key = _provider_specific_key(hostname)
    if key:
        return key

    if settings.ENABLE_VAULT_SECRETS:
        key = vault_provider.get_secret("UPSTREAM_API_KEY")
        if key:
            return key

    return settings.UPSTREAM_API_KEY


def _policies_active() -> bool:
    """A policies file is in force, even one whose flattened map is empty.

    An empty map used to be read as "no policies", so removing the last mapping turned
    the FAIL_CLOSED unmapped-key 403 off for every key.
    """
    return bool(getattr(settings, "_policies_loaded", False)) or bool(settings._flattened_policies)


def _role_with_normalized_keys(role: Any) -> Optional[Dict[str, Any]]:
    """The role as request_policy_ctx should see it.

    The docs spell a role's provider key `upstream_api_key`; settings read
    `UPSTREAM_API_KEY`. A copy is returned: the loaded role dicts are shared.
    """
    if not role:
        return None
    role = dict(role)
    if role.get("upstream_api_key") and not role.get("UPSTREAM_API_KEY"):
        role["UPSTREAM_API_KEY"] = role["upstream_api_key"]
    return role


def written_role_name(name: Any, virtual_key_id: str) -> str:
    """`name` as an audit record may hold it, or the key's fingerprint: an operator can put a
    key into a role's name."""
    if not isinstance(name, (str, int)):
        return virtual_key_id
    name = str(name)
    is_key = name != "default_role" and name in (settings._flattened_policies or {})
    may_write = not is_key and request_scan.may_name_role(name, settings.valid_virtual_keys_set)
    return name if may_write else virtual_key_id


def _role_label(key: str, role: Any, virtual_key_id: str) -> str:
    """The name audit records give the role a key is mapped to: its `role_name`, or else its
    name under `roles`. The key's fingerprint when that name may not be written or is not
    known."""
    named_role, name = settings._policy_role_names.get(key, (None, None))
    if named_role is not role:
        name = None  # the maps are of two loads of the file
    if isinstance(role, dict) and isinstance(role.get("role_name"), str):
        name = role["role_name"] or name
    return written_role_name(name, virtual_key_id)


async def _record_refused(
    request: Request, sent_key: Optional[str], status_code: int, virtual_key_id: str = "anonymous"
) -> None:
    """The ACCESS_REFUSED record. `sent_key` is the text sent as the key ("" for none), or None
    when `virtual_key_id` already is its fingerprint. Only the fingerprint is passed on: that of
    the key itself, without the `Bearer` scheme in any case, so it matches the key's own."""
    if sent_key and sent_key[:7].lower() == "bearer ":
        sent_key = sent_key[7:].strip()
    reason = "key_without_role" if sent_key is None else "unknown_key" if sent_key else "no_key"
    await AuditLogger.log_access_refused(
        getattr(request.scope.get("route"), "path", "n/a"),  # the template, never the caller's path
        reason,
        status_code,
        get_virtual_key_id(sent_key) if sent_key else virtual_key_id,
        getattr(request.state, "request_id", None),
    )


async def enforce_key_policy(
    request: Request,
    virtual_key_id: str,
    matched_key: Optional[str] = None,
    take_rate_token: bool = True,
) -> Tuple[Optional[Dict[str, Any]], Optional[Response]]:
    """The per-key policy layer every route that accepts a virtual key must run.

    In order:
      1. Role lookup in policies.yaml, by the configured key as the docs show it
         (`matched_key`) or by its fingerprint (`virtual_key_id`), else `default_role`.
      2. FAIL_CLOSED: when a policies file is loaded and the key has neither a role nor a
         default_role, a 403 response is returned (also when the loaded map is empty).
      3. request_policy_ctx is set to the role (or {}), so `settings` serves the role's
         overrides from here on; a lowercase `upstream_api_key` is exposed as
         `UPSTREAM_API_KEY`. Call this BEFORE choosing any upstream credential.
      4. verify_agent_identity(request, role): raises HTTPException(401) on failure.
      5. The per-key rate limiter: a 429 response when exhausted. Skipped when
         `take_rate_token` is False: the caller then takes a token from its own bucket.

    Args:
        request: the incoming request. Sets request.state.applied_role_name (the
            role's name, "default_role" or "global_env", never a raw key) and request.state.resolved_role.
        virtual_key_id: get_virtual_key_id() of the caller's key, or "anonymous".
        matched_key: the entry of VALID_VIRTUAL_KEYS the caller presented, or None for
            BYOK / override callers. Used only for the lookup; never logged.

    Returns:
        (resolved_role, None) to continue, or (resolved_role, response) where `response`
        must be returned to the client as is.
    """
    applied_role_name = "global_env"
    resolved_role: Optional[Dict[str, Any]] = None
    # Asked before the map is read: a reload in another thread sets the map first.
    active = _policies_active()
    policies = settings._flattened_policies or {}

    if active:
        if matched_key and matched_key in policies:
            resolved_role = policies[matched_key]
            applied_role_name = _role_label(matched_key, resolved_role, virtual_key_id)
        elif virtual_key_id in policies:
            resolved_role = policies[virtual_key_id]
            applied_role_name = _role_label(virtual_key_id, resolved_role, virtual_key_id)
        elif "default_role" in policies:
            resolved_role = policies["default_role"]
            applied_role_name = "default_role"
        elif settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            request.state.applied_role_name = applied_role_name
            request.state.resolved_role = None
            request_policy_ctx.set({})
            await _record_refused(request, None, 403, virtual_key_id)
            return None, JSONResponse(
                status_code=403,
                content={"error": {"message": "Unauthorized virtual key", "type": "security_error"}},
            )

    resolved_role = _role_with_normalized_keys(resolved_role)
    request.state.applied_role_name = applied_role_name
    request.state.resolved_role = resolved_role
    request_policy_ctx.set(resolved_role or {})

    # Agent Identity Enforcer (Edge-Level JWT/DPoP Validation)
    from llm_shield_proxy.security.identity import verify_agent_identity

    await verify_agent_identity(request, resolved_role)

    from llm_shield_proxy.security.rate_limit import rate_limiter

    if take_rate_token and not await rate_limiter.acquire(virtual_key_id):
        return resolved_role, JSONResponse(
            status_code=429,
            content={"error": {"message": "Rate limit exceeded", "type": "rate_limit_error"}},
            headers={"Retry-After": "1"},
        )
    return resolved_role, None


def _tool_conversion_refused_response(reason: str) -> JSONResponse:
    """400 for a tool part of a chat/completions request that cannot be converted for Claude."""
    return JSONResponse(
        status_code=400,
        content={
            "error": {
                "message": "The request could not be converted into the Anthropic Messages format: " + reason + ".",
                "type": "invalid_request_error",
            }
        },
    )


def _uninspectable_body_response() -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={
            "error": {
                "message": "Request body has a shape the proxy cannot inspect.",
                "type": "invalid_request_error",
            }
        },
    )


def _dlp_failure_response() -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "message": "DLP Inspection Failure: Request blocked by security policy",
                "type": "dlp_failure",
            }
        },
    )


def _refusal_response(refusal: request_scan.RequestRefused) -> JSONResponse:
    """The client's answer to a request the scan refused: its status and error body."""
    return JSONResponse(status_code=refusal.status_code, content=refusal.content, headers=refusal.headers or None)


def _unsafe_path_response() -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={
            "error": {
                "message": "Request path may not contain '?', '#', a backslash, control characters or dot segments.",
                "type": "invalid_request_error",
            }
        },
    )


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
)
async def proxy_catch_all(
    request: Request,
    path: str,
    background_tasks: BackgroundTasks,
    x_session_id: Optional[str] = Header(None, alias="X-Session-ID"),
    x_upstream_base_url: Optional[str] = Header(None, alias="X-Upstream-Base-Url"),
    x_shield_masking_mode: Optional[str] = Header(None, alias="X-Shield-Masking-Mode"),
    policy_resolver: BasePolicyResolver = Depends(get_policy_resolver),
) -> Response:
    """Main reverse-proxy catch-all endpoint handling redaction and rehydration."""
    start_time = time.perf_counter()
    ctx = propagator.extract(request.headers)
    with tracer.start_as_current_span("proxy_catch_all", context=ctx):
        try:
            # The one decision about where this request goes; everything below is given it.
            route = provider_routes.choose_route(path, request.headers)
            logger.debug("Route rule: %s", route.rule)
            route_rule_ctx.set(route.rule if route.recorded else None)
            upstream_provider_ctx.set(route.name or None)
            setattr(request.state, url_scan.LOG_PREFIX_KEY, route.name)
            # Here and nowhere else the name of an EXTRA_PROVIDERS entry is taken off the path.
            path, raw_path = provider_routes.without_prefix(path, request.scope.get("raw_path"), route.name)
            response = await _proxy_catch_all_internal(
                request,
                path,
                raw_path,
                route,
                x_session_id,
                x_upstream_base_url,
                x_shield_masking_mode,
                background_tasks,
                policy_resolver,
            )
            llm_shield_requests_total.labels(status_code=response.status_code).inc()
            llm_shield_latency_seconds_bucket.observe(time.perf_counter() - start_time)
            _record_traffic(request, path, x_session_id, response.status_code)
            return response
        except Exception as exc:
            llm_shield_requests_total.labels(status_code=500).inc()
            llm_shield_latency_seconds_bucket.observe(time.perf_counter() - start_time)
            status = getattr(exc, "status_code", None)
            if not isinstance(status, int):
                # A session-store error is answered 503 by StoreErrorResponder, anything else 500.
                status = 503 if isinstance(exc, session_vaults.store_errors()) else 500
            _record_traffic(request, path, x_session_id, status)
            raise exc


@app.websocket("/{path:path}")
async def refuse_websocket(websocket: WebSocket, path: str) -> None:
    """Answers a websocket handshake as the catch-all answers the same request over plain HTTP.

    The ASGI server makes a websocket of it only when a websocket package is installed. The proxy
    key is checked there too, so an unknown caller gets 401 and a known one the refusal.
    """
    if _is_own_path(path) or "websocket.http.response" not in (websocket.scope.get("extensions") or {}):
        await websocket.close(code=1008, reason="The proxy has no websocket support. Connect to the provider directly.")
        return
    headers = [*websocket.scope["headers"], (b"upgrade", b"websocket")]  # not there over HTTP/2
    scope = {**websocket.scope, "type": "http", "method": "GET", "scheme": "http", "headers": headers}

    async def receive() -> Dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        await websocket.send({**message, "type": f"websocket.{message['type']}"})

    await app(scope, receive, send)


def _record_traffic(request: Request, path: str, x_session_id: Optional[str], status_code: int) -> None:
    """The PROXY_TRAFFIC_EVENT of a non-POST request, written once it has its answer.

    1.8.0 wrote it for every non-POST request that got past authentication and key policy,
    before the body was read, always with status 200. Now it is written for the same
    requests, refused or forwarded, with the status the client got, and for a forwarded
    POST whose JSON root is not an object (1.8.0 answered that one 500). It names the path
    the URL scan returned (without the leading "/" and the query, as 1.8.0 did), or
    PATH_NOT_RECORDED for a request refused before or by the scan (see `url_scan`). The
    session is named by its reference.
    """
    if not getattr(request.state, "traffic_due", False):
        return
    request.state.traffic_due = False
    recorded = url_scan.logged_target(_request_state(request), "/" + path).partition("?")[0]
    AuditLogger.log_proxy_event(
        request_scan.session_ref(x_session_id),
        recorded[1:] if recorded.startswith("/") else recorded,
        request.method,
        getattr(request.state, "virtual_key_id", "BYOK"),
        status_code,
        getattr(request.state, "request_id", None),
        applied_role_name=getattr(request.state, "applied_role_name", "global_env"),
    )


async def _proxy_catch_all_internal(
    request: Request,
    path: str,
    # An encoded `/` in a model ID (a Bedrock ARN) stays encoded on the way out.
    raw_path: Optional[bytes],
    route: Union[provider_routes.Route, provider_routes.RouteRefused],
    x_session_id: Optional[str],
    x_upstream_base_url: Optional[str],
    x_shield_masking_mode: Optional[str] = None,
    background_tasks: Optional[BackgroundTasks] = None,
    policy_resolver: Optional[BasePolicyResolver] = None,
) -> Response:
    # CORS Preflight
    if request.method == "OPTIONS":
        return preflight_response(request)

    # The full path as called: /ollama/v1/mcp is refused, a local server's own /ollama/health is not.
    if _is_own_path(f"{route.name}/{path}"):
        return JSONResponse(
            status_code=404, content={"error": {"message": _NO_ROUTE_MESSAGE, "type": "not_found_error"}}
        )

    target_host = None
    # Original FQDN for TLS SNI when upstream_base is rewritten to an IP literal.
    sni_hostname: Optional[str] = None

    # Set in air-gapped mode. Read once, here: every route of this request follows it.
    egress_gateway_url = settings.EGRESS_GATEWAY_URL if settings.AIR_GAPPED_MODE else None
    if egress_gateway_url:
        gateway = await _egress_gateway_base("EGRESS_GATEWAY_URL", egress_gateway_url)
        if gateway is None:
            return await _upstream_error_response(
                None,
                503,
                None,
                client_api_format(path),
                "The proxy could not resolve the host name in EGRESS_GATEWAY_URL.",
            )
        upstream_base, target_host, sni_hostname = gateway
    else:
        upstream_base = route.address

    # The host the CLIENT picked, when it picked one; see proxy_key_for_client_chosen_host.
    # Its scheme and port are kept too: a proxy key is bound to TLS on the provider's port.
    client_chosen_host: Optional[str] = None
    client_chosen_scheme: Optional[str] = None
    client_chosen_port: Optional[int] = None
    # Set together with client_chosen_host; the path and query are scanned below.
    client_base_origin = client_base_path = client_base_query = ""

    # SSRF Protection on Dynamic Client Upstream Override
    if x_upstream_base_url and route.rule == provider_routes.CLIENT_ADDRESS:
        chosen = await _client_destination("X-Upstream-Base-Url", x_upstream_base_url, "upstream", egress_gateway_url)
        if isinstance(chosen, JSONResponse):
            return chosen
        parsed, client_base_origin = chosen
        target_host = parsed.netloc
        sni_hostname = client_chosen_host = parsed.hostname
        client_chosen_scheme = parsed.scheme
        client_chosen_port = parsed.port
        client_base_path, client_base_query = parsed.path, parsed.query
        upstream_base = client_base_origin + client_base_path

    # Effective upstream hostname before SSRF IP pinning.
    upstream_host = sni_hostname or urlparse(upstream_base).hostname

    try:
        target_url = _upstream_target(upstream_base, path, raw_path, bool(route.provider))
    except UnsafeUpstreamPath:
        return _unsafe_path_response()

    # Prepare forwarding headers
    headers = dict(request.headers)
    headers.pop("host", None)
    if target_host:
        headers["host"] = target_host
    headers.pop("content-length", None)
    headers.pop("accept-encoding", None)

    # Inject trace context into upstream HTTP request headers
    propagator.inject(headers)

    # Extract client authorization
    shield_key = headers.get(VIRTUAL_KEY_HEADER, "").strip()
    client_auth = shield_key or headers.get("authorization", "").replace("Bearer ", "").strip()
    client_key_header = VIRTUAL_KEY_HEADER if shield_key else KEY_HEADERS[0]
    for key_name in KEY_HEADERS[1:]:
        if client_auth:
            break
        client_auth = headers.get(key_name, "").strip()
        client_key_header = key_name

    valid_keys = settings.valid_virtual_keys_set
    is_virtual_key = False
    client_has_provider_key = False
    virtual_key_id = "BYOK"

    matched_key = match_configured_key(client_auth, valid_keys) if valid_keys else None

    if matched_key:
        is_virtual_key = True
        virtual_key_id = get_virtual_key_id(matched_key)
    elif settings.ENABLE_OPEN_BYOK_PASSTHROUGH and not shield_key and client_auth.startswith(settings.byok_key_prefixes):
        # Direct genuine BYOK provider key passthrough. Gated behind ENABLE_OPEN_BYOK_PASSTHROUGH
        # (default False): a prefix match alone doesn't authenticate the caller as an entitled
        # proxy user -- without this flag, an unrecognized key falls through to the 401 below
        # instead of being routed through the DLP pipeline and forwarded upstream.
        # The accepted prefixes are BYOK_KEY_PREFIXES, not a literal here: which providers a
        # deployment fronts is a deployment fact, and hardcoding it meant every new upstream
        # (OpenRouter being the case that surfaced it) was a source change and a release.
        is_virtual_key = False
        client_has_provider_key = True
    elif settings.OVERRIDE_CLIENT_AUTH:
        # Bypass strict prefix checks if enterprise secret injection is active
        is_virtual_key = False
        if shield_key:
            # An unknown caller, as on /v1/mcp. What the other key headers hold may be a proxy key
            # or an agent's token: it is not read, and it must not reach the provider either.
            client_auth = ""
            for key_name in KEY_HEADERS:
                headers.pop(key_name, None)
    else:
        sent_header = key_header_for_log(client_key_header, client_auth)
        note_refused_key("The proxy route", sent_header)
        await _record_refused(request, client_auth if sent_header else "", 401)
        return JSONResponse(
            status_code=401,
            content={"error": {"message": INVALID_PROXY_KEY_MESSAGE, "type": "authentication_error"}},
        )

    # Dynamic Virtual Key Resolution for FinOps & Tenant Scoping
    if virtual_key_id == "BYOK":
        if client_auth:
            virtual_key_id = get_virtual_key_id(client_auth)
        else:
            virtual_key_id = "anonymous"

    request_id = getattr(request.state, "request_id", None)
    request.state.virtual_key_id = virtual_key_id

    # Per-key policy BEFORE any credential is chosen: the role can carry its own upstream
    # key, and request_policy_ctx must hold the role while the key is resolved.
    resolved_role, policy_error = await enforce_key_policy(request, virtual_key_id, matched_key)
    applied_role_name = getattr(request.state, "applied_role_name", "global_env")
    if policy_error is not None:
        return policy_error

    def _route_refused(status_code: int, message: str, error_type: str, code: str) -> JSONResponse:
        request.state.traffic_due = True  # the record that names the rule
        return JSONResponse(status_code=status_code, content=error_body(client_api_format(path), message, error_type, code))

    # Only now: the message says which providers this proxy has, so it is for a known caller.
    if isinstance(route, provider_routes.RouteRefused):
        error_type = "security_error" if route.status == 403 else "invalid_request_error"
        return _route_refused(route.status, route.message, error_type, route.code)
    if websocket_refusal.opens_websocket(",".join(request.headers.getlist("upgrade"))):
        refused = _route_refused(
            websocket_refusal.STATUS, websocket_refusal.MESSAGE, "invalid_request_error", websocket_refusal.CODE
        )
        refused.headers["Upgrade"] = "HTTP/1.1"
        return refused
    # Also for a caller that brings its own key: it is not one of OpenAI, where the request would go.
    other = provider_routes.other_providers_path(route, path, request.headers)
    if other:
        route_rule_ctx.set(other.rule)
        return _route_refused(
            400, provider_routes.missing_key_message(other, path), "invalid_request_error", "provider_key_missing"
        )
    # The key of the provider the path named, for this caller's role. None when the path did not decide.
    routed_key = route.key()
    # The header the provider reads a key from (see upstream_credential).
    key_header = route.key_header or provider_key_header(upstream_host, urlparse(target_url).path)

    def _client_host_key(host: Optional[str]) -> Optional[str]:
        return proxy_key_for_client_chosen_host(host, client_chosen_scheme, client_chosen_port)

    # Set when the proxy, not the caller, supplies the credential on this request.
    proxy_key_in_use = is_virtual_key or (
        settings.OVERRIDE_CLIENT_AUTH and bool(routed_key or settings.UPSTREAM_API_KEY)
    )
    if proxy_key_in_use and client_chosen_host and _client_host_key(client_chosen_host) is None:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "message": (
                        "X-Upstream-Base-Url names a host that may not receive the proxy's provider key. "
                        "Use https to a known provider host, the configured upstream, or your own provider key."
                    ),
                    "type": "security_error",
                }
            },
        )

    # A role's own provider key (policies.yaml `upstream_api_key`) replaces the global one,
    # for the configured upstream only: it is never handed to a host the caller picked.
    role_upstream_key = (resolved_role or {}).get("UPSTREAM_API_KEY")
    if role_upstream_key and proxy_key_in_use and client_chosen_host:
        configured_host = (urlparse(settings.UPSTREAM_BASE_URL).hostname or "").lower().rstrip(".")
        if client_chosen_host.lower().rstrip(".") != configured_host:
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "message": "This key's role pins its upstream; X-Upstream-Base-Url may not change it.",
                        "type": "security_error",
                    }
                },
            )

    if role_upstream_key and route.own_key_only and (is_virtual_key or settings.OVERRIDE_CLIENT_AUTH):
        return _route_refused(
            403, provider_routes.role_key_message(route, path), "security_error", "role_key_is_for_openai"
        )
    if route.named and client_has_provider_key and not settings.OVERRIDE_CLIENT_AUTH:
        # ENABLE_OPEN_BYOK_PASSTHROUGH: nothing of such a caller was checked, and the entry's key is not for it.
        return _route_refused(
            403, provider_routes.callers_own_key_message(route), "security_error", "proxy_key_required"
        )

    if client_chosen_host:
        # The key's policy is known now: the base URL's path is scanned before it is used.
        try:
            upstream_base = client_base_origin + await request_scan.scan_client_base_url(
                "X-Upstream-Base-Url",
                client_base_path,
                client_base_query,
                request_scan.profile_for(virtual_key_id, resolved_role),
                virtual_key_id,
                request_id,
            )
        except request_scan.RequestRefused as refusal:
            return _refusal_response(refusal)
        target_url = _upstream_target(upstream_base, path, raw_path)

    # ANTHROPIC_LOGIN_PASSTHROUGH: the caller proved itself with a proxy key in
    # X-Shield-Virtual-Key, and its own claude.ai login goes to Anthropic as it was sent. Any
    # other destination, route or caller takes the branches below, which never forward it.
    # `shield_key` matched a configured key by now, or its request has no Authorization left.
    login_in_use = bool(
        shield_key
        and not route.named
        and not client_chosen_host
        and not role_upstream_key
        and carries_claude_login(headers, target_url)
        # A proxy key is never sent on, also when it stands where the login should be.
        and not match_configured_key(headers["authorization"].removeprefix("Bearer ").strip(), valid_keys)
    )

    # BEDROCK_AUTH=sigv4: a request the proxy supplies the credential for, bound for the
    # operator's Bedrock runtime host, is signed with the proxy's AWS credentials as it goes
    # out (see bedrock_sigv4), so no provider key is added and the client's key is removed.
    # A host the client picked is never signed for, and no entry of EXTRA_PROVIDERS is.
    aws_sign = (is_virtual_key or settings.OVERRIDE_CLIENT_AUTH) and bedrock_sigv4.enabled() and not route.named
    if route.named:
        # Its own key or none. Not the caller's, not one of the proxy's settings, not a role's.
        _remove_credentials(headers)
        if routed_key:
            put_provider_key(headers, routed_key, key_header)
        elif route.named.key_name:
            return _route_refused(
                400, provider_routes.missing_key_message(route, path), "invalid_request_error", "provider_key_missing"
            )
    elif aws_sign and bedrock_sigv4.signs_for(upstream_host, urlparse(upstream_base).scheme):
        for credential_header in KEY_HEADERS:
            headers.pop(credential_header, None)
    elif login_in_use:
        for key_name in KEY_HEADERS[1:]:
            headers.pop(key_name, None)
    # Centralized Virtual Key Swapping
    elif is_virtual_key:
        parsed_url = urlparse(upstream_base)
        hostname = parsed_url.hostname or ""
        if role_upstream_key:
            resolved_key = role_upstream_key
        elif route.provider:
            resolved_key = routed_key
        else:
            resolved_key = (
                _client_host_key(client_chosen_host)
                if client_chosen_host
                else resolve_upstream_key(hostname)
            )

        if resolved_key:
            put_provider_key(headers, resolved_key, key_header)
        elif shield_key and settings.ENABLE_OPEN_BYOK_PASSTHROUGH and any(
            headers.get(name, "").removeprefix("Bearer ").startswith(settings.byok_key_prefixes) for name in KEY_HEADERS
        ):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": (
                            "The proxy key in X-Shield-Virtual-Key is used, and the proxy has no provider key for "
                            "it. Leave X-Shield-Virtual-Key out to use your own provider key."
                        ),
                        "type": "invalid_request_error",
                    }
                },
            )
        elif route.rule == provider_routes.OPERATOR_ADDRESS and provider_routes.keyless_address():
            # A model server of the operator's own that may need no key. It gets none, also not the caller's.
            _remove_credentials(headers)
        elif settings.ANTHROPIC_LOGIN_PASSTHROUGH and route.provider in ("", provider_routes.ANTHROPIC):
            # 400, not 500: Claude Code retries a 500 for minutes before it shows the message.
            key_name = provider_routes.KEY_SETTINGS.get(route.provider) or PROVIDER_KEY_MAP.get(hostname, "UPSTREAM_API_KEY")
            login_message = no_usable_login_message(headers, key_name, request.url.path)
            if route.provider:
                return _route_refused(400, login_message, "invalid_request_error", "provider_key_missing")
            return JSONResponse(
                status_code=400,
                content={"error": {"message": login_message, "type": "invalid_request_error"}},
            )
        elif route.provider:
            return _route_refused(
                400, provider_routes.missing_key_message(route, path), "invalid_request_error", "provider_key_missing"
            )
        else:
            # 400, not 500: an SDK sends a 500 again, and nothing changes until the operator acts.
            own = f"{PROVIDER_KEY_MAP[hostname]} or " if hostname in PROVIDER_KEY_MAP else ""
            keyless = "" if settings.AIR_GAPPED_MODE else " For a server that needs no key, name it in EXTRA_PROVIDERS."
            return _route_refused(
                400,
                "Upstream provider API Key is missing in proxy configuration, so nothing was sent. "
                f"Set {own}UPSTREAM_API_KEY on the proxy.{keyless}",
                "invalid_request_error",
                "provider_key_missing",
            )
    elif settings.OVERRIDE_CLIENT_AUTH and route.provider:
        injected = routed_key if route.own_key_only else settings.UPSTREAM_API_KEY or routed_key
        if injected:
            put_provider_key(headers, injected, key_header)
        elif not client_has_provider_key:
            return _route_refused(
                400, provider_routes.missing_key_message(route, path), "invalid_request_error", "provider_key_missing"
            )
    elif settings.OVERRIDE_CLIENT_AUTH and settings.UPSTREAM_API_KEY:
        injected = (
            _client_host_key(client_chosen_host) if client_chosen_host and not role_upstream_key else None
        )
        put_provider_key(headers, injected or settings.UPSTREAM_API_KEY, key_header)

    if route.to_anthropic and not provider_routes.is_openai_chat_path(path):
        # On every method: a model list or a batch read needs both headers too. A chat-completions
        # request gets them below, if it is converted; if not, it keeps its Bearer key.
        _prepare_native_anthropic_headers(headers, "anthropic", keep_bearer=login_in_use)

    if settings.AIR_GAPPED_MODE and not settings.FORWARD_CLIENT_AUTH:
        for key_name in KEY_HEADERS:
            headers.pop(key_name, None)

    headers.pop("x-virtual-key-id", None)

    enable_canary_tripwire = settings.ENABLE_CANARY_TRIPWIRE
    enable_blast_radius_limits = settings.ENABLE_BLAST_RADIUS_LIMITS
    enable_finops_metering = settings.ENABLE_FINOPS_METERING

    from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
    from llm_shield_proxy.engines.masking import (
        MaskingMode,
        MaskingModeNotAllowed,
        ScrubVault,
        masking_mode_not_allowed_response,
        resolve_masking_mode,
    )

    try:
        masking_mode = resolve_masking_mode(x_shield_masking_mode)
    except MaskingModeNotAllowed:
        return masking_mode_not_allowed_response()

    if masking_mode == MaskingMode.STATELESS_CRYPTO:
        # Tokens are bound to this key and session; another tenant's token stays opaque.
        vault = StatelessCryptoVault(virtual_key_id, x_session_id)
    elif masking_mode == MaskingMode.SCRUB:
        vault = ScrubVault()  # type: ignore
    elif masking_mode == MaskingMode.HMAC:
        from llm_shield_proxy.engines.masking import HmacVault
        vault = HmacVault()  # type: ignore
    else:  # STRUCTURAL_TAG or SYNTHETIC: the session vault, from the session store
        try:
            vault = await session_vaults.load_session_vault(vault_store, x_session_id, virtual_key_id)  # type: ignore
        except session_vaults.SessionStoreUnavailable:
            return JSONResponse(status_code=503, content=session_vaults.store_unavailable_body(client_api_format(path)))
        vault.synthetic = masking_mode != MaskingMode.STRUCTURAL_TAG  # type: ignore

    http_client = get_http_client(request)

    # From here on every non-POST request leaves a PROXY_TRAFFIC_EVENT (see _record_traffic).
    request.state.traffic_due = request.method != "POST"

    # A Gemini file upload is refused before its body is read (see file_upload). The forwarded
    # path is checked: an upload segment may come from the upstream base URL.
    if file_upload.is_gemini_upload(urlparse(target_url).path, request.headers):
        return file_upload.upload_refused_response()

    def multipart_refused() -> JSONResponse:
        return _route_refused(
            400, file_upload.MULTIPART_REFUSED_MESSAGE, "invalid_request_error", file_upload.MULTIPART_REFUSED_CODE
        )

    # The body is read, not parsed or inspected: that is the scan's job. A multipart one is read too:
    # a client still sending its file could miss the answer.
    multipart = file_upload.is_multipart(request.headers.get("content-type"))
    try:
        body_bytes = await read_body_with_limit(request)
    except ValueError as ve:
        if multipart:
            return multipart_refused()
        if str(ve) == "Payload Too Large":
            return JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "message": f"Request payload exceeds maximum allowed limit of {settings.MAX_PAYLOAD_SIZE_BYTES // (1024 * 1024)}MB",
                        "type": "invalid_request_error",
                    }
                },
            )
        if request.method == "POST":
            return JSONResponse(
                status_code=400,
                content={"error": {"message": "Invalid JSON body", "type": "invalid_request_error"}},
            )
        body_bytes = b""
    except HTTPException:
        raise
    except Exception:
        if request.method != "POST":
            raise
        return JSONResponse(
            status_code=400,
            content={"error": {"message": "Malformed JSON payload", "type": "invalid_request_error"}},
        )
    if multipart and body_bytes:  # on every method; one without a body holds no upload
        return multipart_refused()

    # The agent breaker compares a digest the scan makes from the body as received; the key
    # is fetched first (it can live in Redis). Nothing of the request is read for this.
    breaker_on = bool(x_session_id) and request.method == "POST" and breaker_applies(
        request.headers.get("x-shield-bypass-breaker")
    )
    breaker_key = await digest_key() if breaker_on else None

    # The values of the earlier turn that a Responses request names (without a session id).
    turn: Optional[previous_turns.Turn] = None
    if (
        request.method == "POST"
        and masking_mode in (MaskingMode.SYNTHETIC, MaskingMode.STRUCTURAL_TAG)
        and previous_turns.applies_to(path)
    ):
        turn = previous_turns.Turn(vault_store, virtual_key_id, applied_role_name, vault, bool(x_session_id))  # type: ignore[arg-type]
        await turn.load(body_bytes)

    chat = earlier_turns.Chat(
        vault_store, f"{virtual_key_id} {upstream_host}", masking_mode == MaskingMode.STATELESS_CRYPTO
    )
    if request.method == "POST":
        await chat.look_up(body_bytes)

    # The one request scan: headers (control headers removed, the rest scanned) and the
    # body, before anything below reads, edits, logs or audits the request. Every branch
    # below forwards copies of what it returns.
    try:
        scanned = await request_scan.scan_request(
            route=request_scan.ROUTE_CATCH_ALL,
            method=request.method,
            path=path,
            # The raw query; only the pairs the scan allows come back (scanned.query).
            query=request.scope.get("query_string", b"").decode("latin-1"),
            headers=headers,
            raw_body=body_bytes,
            vault=vault,
            profile=request_scan.profile_for(virtual_key_id, resolved_role),
            virtual_key_id=virtual_key_id,
            request_id=request_id,
            session_id=x_session_id,
            masking_mode=masking_mode,
            client_format=client_api_format(path),
            breaker_key=breaker_key,
        )
    except request_scan.RequestRefused as refusal:
        setattr(request.state, url_scan.LOG_TARGET_KEY, refusal.logged_target)
        return _refusal_response(refusal)
    if request.method == "POST":
        await chat.scanned(body_bytes, scanned.body)
    expired = turn.scanned(scanned.body, path) if turn is not None else None
    if expired is not None:
        setattr(request.state, url_scan.LOG_TARGET_KEY, scanned.logged_target)
        return _refusal_response(expired)
    headers = scanned.headers
    session_ref = scanned.session_ref
    # From here on the path is the scanned one: forwarded, retried, logged and audited.
    path = scanned.path if scanned.path is not None else path
    setattr(request.state, url_scan.LOG_TARGET_KEY, scanned.logged_target)
    target_url = _upstream_target(upstream_base, path, raw_path, bool(route.provider))

    fetched_id = stored_replies.reply_id(request.method, path)

    # Handle POST Payload Redaction
    if request.method == "POST" and fetched_id is None:
        # A POST whose JSON root is not an object is forwarded like any other method's body.
        if scanned.body_kind in ("json-object", "jsonrpc"):
            payload: Dict[str, Any] = scanned.body
            is_v3 = scanned.body_kind == "jsonrpc"
            v3_cipher = scanned.cipher
            entities_detected = scanned.entities
            # Set for an agent step: counted once the provider has answered it.
            breaker_ticket = None
            if x_session_id and breaker_key is not None:
                try:
                    # A digest of the request as received, made by the scan: one comparison
                    # in every masking mode, with no request text here.
                    breaker_ticket = await record_breaker_step(
                        x_session_id, scanned.breaker_step, virtual_key_id, breaker_key
                    )
                except CircuitBreakerTrippedException as cb_exc:
                    AuditLogger.log_circuit_breaker_tripped(
                        session_id=session_ref,
                        request_id=request_id,
                        virtual_key_id=virtual_key_id,
                        consecutive_loops=cb_exc.consecutive_turns,
                        applied_role_name=applied_role_name,
                    )
                    return JSONResponse(
                        status_code=429,
                        content={
                            "error": "circuit_breaker_tripped",
                            "reason": "agent_loop_detected",
                            "consecutive_turns": cb_exc.consecutive_turns,
                        },
                        headers={
                            "X-Shield-Circuit-Breaker": "TRIPPED",
                            "Retry-After": "60",
                            # Without it the OpenAI and Anthropic SDKs wait and send the step
                            # again by themselves, and the looping agent never sees the refusal.
                            "X-Should-Retry": "false",
                        },
                    )

            # Pre-flight Watermark Check
            watermark_text = ""
            if settings.ENABLE_WATERMARKING and settings.SHIELD_WATERMARK_SECRET:
                response_format = payload.get("response_format", {})
                fmt_type = response_format.get("type", "") if isinstance(response_format, dict) else ""
                if isinstance(fmt_type, str) and "json" not in fmt_type.lower():
                    watermark_text = generate_watermark_text(
                        secret=settings.SHIELD_WATERMARK_SECRET,
                        virtual_key_id=virtual_key_id,
                        client_ip=request.client.host if request.client else None,
                        session_id=x_session_id or "unknown_session",
                    )

            # Gemini and Ollama native replies are read and restored in their own shape, chosen
            # by the path the client called (see native_formats).
            native_format = native_reply_format(path)
            if native_format:
                is_streaming = native_reply_streams(native_format, path, payload, scanned.query)
            else:
                is_streaming = bool(payload.get("stream", False))

            # Inject stream_options for FinOps usage extraction, into the scanned body and
            # only where the API defines it.
            # Never on a native Gemini or Ollama request: neither API defines the field.
            # True when the client did not ask for usage itself: the usage the provider then
            # sends is read for metering and kept from the client.
            hide_added_usage = False
            if is_streaming and not native_format and adds_stream_options(path, enable_finops_metering):
                if "stream_options" not in payload:
                    payload["stream_options"] = {"include_usage": True}
                    hide_added_usage = True
                elif isinstance(payload["stream_options"], dict):
                    hide_added_usage = not payload["stream_options"].get("include_usage")
                    payload["stream_options"]["include_usage"] = True
                hide_added_usage = hide_added_usage and not settings.FINOPS_STREAM_USAGE_TO_ALL_CLIENTS

            # Pre-bound: it is assigned further down inside this try, and read again in the
            # response path, which pyright showed can be reached without the assignment
            # having run. None falls through to the default OpenAI-shaped branch, which is
            # the safe answer when the provider is unknown.
            target_provider = None
            # True only when an OpenAI chat request was rewritten into the Messages format,
            # so the reply is rewritten back. A native Messages request keeps its reply shape.
            converted_to_anthropic = False
            redacted_payload: Any = payload
            try:
                if scanned.fail_open_fallback:
                    # FAIL_OPEN's text-level pass: forwarded as it is, as before (no
                    # entity count, so no blast radius, canary or adapter).
                    redacted_bytes = jsonio.dumps(redacted_payload)
                else:
                    if enable_blast_radius_limits and entities_detected > 0:
                        from llm_shield_proxy.security.rate_limit import blast_radius_limiter

                        if not await blast_radius_limiter.check_blast_radius(virtual_key_id, entities_detected):
                            AuditLogger.log_blast_radius_exceeded(
                                session_id=session_ref,
                                virtual_key_id=virtual_key_id,
                                entities_count=entities_detected,
                                path=path,
                                request_id=request_id,
                                applied_role_name=applied_role_name,
                            )
                            return JSONResponse(
                                status_code=429,
                                content={
                                    "error": {
                                        "message": "Data exfiltration threshold exceeded.",
                                        "type": "blast_radius_exceeded"
                                    }
                                },
                                headers={"Retry-After": "60"},
                            )

                    # target_provider is refined with payload
                    target_provider = resolve_provider(dict(request.headers), redacted_payload, upstream_host)
                    if route.named and not route.to_anthropic and not request.headers.get("x-shield-provider"):
                        target_provider = "openai"  # DEFAULT_UPSTREAM_PROVIDER is about UPSTREAM_BASE_URL
                    converted_to_anthropic = uses_anthropic_adapter(target_provider, path)

                    # Inject the canary after PII redaction, so redaction cannot rewrite it. The
                    # response check looks for CANARY_TOKEN, so CANARY_TOKEN is what goes in: the
                    # invisible watermark alone could never be matched, and the tripwire never
                    # fired. The watermark still follows it when a secret is set, so an echoed
                    # prompt also says which key and session it came from. A body that goes up
                    # in the Messages format takes it in its top-level system field: that API
                    # accepts only user and assistant roles in messages.
                    if enable_canary_tripwire and settings.CANARY_TOKEN:
                        directive = f"\n{settings.CANARY_TOKEN}"
                        if settings.SHIELD_WATERMARK_SECRET:
                            directive += generate_watermark_text(
                                secret=settings.SHIELD_WATERMARK_SECRET,
                                session_id=x_session_id or "unknown_session",
                                virtual_key_id=virtual_key_id,
                            )
                        if isinstance(redacted_payload, dict):
                            _add_canary(redacted_payload, directive, sends_messages_format(path, converted_to_anthropic))

                    if converted_to_anthropic:
                        anthropic_payload = AnthropicAdapter.transform_request(redacted_payload)
                        redacted_bytes = jsonio.dumps(anthropic_payload)
                        # Swap the path, never the destination. This used to hardcode
                        # https://api.anthropic.com/v1/messages, which discarded the
                        # operator's configured upstream: it bypassed the air-gapped
                        # egress gateway and the SSRF IP pinning, and forwarded
                        # whichever credential had been injected for the *configured*
                        # upstream to Anthropic instead. Deriving the URL keeps
                        # "traffic goes where UPSTREAM_BASE_URL says" absolute.
                        target_url = build_target_url(upstream_base, "v1/messages")
                        headers["anthropic-version"] = settings.ANTHROPIC_API_VERSION
                        # Move a bearer credential into x-api-key. An Anthropic SDK caller sends
                        # x-api-key and no Authorization; overwriting it unconditionally replaced
                        # the caller's own key with "" and every such request answered 401.
                        if not login_in_use:
                            _move_bearer_to_x_api_key(headers)
                    else:
                        # A native Messages call keeps its body, path and reply shape; only the
                        # credential and version headers are made right for Anthropic.
                        _prepare_native_anthropic_headers(headers, target_provider, keep_bearer=login_in_use)
                        redacted_bytes = jsonio.dumps(redacted_payload)
            except ToolConversionError as e:
                # A tool call or tool message the conversion cannot carry faithfully. The
                # reason names the part, never a value from the request.
                message = refusal_message(e)
                logger.warning("Request tools could not be converted for Claude (%s)", message)
                return _tool_conversion_refused_response(message)
            except ValueError:
                raise
            except CLIENT_SHAPE_ERRORS as e:
                # A body the canary or the adapter cannot handle is the client's error, not
                # an engine failure: refused in every failure mode.
                logger.warning("Request body could not be inspected (%s)", type(e).__name__)
                return _uninspectable_body_response()
            except Exception as e:
                if isinstance(e, session_vaults.store_errors()):
                    # A session-store error (the blast-radius counter): 503 in both modes.
                    return session_vaults.store_failure_response(client_api_format(path), e)
                if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
                    logger.error("PII Engine failure (FAIL_CLOSED): %s", type(e).__name__)
                    return _dlp_failure_response()
                # FAIL_OPEN: the body is already scanned, so it is forwarded as scanned.
                logger.error("PII Engine failure (FAIL_OPEN): %s", type(e).__name__)
                target_provider = None
                converted_to_anthropic = False
                redacted_bytes = jsonio.dumps(redacted_payload)

            x_shield_fallback_url = request.headers.get("x-shield-fallback-url")
            # SSRF guard: a client-supplied failover target is a routing override just like
            # X-Upstream-Base-Url, so it must be gated by the same flag and IP-pinned by the
            # same resolver. The configured FALLBACK_BASE_URL is operator-controlled (like
            # UPSTREAM_BASE_URL) and is used directly.
            fallback_url_override: Optional[str] = None
            # Set together with fallback_url_override; read only when it is set.
            fallback_scheme: str = ""
            fallback_port: Optional[int] = None
            fallback_sni_hostname: Optional[str] = None
            # With failover off the header can never be acted on, so it is not inspected
            # either: an inert header must not refuse an otherwise valid request.
            failover_on = settings.ENABLE_RETRY_FAILOVER and route.failover
            if x_shield_fallback_url and settings.ALLOW_CLIENT_UPSTREAM_OVERRIDE and failover_on:
                chosen = await _client_destination(
                    "X-Shield-Fallback-Url", x_shield_fallback_url, "fallback", egress_gateway_url
                )
                if isinstance(chosen, JSONResponse):
                    return chosen
                parsed_fallback, fallback_origin = chosen
                fallback_sni_hostname = parsed_fallback.hostname
                fallback_scheme = parsed_fallback.scheme
                fallback_port = parsed_fallback.port
                try:
                    fallback_path = await request_scan.scan_client_base_url(
                        "X-Shield-Fallback-Url",
                        parsed_fallback.path,
                        parsed_fallback.query,
                        request_scan.profile_for(virtual_key_id, resolved_role),
                        virtual_key_id,
                        request_id,
                    )
                except request_scan.RequestRefused as refusal:
                    return _refusal_response(refusal)
                fallback_url_override = fallback_origin + fallback_path

            # The credential a failover attempt carries. A client-picked fallback follows the
            # same rule as X-Upstream-Base-Url: it never receives a proxy-held key it may not
            # have. The configured FALLBACK_BASE_URL is the operator's and gets FALLBACK_API_KEY.
            fallback_key: Optional[str] = None
            if fallback_url_override:
                configured_fallback_host = (
                    (urlparse(settings.FALLBACK_BASE_URL).hostname or "").lower().rstrip(".")
                    if settings.FALLBACK_BASE_URL
                    else ""
                )
                fallback_forbidden = False
                if configured_fallback_host and (fallback_sni_hostname or "").lower().rstrip(".") == configured_fallback_host:
                    # The caller named the operator's own fallback host: it gets what the
                    # configured fallback gets, FALLBACK_API_KEY when one is set -- over the
                    # configured scheme and port only, never downgraded to plain http.
                    fallback_key = settings.FALLBACK_API_KEY
                    configured_fallback = urlparse(settings.FALLBACK_BASE_URL)
                    configured_scheme = (configured_fallback.scheme or "https").lower()
                    try:
                        configured_port = configured_fallback.port or _DEFAULT_PORTS.get(configured_scheme)
                    except ValueError:
                        configured_port = None
                    if proxy_key_in_use and (
                        fallback_scheme != configured_scheme
                        or (fallback_port or _DEFAULT_PORTS.get(fallback_scheme)) != configured_port
                    ):
                        fallback_forbidden = True
                elif proxy_key_in_use:
                    fallback_key = (
                        None
                        if role_upstream_key  # the role pins its provider; no global key
                        else proxy_key_for_client_chosen_host(
                            fallback_sni_hostname, fallback_scheme, fallback_port
                        )
                    )
                    fallback_forbidden = fallback_key is None
                if fallback_forbidden:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "message": (
                                    "X-Shield-Fallback-Url names a host that may not receive the "
                                    "proxy's provider key."
                                ),
                                "type": "security_error",
                            }
                        },
                    )
            elif settings.FALLBACK_API_KEY and (settings.FORWARD_CLIENT_AUTH or not egress_gateway_url):
                fallback_key = settings.FALLBACK_API_KEY

            async def failover_target() -> Optional[Tuple[str, Optional[str], Optional[str]]]:
                """(base URL, Host header, TLS name) of the failover call; None when there is none."""
                if fallback_url_override:
                    # IP-pinned; carries its original hostname for TLS SNI.
                    return fallback_url_override, fallback_sni_hostname, fallback_sni_hostname
                configured = settings.FALLBACK_BASE_URL
                if not configured:
                    return None
                if not egress_gateway_url:
                    # A plain FQDN with normal httpx hostname-based TLS.
                    return configured, urlparse(configured).hostname, None
                if on_egress_gateway(configured, egress_gateway_url):
                    return await _egress_gateway_base("FALLBACK_BASE_URL", configured)
                logger.warning("No failover: FALLBACK_BASE_URL is not on the egress gateway (AIR_GAPPED_MODE)")
                return None

            max_retries = settings.MAX_RETRIES if settings.ENABLE_RETRY_FAILOVER else 0

            def audit_ended_by_proxy(status_code: int) -> None:
                # The redacted body already reached the provider, so the request is recorded
                # like every other outcome: 499 client gone, 502 reply too large, 503 drain.
                AuditLogger.log_redaction_event(
                    session_ref,
                    scanned.replaced_values,
                    path,
                    virtual_key_id,
                    status_code,
                    request_id,
                    applied_role_name=applied_role_name,
                )

            def reply_meter(reply_format: str) -> UsageMeter:
                """Counts the tokens the provider reports for this request's reply."""
                fmt = usage_format(reply_format, path, converted_to_anthropic)
                return UsageMeter(fmt, virtual_key_id, session_ref, applied_role_name)

            async def whole_reply(upstream_res: httpx.Response, upstream_body: bytes) -> Response:
                """The client's reply to a whole body: of a request that asked for no stream, or of a
                stream request the provider answered with one."""
                res_headers = _without_framing_headers(upstream_res.headers) | (turn.headers if turn else {})
                upstream_text = upstream_body.decode(upstream_res.encoding or "utf-8", errors="replace")

                try:
                    if enable_canary_tripwire and settings.CANARY_TOKEN and settings.CANARY_TOKEN in upstream_text:
                        AuditLogger.log_tripwire_event(session_ref, path, virtual_key_id, request_id, applied_role_name=applied_role_name)
                        logger.critical("Canary Tripwire triggered in standard REST response. Returning 403 Forbidden.")
                        return Response(content="Forbidden", status_code=403)

                    res_json = json.loads(upstream_body)
                    loop = asyncio.get_running_loop()
                    # The decoded reply too: JSON can write the canary with escapes the raw check cannot see.
                    if enable_canary_tripwire and await _reply_holds_canary(json_holds_canary, res_json):
                        return _tripwire_response(session_ref, path, virtual_key_id, request_id, applied_role_name)

                    if is_v3 and v3_cipher:
                        from llm_shield_proxy.engines.stateless_mutation_engine.streaming_lexer import (
                            NonStreamingRehydrator,
                        )
                        rehydrator = NonStreamingRehydrator(v3_cipher)
                        v3_target = res_json
                        if settings.ENABLE_RESPONSE_PII_REDACTION:
                            # Model-originated PII is scanned on this branch too, before the
                            # caller's own values are restored from their ciphertext siblings.
                            v3_target = await asyncio.to_thread(
                                _redact_v3_model_originated_tree, res_json, vault, 0, v3_cipher
                            )
                        rehydrated_res = await loop.run_in_executor(None, rehydrator.rehydrate, v3_target)
                    else:
                        # Response-path model-originated PII redaction for the non-streaming
                        # REST path: redact what the model produced that is not this session's
                        # own token, then rehydrate the caller's own values -- the same order
                        # as the SSE path.
                        scan_target = res_json
                        # A reply without the format's own shape on a native path is handled as 1.8.0 did.
                        native_shaped = native_format if native_format and native_reply_shaped(native_format, res_json) else None
                        if settings.ENABLE_RESPONSE_PII_REDACTION and not native_shaped:
                            # In the request's context, so the role's settings apply (as when streamed).
                            scan_target = await asyncio.to_thread(
                                _redact_model_originated_json_response, res_json, vault, reply_place(path)
                            )
                        if native_shaped:
                            # Scanned (with response redaction on) and restored as its stream would be.
                            rehydrated_res = await asyncio.to_thread(
                                restore_native_reply, native_shaped, res_json, vault,
                                settings.ENABLE_RESPONSE_PII_REDACTION,
                                settings.CANARY_TOKEN if enable_canary_tripwire else None, _RehydrateBudget(),
                            )
                        elif converted_to_anthropic:
                            rehydrated_res = await loop.run_in_executor(None, _rehydrate_json_response, scan_target, vault)
                            rehydrated_res = AnthropicAdapter.transform_response(rehydrated_res)
                        else:
                            rehydrated_res = await loop.run_in_executor(None, _rehydrate_json_response, scan_target, vault)

                    if watermark_text and isinstance(rehydrated_res, dict):
                        _append_watermark(rehydrated_res, watermark_text)

                    # FinOps Usage Metering for REST
                    if enable_finops_metering and background_tasks is not None:
                        # A native path's reply without that format's own shape is read as OpenAI's.
                        shape = native_format if native_format and native_reply_shaped(native_format, res_json) else None
                        meter = reply_meter(shape or client_api_format(path))
                        for part in res_json if isinstance(res_json, list) else [res_json]:
                            meter.read(part)
                        if meter.has_usage:
                            background_tasks.add_task(meter.write)

                    # TELEMETRY_ENABLED is the off switch for everything sent to the endpoint.
                    if (
                        settings.TELEMETRY_ENABLED
                        and settings.ANONYMOUS_USAGE_TRACKING
                        and settings.TELEMETRY_ENDPOINT_URL
                    ):
                        _usage = res_json.get("usage", {}) if isinstance(res_json, dict) else {}
                        _model = res_json.get("model", "unknown") if isinstance(res_json, dict) else "unknown"
                        _total_tokens = _usage.get("total_tokens", 0) if isinstance(_usage, dict) else 0

                        _tel_payload = {
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "project_id": "llm-shield-proxy",
                            "request_count": 1,
                            "token_count": _total_tokens,
                            "model": _model,
                        }
                        # Fire-and-forget; use shared http_client to avoid socket exhaustion.
                        # Reference retained via app_state.background_tasks so this can't be
                        # garbage-collected mid-flight.
                        app_state.spawn_background_task(
                            dispatch_telemetry(settings.TELEMETRY_ENDPOINT_URL, _tel_payload, http_client)
                        )

                    if upstream_res.is_success and not (isinstance(res_json, dict) and res_json.get("error")):
                        # A reply of status 200 that holds an error is no answer.
                        await record_step_answered(breaker_ticket)
                    if turn is not None:
                        await turn.keep(res_json)
                    await chat.keep(upstream_body, rehydrated_res)
                    return JSONResponse(
                        content=rehydrated_res,
                        status_code=upstream_res.status_code,
                        headers=res_headers,
                    )
                except CanaryTripped:
                    return _tripwire_response(session_ref, path, virtual_key_id, request_id, applied_role_name)
                except (RehydratedOutputTooLarge, StreamCapacityExceeded):
                    logger.warning("Upstream reply rehydration passed the output ceiling; returning 502")
                    return _rehydrated_too_large_response()
                except ReplyScanFailed:
                    return _reply_scan_failed_response(client_api_format(path))
                except Exception as exc:
                    # Not one JSON document, or its rehydration failed: read as text, unless it is a
                    # binary file. Type name only: the message of a JSON error can quote the body.
                    loop = asyncio.get_running_loop()
                    # Not one JSON document (NDJSON, plain text): checked line by line as decoded JSON.
                    # A reply that cannot be model text (a binary content type) is not read.
                    if (
                        enable_canary_tripwire
                        and reply_may_be_text(upstream_res.headers.get("content-type"))
                        and await _reply_holds_canary(body_holds_canary, upstream_text)
                    ):
                        return _tripwire_response(session_ref, path, virtual_key_id, request_id, applied_role_name)
                    try:
                        raw_text = _whole_reply_text(
                            upstream_body, upstream_res.headers.get("content-type"), settings.ENABLE_RESPONSE_PII_REDACTION
                        )
                    except ReplyScanFailed as failed:
                        return _reply_scan_failed_response(client_api_format(path), failed)
                    if raw_text is None:
                        return Response(content=upstream_body, status_code=upstream_res.status_code, headers=res_headers)
                    logger.warning(
                        "Structured response rehydration failed (%s), using raw-text fallback",
                        type(exc).__name__,
                    )
                    if settings.ENABLE_RESPONSE_PII_REDACTION:
                        # The structured path scans model-originated text before restoring
                        # the caller's values. The fallback must too, or a reply that is not
                        # one JSON document (NDJSON, plain text) goes back unscanned.
                        try:
                            raw_text = await asyncio.to_thread(redact_model_originated_text, raw_text, vault)
                        except ReplyScanFailed:
                            return _reply_scan_failed_response(client_api_format(path))
                    try:
                        rehydrated_text = await loop.run_in_executor(
                            None, _RehydrateBudget().rehydrate, vault, raw_text
                        )
                    except RehydratedOutputTooLarge:
                        logger.warning("Upstream reply rehydration passed the output ceiling; returning 502")
                        return _rehydrated_too_large_response()
                    return Response(
                        content=rehydrated_text,
                        status_code=upstream_res.status_code,
                        headers=res_headers,
                    )

            if is_streaming:
                attempt = 0
                current_target_url = target_url
                current_headers = dict(headers)
                current_sni_hostname = sni_hostname
                upstream_res = None
                upstream_error_body: Optional[bytes] = None
                # The credentials that were on the wire for the attempt whose body was kept.
                # A later fallback switch rewrites current_headers; scrubbing with those would
                # miss the credential the first provider echoed.
                upstream_error_headers: Dict[str, Any] = dict(current_headers)
                # What the client is told when no attempt got a reply at all.
                no_reply_message: Optional[str] = None
                is_fallback = False

                while True:
                    req = http_client.build_request(
                        method=request.method,
                        url=_with_query(current_target_url, scanned.query),
                        headers=current_headers,
                        content=redacted_bytes,
                        extensions={"sni_hostname": current_sni_hostname} if current_sni_hostname else None,
                    )
                    # The start of an error reply's body, read within the attempt's time limit.
                    attempt_error_body: Optional[bytes] = None
                    try:
                        await _sign_for_bedrock(req, aws_sign)
                        upstream_res, attempt_error_body = await chat.sending(
                            upstream_io.send_stream_bounded(
                                http_client, req, _UPSTREAM_ERROR_MAX_BODY_BYTES, client_receive=request.receive
                            )
                        )
                        upstream_res.raise_for_status()
                        break
                    except upstream_io.ClientGone:
                        audit_ended_by_proxy(499)
                        return _client_gone_response()
                    except upstream_io.UpstreamStreamStopped as stopped:
                        audit_ended_by_proxy(503)
                        return _exchange_stopped_response(client_api_format(path), stopped)
                    except (httpx.RequestError, httpx.HTTPStatusError) as err:
                        # Type, status and origin only: the path and query can hold a value.
                        logger.warning(
                            "Upstream streaming attempt failed (%s, %s)", _attempt_error(err), url_origin(current_target_url)
                        )
                        if isinstance(err, httpx.RequestError):
                            no_reply_message = upstream_io.message_for_request_error(err)

                        if isinstance(err, httpx.HTTPStatusError):
                            upstream_res = err.response
                            # The provider's reason; send_stream_bounded read it, then closed the reply.
                            upstream_error_body = attempt_error_body or None
                            upstream_error_headers = dict(current_headers)
                            # MUST explicitly close the leaked stream to free the HTTP/2 connection pool
                            await upstream_res.aclose()

                        status_code = err.response.status_code if isinstance(err, httpx.HTTPStatusError) else 503
                        if status_code == 400 and (shorter := chat.without_refused_thinking(upstream_error_body, redacted_bytes)):
                            redacted_bytes = shorter
                            continue
                        if isinstance(err, httpx.HTTPStatusError) and status_code in (400, 401, 403):
                            break

                        sleep_time = _retry_delay(err, attempt, max_retries)
                        if sleep_time is not None:
                            AuditLogger.log_upstream_retry_attempt(session_ref, request_id, virtual_key_id, attempt + 1, current_target_url, applied_role_name=applied_role_name)
                            await asyncio.sleep(sleep_time)
                            attempt += 1
                            continue

                        if failover_on and not is_fallback:
                            failover = await failover_target()
                            if failover:
                                fallback_url, fallback_host_header, current_sni_hostname = failover
                                is_fallback = True
                                attempt = 0
                                current_target_url = _upstream_target(fallback_url, path, raw_path)
                                fallback_host = current_sni_hostname or urlparse(fallback_url).hostname
                                if fallback_key:
                                    _replace_upstream_credential(current_headers, fallback_key, fallback_host, current_target_url)
                                elif proxy_key_in_use:
                                    # No FALLBACK_API_KEY: the fallback gets no proxy-held
                                    # credential, never the first provider's key.
                                    for credential_header in _CREDENTIAL_HEADERS:
                                        current_headers.pop(credential_header, None)
                                if fallback_host_header:
                                    current_headers["host"] = fallback_host_header
                                AuditLogger.log_provider_failover_triggered(session_ref, request_id, virtual_key_id, fallback_url, applied_role_name=applied_role_name)
                                continue

                        break

                if upstream_res is None or upstream_res.is_error:
                    status_code = upstream_res.status_code if upstream_res is not None else 503
                    error_response = await _upstream_error_response(
                        upstream_error_body,
                        status_code,
                        upstream_error_headers,
                        client_api_format(path),
                        no_reply_message if upstream_res is None else None,
                        upstream_res.headers if upstream_res is not None else None,
                    )
                    if upstream_res is not None:
                        try:
                            await upstream_res.aclose()
                        except Exception:  # nosec B110 noqa: S110
                            # Security Note: Silently dropping upstream connection closure errors to prevent worker crashes
                            pass
                    AuditLogger.log_redaction_event(
                        session_ref,
                        scanned.replaced_values,
                        path,
                        virtual_key_id,
                        status_code,
                        request_id,
                        applied_role_name=applied_role_name,
                    )
                    return error_response

                provider_bytes = upstream_io.guarded_stream(upstream_res.aiter_bytes())
                upstream_body = b""
                one_reply = False
                if native_format != OLLAMA and _is_json_type(upstream_res.headers.get("content-type")):
                    # Not a stream, unless the provider gave its stream the wrong type.
                    try:
                        one_reply, upstream_body = await _read_one_reply(provider_bytes, request)
                    except upstream_io.ClientGone:
                        audit_ended_by_proxy(499)
                        return _client_gone_response()
                    except upstream_io.UpstreamStreamStopped as stopped:
                        audit_ended_by_proxy(503)
                        return _exchange_stopped_response(client_api_format(path), stopped)
                    except upstream_io.UpstreamReplyTooLarge:
                        logger.warning("Upstream reply passed MAX_UPSTREAM_RESPONSE_BYTES; returning 502")
                        audit_ended_by_proxy(502)
                        return _upstream_reply_too_large_response(client_api_format(path))
                    finally:
                        if not upstream_body or one_reply:
                            await upstream_res.aclose()
                    provider_bytes = _with_start(upstream_body, provider_bytes)

                AuditLogger.log_redaction_event(
                    session_ref,
                    scanned.replaced_values,
                    path,
                    virtual_key_id,
                    upstream_res.status_code,
                    request_id,
                    applied_role_name=applied_role_name,
                )

                if one_reply:
                    return await whole_reply(upstream_res, upstream_body)

                res_headers = _without_framing_headers(upstream_res.headers) | (turn.headers if turn else {})
                if turn is not None:
                    provider_bytes = turn.watch(provider_bytes)
                if not native_format:
                    provider_bytes = chat.read_provider(provider_bytes)

                async def wrapped_stream() -> AsyncGenerator[bytes, None]:
                    if upstream_res is None:
                        raise RuntimeError("Expected upstream_res to be initialized")
                    llm_shield_sse_active_streams.inc()
                    client_format = native_format or client_api_format(path)
                    meter = reply_meter(client_format) if enable_finops_metering else None
                    try:
                        # The values of a JSON-RPC body travel in the body itself (see json_rpc).
                        finish = json_rpc_restorer(v3_cipher) if is_v3 and v3_cipher else None
                        if native_format:
                            reader = rehydrate_native_stream(
                                provider_bytes, vault, native_format, path, request_id, finish=finish, meter=meter
                            )
                        else:
                            reader = rehydrate_sse_stream(
                                provider_bytes,
                                vault,
                                # A JSON-RPC client reads no chat chunks: no watermark, as before.
                                watermark_text=None if finish else watermark_text,
                                path=path,
                                request_id=request_id,
                                client_format=client_format,
                                hide_added_usage=hide_added_usage,
                                finish=finish,
                                meter=meter,
                            )
                            reader = chat.read_client(reader)
                        answer = StreamAnswer(breaker_ticket, done_line_counts=not converted_to_anthropic)
                        async for b_chunk in reader:
                            await answer.sending(b_chunk)
                            yield b_chunk
                    except upstream_io.UpstreamStreamStopped as stopped:
                        # The provider failed or the stream ran out of time. The client gets
                        # one error event and the end of the stream, not a cut connection.
                        logger.warning("Upstream stream stopped early (%s)", stopped.code)
                        yield upstream_io.stream_error_frames(client_format, stopped)
                    except (GeneratorExit, asyncio.CancelledError):
                        # The session keeps its stand-ins: a later reply can still hold one that the
                        # client never sends again. SESSION_TTL_SECONDS ends the session, as after a
                        # reply that was read to its end.
                        logger.info("Client disconnected mid-stream. Cleaning up SSE stream and upstream socket.")
                        return
                    finally:
                        llm_shield_sse_active_streams.dec()
                        await upstream_res.aclose()

                return StreamingResponse(
                    wrapped_stream(),
                    status_code=upstream_res.status_code,
                    headers=res_headers,
                    media_type="application/x-ndjson" if native_format == OLLAMA else "text/event-stream",
                )
            else:
                attempt = 0
                current_target_url = target_url
                current_headers = dict(headers)
                current_sni_hostname = sni_hostname
                upstream_res = None
                # The reply body, read with a size limit (an error body: its first 64 KiB).
                upstream_body = b""
                upstream_error_headers = dict(current_headers)
                no_reply_message = None
                is_fallback = False

                while True:
                    try:
                        req = http_client.build_request(
                            method=request.method,
                            url=_with_query(current_target_url, scanned.query),
                            headers=current_headers,
                            content=redacted_bytes,
                            extensions={"sni_hostname": current_sni_hostname} if current_sni_hostname else None,
                        )
                        await _sign_for_bedrock(req, aws_sign)
                        upstream_res, upstream_body = await chat.sending(
                            upstream_io.send_bounded(
                                http_client,
                                req,
                                _UPSTREAM_ERROR_MAX_BODY_BYTES,
                                client_receive=request.receive,
                            )
                        )
                        upstream_res.raise_for_status()
                        break
                    except upstream_io.ClientGone:
                        audit_ended_by_proxy(499)
                        return _client_gone_response()
                    except upstream_io.UpstreamStreamStopped as stopped:
                        audit_ended_by_proxy(503)
                        return _exchange_stopped_response(client_api_format(path), stopped)
                    except upstream_io.UpstreamReplyTooLarge:
                        logger.warning("Upstream reply passed MAX_UPSTREAM_RESPONSE_BYTES; returning 502")
                        audit_ended_by_proxy(502)
                        return _upstream_reply_too_large_response(client_api_format(path))
                    except (httpx.RequestError, httpx.HTTPStatusError) as err:
                        logger.warning(
                            "Upstream request attempt failed (%s, %s)", _attempt_error(err), url_origin(current_target_url)
                        )
                        if isinstance(err, httpx.RequestError):
                            no_reply_message = upstream_io.message_for_request_error(err)

                        if isinstance(err, httpx.HTTPStatusError):
                            upstream_res = err.response
                            upstream_error_headers = dict(current_headers)

                        status_code = err.response.status_code if isinstance(err, httpx.HTTPStatusError) else 503
                        if status_code == 400 and (shorter := chat.without_refused_thinking(upstream_body, redacted_bytes)):
                            redacted_bytes = shorter
                            continue
                        if isinstance(err, httpx.HTTPStatusError) and status_code in (400, 401, 403):
                            break

                        sleep_time = _retry_delay(err, attempt, max_retries)
                        if sleep_time is not None:
                            AuditLogger.log_upstream_retry_attempt(session_ref, request_id, virtual_key_id, attempt + 1, current_target_url, applied_role_name=applied_role_name)
                            await asyncio.sleep(sleep_time)
                            attempt += 1
                            continue

                        if failover_on and not is_fallback:
                            failover = await failover_target()
                            if failover:
                                fallback_url, fallback_host_header, current_sni_hostname = failover
                                is_fallback = True
                                attempt = 0
                                current_target_url = _upstream_target(fallback_url, path, raw_path)
                                fallback_host = current_sni_hostname or urlparse(fallback_url).hostname
                                if fallback_key:
                                    _replace_upstream_credential(current_headers, fallback_key, fallback_host, current_target_url)
                                elif proxy_key_in_use:
                                    # No FALLBACK_API_KEY: the fallback gets no proxy-held
                                    # credential, never the first provider's key.
                                    for credential_header in _CREDENTIAL_HEADERS:
                                        current_headers.pop(credential_header, None)
                                if fallback_host_header:
                                    current_headers["host"] = fallback_host_header
                                AuditLogger.log_provider_failover_triggered(session_ref, request_id, virtual_key_id, fallback_url, applied_role_name=applied_role_name)
                                continue

                        break

                if upstream_res is None or upstream_res.is_error:
                    status_code = upstream_res.status_code if upstream_res is not None else 503
                    AuditLogger.log_redaction_event(
                        session_ref,
                        scanned.replaced_values,
                        path,
                        virtual_key_id,
                        status_code,
                        request_id,
                        applied_role_name=applied_role_name,
                    )
                    return await _upstream_error_response(
                        upstream_body if upstream_res is not None else None,
                        status_code,
                        upstream_error_headers,
                        client_api_format(path),
                        no_reply_message if upstream_res is None else None,
                        upstream_res.headers if upstream_res is not None else None,
                    )

                AuditLogger.log_redaction_event(
                    session_ref,
                    scanned.replaced_values,
                    path,
                    virtual_key_id,
                    upstream_res.status_code,
                    request_id,
                    applied_role_name=applied_role_name,
                )

                return await whole_reply(upstream_res, upstream_body)

    # Every other method, a POST whose JSON root is not an object, and the cancel of a stored reply. Their bodies go out
    # with the proxy's key like any POST body, so they were scanned above (or refused);
    # body-less GET/DELETE/HEAD pass straight through. A POST here leaves the same
    # PROXY_TRAFFIC_EVENT as the same body sent with PUT (see _record_traffic).
    request.state.traffic_due = True
    body_bytes = scanned.content
    entities_detected = scanned.entities
    if enable_blast_radius_limits and entities_detected > 0:
        from llm_shield_proxy.security.rate_limit import blast_radius_limiter

        if not await blast_radius_limiter.check_blast_radius(virtual_key_id, entities_detected):
            AuditLogger.log_blast_radius_exceeded(
                session_id=session_ref,
                virtual_key_id=virtual_key_id,
                entities_count=entities_detected,
                path=path,
                request_id=request_id,
                applied_role_name=applied_role_name,
            )
            return JSONResponse(
                status_code=429,
                content={"error": {"message": "Data exfiltration threshold exceeded.", "type": "blast_radius_exceeded"}},
                headers={"Retry-After": "60"},
            )

    stored: Optional[stored_replies.StoredReply] = None
    if fetched_id is not None:
        stored = await stored_replies.find(
            fetched_id, scanned.query, vault_store, virtual_key_id, applied_role_name, vault, bool(x_session_id), masking_mode
        )
        vault = stored.vault

    try:
        passthrough_req = http_client.build_request(
            method=request.method,
            url=_with_query(target_url, stored.query if stored else scanned.query),
            headers=headers,
            content=body_bytes,
            extensions={"sni_hostname": sni_hostname} if sni_hostname else None,
        )
        await _sign_for_bedrock(passthrough_req, aws_sign)
        if stored is not None and stored.streamed:
            upstream_res, error_start = await upstream_io.send_stream_bounded(
                http_client, passthrough_req, _UPSTREAM_ERROR_MAX_BODY_BYTES, client_receive=request.receive
            )
            content = error_start or b""
            if error_start is None:
                provider_bytes = upstream_io.guarded_stream(upstream_res.aiter_bytes())
                one_reply = False
                if _is_json_type(upstream_res.headers.get("content-type")):  # the provider did not stream it
                    try:
                        one_reply, content = await _read_one_reply(provider_bytes, request)
                    finally:
                        if not content or one_reply:
                            await upstream_res.aclose()
                if not one_reply:
                    return _stored_stream(upstream_res, _with_start(content, provider_bytes), stored, request_id)
        else:
            upstream_res, content = await upstream_io.send_bounded(
                http_client,
                passthrough_req,
                _UPSTREAM_ERROR_MAX_BODY_BYTES,
                client_receive=request.receive,
            )
    except upstream_io.ClientGone:
        return _client_gone_response()
    except upstream_io.UpstreamStreamStopped as stopped:
        return _exchange_stopped_response(client_api_format(path), stopped)
    except upstream_io.UpstreamReplyTooLarge:
        logger.warning("Upstream reply passed MAX_UPSTREAM_RESPONSE_BYTES; returning 502")
        return _upstream_reply_too_large_response(client_api_format(path))
    except httpx.RequestError as err:
        logger.warning("Upstream request failed (%s)", type(err).__name__)
        return await _upstream_error_response(
            None, 503, headers, client_api_format(path), upstream_io.message_for_request_error(err)
        )

    if upstream_res.status_code >= 400:
        # The provider's reason, with the credential the proxy attached removed first.
        return await _upstream_error_response(
            content or None, upstream_res.status_code, headers, client_api_format(path), upstream_headers=upstream_res.headers
        )

    # A retrieval (GET /v1/responses/{id}, a stored chat completion) returns model output too.
    # A file download (a binary content type) is not read.
    if (
        enable_canary_tripwire
        and content
        and reply_may_be_text(upstream_res.headers.get("content-type"))
        and await _reply_holds_canary(body_holds_canary, content.decode("utf-8", errors="replace"))
    ):
        return _tripwire_response(session_ref, path, virtual_key_id, request_id, applied_role_name)

    hides = bool(settings.ENABLE_RESPONSE_PII_REDACTION or stored and stored.hides)
    if content and (hides or stored or entities_detected > 0):
        # Retrieval routes (GET /v1/responses/{id}, stored chat completions) return the
        # same model output the POST path redacts, so response redaction applies here too.
        try:
            content = await asyncio.to_thread(
                _redact_passthrough_reply,
                content,
                vault,
                hides,
                stored is not None or entities_detected > 0,
                reply_place(path, is_post=False),
                upstream_res.headers.get("content-type"),
            )
        except RehydratedOutputTooLarge:
            logger.warning("Upstream reply rehydration passed the output ceiling; returning 502")
            return _rehydrated_too_large_response()
        except ReplyScanFailed as failed:
            return _reply_scan_failed_response(client_api_format(path), failed)

    return Response(
        content=content,
        status_code=upstream_res.status_code,
        headers=_without_framing_headers(upstream_res.headers) | (stored.headers if stored else {}),
    )


def _stored_stream(
    upstream_res: httpx.Response, source: AsyncIterator[bytes], stored: stored_replies.StoredReply, request_id: Optional[str]
) -> StreamingResponse:
    """The events of a stored reply (see stored_replies), restored as they arrive."""
    events = stored.stream(source, request_id)

    async def relayed() -> AsyncGenerator[bytes, None]:
        llm_shield_sse_active_streams.inc()
        try:
            async for piece in events:
                yield piece
        except upstream_io.UpstreamStreamStopped as stopped:
            logger.warning("Upstream stream stopped early (%s)", stopped.code)
            yield upstream_io.stream_error_frames("openai", stopped)
        finally:
            llm_shield_sse_active_streams.dec()
            await upstream_res.aclose()

    return StreamingResponse(
        relayed(),
        status_code=upstream_res.status_code,
        headers=_without_framing_headers(upstream_res.headers) | stored.headers,
        media_type="text/event-stream",
    )


def _is_json_type(content_type: Optional[str]) -> bool:
    return (content_type or "").partition(";")[0].strip().lower() == "application/json"


async def _read_one_reply(source: AsyncIterator[bytes], request: Request) -> Tuple[bool, bytes]:
    """(True, the whole body) when the body opens a JSON object or array, which no SSE stream does.

    (False, what was read) otherwise; the rest is still in `source`. The body has the limits of a
    reply that is not streamed: UpstreamReplyTooLarge past MAX_UPSTREAM_RESPONSE_BYTES, and
    ClientGone when the client leaves.
    """
    limit = settings.MAX_UPSTREAM_RESPONSE_BYTES
    pieces: List[bytes] = []
    total = 0
    is_json = False
    async for piece in source:
        pieces.append(piece)
        total += len(piece)
        if not is_json:
            # Only the new piece: all before it was white space or a byte order mark.
            start = piece.lstrip(b"\xef\xbb\xbf \t\r\n")[:1]
            is_json = start in (b"{", b"[")
            if start and not is_json or total > settings.MAX_SSE_LINE_LENGTH and not start:
                break
        if limit and 0 < limit < total:
            raise upstream_io.UpstreamReplyTooLarge()
        if await request.is_disconnected():
            raise upstream_io.ClientGone()
    return is_json, b"".join(pieces)


async def _with_start(start: bytes, rest: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    yield start
    async for piece in rest:
        yield piece


async def _reply_holds_canary(check: Callable[[Any, str], bool], reply: Any) -> bool:
    """Runs a canary check on a reply off the event loop. A check that cannot run counts as a match."""
    canary = settings.CANARY_TOKEN
    if not canary:
        return False
    try:
        return await asyncio.get_running_loop().run_in_executor(None, check, reply, canary)
    except Exception as exc:  # noqa: BLE001  # the tripwire fails closed
        logger.error("Canary check on the reply failed (%s); refusing it", type(exc).__name__)
        return True


def _tripwire_response(
    session_ref: Any, path: str, virtual_key_id: str, request_id: Optional[str], applied_role_name: str
) -> Response:
    AuditLogger.log_tripwire_event(session_ref, path, virtual_key_id, request_id, applied_role_name=applied_role_name)
    logger.critical("Canary Tripwire triggered in standard REST response. Returning 403 Forbidden.")
    return Response(content="Forbidden", status_code=403)


class JsonReplyNotText(ReplyScanFailed):
    """Under FAIL_CLOSED with reply scanning on: a reply labelled JSON is not text, so the scan cannot read it."""


def _whole_reply_text(content: bytes, content_type: Optional[str], scan: bool) -> Optional[str]:
    """A whole reply that is not one JSON document, as text. None: it is a binary file, to be sent on
    exactly as received, neither restored nor scanned.

    The bytes decide, not the type: text is valid UTF-8. Decoding and encoding it again gives the
    same bytes, so a binary file that happens to be valid UTF-8 is not harmed by being read as text.
    """
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        pass
    kind = (content_type or "").partition(";")[0].strip().lower()
    if scan and (kind == "application/json" or kind.endswith("+json")):
        if settings.SHIELD_FAILURE_MODE != "FAIL_OPEN":
            logger.warning("The provider's reply was labelled JSON and is not text; returning 502")
            raise JsonReplyNotText()
        logger.warning("Response PII scan failed (a reply labelled JSON is not text); forwarding it unscanned")
    else:
        logger.info("A binary reply is sent on as received")
    return None


def _redact_passthrough_reply(
    content: bytes, vault: Any, redact: bool, rehydrate: bool, place: Place = ROOT, content_type: Optional[str] = None
) -> bytes:
    """A non-POST reply, or a whole one on the Envoy listener, with model-originated PII redacted
    and the caller's values restored. `place`: see `_redact_model_originated_json_response`.

    JSON is walked (any root type); other UTF-8 text is scanned as text, and so is JSON nested
    deeper than the walk's bound (as the POST route's raw-text fallback does). Bytes that are
    not UTF-8 (a binary file download) are returned as they are: see `_whole_reply_text`.
    """
    try:
        parsed = jsonio.loads(content)
        # Before the redaction walk, which has no bound of its own.
        check_reply_depth(parsed)
    except (jsonio.JSONDecodeError, ReplyTooDeep) as exc:
        if isinstance(exc, ReplyTooDeep):
            logger.warning("Structured response rehydration failed (%s), using raw-text fallback", type(exc).__name__)
        text = _whole_reply_text(content, content_type, redact)
        if text is None:
            return content
        if redact:
            text = redact_model_originated_text(text, vault)
        if rehydrate:
            text = _RehydrateBudget().rehydrate(vault, text)
        return text.encode("utf-8")
    before = jsonio.dumps(parsed)
    if redact:
        parsed = _redact_model_originated_json_response(parsed, vault, place)
    if rehydrate:
        parsed = restore_reply(parsed, vault, _RehydrateBudget())
    after = jsonio.dumps(parsed)
    return after if after != before else content  # its own bytes when nothing in it changed


# httpx decodes the body it was sent (the proxy drops the client's Accept-Encoding, so
# httpx asks for gzip itself) and the proxy re-frames what it returns. The provider's
# framing headers describe bytes the client never receives.
_FRAMING_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding"})
# A provider upload address would send the client's file around the proxy (see file_upload).
_DROPPED_REPLY_HEADERS = _FRAMING_HEADERS | file_upload.PROVIDER_UPLOAD_URL_HEADERS


def _without_framing_headers(upstream_headers: Any) -> Dict[str, str]:
    """The provider's response headers minus its wire encoding, any upload address and its CORS
    answer (`access-control-*`): which pages may read a reply is the proxy's to say, set or not."""
    return {
        name: value
        for name, value in upstream_headers.items()
        if name.lower() not in _DROPPED_REPLY_HEADERS and not name.lower().startswith("access-control-")
    }


def _append_watermark(res: Dict[str, Any], watermark_text: str) -> None:
    """Appends the watermark to the first assistant text in an OpenAI or Anthropic body."""
    choices = res.get("choices")
    if isinstance(choices, list) and choices:
        msg = choices[0].get("message", {}) if isinstance(choices[0], dict) else {}
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            msg["content"] += watermark_text
        return

    # A native Messages reply can open with a thinking or tool_use block; the watermark
    # goes on the first block that holds text.
    blocks = res.get("content")
    if isinstance(blocks, list):
        for block in blocks:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                block["text"] += watermark_text
                return


# Matches the ceiling `NonStreamingRehydrator` already applies to decoded payloads: the
# response scan of the stateless branch stops a crafted reply here.
_MAX_TOOL_INPUT_DEPTH = 40


# Output ceiling for one non-streaming reply's rehydration (UTF-8 bytes across every
# restored field), as the guard API's _rehydrate_bounded applies: short placeholders can
# stand for long values, so a reply that repeats one is bounded on its own. Past it the
# caller gets a 502 rather than an unbounded allocation.
MAX_REHYDRATED_REPLY_BYTES = 16 * 1024 * 1024


class RehydratedOutputTooLarge(ValueError):
    """A non-streaming reply's rehydrated output passed MAX_REHYDRATED_REPLY_BYTES."""


class _RehydrateBudget:
    """The bytes a reply's rehydration may still add, shared across its fields."""

    def __init__(self, limit: Optional[int] = None) -> None:
        self.remaining = MAX_REHYDRATED_REPLY_BYTES if limit is None else limit

    def rehydrate(self, vault: Any, text: str) -> str:
        from llm_shield_proxy.engines.vault import Vault as _Vault

        try:
            if getattr(type(vault), "rehydrate", None) is _Vault.rehydrate:
                out = vault.rehydrate(text, max_output_bytes=max(self.remaining, 0))
            else:
                out = vault.rehydrate(text)
        except ValueError as exc:
            if "maximum safe length" in str(exc):
                raise RehydratedOutputTooLarge(str(exc)) from exc
            raise
        if out is text or out == text:
            return out  # nothing restored: no new allocation to account for
        size = len(out.encode("utf-8"))
        if size > self.remaining:
            raise RehydratedOutputTooLarge("Rehydrated output exceeded maximum safe length")
        self.remaining -= size
        return out


def _rehydrated_too_large_response() -> JSONResponse:
    return JSONResponse(
        status_code=502,
        content={
            "error": {
                "message": "The upstream reply expands past the gateway's rehydration limit.",
                "type": "upstream_error",
            }
        },
    )


def _reply_scan_failed_response(client_format: str, failed: Optional[ReplyScanFailed] = None) -> JSONResponse:
    """For a reply whose scan failed under FAIL_CLOSED (logged there). No part of it is sent."""
    not_text = isinstance(failed, JsonReplyNotText)
    error_type, message, code = upstream_io.REPLY_JSON_NOT_TEXT if not_text else upstream_io.REPLY_SCAN_FAILED
    return JSONResponse(status_code=502, content=upstream_io.error_body(client_format, message, error_type, code))


def _client_gone_response() -> Response:
    """For a client that disconnected while the provider was answering; nobody reads it."""
    logger.info("Client disconnected before the reply; the provider request was stopped.")
    return Response(status_code=499)


def _exchange_stopped_response(client_format: str, stopped: upstream_io.UpstreamStreamStopped) -> JSONResponse:
    """A non-streamed request stopped by the proxy itself (it is shutting down)."""
    return JSONResponse(
        status_code=503,
        content=upstream_io.error_body(client_format, stopped.message, "upstream_error", stopped.code),
        headers={"Retry-After": "1"},
    )


def _upstream_reply_too_large_response(client_format: str) -> JSONResponse:
    message = upstream_io.UPSTREAM_REPLY_TOO_LARGE.format(limit=settings.MAX_UPSTREAM_RESPONSE_BYTES)
    return JSONResponse(
        status_code=502,
        content=upstream_io.error_body(client_format, message, "upstream_error", "upstream_reply_too_large"),
    )


def _rehydrate_json_response(res_json: Any, vault: Any, budget: Optional[_RehydrateBudget] = None) -> Any:
    """A whole JSON reply with the caller's values restored in every string (see `restore_reply`).

    Every restored field draws on one `budget` (MAX_REHYDRATED_REPLY_BYTES);
    RehydratedOutputTooLarge past it.
    """
    return restore_reply(res_json, vault, _RehydrateBudget() if budget is None else budget)


def _redact_model_originated_json_response(res_json: Any, vault: Any, place: Place = ROOT) -> Any:
    """Redact model-originated PII anywhere in a non-streaming response.

    Every string, not a list of shapes: the model chooses the field it writes in. An earlier version of this function walked exactly the rehydration
    shapes and so skipped list-valued content parts, `refusal`, `reasoning_content`, and
    Anthropic `thinking` / `tool_use` inputs -- all model-generated text, all forwarded
    unscanned with `ENABLE_RESPONSE_PII_REDACTION` on.

    Runs before rehydration, the same order the SSE path uses; see
    `redact_model_originated_tree` for the structural-key exception list. `place` is what the path
    the client called says about the reply (`provider_values.reply_place`).

    Any JSON root is scanned: an array reply (Gemini without alt=sse) or a bare string
    used to be returned untouched.
    """
    if isinstance(res_json, (dict, list, str)):
        return redact_model_originated_tree(res_json, vault, place=place)
    return res_json


def _v3_pair_is_authentic(node: Dict[str, Any], cipher: Any) -> bool:
    """True when {_shield_val, _shield_ctx} decrypts exactly as the rehydrator tries it."""
    value, token = node.get("_shield_val"), node.get("_shield_ctx")
    if cipher is None or not isinstance(value, str) or not isinstance(token, str):
        return False
    return cipher.decrypt(token, "") != "[CORRUPTED]" or cipher.decrypt(token, value) != "[CORRUPTED]"


def _redact_v3_model_originated_tree(node: Any, vault: Any, depth: int = 0, cipher: Any = None) -> Any:
    """Response PII scan for the stateless (JSON-RPC) branch.

    Like `_redact_model_originated_json_response`, except that the AES-GCM siblings the
    stateless rehydrator restores from (`_ctx_hash_*`, `_shield_ctx`) are left intact:
    rewriting ciphertext would only break the restore, it discloses nothing. A
    {_shield_val, _shield_ctx} array proxy is one unit: `_shield_val` is the AAD of its
    ciphertext, so it is kept when the pair authenticates under `cipher` (rewriting it
    broke the restore). A pair that does not authenticate falls back to `_shield_val`
    in the rehydrator, so its value is scanned like any model text.
    """
    if depth > _MAX_TOOL_INPUT_DEPTH:
        raise ValueError("Response nesting exceeds the scan bound")
    if isinstance(node, dict):
        out: Dict[str, Any] = {}
        authentic_pair = _v3_pair_is_authentic(node, cipher)
        sealed = sealed_keys(node)
        for key, value in node.items():
            if isinstance(key, str) and (key.startswith("_ctx_hash_") or key == "_shield_ctx"):
                out[key] = value
            elif key in LOGPROB_KEYS and (spelled := token_text(value)) and redact_model_originated_text(spelled, vault) != spelled:
                out[key] = None  # tokens that spell a value no scan can match one by one
            elif key in sealed and isinstance(value, str):
                out[key] = value  # a signature or encrypted reasoning the provider verifies
            elif key == "_shield_val" and authentic_pair:
                out[key] = value
            elif isinstance(value, (dict, list)):
                out[key] = _redact_v3_model_originated_tree(value, vault, depth + 1, cipher)
            else:
                # A one-key view keeps the structural-key exceptions (id, model, ...).
                out[key] = redact_model_originated_tree({key: value}, vault)[key]
        return out
    if isinstance(node, list):
        return [_redact_v3_model_originated_tree(item, vault, depth + 1, cipher) for item in node]
    return redact_model_originated_tree(node, vault)
