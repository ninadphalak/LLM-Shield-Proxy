"""Guard API: mask/unmask surface for third-party gateway middleware.

Exposes the redaction and rehydration engines to external proxies (LiteLLM,
Portkey, Kong, Open WebUI) that own their own upstream call and therefore cannot
route traffic through the passthrough proxy mounted at ``/{path:path}``. Those
gateways call out twice per request: once before dispatch to redact, once on the
way back to rehydrate.

Four endpoints:

``POST /v1/guard/redact``
    Batch of texts in, redacted texts out. Registers tokens in the session vault.

``POST /v1/guard/rehydrate``
    Batch of complete (non-streaming) texts in, plaintext restored.

``POST /v1/guard/rehydrate/stream``
    One SSE delta at a time. The caller holds the sliding-window carry-over as an
    opaque string and passes it back on the next call, so the server keeps no
    per-stream state. Retention semantics are exactly those of
    :class:`~llm_shield_proxy.streaming.streaming.SSERehydrationBuffer`: a
    placeholder straddling a chunk boundary is held back rather than emitted in
    fragments.

``POST /v1/guard/delete``
    Deletes the stored values of one session of the caller, or of the turns of one
    Responses API conversation, before their time is up.

Security posture. ``/v1/guard/rehydrate`` converts placeholders back into
plaintext PII, which makes it an exfiltration oracle if exposed weakly. It is
gated more strictly than the proxy path: a configured virtual key is mandatory,
and the ``ENABLE_OPEN_BYOK_PASSTHROUGH`` prefix match the proxy honors is
deliberately NOT honored here. Holding an arbitrary provider-shaped key must not
grant the ability to drain a vault. After the key match every route runs the
proxy's per-key policy layer (``enforce_key_policy``: role lookup with the
FAIL_CLOSED 403, agent identity, rate limit), and bodies are read under
``MAX_PAYLOAD_SIZE_BYTES``.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import time
import weakref
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Tuple

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, Response
from starlette.convertors import Convertor, register_url_convertor

from llm_shield_proxy.api import previous_turns, session_vaults
from llm_shield_proxy.api.cors import allowed_origins, preflight_response, route_path
from llm_shield_proxy.api.upstream_credential import KEY_HEADERS, VIRTUAL_KEY_HEADER
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import request_scan
from llm_shield_proxy.engines.pii_engine import (
    ScanBudgetExceeded,
    pii_engine,
    scan_budget_error_message,
    scan_limit_setting,
)
from llm_shield_proxy.engines.vault import (
    Vault,
    VaultEntryLimitExceeded,
    VaultStore,
    vault_entry_limit_message,
    vault_store,
)
from llm_shield_proxy.security.credentials import match_configured_key
from llm_shield_proxy.streaming.streaming import MAX_HELD_IMAGE, SSERehydrationBuffer

logger = logging.getLogger(__name__)

guard_router = APIRouter()

# Bounds. Invariant 1 (no unbounded buffering) applies to this surface exactly as
# it does to the proxy path; a gateway is free to send a pathological batch.
#
# Bound from Settings rather than hardcoded. A gateway that posts a WHOLE
# conversation per request (LiteLLM's llm_shield_proxy adapter does) turns a 413
# into a refused request rather than a skipped guard, so the defaults (4096 texts /
# 8M chars; 256 / 1M in 1.8.0) fit a long agent session. A restart is required
# because these are bound at import. PAYLOAD_MAX_SCAN_CHARS applies to the same
# batch as well (the request's scan budget, counted after Unicode normalization), so
# raising GUARD_MAX_TOTAL_TEXT_CHARS past it moves the refusal, not the bound.
MAX_TEXTS_PER_REQUEST = settings.GUARD_MAX_TEXTS_PER_REQUEST
MAX_TOTAL_TEXT_CHARS = settings.GUARD_MAX_TOTAL_TEXT_CHARS

# The carry-over is bounded by what a stream holds back: the start of a stand-in, the reply scan's
# window, and an open Markdown image or URL (streaming.MAX_HELD_IMAGE). A caller returning a huge carry is either buggy or
# hostile; either way it must not become an unbounded server-side allocation.
MAX_CARRY_CHARS = 64 * 1024

# Output ceiling for one rehydrate call (all texts together, UTF-8 bytes). Short
# placeholders can stand for long values, so the output is bounded on its own.
MAX_REHYDRATED_OUTPUT_BYTES = 16 * 1024 * 1024

# Batch work runs in worker threads, which share the interpreter lock with the event
# loop. Many maximum-size batches at once leave the loop too little time: other requests
# stall for seconds and bodies still uploading hit the 5 s body timer (408). So at most
# this many redact or rehydrate batches run at once per process; the others wait their
# turn with their body already read. 0 means no bound (1.8.0). Only large batches are
# counted. A gateway waits a fixed time for each call (LiteLLM: 10 s), so an ordinary call
# held behind queued large batches would fail although it worked on 1.8.0. A batch of at
# most SMALL_BATCH_MAX_CHARS characters (the 1.8.0 size limit by default) runs at once,
# as it did then. A stream step follows the same rule, sized by the text it scans (its
# carry plus its text): an ordinary streamed chunk never waits, a large step takes a slot.
MAX_CONCURRENT_BATCHES = settings.GUARD_MAX_CONCURRENT_BATCHES
SMALL_BATCH_MAX_CHARS = settings.GUARD_SMALL_BATCH_MAX_CHARS
_batch_slots: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, Tuple[int, asyncio.Semaphore]]" = (
    weakref.WeakKeyDictionary()
)


@contextlib.asynccontextmanager
async def _batch_slot(texts: List[str]) -> AsyncIterator[None]:
    """Waits for one of MAX_CONCURRENT_BATCHES slots (none when it is 0 or the batch is small)."""
    limit = MAX_CONCURRENT_BATCHES
    if limit <= 0 or sum(len(text) for text in texts) <= SMALL_BATCH_MAX_CHARS:
        yield
        return
    # One semaphore per event loop: an asyncio semaphore must not be shared across loops.
    loop = asyncio.get_running_loop()
    entry = _batch_slots.get(loop)
    if entry is None or entry[0] != limit:
        entry = (limit, asyncio.Semaphore(limit))
        _batch_slots[loop] = entry
    async with entry[1]:
        yield


def _rehydrate_bounded(vault: Any, texts: List[str], budget: int) -> List[str]:
    """Rehydrates complete texts under one shared byte budget; ValueError past it."""
    from llm_shield_proxy.engines.vault import Vault as _Vault

    capped = getattr(type(vault), "rehydrate", None) is _Vault.rehydrate
    restored: List[str] = []
    for text in texts:
        # retention_length=0: these are complete texts, so there is no chunk
        # boundary to protect against.
        if capped:
            out = vault.rehydrate(text, retention_length=0, max_output_bytes=budget)
        else:
            out = vault.rehydrate(text, retention_length=0)
        size = len(out.encode("utf-8"))
        if size > budget:
            raise ValueError("Rehydrated output exceeded maximum safe length")
        budget -= size
        restored.append(out)
    return restored


def _error(status: int, message: str, err_type: str) -> JSONResponse:
    """Builds an OpenAI-shaped error envelope, matching the proxy path."""
    return JSONResponse(
        status_code=status,
        content={"error": {"message": message, "type": err_type}},
    )


# A gateway shows its user only "returned 413", so the proxy's log is where the operator
# learns which limit was hit. One WARNING per (route, setting) per interval, so a flood of
# refusals cannot fill the log; the next line says how many were not logged.
LIMIT_LOG_INTERVAL_SECONDS = 60.0
_limit_log_last: Dict[Tuple[str, str], float] = {}
_limit_log_suppressed: Dict[Tuple[str, str], int] = {}


def _limit_error(route: str, setting: str, limit: int, actual: Optional[int], sentence: str) -> JSONResponse:
    """A 413 that names the limit, the setting that raises it and its value. Sizes only.

    ``actual`` is the request's size or count, or None when it is not known (a body sent
    without Content-Length is refused as soon as it passes the limit).
    """
    size = str(actual) if actual is not None else f"more than {limit}"
    message = f"{sentence} (this request: {size}). Raise {setting} (now {limit}) on the proxy to accept more."
    _warn_rate_limited(
        (route, setting),
        "%s refused a request with 413: %s is %d, this request has %s. Raise %s to accept it.",
        route,
        setting,
        limit,
        size,
        setting,
    )
    return _error(413, message, "invalid_request_error")


def _warn_rate_limited(key: Tuple[str, str], fmt: str, *args: Any) -> None:
    """One WARNING per key per LIMIT_LOG_INTERVAL_SECONDS; the next says how many were skipped.

    The keys are a fixed set (route, setting), so the two dicts stay small.
    """
    now = time.monotonic()
    last = _limit_log_last.get(key)
    if last is not None and now - last < LIMIT_LOG_INTERVAL_SECONDS:
        _limit_log_suppressed[key] = _limit_log_suppressed.get(key, 0) + 1
        return
    quiet = _limit_log_suppressed.pop(key, 0)
    _limit_log_last[key] = now
    logger.warning(fmt + "%s", *args, f" {quiet} more like this were not logged." if quiet else "")


def note_refused_key(route: str, header: Optional[str]) -> None:
    """Logs why a 401 was answered: no key header, or which header held a key not listed.

    The answer itself is the same for both, so a caller learns nothing. Only ``route`` (a
    fixed label) and ``header`` (a name from KEY_HEADERS, VIRTUAL_KEY_HEADER or None) reach the line, never
    the key or anything else from the request. Rate limited like the 413 lines.
    """
    if header in KEY_HEADERS or header == VIRTUAL_KEY_HEADER:
        reason = f"the key sent in header {header} is not in VALID_VIRTUAL_KEYS"
        if not settings.valid_virtual_keys_set:
            reason += " (VALID_VIRTUAL_KEYS is empty)"
    else:
        header = None
        reason = (
            f"no key was sent (no {', '.join(KEY_HEADERS)} header with a value). Check that the "
            "client's key is set where it runs (LiteLLM: LLM_SHIELD_PROXY_API_KEY)"
        )
    _warn_rate_limited((route, header or "no-key"), "%s refused a request with 401: %s.", route, reason)


def key_header_for_log(header: str, client_auth: str) -> Optional[str]:
    """The header to name in a 401 line, or None when no key was sent.

    A value that is only an auth scheme counts as no key: ``Authorization: Bearer $KEY``
    with KEY unset reaches the app as ``Bearer``, because the server strips trailing spaces.
    """
    if not client_auth or client_auth.lower() in ("bearer", "basic"):
        return None
    return header


def _note_restore_without_vault(route: str) -> None:
    """A restore found no stored values for its session in this process: count and warn."""
    from llm_shield_proxy.observability.metrics import llm_shield_guard_restore_without_vault_total

    llm_shield_guard_restore_without_vault_total.labels(route=route).inc()
    _warn_rate_limited(
        (route, "no-stored-values"),
        "%s found no stored values for its session in this process and returned the text "
        "unchanged. The X-Session-ID was missing, or the values were stored by another worker "
        "or replica, before a restart, or evicted. Set REDIS_URL when the proxy runs more than "
        "one process or can restart.",
        route,
    )


def _sent_key(request: Request) -> Tuple[str, str]:
    """The key the caller sent ("" for none) and the header it came in."""
    headers = request.headers
    client_auth = headers.get(VIRTUAL_KEY_HEADER, "").strip()
    key_header = VIRTUAL_KEY_HEADER
    if not client_auth:
        client_auth = headers.get("authorization", "").strip()
        key_header = KEY_HEADERS[0]
        if client_auth.lower().startswith("bearer "):
            client_auth = client_auth[7:].strip()
    for name in KEY_HEADERS[1:]:
        if client_auth:
            break
        client_auth = headers.get(name, "").strip()
        key_header = name
    return client_auth, key_header


async def _authenticate(request: Request, route: str) -> Tuple[Optional[str], Optional[str], Optional[JSONResponse]]:
    """Resolves the caller to a virtual key id, fail-closed.

    Deliberately stricter than the proxy path in ``api/main.py``. The proxy may
    accept an unrecognized provider-shaped key under
    ``ENABLE_OPEN_BYOK_PASSTHROUGH`` because that key is forwarded upstream and
    the caller is paying for it. Nothing is forwarded here, and
    ``/v1/guard/rehydrate`` returns plaintext PII, so a prefix match is not
    treated as authentication.

    Returns:
        ``(virtual_key_id, matched_key, None)`` when authenticated, else
        ``(None, None, response)``. ``matched_key`` is the configured key the caller
        presented (None under OVERRIDE_CLIENT_AUTH); it is only used for the policy
        lookup and never logged.
    """
    client_auth, key_header = _sent_key(request)
    valid_keys = settings.valid_virtual_keys_set

    matched = match_configured_key(client_auth, valid_keys) if valid_keys else None
    if matched is not None:
        from llm_shield_proxy.api.main import get_virtual_key_id

        return get_virtual_key_id(matched), matched, None

    # Local evaluation escape hatch, same flag the compose examples set. It is an
    # explicit operator decision, unlike a key-shape heuristic.
    if settings.OVERRIDE_CLIENT_AUTH:
        return "anonymous", None, None

    from llm_shield_proxy.api.main import INVALID_PROXY_KEY_MESSAGE, _record_refused

    sent_header = key_header_for_log(key_header, client_auth)
    note_refused_key(route, sent_header)
    await _record_refused(request, client_auth if sent_header else "", 401)
    return None, None, _error(401, INVALID_PROXY_KEY_MESSAGE, "authentication_error")


async def _authorize(request: Request, route: str, stream_step: bool = False) -> Tuple[Optional[str], Optional[Response]]:
    """Authenticates the caller, then runs the same per-key policy layer as the proxy.

    enforce_key_policy applies the role lookup (FAIL_CLOSED 403 for an unmapped key),
    sets request_policy_ctx so the role's settings apply here, verifies the agent
    identity (JWT/DPoP) and takes a rate-limit token. A stream step (one call per streamed
    chunk) takes its token from the key's own stream bucket instead, so a long stream that
    was admitted does not use up the request limit; that bucket is bounded too.
    """
    virtual_key_id, matched_key, auth_error = await _authenticate(request, route)
    if auth_error is not None:
        return None, auth_error
    assert virtual_key_id is not None
    request.state.virtual_key_id = virtual_key_id

    # Imported here: api.main imports this module.
    from llm_shield_proxy.api.main import enforce_key_policy

    _, policy_error = await enforce_key_policy(
        request, virtual_key_id, matched_key, take_rate_token=not stream_step
    )
    if policy_error is not None:
        return None, policy_error
    if stream_step:
        from llm_shield_proxy.security.rate_limit import rate_limiter

        # Read after enforce_key_policy, so a role's own rate settings apply.
        rpm = settings.GUARD_STREAM_RATE_LIMIT_RPM or 10 * settings.RATE_LIMIT_RPM
        burst = settings.GUARD_STREAM_RATE_LIMIT_BURST or 10 * settings.RATE_LIMIT_BURST
        if not await rate_limiter.acquire(f"{virtual_key_id}:guard-stream", rpm=rpm, burst_size=burst):
            return None, JSONResponse(
                status_code=429,
                content={"error": {"message": "Rate limit exceeded", "type": "rate_limit_error"}},
                headers={"Retry-After": "1"},
            )
    return virtual_key_id, None


async def _resolve_vault(
    session_id: Optional[str],
    virtual_key_id: str,
    masking_mode_header: Optional[str],
    create: bool = True,
    restore_route: Optional[str] = None,
) -> Tuple[Any, Optional[Response]]:
    """Selects the vault for this session, mirroring the proxy path's selection.

    ``create=False`` (rehydration, or a redact with nothing to redact) never
    allocates a store slot: a missing session gets an empty, unstored vault, so
    cheap requests cannot fill the store and evict other sessions.

    ``restore_route`` names a restore. When the in-process store has no vault for it,
    the restore cannot give back any value, so it is counted and logged. With REDIS_URL
    a redact that stored nothing leaves no key, so a missing vault is not a signal there.

    Returns ``(vault, None)``, or ``(None, response)`` when the role does not allow
    the requested masking mode.
    """
    from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
    from llm_shield_proxy.engines.masking import (
        HmacVault,
        MaskingMode,
        MaskingModeNotAllowed,
        ScrubVault,
        masking_mode_not_allowed_response,
        resolve_masking_mode,
    )

    try:
        masking_mode = resolve_masking_mode(masking_mode_header)
    except MaskingModeNotAllowed:
        return None, masking_mode_not_allowed_response()

    if masking_mode == MaskingMode.STATELESS_CRYPTO:
        # Bound to the caller's key and session: another tenant's token does not decrypt.
        return StatelessCryptoVault(virtual_key_id, session_id), None
    if masking_mode == MaskingMode.SCRUB:
        return ScrubVault(), None
    if masking_mode == MaskingMode.HMAC:
        return HmacVault(), None

    try:
        if create:
            vault = await session_vaults.load_session_vault(vault_store, session_id, virtual_key_id)
        else:
            vault = await session_vaults.peek_session_vault(vault_store, session_id, virtual_key_id)
    except session_vaults.SessionStoreUnavailable:
        return None, _error(503, session_vaults.STORE_UNAVAILABLE_MESSAGE, "session_store_unavailable")
    if vault is None:
        if restore_route is not None and isinstance(vault_store, VaultStore):
            _note_restore_without_vault(restore_route)
        vault = Vault(virtual_key_id=virtual_key_id)
    vault.synthetic = masking_mode != MaskingMode.STRUCTURAL_TAG
    return vault, None


async def _read_json(request: Request, route: str = "/v1/guard") -> Tuple[Optional[Dict[str, Any]], Optional[JSONResponse]]:
    """Parses the request body as a JSON object, read under MAX_PAYLOAD_SIZE_BYTES."""
    from fastapi import HTTPException

    from llm_shield_proxy.api.main import read_body_with_limit

    try:
        raw = await read_body_with_limit(request)
    except ValueError:
        limit = settings.MAX_PAYLOAD_SIZE_BYTES
        declared = request.headers.get("content-length", "").strip()
        return None, _limit_error(
            route,
            "MAX_PAYLOAD_SIZE_BYTES",
            limit,
            int(declared) if declared.isdigit() and int(declared) > limit else None,
            f"Request payload exceeds maximum allowed limit of {limit} bytes",
        )
    except HTTPException:
        raise
    except Exception:
        return None, _error(400, "Could not read request body", "invalid_request_error")

    try:
        payload = jsonio.loads(raw) if raw else {}
    except Exception:
        return None, _error(400, "Parse error: invalid JSON payload", "invalid_request_error")

    if not isinstance(payload, dict):
        return None, _error(400, "Request body must be a JSON object", "invalid_request_error")
    return payload, None


def _extract_texts(
    payload: Dict[str, Any], route: str = "/v1/guard"
) -> Tuple[Optional[List[str]], Optional[JSONResponse]]:
    """Validates and bounds the ``texts`` array."""
    texts = payload.get("texts")
    if not isinstance(texts, list):
        return None, _error(400, "'texts' must be an array of strings", "invalid_request_error")
    if len(texts) > MAX_TEXTS_PER_REQUEST:
        return None, _limit_error(
            route,
            "GUARD_MAX_TEXTS_PER_REQUEST",
            MAX_TEXTS_PER_REQUEST,
            len(texts),
            f"'texts' exceeds {MAX_TEXTS_PER_REQUEST} entries",
        )

    total = 0
    for item in texts:
        if not isinstance(item, str):
            return None, _error(400, "'texts' must contain only strings", "invalid_request_error")
        total += len(item)
        if total > MAX_TOTAL_TEXT_CHARS:
            # The whole batch's size, so the operator knows what to raise the setting to.
            # Lengths only; the 413 still wins over a non-string later in the batch.
            total = sum(len(t) for t in texts if isinstance(t, str))
            return None, _limit_error(
                route,
                "GUARD_MAX_TOTAL_TEXT_CHARS",
                MAX_TOTAL_TEXT_CHARS,
                total,
                f"'texts' exceeds {MAX_TOTAL_TEXT_CHARS} total characters",
            )
    return texts, None


@guard_router.post("/v1/guard/redact")
async def guard_redact(
    request: Request,
    x_session_id: Optional[str] = Header(None, alias="X-Session-ID"),
    x_shield_masking_mode: Optional[str] = Header(None, alias="X-Shield-Masking-Mode"),
) -> Response:
    """Redacts a batch of texts, registering placeholders in the session vault.

    The session vault is what makes the paired rehydrate call possible, so the
    caller must send a stable ``X-Session-ID`` for the lifetime of one LLM
    request/response pair.
    """
    virtual_key_id, auth_error = await _authorize(request, "/v1/guard/redact")
    if auth_error is not None:
        return auth_error
    assert virtual_key_id is not None

    payload, parse_error = await _read_json(request, "/v1/guard/redact")
    if parse_error is not None:
        return parse_error
    assert payload is not None

    texts, text_error = _extract_texts(payload, "/v1/guard/redact")
    if text_error is not None:
        return text_error
    assert texts is not None

    vault, mode_error = await _resolve_vault(
        x_session_id, virtual_key_id, x_shield_masking_mode, create=any(texts)
    )
    if mode_error is not None:
        return mode_error
    profile = pii_engine.get_profile(virtual_key_id)

    try:
        # The request scan entry, for `texts[]` only: nothing else in this body is used or
        # returned. Charged to the request's scan budget, opened by the HTTP middleware: the
        # batch as a whole, after the GUARD_MAX_TOTAL_TEXT_CHARS check above. Off the event
        # loop: CPU-bound, and with REDIS_URL each new value is claimed in Redis. The
        # context is carried into the worker thread, so the budget still applies. A large
        # batch waits for one of the GUARD_MAX_CONCURRENT_BATCHES slots first.
        async with _batch_slot(texts):
            scanned = await request_scan.scan_request(
                route=request_scan.ROUTE_GUARD, texts=texts, vault=vault, profile=profile, virtual_key_id=virtual_key_id
            )
        redacted = scanned.body
    except ScanBudgetExceeded as budget_error:
        setting = scan_limit_setting(budget_error.limit)
        _warn_rate_limited(
            ("/v1/guard/redact", setting),
            "%s refused a request with 413: %s is %d, the most text %s. Raise %s to accept it.",
            "/v1/guard/redact",
            setting,
            budget_error.limit,
            "one request may scan" if setting == "PAYLOAD_MAX_SCAN_CHARS" else "the name model reads at once",
            setting,
        )
        return _error(413, scan_budget_error_message(budget_error.limit), "scan_budget_exceeded")
    except VaultEntryLimitExceeded as limit_error:
        _warn_rate_limited(
            ("/v1/guard/redact", "VAULT_MAX_ENTRIES_PER_SESSION"),
            "%s refused a request with 413: VAULT_MAX_ENTRIES_PER_SESSION is %d, and the session "
            "would hold more values. Raise VAULT_MAX_ENTRIES_PER_SESSION to accept it.",
            "/v1/guard/redact",
            limit_error.limit,
        )
        return _error(413, vault_entry_limit_message(limit_error.limit), "vault_entry_limit_exceeded")
    except session_vaults.store_errors() as store_error:
        # The session store failed while new values were claimed in it: the same 503 as a
        # store that fails at load, in both failure modes. Type name only in the log.
        logger.error("guard.redact: session store failed (%s)", type(store_error).__name__)
        return _error(503, session_vaults.STORE_UNAVAILABLE_MESSAGE, "session_store_unavailable")
    except Exception as exc:
        # Fail closed (invariant 3). Returning the input unchanged on a redaction
        # error would hand the caller raw PII to forward upstream, which is the
        # exact failure this proxy exists to prevent.
        #
        # Type name only, no traceback: a redis-py pipeline error quotes the failed
        # command, and the command that records a new value holds the value.
        logger.error("guard.redact failed: %s", type(exc).__name__)
        return _error(500, "Redaction failed", "redaction_error")

    audit_error = await _audit_redaction(request, x_session_id, virtual_key_id, scanned.new_values)
    if audit_error is not None:
        return audit_error
    return JSONResponse(content={"texts": redacted})


async def _audit_redaction(
    request: Request, session_id: Optional[str], virtual_key_id: str, counts: Dict[str, int]
) -> Optional[Response]:
    """Writes the PII_REDACTION_EVENT of a completed redact, which also counts
    llm_shield_pii_redacted_total. Counts by entity type only, never a value.

    Returns the 500 to send when it could not be written: the redacted text is then not
    handed back, as a provider request fails on an unwritten record.
    """
    from llm_shield_proxy.observability.audit import AuditLogger

    write = functools.partial(
        AuditLogger.log_redaction_event,
        session_id,
        counts,
        "v1/guard/redact",
        virtual_key_id,
        200,
        getattr(request.state, "request_id", None),
        applied_role_name=getattr(request.state, "applied_role_name", "global_env"),
    )
    return await _audit_error(write, "guard.redact", "Audit record could not be written")


async def _audit_error(write: Callable[[], None], what: str, message: str) -> Optional[Response]:
    """Writes one audit record. The 500 to send when a durable audit mode could not write it."""
    from llm_shield_proxy.observability.audit import AuditLogger

    try:
        if AuditLogger._durability == "best_effort":
            # Never blocks: the record is queued, or dropped and counted when the queue is full.
            write()
        else:
            # A durable mode waits for the write: off the event loop.
            await asyncio.to_thread(write)
    except Exception as exc:
        # Type name only: a sink error can quote the record or the path it writes to.
        logger.error("%s: audit record not written (%s)", what, type(exc).__name__)
        return _error(500, message, "audit_error")
    return None


@guard_router.post("/v1/guard/rehydrate")
async def guard_rehydrate(
    request: Request,
    x_session_id: Optional[str] = Header(None, alias="X-Session-ID"),
    x_shield_masking_mode: Optional[str] = Header(None, alias="X-Shield-Masking-Mode"),
) -> Response:
    """Restores plaintext for a batch of complete, non-streaming texts."""
    virtual_key_id, auth_error = await _authorize(request, "/v1/guard/rehydrate")
    if auth_error is not None:
        return auth_error
    assert virtual_key_id is not None

    payload, parse_error = await _read_json(request, "/v1/guard/rehydrate")
    if parse_error is not None:
        return parse_error
    assert payload is not None

    texts, text_error = _extract_texts(payload, "/v1/guard/rehydrate")
    if text_error is not None:
        return text_error
    assert texts is not None

    vault, mode_error = await _resolve_vault(
        x_session_id, virtual_key_id, x_shield_masking_mode, create=False, restore_route="/v1/guard/rehydrate"
    )
    if mode_error is not None:
        return mode_error

    try:
        # Off the event loop: CPU-bound on large batches.
        async with _batch_slot(texts):
            restored = await asyncio.to_thread(_rehydrate_bounded, vault, texts, MAX_REHYDRATED_OUTPUT_BYTES)
    except ValueError:
        _warn_rate_limited(
            ("/v1/guard/rehydrate", "output-limit"),
            "%s refused a request with 413: the restored texts would pass %d bytes, the most one "
            "call may return. This limit has no setting: send fewer texts per call.",
            "/v1/guard/rehydrate",
            MAX_REHYDRATED_OUTPUT_BYTES,
        )
        return _error(413, "Rehydration limit exceeded", "invalid_request_error")
    except Exception as exc:
        # Type name only: the batch holds restored values, and an error raised while
        # handling it can quote one.
        logger.error("guard.rehydrate failed: %s", type(exc).__name__)
        return _error(500, "Rehydration failed", "rehydration_error")

    return JSONResponse(content={"texts": restored})


@guard_router.post("/v1/guard/rehydrate/stream")
async def guard_rehydrate_stream(
    request: Request,
    x_session_id: Optional[str] = Header(None, alias="X-Session-ID"),
    x_shield_masking_mode: Optional[str] = Header(None, alias="X-Shield-Masking-Mode"),
) -> Response:
    """Rehydrates one SSE delta, returning the caller's next carry-over window.

    The server holds no per-stream state. The text ``SSERehydrationBuffer`` has not sent yet
    (its ``unsent``) goes to the caller, who sends it back as ``carry``.
    That keeps this endpoint free of a stream registry, TTLs and eviction, and
    lets non-Python gateways (Portkey's TypeScript, Kong's Lua) reuse the same
    retention logic instead of reimplementing it.

    The buffer also remembers the last characters it sent. Those are not returned, so a
    stand-in at the very start of a step is read without the text before it. With the reply scan
    on, the carry is scanned again with the new text, and a label such as "password: " stays in it
    until its value is sent.

    Request:
        ``{"text": str, "carry": str, "final": bool}``
    Response:
        ``{"text": str, "carry": str}`` -- ``text`` is safe to forward to the
        client immediately; ``carry`` must be sent back on the next delta. When
        ``final`` is true the carry is flushed and comes back empty.
    """
    virtual_key_id, auth_error = await _authorize(request, "/v1/guard/rehydrate/stream", stream_step=True)
    if auth_error is not None:
        return auth_error
    assert virtual_key_id is not None

    payload, parse_error = await _read_json(request, "/v1/guard/rehydrate/stream")
    if parse_error is not None:
        return parse_error
    assert payload is not None

    text = payload.get("text", "")
    carry = payload.get("carry", "")
    is_final = bool(payload.get("final", False))

    if not isinstance(text, str) or not isinstance(carry, str):
        return _error(400, "'text' and 'carry' must be strings", "invalid_request_error")
    if len(carry) > MAX_CARRY_CHARS:
        _warn_rate_limited(
            ("/v1/guard/rehydrate/stream", "carry"),
            "%s refused a step with 413: 'carry' has %d characters, over %d. This limit has no "
            "setting: the gateway must send back the carry it was given.",
            "/v1/guard/rehydrate/stream",
            len(carry),
            MAX_CARRY_CHARS,
        )
        return _error(413, f"'carry' exceeds {MAX_CARRY_CHARS} characters", "invalid_request_error")
    if len(text) > MAX_TOTAL_TEXT_CHARS:
        return _limit_error(
            "/v1/guard/rehydrate/stream",
            "GUARD_MAX_TOTAL_TEXT_CHARS",
            MAX_TOTAL_TEXT_CHARS,
            len(text),
            f"'text' exceeds {MAX_TOTAL_TEXT_CHARS} characters",
        )

    vault, mode_error = await _resolve_vault(
        x_session_id,
        virtual_key_id,
        x_shield_masking_mode,
        create=False,
        restore_route="/v1/guard/rehydrate/stream",
    )
    if mode_error is not None:
        return mode_error

    buffer = SSERehydrationBuffer(vault, max_output_bytes=MAX_REHYDRATED_OUTPUT_BYTES, one_step=True)
    buffer.unsent = carry

    try:
        # The step scans the carry and the text together, so both count toward the size.
        async with _batch_slot([carry, text]):
            emitted = await asyncio.to_thread(buffer.process_delta_text, text, is_final)
    except ValueError as ve:
        # Backpressure ceiling or output-bound breach. Both are fail-closed by
        # design; do not emit the buffer.
        #
        # AND DO NOT ECHO THE EXCEPTION TEXT. Every ValueError this path raises
        # today carries a limit name and a number, but the handler catches
        # ValueError from ANYWHERE inside `process_delta_text`, including stdlib
        # raises whose messages embed the value that was being parsed. This
        # endpoint returns plaintext PII, so that is the client-visible twin of
        # the `exc_info=exc` hazard invariant 4 already forbids for logs: the
        # value under inspection ends up in the error envelope. The caller gets
        # the limit class, which is all it can act on; the operator gets the type
        # name, and the frame locations remain available from the access log.
        _warn_rate_limited(
            ("/v1/guard/rehydrate/stream", type(ve).__name__),
            "%s refused a step with 413 (%s): the held text or the restored text passed a stream "
            "limit. These limits have no setting: send smaller steps.",
            "/v1/guard/rehydrate/stream",
            type(ve).__name__,
        )
        return _error(413, "Rehydration limit exceeded", "invalid_request_error")
    except Exception as exc:
        # Type name only, as for the ValueError above.
        logger.error("guard.rehydrate_stream failed: %s", type(exc).__name__)
        return _error(500, "Rehydration failed", "rehydration_error")

    kept = buffer.unsent
    if buffer.image_is_open or buffer.url_is_open:
        # The carry is the model's own text, so the step that opens an image or a URL is kept whole.
        if len(carry) + len(text) <= MAX_HELD_IMAGE:
            emitted, kept = "", carry + text
        else:
            _text, image, mark, _scan = buffer.held
            emitted += image
            if mark and not image:  # sent already, but its "[" is still held
                emitted, kept = emitted[: -len(mark)], mark + kept
    return JSONResponse(content={"text": emitted, "carry": kept})


@guard_router.post("/v1/guard/delete")
async def guard_delete(request: Request, x_session_id: Optional[str] = Header(None, alias="X-Session-ID")) -> Response:
    """Deletes what the proxy stores to restore values: of the session in ``X-Session-ID``, and of the
    Responses API turn in ``response_id`` with the turns before it. Only what the caller's own key
    stored. Asking again, or for an id that nothing is stored under, is answered with false and 0.
    """
    route = "/v1/guard/delete"
    virtual_key_id, auth_error = await _authorize(request, route)
    if auth_error is not None:
        return auth_error
    assert virtual_key_id is not None

    payload, parse_error = await _read_json(request, route)
    if parse_error is not None:
        return parse_error
    assert payload is not None
    response_id = payload.get("response_id")
    if response_id is not None and (not isinstance(response_id, str) or not response_id):
        return _error(400, "'response_id' must be the id of a reply", "invalid_request_error")
    if not x_session_id and response_id is None:
        return _error(400, "Send X-Session-ID, or 'response_id' in the body, or both", "invalid_request_error")

    # With OVERRIDE_CLIENT_AUTH the provider routes store under the key a caller sent, if it sent one.
    owners = [virtual_key_id]
    sent_key, key_header = _sent_key(request)
    if virtual_key_id == "anonymous" and sent_key and key_header != VIRTUAL_KEY_HEADER:
        from llm_shield_proxy.api.main import get_virtual_key_id

        owners.append(get_virtual_key_id(sent_key))
    role = getattr(request.state, "applied_role_name", "global_env")
    session_deleted, turns_deleted = False, 0
    try:
        for owner in owners:
            if x_session_id:
                session_deleted |= await vault_store.clear_session_async(x_session_id, owner)
            if response_id is not None:
                turns_deleted += await previous_turns.Turn(vault_store, owner, role, Vault()).delete(response_id)
    except (previous_turns.StorePaused, *session_vaults.store_errors()) as store_error:
        # Type name only in the log. Part may be deleted: the caller asks again.
        logger.error("guard.delete: session store failed (%s)", type(store_error).__name__)
        return _error(503, DELETE_STORE_UNAVAILABLE_MESSAGE, "session_store_unavailable")

    from llm_shield_proxy.observability.audit import AuditLogger

    write = functools.partial(
        AuditLogger.log_values_deleted,
        x_session_id,
        session_deleted,
        turns_deleted,
        "v1/guard/delete",
        virtual_key_id,
        getattr(request.state, "request_id", None),
        applied_role_name=role,
    )
    audit_error = await _audit_error(
        write, "guard.delete", "The values were deleted, but the audit record of it could not be written"
    )
    if audit_error is not None:
        return audit_error
    return JSONResponse(content={"session_deleted": session_deleted, "turns_deleted": turns_deleted})


# The real guard routes. Any other path under /v1/guard/, or one that ends in a guard
# route behind a prefix (a gateway whose base URL wrongly ends in /v1 calls
# /v1/v1/guard/redact), with a doubled slash or in another letter case, is answered
# here and never reaches the provider catch-all, which would forward the guard body
# upstream or fail with a confusing 500.
_GUARD_ROUTES = frozenset(
    {"/v1/guard/redact", "/v1/guard/rehydrate", "/v1/guard/rehydrate/stream", "/v1/guard/delete"}
)
_ALL_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]
DELETE_STORE_UNAVAILABLE_MESSAGE = "The session store is unavailable, so not everything was deleted. Send the request again."
WRONG_GUARD_PATH_MESSAGE = (
    "No guard route at this path. The guard API is at /v1/guard/redact, /v1/guard/rehydrate, "
    "/v1/guard/rehydrate/stream and /v1/guard/delete. Set the gateway's base URL (api_base) to the proxy's "
    "root URL, without /v1."
)


class _GuardPathConvertor(Convertor[str]):
    """Any path that ends in v1/guard/<something>, behind any prefix, in any letter case
    and with doubled slashes (/v1//guard/redact, //v1/guard/redact, /V1/guard/redact).
    The possessive ``/++`` keeps the match linear in the path length."""

    regex = r"(?i:(?:.*/)?v1/++guard/.*)"

    def convert(self, value: str) -> str:
        return value

    def to_string(self, value: str) -> str:
        return value


register_url_convertor("shield_guard_path", _GuardPathConvertor())


@guard_router.api_route("/{guard_path:shield_guard_path}", methods=_ALL_METHODS, include_in_schema=False)
async def guard_wrong_path(request: Request) -> Response:
    """404 (405 for a real guard route called with another method); never forwarded."""
    if request.method == "OPTIONS" and allowed_origins() and route_path(request) in _GUARD_ROUTES:
        return preflight_response(request)
    if request.url.path in _GUARD_ROUTES:
        return JSONResponse(
            status_code=405,
            content={"error": {"message": "The guard API accepts POST only.", "type": "invalid_request_error"}},
            headers={"Allow": "POST"},
        )
    return _error(404, WRONG_GUARD_PATH_MESSAGE, "not_found_error")
