"""One entry for request data: every route scans the request here before anything else.

A route that carries request text calls `scan_request` (or `scan_request_sync` from a worker
thread) first, with what it received. Nothing in the route reads, edits, logs or audits the
request before that call; everything after it works on the returned `ScannedRequest`.

The entry dispatches to the existing scanners, unchanged in what they find and skip:

- request headers: `engines/header_scan.scan_request_headers`;
- a JSON object body: `pii_engine.redact_payload` (the request walk), or for a
  JSON-RPC 2.0 message (_is_json_rpc_message) on the provider routes the stateless AST path
  (`DynamicSchemaRewriter` and `StatelessASTVisitor`);
- a JSON body of another type (list, string, number): `pii_engine.redact_json_value`;
- a text body under FAIL_OPEN: `pii_engine.redact_text`;
- MCP params: every string, and every key the way body keys are scanned;
- guard texts: `pii_engine.redact_text` per text.

Routes: "catch_all" (the provider routes, every method), "ext_proc" (the Envoy listener,
headers phase and body phase), "mcp" (one JSON-RPC call), "guard" (`/v1/guard/redact`).

A refusal is raised as RequestRefused, carrying the status and the error body every route
already answered with; no refusal body holds a request value. On the MCP and guard routes
the scanners' own exceptions propagate unchanged, and those routes answer as before.
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import hmac
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import unquote

from llm_shield_proxy.api import session_vaults
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.document_scan import DocumentRefused
from llm_shield_proxy.engines.header_scan import (
    HeaderFinding,
    identifier_entities,
    refusal_message,
    scan_request_headers,
)
from llm_shield_proxy.engines.pii_engine import (
    CompiledProfile,
    ScanBudgetExceeded,
    UnmappedBlobError,
    pii_engine,
    request_scan_budget,
    scan_budget_error_message,
    scan_limit_setting,
)
from llm_shield_proxy.engines.query_scan import QueryPair, query_string, scan_query
from llm_shield_proxy.engines.request_walk import every_field_scope, request_format
from llm_shield_proxy.engines.scan_cache import session_scope
from llm_shield_proxy.engines.url_scan import UrlRefused, UrlResult, scan_url
from llm_shield_proxy.engines.vault import (
    VaultEntryLimitExceeded,
    counting_new_values,
    counting_replaced_values,
    vault_entry_limit_message,
)
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.circuit_breaker import request_step

logger = logging.getLogger(__name__)

ROUTE_CATCH_ALL = "catch_all"
ROUTE_EXT_PROC = "ext_proc"
ROUTE_MCP = "mcp"
ROUTE_GUARD = "guard"

# A body whose structure a walk cannot handle (a list where a string belongs) is the
# client's error, not an engine failure: refused in every failure mode.
CLIENT_SHAPE_ERRORS = (TypeError, AttributeError, KeyError, IndexError, UnicodeError)

_UNSET: Any = object()

class RequestRefused(Exception):
    """The request is answered with this status and body; nothing is forwarded.

    `content` is the JSON error body. It never holds a request value: only types, sizes,
    header names and setting names.
    """

    def __init__(self, status_code: int, content: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> None:
        super().__init__(status_code)
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}
        # The target logs and records name, when the URL was scanned before the refusal.
        self.logged_target: Optional[str] = None

    @property
    def error_type(self) -> str:
        error = self.content.get("error")
        if isinstance(error, dict):
            return str(error.get("type", ""))
        return str(self.content.get("type", ""))


def _refused(status_code: int, message: str, error_type: str) -> RequestRefused:
    return RequestRefused(status_code, {"error": {"message": message, "type": error_type}})


def _dlp_failure() -> RequestRefused:
    return _refused(503, "DLP Inspection Failure: Request blocked by security policy", "dlp_failure")


def _uninspectable() -> RequestRefused:
    return _refused(400, "Request body has a shape the proxy cannot inspect.", "invalid_request_error")


def _nesting_refusal() -> RequestRefused:
    return _refused(
        400, "Payload nesting depth exceeded maximum limit (JSON bomb protection)", "invalid_request_error"
    )


def budget_refusal(error: ScanBudgetExceeded, virtual_key_id: str, request_id: Optional[str]) -> RequestRefused:
    """413 for a request with more text than one request may scan. Sizes only, no content."""
    logger.warning(
        "Request refused: its text exceeds %s=%d (virtual key %s, request %s)",
        scan_limit_setting(error.limit),
        error.limit,
        virtual_key_id,
        request_id,
    )
    return _refused(413, scan_budget_error_message(error.limit), "scan_budget_exceeded")


def vault_limit_refusal(error: VaultEntryLimitExceeded) -> RequestRefused:
    """413 for a session vault that already holds VAULT_MAX_ENTRIES_PER_SESSION values."""
    logger.warning("Request refused: its session vault is full (limit %d)", error.limit)
    return _refused(413, vault_entry_limit_message(error.limit), "vault_entry_limit_exceeded")


def store_failure_refusal(error: BaseException, client_format: str) -> RequestRefused:
    """503 for a session-store error while the request's values were claimed, in both
    failure modes: part of the body may already carry tokens, and nothing raw may leave."""
    session_vaults.store_failure_response(client_format, error)  # logs the type name only
    return RequestRefused(503, session_vaults.store_unavailable_body(client_format))


def _walk_value_refusal(error: ValueError, virtual_key_id: str, request_id: Optional[str]) -> Optional[RequestRefused]:
    """The refusal for a ValueError the request walk raises on purpose; None for any other."""
    if isinstance(error, ScanBudgetExceeded):
        return budget_refusal(error, virtual_key_id, request_id)
    if isinstance(error, VaultEntryLimitExceeded):
        return vault_limit_refusal(error)
    if isinstance(error, DocumentRefused):
        return document_refusal(error, virtual_key_id, request_id)
    if str(error) == "Maximum payload nesting depth exceeded":
        return _nesting_refusal()
    return None


def document_refusal(error: DocumentRefused, virtual_key_id: str, request_id: Optional[str]) -> RequestRefused:
    """DOCUMENT_SCAN: a PDF or Word document with personal data under `block`, or one that
    cannot be read under DOCUMENT_SCAN_UNREADABLE=refuse. Nothing is sent to the provider."""
    AuditLogger.log_document_refused(
        json_path=error.json_path,
        kind=error.kind,
        outcome=error.outcome,
        entity_types=list(error.entity_types),
        reason=error.reason,
        virtual_key_id=virtual_key_id,
        request_id=request_id,
    )
    return _refused(400, error.client_message(), "document_refused")


@dataclass
class ScannedRequest:
    """A request after the scan: what the route may read, forward, log and audit."""

    route: str
    method: str = ""
    # The path to forward (ext_proc: `:path` with its query), as REQUEST_PATH_PII_POLICY says.
    path: Optional[str] = None
    # The target as log lines and records name it (`url_scan`); None when no URL was scanned.
    logged_target: Optional[str] = None
    # The query pairs that may reach the provider (`query_scan`), raw and in order.
    query: List[QueryPair] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    # Scanned JSON (object or other root), scanned text, the guard's scanned texts, or None.
    body: Any = None
    # "json-object" | "json-other" | "jsonrpc" | "text" | "empty" | "texts" | "none"
    body_kind: str = "none"
    # The bytes to forward for every kind but "json-object" and "jsonrpc", which the route
    # still edits (FinOps, canary, adapter) and serialises itself.
    content: bytes = b""
    # The session id as logs and audit records may name it (see `session_ref`).
    session_ref: Optional[str] = None
    # Header findings (already audited): names and entity types, never values.
    findings: List[Any] = field(default_factory=list)
    # Values replaced in the body (0 for the FAIL_OPEN fallback, which cannot count).
    entities: int = 0
    # The provider routes: values replaced in this request's body, by type, for its audit
    # record. A value an earlier request of the session stored counts too.
    replaced_values: Dict[str, int] = field(default_factory=dict)
    # The guard route: values this call stored as new in the session, by type, as the
    # store answered (distinct values of the call for vaults that store nothing).
    new_values: Dict[str, int] = field(default_factory=dict)
    # The stateless cipher when the JSON-RPC AST path ran; the reply side needs it.
    cipher: Any = None
    # True when the body went out through FAIL_OPEN's text-level fallback pass.
    fail_open_fallback: bool = False
    # The agent breaker's keyed digest of the agent step a POST object body is, as received,
    # made before any value was replaced; "" when not asked for or no agent step.
    breaker_step: str = ""


def profile_for(virtual_key_id: str, role: Optional[Dict[str, Any]]) -> CompiledProfile:
    """The detector profile for a key, with NER off when its role turns it off."""
    profile = pii_engine.get_profile(virtual_key_id)
    if role and role.get("ENABLE_TIER3_ONNX_NER") is False:
        profile = CompiledProfile(name=profile.name, tier1_patterns=profile.tier1_patterns, tier3_ner_entities=set())
    return profile


# Headers.


def _scan_headers(
    route: str,
    headers: Dict[str, str],
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
    drop_hop_by_hop: bool,
) -> Tuple[Dict[str, str], List[HeaderFinding]]:
    label = "ext_proc header scan" if route == ROUTE_EXT_PROC else "Request header scan"
    try:
        result = scan_request_headers(headers, profile, drop_hop_by_hop=drop_hop_by_hop)
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except Exception as exc:  # noqa: BLE001
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            logger.error("%s failed (FAIL_CLOSED): %s", label, type(exc).__name__)
            raise _dlp_failure() from None
        # FAIL_OPEN keeps the request flowing, but never with an unscanned header value:
        # every header that would have been scanned is removed. No detector runs here.
        logger.error("%s failed (FAIL_OPEN), unscanned headers removed: %s", label, type(exc).__name__)
        result = scan_request_headers(headers, profile, scan_failed_drops=True, drop_hop_by_hop=drop_hop_by_hop)
    for finding in result.findings:
        AuditLogger.log_request_header_pii(
            header=finding.header,
            entity_types=finding.entity_types,
            action=finding.action,
            virtual_key_id=virtual_key_id,
            request_id=request_id,
        )
    if result.refusal is not None:
        raise _refused(400, refusal_message(result), "request_header_pii")
    return result.headers, list(result.findings)


# Session id.

_SAFE_SESSION_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_UUID_SESSION_ID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


class SessionRef(str):
    """A session id in the form logs and audit records may carry (see `session_ref`)."""


def session_ref(session_id: Optional[str], mode: Optional[str] = None) -> Optional[SessionRef]:
    """The X-Session-ID as logs and audit records name it; None when there is none.

    AUDIT_SESSION_ID (or `mode`): "auto" keeps an id that is only letters, digits and
    `._:-`, at most 128 characters, with no personal data under the header rules, so UUIDs
    and request ids read as before. Any other id, and every id under "digest", becomes
    `sid-` plus the first 16 hex characters of HMAC-SHA256(audit key, id): stable for one
    id, so an operator can still follow a session. "raw" keeps the id as sent (1.8.0).
    A value this function already returned is returned unchanged.

    Never raises: an id that cannot be scanned is digested.
    """
    if not session_id:
        return None
    if isinstance(session_id, SessionRef):
        return session_id
    if mode is None:
        mode = settings.AUDIT_SESSION_ID
    if mode == "raw":
        return SessionRef(session_id)
    if mode != "digest" and _UUID_SESSION_ID.fullmatch(session_id):
        # The header rules never act on a UUID, so the common case needs no scan.
        return SessionRef(session_id)
    if mode != "digest" and _SAFE_SESSION_ID.fullmatch(session_id):
        try:
            with request_scan_budget(separate=True):
                clean = not identifier_entities(session_id)
        except Exception:  # noqa: BLE001
            clean = False
        if clean:
            return SessionRef(session_id)
    from llm_shield_proxy.observability.audit import session_ref_key

    digest = hmac.new(session_ref_key(), session_id.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return SessionRef(f"sid-{digest[:16]}")


# Bodies.


def _fail_open_text(payload: Any, vault: Any) -> Optional[bytes]:
    """FAIL_OPEN's degraded mode: one text-level redaction pass, never the raw body.

    Run over the canonical serialisation, not the client's bytes, so `\\u0040`-style
    escapes cannot hide an identifier. None when the pass fails or breaks the JSON.

    The pass has a scan budget of its own, as a second pass over the same request: the
    failed walk may already have spent part of the request's. A serialisation past it
    raises ScanBudgetExceeded, which the caller turns into a 413, never a forward.
    """
    try:
        with request_scan_budget(separate=True):
            text = jsonio.dumps(payload).decode("utf-8")
            redacted = pii_engine.redact_text(text, vault)
        jsonio.loads(redacted)
        return redacted.encode("utf-8")
    except (ScanBudgetExceeded, VaultEntryLimitExceeded):
        raise
    except Exception as exc:  # noqa: BLE001
        if isinstance(exc, session_vaults.store_errors()):
            raise  # the caller answers 503: the store failed, not the scan
        return None


def _fail_open_fallback(
    payload: Any, vault: Any, virtual_key_id: str, request_id: Optional[str], client_format: str
) -> bytes:
    try:
        fallback = _fail_open_text(payload, vault)
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except VaultEntryLimitExceeded as limit_error:
        raise vault_limit_refusal(limit_error) from None
    except session_vaults.store_errors() as store_error:
        raise store_failure_refusal(store_error, client_format) from None
    if fallback is None:
        raise _dlp_failure()
    return fallback


def _unmapped_blob_refusal(
    error: UnmappedBlobError, virtual_key_id: str, request_id: Optional[str], message: str
) -> RequestRefused:
    """UNMAPPED_BLOB_POLICY=block: the field is not claimed by any policy and is too large
    to inspect, so it leaves uninspected or it does not leave at all."""
    AuditLogger.log_unmapped_blob(
        json_path=error.json_path,
        size_bytes=error.size_bytes,
        virtual_key_id=virtual_key_id,
        request_id=request_id,
    )
    return _refused(413, message, "unmapped_blob")


def _vault_count(vault: Any) -> int:
    return sum(getattr(vault, "type_counters", {}).values())


def _is_json_rpc_message(payload: Dict[str, Any]) -> bool:
    """A JSON-RPC 2.0 request, notification or response, and nothing else: a `method`, a `result` or an
    `error`, and only the protocol's members. The proxy itself reads `model` and `stream`, so those two
    may stand beside them. Only `params`, `result` and `error` may hold an object or a list."""
    return (
        payload.get("jsonrpc") == "2.0"
        and (isinstance(payload.get("method"), str) or "result" in payload or "error" in payload)
        and all(
            key in ("params", "result", "error")
            or (key in ("jsonrpc", "id", "method", "model", "stream") and not isinstance(value, (dict, list)))
            for key, value in payload.items()
        )
    )


def _scan_post_object(
    payload: Dict[str, Any],
    vault: Any,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
    session_id: Optional[str],
    masking_mode: Any,
    client_format: str,
    body_format: Optional[str] = None,
) -> ScannedRequest:
    """A provider-route POST with a JSON object body: the request walk or the stateless branch."""
    from llm_shield_proxy.engines.masking import MaskingMode

    scanned = ScannedRequest(route=ROUTE_CATCH_ALL, method="POST", body_kind="json-object")
    is_streaming = bool(payload.get("stream", False))
    # A JSON-RPC message takes the stateless branch, which does not know the request shapes. Any
    # other body gets the request walk, whatever members it has. The branch is restorable by
    # design: a SCRUB or HMAC mode must never hand values back, so those requests take the
    # normal one-way path. Its SSE rehydrator has no response PII scan, so a streamed
    # request with ENABLE_RESPONSE_PII_REDACTION on takes the normal path as well.
    is_json_rpc = _is_json_rpc_message(payload)
    if is_json_rpc and (
        masking_mode in (MaskingMode.SCRUB, MaskingMode.HMAC)
        or (is_streaming and settings.ENABLE_RESPONSE_PII_REDACTION)
    ):
        is_json_rpc = False
    try:
        if is_json_rpc:
            scanned.body, scanned.entities, scanned.cipher = _scan_json_rpc(payload, virtual_key_id, session_id)
            scanned.body_kind = "jsonrpc"
        else:
            before = _vault_count(vault)
            try:
                # The walk only: the FAIL_OPEN fallback below never uses the scan cache.
                # The stateless branch reads every field whatever ENABLE_DEEP_PAYLOAD_REDACTION says, so
                # a body with the version member is read in full here too.
                with (
                    session_scope(virtual_key_id, session_id, profile, masking_mode),
                    every_field_scope(payload.get("jsonrpc") == "2.0"),
                ):
                    scanned.body = pii_engine.redact_payload(payload, vault, profile, request_format=body_format)
            except UnmappedBlobError as blob_error:
                raise _unmapped_blob_refusal(
                    blob_error,
                    virtual_key_id,
                    request_id,
                    f"Uninspectable payload at '{blob_error.json_path}'. Declare it in payload_skip_keys "
                    "for this key, or raise PAYLOAD_MAX_REDACT_STRING_LENGTH.",
                ) from None
            scanned.entities = _vault_count(vault) - before
    except RequestRefused:
        raise
    except ValueError as error:
        # Includes ScanBudgetExceeded from any engine on this path (the stateless JSON-RPC
        # branch too): a deliberate limit, so FAIL_OPEN does not apply.
        refusal = _walk_value_refusal(error, virtual_key_id, request_id)
        if refusal is None:
            raise
        raise refusal from None
    except CLIENT_SHAPE_ERRORS as error:
        logger.warning("Request body could not be inspected (%s)", type(error).__name__)
        raise _uninspectable() from None
    except Exception as error:  # noqa: BLE001
        if isinstance(error, session_vaults.store_errors()):
            # A new value could not be claimed in the session store: 503 in both modes.
            raise store_failure_refusal(error, client_format) from None
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            # Type name only: a redis-py pipeline error quotes the failed command, and the
            # command that records a new value holds the value.
            logger.error("PII Engine failure (FAIL_CLOSED): %s", type(error).__name__)
            raise _dlp_failure() from None
        logger.error("PII Engine failure (FAIL_OPEN): %s", type(error).__name__)
        # FAIL_OPEN keeps traffic flowing, but never with the raw body: one text-level pass
        # over the canonical JSON, or nothing is sent.
        scanned.body = jsonio.loads(_fail_open_fallback(payload, vault, virtual_key_id, request_id, client_format))
        scanned.body_kind = "json-object"
        scanned.entities = 0
        scanned.cipher = None
        scanned.fail_open_fallback = True
    return scanned


def _scan_json_rpc(payload: Dict[str, Any], virtual_key_id: str, session_id: Optional[str]) -> Tuple[Any, int, Any]:
    """The stateless branch: values replaced in place, their ciphertext in sibling fields."""
    from llm_shield_proxy.engines.crypto_vault import get_crypto_dek
    from llm_shield_proxy.engines.stateless_mutation_engine.ast_mutator import (
        ASTDepthExceededException,
        StatelessASTVisitor,
    )
    from llm_shield_proxy.engines.stateless_mutation_engine.crypto import StatelessPIICipher
    from llm_shield_proxy.engines.stateless_mutation_engine.schema_rewriter import DynamicSchemaRewriter

    # Missing or invalid key material fails this request closed; a public fallback key
    # would make the ciphertext recoverable.
    try:
        key = get_crypto_dek()
    except ValueError:
        raise _refused(503, "Stateless encryption key is unavailable.", "security_configuration_error") from None
    # Bound to the tenant as well as the session (HKDF info and AAD).
    cipher = StatelessPIICipher(key=key, version=1, session_id=session_id, virtual_key_id=virtual_key_id)
    mutator = StatelessASTVisitor(cipher)
    try:
        rewritten = DynamicSchemaRewriter.rewrite(payload)
        redacted_bytes, entities = mutator._mutate_counted_sync(jsonio.dumps(rewritten))
    except ASTDepthExceededException:
        raise RequestRefused(
            400,
            {"type": "about:blank", "title": "Bad Request", "status": 400, "detail": "JSON Payload nested too deeply"},
            headers={"Content-Type": "application/problem+json"},
        ) from None
    return jsonio.loads(redacted_bytes), entities, cipher


def _redact_any_json(
    body: Any, vault: Any, profile: Optional[CompiledProfile], body_format: Optional[str] = None
) -> Any:
    """A request body of any JSON type: objects by request shape, the rest by walk."""
    if isinstance(body, dict):
        return pii_engine.redact_payload(body, vault, profile, request_format=body_format)
    with request_scan_budget():
        return pii_engine.redact_json_value(body, vault, profile)


def _scan_json_value(
    body: Any,
    method: str,
    vault: Any,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
    client_format: str,
    session_id: Optional[str] = None,
    masking_mode: Any = None,
    body_format: Optional[str] = None,
) -> ScannedRequest:
    """Any JSON body outside the POST-object branch (every other method, any POST root that
    is not an object): walked, or refused, or under FAIL_OPEN the text-level fallback."""
    scanned = ScannedRequest(
        route=ROUTE_CATCH_ALL, method=method, body_kind="json-object" if isinstance(body, dict) else "json-other"
    )
    before = _vault_count(vault)
    try:
        with session_scope(virtual_key_id, session_id, profile, masking_mode):
            redacted = _redact_any_json(body, vault, profile, body_format)
    except UnmappedBlobError as blob_error:
        raise _unmapped_blob_refusal(
            blob_error, virtual_key_id, request_id, f"Uninspectable payload at '{blob_error.json_path}'."
        ) from None
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except VaultEntryLimitExceeded as limit_error:
        raise vault_limit_refusal(limit_error) from None
    except DocumentRefused as document_error:
        raise document_refusal(document_error, virtual_key_id, request_id) from None
    except ValueError as error:
        if str(error) == "Maximum payload nesting depth exceeded":
            raise _nesting_refusal() from None
        raise _uninspectable() from None
    except CLIENT_SHAPE_ERRORS as error:
        logger.warning("Request body could not be inspected (%s)", type(error).__name__)
        raise _uninspectable() from None
    except Exception as error:  # noqa: BLE001
        if isinstance(error, session_vaults.store_errors()):
            raise store_failure_refusal(error, client_format) from None
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            logger.error("PII Engine failure (FAIL_CLOSED): %s", type(error).__name__)
            raise _dlp_failure() from None
        logger.error("PII Engine failure (FAIL_OPEN): %s", type(error).__name__)
        scanned.content = _fail_open_fallback(body, vault, virtual_key_id, request_id, client_format)
        scanned.body = jsonio.loads(scanned.content)
        scanned.fail_open_fallback = True
        return scanned
    scanned.body = redacted
    scanned.content = jsonio.dumps(redacted)
    scanned.entities = _vault_count(vault) - before
    return scanned


def _scan_text_body(
    raw_body: bytes, method: str, vault: Any, virtual_key_id: str, request_id: Optional[str], client_format: str
) -> ScannedRequest:
    """A body that is not JSON. FAIL_CLOSED refuses it; FAIL_OPEN still never forwards it
    raw: UTF-8 text gets one text-level pass, anything else is refused."""
    text: Optional[str] = None
    if settings.SHIELD_FAILURE_MODE != "FAIL_CLOSED":
        try:
            text = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            text = None
    if text is None:
        raise _refused(415, f"A {method} body must be JSON so the proxy can inspect it.", "invalid_request_error")
    try:
        redacted = pii_engine.redact_text(text, vault)
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except VaultEntryLimitExceeded as limit_error:
        raise vault_limit_refusal(limit_error) from None
    except session_vaults.store_errors() as store_error:
        raise store_failure_refusal(store_error, client_format) from None
    except Exception:  # noqa: BLE001
        raise _dlp_failure() from None
    return ScannedRequest(
        route=ROUTE_CATCH_ALL, method=method, body=redacted, body_kind="text", content=redacted.encode("utf-8")
    )


def _scan_catch_all_body(
    method: str,
    raw_body: bytes,
    vault: Any,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
    session_id: Optional[str],
    masking_mode: Any,
    client_format: str,
    breaker_key: Optional[bytes],
    body_format: Optional[str] = None,
) -> ScannedRequest:
    if method == "POST":
        try:
            payload = jsonio.loads(raw_body) if raw_body else {}
        except jsonio.JSONDecodeError:
            raise _refused(400, "Invalid JSON body", "invalid_request_error") from None
        if isinstance(payload, dict):
            # The breaker compares requests as received: a value replaced by the same token
            # (SCRUB) or by a random one (STATELESS_CRYPTO) must not merge or split steps.
            # Only a keyed digest leaves the entry.
            step = request_step(payload, breaker_key) if breaker_key is not None else ""
            scanned = _scan_post_object(
                payload, vault, profile, virtual_key_id, request_id, session_id, masking_mode, client_format,
                body_format,
            )
            scanned.breaker_step = step
            return scanned
        # A JSON root that is not an object: scanned like the same body on any other method.
        return _scan_json_value(
            payload, method, vault, profile, virtual_key_id, request_id, client_format, session_id, masking_mode,
            body_format,
        )
    if not raw_body.strip():
        # Nothing to scan (GET, DELETE, HEAD, most others): forwarded as received.
        return ScannedRequest(route=ROUTE_CATCH_ALL, method=method, body_kind="empty", content=raw_body)
    try:
        body = jsonio.loads(raw_body)
    except jsonio.JSONDecodeError:
        return _scan_text_body(raw_body, method, vault, virtual_key_id, request_id, client_format)
    return _scan_json_value(
        body, method, vault, profile, virtual_key_id, request_id, client_format, session_id, masking_mode, body_format
    )


def _scan_ext_proc_body(
    raw_body: bytes, vault: Any, virtual_key_id: str, request_id: Optional[str], body_format: Optional[str] = None
) -> ScannedRequest:
    """The Envoy body phase: any JSON root walked.

    A body that cannot be read or scanned raises RequestRefused, with the status and body the
    HTTP listener answers for the same body: Envoy answers the client and nothing goes
    upstream. Until 1.12.0 such a body was replaced by an error body and sent to the provider.
    `ext_proc` has no FAIL_OPEN fallback: an engine failure is refused in both failure modes.
    """
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        # Type name only: a decode error names a position, and some name a fragment.
        logger.error("Malformed JSON payload blocked (%s)", type(error).__name__)
        raise _refused(400, "Invalid JSON body", "invalid_request_error") from None
    except RecursionError:
        raise _nesting_refusal() from None
    try:
        redacted = _redact_any_json(payload, vault, None, body_format)
        content = json.dumps(redacted).encode("utf-8")
    except UnmappedBlobError as blob_error:
        message = f"Uninspectable payload at '{blob_error.json_path}'."
        if isinstance(payload, dict):
            message += " Declare it in payload_skip_keys for this key, or raise PAYLOAD_MAX_REDACT_STRING_LENGTH."
        raise _unmapped_blob_refusal(blob_error, virtual_key_id, request_id, message) from None
    except ValueError as error:
        # ScanBudgetExceeded (413), VaultEntryLimitExceeded (413), the nesting limit (400).
        refusal = _walk_value_refusal(error, virtual_key_id, request_id)
        raise (refusal if refusal is not None else _uninspectable()) from None
    except CLIENT_SHAPE_ERRORS as error:
        logger.warning("Request body could not be inspected (%s)", type(error).__name__)
        raise _uninspectable() from None
    except Exception as error:  # noqa: BLE001
        # Type name only: the message of an error raised by the walk can quote the body.
        logger.error("Failed to redact request payload: %s", type(error).__name__)
        if isinstance(error, session_vaults.store_errors()):
            raise store_failure_refusal(error, "openai") from None
        raise _dlp_failure() from None
    return ScannedRequest(
        route=ROUTE_EXT_PROC,
        body=redacted,
        body_kind="json-object" if isinstance(payload, dict) else "json-other",
        content=content,
    )


# MCP.

# JSON-RPC 2.0 "Invalid params".
JSONRPC_INVALID_PARAMS = -32602


@functools.lru_cache(maxsize=1024)
def may_name_role(name: str, keys: FrozenSet[str]) -> bool:
    """Whether an audit record may write this role name: not long, none of `keys` in it, and
    nothing the header rules find."""
    if len(name) > 128 or name.startswith("sk-") or any(key in name for key in keys):
        return False
    try:
        with request_scan_budget(separate=True):
            return not identifier_entities(name)
    except Exception:  # noqa: BLE001
        return False


def tool_name_for_audit(name: Any) -> Tuple[Optional[str], List[str]]:
    """How a security record may name an MCP tool: (the name, []) when it has no finding
    under the identifier rules, else (None, entity types). A name that is not a string, is
    longer than 256 characters, or cannot be scanned (a detector error) is not written:
    (None, [])."""
    if not isinstance(name, str) or len(name) > 256:
        return None, []
    try:
        with request_scan_budget(separate=True):
            types = identifier_entities(name)
    except Exception:  # noqa: BLE001
        return None, []
    return (None, sorted(set(types))) if types else (name, [])


def _scan_mcp_call(
    method: str,
    params: Any,
    vault: Any,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    max_depth: int,
    scan_keys: bool,
) -> Any:
    """One MCP call's params: the tool name checked, everything else walked.

    A `tools/call` name is matched against the role's tool lists and by the server, so a
    rewritten name could never be called. A name with personal data (header rules: Tier 1
    and its decoders) refuses the call instead. Every other member of params, `arguments`,
    `_meta` and any sibling, is walked: strings scanned, keys scanned like body keys unless
    MCP_KEY_PII_POLICY is `pass` (`scan_keys` False). A `tools/call` without `arguments`
    gets `"arguments": {}`, as 1.8.0 forwarded it.
    """
    if method == "tools/call" and isinstance(params, dict) and "arguments" not in params:
        params = {**params, "arguments": {}}
    if not isinstance(params, dict):
        return _mcp_walk(params, vault, profile, 0, max_depth, scan_keys)
    name = params.get("name") if method == "tools/call" else None
    if isinstance(name, str):
        # The name must still match on the server: a number inside a longer name is part of it.
        types = identifier_entities(name, profile, token_bound=True)
        if types:
            AuditLogger.log_security_event(
                event_type="mcp_tool_name_pii",
                severity="WARNING",
                details={"reason": "Tool name carries personal data", "method": method, "entity_types": sorted(set(types))},
                virtual_key_id=virtual_key_id,
            )
            raise RequestRefused(
                400,
                {
                    "error": {
                        "code": JSONRPC_INVALID_PARAMS,
                        "message": (
                            "Invalid params: tool name contains personal data "
                            f"({', '.join(sorted(set(types)))}); it cannot be redacted and still match a tool."
                        ),
                        "type": "mcp_tool_name_pii",
                    }
                },
            )
        rest = iter(
            _mcp_walk({k: v for k, v in params.items() if k != "name"}, vault, profile, 0, max_depth, scan_keys).items()
        )
        # The members in their original order; a renamed key keeps its position.
        return dict(("name", name) if key == "name" else next(rest) for key in params)
    return _mcp_walk(params, vault, profile, 0, max_depth, scan_keys)



def _mcp_walk(
    value: Any, vault: Any, profile: Optional[CompiledProfile], depth: int, max_depth: int, scan_keys: bool = True
) -> Any:
    """Every string of an MCP call's params, and (`scan_keys`) every key the way request body
    keys are scanned (high-confidence detections only, identifier-shaped keys left alone)."""
    if depth > max_depth:
        raise ValueError("Maximum payload nesting depth exceeded")
    if isinstance(value, str):
        return pii_engine.redact_text(value, vault, profile)
    if isinstance(value, dict):
        walked: Dict[Any, Any] = {}
        for key, item in value.items():
            new_key = pii_engine._redact_key(key, vault, profile) if scan_keys and isinstance(key, str) else key
            while new_key != key and (new_key in walked or new_key in value):
                new_key = f"{new_key}_"
            walked[new_key] = _mcp_walk(item, vault, profile, depth + 1, max_depth, scan_keys)
        return walked
    if isinstance(value, list):
        return [_mcp_walk(item, vault, profile, depth + 1, max_depth, scan_keys) for item in value]
    return value


# Guard.


def _scan_texts(texts: List[str], vault: Any, profile: Optional[CompiledProfile]) -> List[str]:
    """`/v1/guard/redact`: only `texts[]` is scanned; nothing else in its body is forwarded."""
    return [pii_engine.redact_text(text, vault, active_profile=profile) for text in texts]


# The URL.


def _scan_url(
    route: str,
    path: str,
    query: Optional[str],
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
) -> UrlResult:
    """`url_scan.scan_url` with its refusals as the routes answer them. A detector error
    refuses the request in both failure modes: a path cannot be dropped like a header."""
    try:
        return scan_url(route, path, query, profile, virtual_key_id, request_id)
    except UrlRefused as refused:
        raise _refused(refused.status_code, refused.message, "request_path_pii") from None
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except Exception as exc:  # noqa: BLE001
        logger.error("Request URL scan failed (%s): %s", settings.SHIELD_FAILURE_MODE, type(exc).__name__)
        raise _dlp_failure() from None


async def scan_client_base_url(
    header: str,
    path: str,
    query: str,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
) -> str:
    """The path to forward for a base URL a client sent in `header`.

    Its path and query follow REQUEST_PATH_PII_POLICY as the request's own do, off the event
    loop and on the request's scan budget. The query is never forwarded. Raises RequestRefused.
    """

    def scan() -> str:
        with request_scan_budget():
            return _scan_url(ROUTE_CATCH_ALL, path, query or None, profile, virtual_key_id, request_id).path

    context = contextvars.copy_context()
    try:
        return await asyncio.get_running_loop().run_in_executor(None, functools.partial(context.run, scan))
    except RequestRefused as refusal:
        if refusal.error_type == "request_path_pii":
            refusal.content["error"]["message"] = f"{header}: {refusal.content['error']['message']}"
        raise


# The entry.


def scan_request_sync(
    *,
    route: str,
    method: str = "",
    path: Optional[str] = None,
    query: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    raw_body: Optional[bytes] = None,
    body: Any = _UNSET,
    texts: Optional[List[str]] = None,
    vault: Any = None,
    profile: Optional[CompiledProfile] = None,
    virtual_key_id: str = "BYOK",
    request_id: Optional[str] = None,
    session_id: Optional[str] = None,
    masking_mode: Any = None,
    client_format: str = "openai",
    breaker_key: Optional[bytes] = None,
    mcp_scan_keys: bool = True,
    drop_hop_by_hop: bool = True,
    separate_budget: bool = False,
    max_depth: int = 20,
) -> ScannedRequest:
    """Scans one request (or one ext_proc phase, or one MCP call) before anything else runs.

    Charged to the request's scan budget (`separate_budget` opens one of its own, as the
    ext_proc headers phase does). `path` is the catch-all's path (decoded once) or the
    ext_proc `:path` with its query; it is scanned first (`url_scan`), and it says which request
    format the body has (`request_format`): the ext_proc body phase takes it for that alone. `query` is the raw URL
    query of a catch-all request; only the pairs `query_scan` allows and the URL scan did not
    flag come back on `ScannedRequest.query`. Raises RequestRefused on the catch-all and
    ext_proc routes; on the MCP and guard routes the scanners' own errors propagate.
    """
    with request_scan_budget(separate=separate_budget):
        if route == ROUTE_GUARD:
            with counting_new_values() as new_values:
                redacted = pii_engine.replace_values_found_later(_scan_texts(texts or [], vault, profile), vault)
            return ScannedRequest(route=route, method=method, body=redacted, body_kind="texts", new_values=dict(new_values))
        if route == ROUTE_MCP:
            before = _vault_count(vault)
            walked = _scan_mcp_call(method, body, vault, profile, virtual_key_id, max_depth, mcp_scan_keys)
            walked = pii_engine.replace_values_found_later(walked, vault)
            entities = _vault_count(vault) - before
            return ScannedRequest(route=route, method=method, body=walked, body_kind="jsonrpc", entities=entities)
        if route == ROUTE_EXT_PROC and raw_body is not None:
            body_format = request_format(unquote((path or "").partition("?")[0]))
            return _scan_ext_proc_body(raw_body, vault, virtual_key_id, request_id, body_format)

        url: Optional[UrlResult] = None
        if path is not None and route == ROUTE_CATCH_ALL:
            url = _scan_url(route, path, query or None, profile, virtual_key_id, request_id)
        elif path is not None and route == ROUTE_EXT_PROC:
            raw_path, sep, raw_query = path.partition("?")
            url = _scan_url(route, raw_path, raw_query if sep else None, profile, virtual_key_id, request_id)
            url.path += "" if url.query is None else "?" + url.query
        try:
            forwarded: Dict[str, str] = {}
            findings: List[Any] = []
            if headers is not None:
                forwarded, header_findings = _scan_headers(
                    route, headers, profile, virtual_key_id, request_id, drop_hop_by_hop
                )
                findings.extend(header_findings)
            if route == ROUTE_CATCH_ALL and raw_body is not None:
                with counting_replaced_values() as replaced_values:
                    scanned = _scan_catch_all_body(
                        method,
                        raw_body,
                        vault,
                        profile,
                        virtual_key_id,
                        request_id,
                        session_id,
                        masking_mode,
                        client_format,
                        breaker_key,
                        # The path as the client sent it, never a word of the body.
                        request_format(path),
                    )
                scanned.replaced_values = replaced_values
            else:
                scanned = ScannedRequest(route=route, method=method)
        except RequestRefused as refusal:
            # Refused after the URL scan: logs and records name the scanned target.
            refusal.logged_target = url.logged if url is not None else None
            raise
        scanned.route = route
        scanned.method = method
        scanned.path = url.path if url is not None else path
        scanned.logged_target = url.logged if url is not None else None
        if route == ROUTE_CATCH_ALL:
            flagged = url.flagged if url is not None else frozenset()
            pairs = scan_query(query, profile, virtual_key_id, request_id)
            scanned.query = [pair for pair in pairs if query_string([pair]) not in flagged]
        scanned.headers = forwarded
        scanned.findings = findings
        scanned.session_ref = session_ref(session_id)
        return scanned


def _run(kwargs: Dict[str, Any]) -> ScannedRequest:
    return scan_request_sync(**kwargs)


async def scan_request(**kwargs: Any) -> ScannedRequest:
    """`scan_request_sync` off the event loop, with the request's context (its scan budget
    and its key's policy) carried into the worker thread."""
    context = contextvars.copy_context()
    return await asyncio.get_running_loop().run_in_executor(None, functools.partial(context.run, _run, kwargs))
