"""One entry for request data: every route scans the request here before anything else.

A route that carries request text calls `scan_request` (or `scan_request_sync` from a worker
thread) first, with what it received. Nothing in the route reads, edits, logs or audits the
request before that call; everything after it works on the returned `ScannedRequest`.

The entry dispatches to the existing scanners, unchanged in what they find and skip:

- request headers: `engines/header_scan.scan_request_headers`;
- a JSON object body: `pii_engine.redact_payload` (the request shape walk), or for a
  `"jsonrpc": "2.0"` body on the provider routes the stateless AST path
  (`DynamicSchemaRewriter` and `StatelessASTVisitor`), chosen exactly as before;
- a JSON body of another type (list, string, number): `pii_engine._redact_unexpected`;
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
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, unquote_plus

import orjson

from llm_shield_proxy.api import session_vaults
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.header_scan import (
    HeaderFinding,
    identifier_entities,
    refusal_message,
    scan_log_target,
    scan_request_headers,
)
from llm_shield_proxy.engines.pii_engine import (
    CompiledProfile,
    ScanBudgetExceeded,
    UnmappedBlobError,
    pii_engine,
    request_scan_budget,
    scan_budget_error_message,
)
from llm_shield_proxy.engines.vault import VaultEntryLimitExceeded, vault_entry_limit_message
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.circuit_breaker import request_digests

logger = logging.getLogger(__name__)

ROUTE_CATCH_ALL = "catch_all"
ROUTE_EXT_PROC = "ext_proc"
ROUTE_MCP = "mcp"
ROUTE_GUARD = "guard"

# A body whose structure a walk cannot handle (a list where a string belongs) is the
# client's error, not an engine failure: refused in every failure mode.
CLIENT_SHAPE_ERRORS = (TypeError, AttributeError, KeyError, IndexError, UnicodeError)

_UNSET: Any = object()

# What a traffic record names when the path scan itself refused the request or failed.
PATH_NOT_RECORDED = "[path not recorded]"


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
        # The scanned path when the refusal came after the path scan, PATH_NOT_RECORDED when
        # the path scan refused or failed, None when the path was not reached (headers).
        self.path: Optional[str] = None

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
        "Request refused: its text exceeds PAYLOAD_MAX_SCAN_CHARS=%d (virtual key %s, request %s)",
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
    if str(error) == "Maximum payload nesting depth exceeded":
        return _nesting_refusal()
    return None


@dataclass
class ScannedRequest:
    """A request after the scan: what the route may read, forward, log and audit."""

    route: str
    method: str = ""
    path: Optional[str] = None
    query: List[Tuple[str, str]] = field(default_factory=list)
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
    # Header and path findings (already audited): names, indexes and entity types, never values.
    findings: List[Any] = field(default_factory=list)
    # Values replaced in the body (0 for the FAIL_OPEN fallback, which cannot count).
    entities: int = 0
    # The stateless cipher when the JSON-RPC AST path ran; the reply side needs it.
    cipher: Any = None
    # True when the body went out through FAIL_OPEN's text-level fallback pass.
    fail_open_fallback: bool = False
    # The agent breaker's keyed digests (tool calls, whole body) of a POST object body as
    # received, made before any value was replaced; None when not asked for or too short.
    breaker_digests: Optional[Tuple[str, str]] = None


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


# URL path and query.


@dataclass
class PathFinding:
    """One path segment or query pair that carried personal data. Never holds the value."""

    part: str  # "path" or "query"
    index: int  # segment index after the leading slash, or query pair index; from 0
    entity_types: List[str]
    # False for a finding of the one pass over the pieces past MAX_URL_PIECES_ONE_BY_ONE:
    # it cannot be put in its place, so the URL is refused (`index` is the first of them).
    placed: bool = True


_MARKER_UNSAFE = re.compile(r"[^A-Z0-9_]")


def _path_marker(entity_types: List[str]) -> str:
    """What a segment or query value with a detection becomes: capital letters, digits and
    underscores only, so it needs no percent-encoding and cannot add a delimiter. A custom
    pattern's name is written that way too (`INT#ID` becomes `INT_ID`)."""
    return "REDACTED_" + _MARKER_UNSAFE.sub("_", entity_types[0].upper())


# URL pieces (path segments, query names and values) already scanned and found clean, per
# set of detector patterns. Provider paths repeat (`v1`, `chat`, `completions`), so most
# pieces are scanned once per process. Only clean pieces are kept; bounded, and emptied when
# full. The key holds the patterns themselves (`_profile_fingerprint`), so a replaced or
# changed pattern list never reuses an old "clean".
_CLEAN_SEGMENTS: set = set()
_CLEAN_SEGMENTS_LOCK = threading.Lock()
MAX_CLEAN_SEGMENTS = 4096
_MAX_CACHED_SEGMENT_CHARS = 128

# Detector calls one URL may make on single pieces. Pieces past them (not already known to
# be clean) are scanned together in one more call, so a long URL costs at most this many
# calls plus one, however many pieces it has.
MAX_URL_PIECES_ONE_BY_ONE = 256


class _UrlPieces:
    """The detector work for one URL: each piece scanned on its own while calls are left,
    a piece seen before in the same URL not scanned again, and the rest in one call."""

    def __init__(self, profile: Optional[CompiledProfile]):
        self.profile = profile
        self.fingerprint = _profile_fingerprint(profile)
        self.calls_left = MAX_URL_PIECES_ONE_BY_ONE
        self.seen: Dict[str, List[str]] = {}  # this URL only; never kept after it
        self.rest: List[Tuple[str, int, str]] = []  # (part, index, decoded piece)

    def entities(self, decoded: str, part: str, index: int) -> List[str]:
        """Entity types in one decoded piece; [] for a piece left for `rest_finding`."""
        if not decoded.strip():
            return []
        if decoded in self.seen:
            return self.seen[decoded]
        key = (self.fingerprint, decoded)
        cacheable = len(decoded) <= _MAX_CACHED_SEGMENT_CHARS
        if cacheable and key in _CLEAN_SEGMENTS:
            return []
        if self.calls_left <= 0:
            self.rest.append((part, index, decoded))
            return []
        self.calls_left -= 1
        types = identifier_entities(decoded, self.profile, ignore_credentials=True)
        self.seen[decoded] = types
        if cacheable and not types:
            with _CLEAN_SEGMENTS_LOCK:
                if len(_CLEAN_SEGMENTS) >= MAX_CLEAN_SEGMENTS:
                    _CLEAN_SEGMENTS.clear()
                _CLEAN_SEGMENTS.add(key)
        return types

    def rest_finding(self) -> Optional[PathFinding]:
        """One detector call over every piece left, each a token of its own (joined by
        spaces). A detection there cannot be put in its place: an unplaced finding."""
        if not self.rest:
            return None
        pieces, self.rest = self.rest, []
        types = identifier_entities(" ".join(text for _part, _index, text in pieces), self.profile, ignore_credentials=True)
        if not types:
            return None
        part, index, _text = pieces[0]
        return PathFinding(part, index, types, placed=False)


def scan_path(
    path: str, profile: Optional[CompiledProfile] = None, pieces: Optional[_UrlPieces] = None
) -> Tuple[str, List[PathFinding]]:
    """`path` with each segment that carries personal data replaced, and what was found.

    Takes the path without its query, percent-encoded (ext_proc `:path`) or already decoded
    once (the catch-all). Each segment is percent-decoded (again) and scanned with the header
    rules, credentials left alone (see `scan_query_string`). A segment without a detection is
    returned exactly as it came. `pieces` carries the call bound across the parts of one
    URL; without it the path is one URL (see `_UrlPieces`).
    """
    own = pieces is None
    work = pieces if pieces is not None else _UrlPieces(profile)
    leading = "/" if path.startswith("/") else ""
    segments = path[len(leading):].split("/")
    findings: List[PathFinding] = []
    for index, segment in enumerate(segments):
        if not segment:
            continue
        types = work.entities(unquote(segment), "path", index)
        if types:
            findings.append(PathFinding("path", index, types))
            segments[index] = _path_marker(types)
    if own:
        rest = work.rest_finding()
        if rest is not None:
            findings.append(rest)
    if not any(finding.placed for finding in findings):
        return path, findings
    return leading + "/".join(segments), findings


def scan_query_string(
    query: str, profile: Optional[CompiledProfile] = None, pieces: Optional[_UrlPieces] = None
) -> Tuple[str, List[PathFinding]]:
    """A raw query string with each name or value that carries personal data replaced.

    Pairs without a detection are returned exactly as they came, so `alt=sse` reaches the
    provider byte for byte. Credentials (`key=`, `access_token=`, a presigned link's key id)
    are not acted on: they are meant for the upstream (see URL_CREDENTIAL_ENTITIES).
    """
    own = pieces is None
    work = pieces if pieces is not None else _UrlPieces(profile)
    items = query.split("&")
    findings: List[PathFinding] = []
    for index, piece in enumerate(items):
        if not piece:
            continue
        name, sep, value = piece.partition("=")
        name_types = work.entities(unquote_plus(name), "query", index)
        value_types = work.entities(unquote_plus(value), "query", index) if value else []
        if name_types or value_types:
            findings.append(PathFinding("query", index, name_types + value_types))
            items[index] = (
                (_path_marker(name_types) if name_types else name)
                + sep
                + (_path_marker(value_types) if value_types else value)
            )
    if own:
        rest = work.rest_finding()
        if rest is not None:
            findings.append(rest)
    if not any(finding.placed for finding in findings):
        return query, findings
    return "&".join(items), findings


def scan_query_pairs(
    pairs: List[Tuple[str, str]], profile: Optional[CompiledProfile] = None, pieces: Optional[_UrlPieces] = None
) -> Tuple[List[Tuple[str, str]], List[PathFinding]]:
    """Decoded query pairs, each name or value with a detection replaced."""
    own = pieces is None
    work = pieces if pieces is not None else _UrlPieces(profile)
    scanned: List[Tuple[str, str]] = []
    findings: List[PathFinding] = []
    for index, (name, value) in enumerate(pairs):
        name_types = work.entities(name, "query", index)
        value_types = work.entities(value, "query", index) if value else []
        if name_types or value_types:
            findings.append(PathFinding("query", index, name_types + value_types))
        scanned.append(
            (_path_marker(name_types) if name_types else name, _path_marker(value_types) if value_types else value)
        )
    if own:
        rest = work.rest_finding()
        if rest is not None:
            findings.append(rest)
    return scanned, findings


# Routes for which a changed path was already reported in the log by this process.
_WARNED_ROUTES: set = set()
_WARNED_LOCK = threading.Lock()


def _warn_path_once(route: str, action: str, findings: List[PathFinding]) -> None:
    """One WARNING per route and outcome per process. Never the path or the value."""
    key = f"{route}:{action}"
    with _WARNED_LOCK:
        if key in _WARNED_ROUTES:
            return
        _WARNED_ROUTES.add(key)
    types = sorted({entity for finding in findings for entity in finding.entity_types})
    logger.warning(
        "A request URL on route %s %s (%s); see REQUEST_PATH_PII_POLICY and the REQUEST_PATH_PII "
        "audit records. Logged once per route.",
        route,
        "was refused for personal data in its path" if action == "BLOCKED" else "had a path segment or query value redacted",
        ", ".join(types),
    )


# How many segment or pair indexes one REQUEST_PATH_PII record lists (the first ones).
MAX_RECORDED_INDEXES = 20

# Longest URL target (path and query) a redaction may produce. A marker is longer than a
# short value, and the HTTP client refuses a URL over 64 KiB (65,536 characters); 4 KiB is
# left for the upstream base URL. A target that redaction makes longer than this is refused
# with 414 instead of failing on the way out.
MAX_REDACTED_TARGET_CHARS = 61440


def _target_chars(path: Optional[str], pairs: List[Tuple[str, str]]) -> int:
    return len(path or "") + sum(len(name) + len(value) + 2 for name, value in pairs)


def _scan_url(
    route: str,
    path: Optional[str],
    query: Optional[List[Tuple[str, str]]],
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
) -> Tuple[Optional[str], List[Tuple[str, str]], List[PathFinding]]:
    """The path (and query) as REQUEST_PATH_PII_POLICY says, the findings audited.

    An ext_proc `:path` carries its raw query after `?`; the catch-all passes decoded pairs.
    A detector error refuses the request in both failure modes: unlike a header, a path
    cannot be dropped, and an unscanned one is not forwarded.
    """
    pairs = list(query or [])
    policy = settings.REQUEST_PATH_PII_POLICY
    if policy == "pass" or (path is None and not pairs):
        return path, pairs, []
    sent_chars = _target_chars(path, pairs)
    try:
        findings: List[PathFinding] = []
        new_path = path
        # One call bound for the whole URL: path, its query, and the pairs.
        pieces = _UrlPieces(profile)
        if path is not None:
            raw_path, sep, raw_query = path.partition("?")
            new_raw_path, findings = scan_path(raw_path, profile, pieces)
            new_query, query_findings = scan_query_string(raw_query, profile, pieces) if sep else ("", [])
            findings.extend(query_findings)
            new_path = new_raw_path + sep + new_query if findings else path
        pairs, pair_findings = scan_query_pairs(pairs, profile, pieces)
        findings.extend(pair_findings)
        rest = pieces.rest_finding()
        if rest is not None:
            findings.append(rest)
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except Exception as exc:  # noqa: BLE001
        logger.error("Request path scan failed (%s): %s", settings.SHIELD_FAILURE_MODE, type(exc).__name__)
        raise _dlp_failure() from None
    if not findings:
        return path, pairs, []
    # Under redact, two URLs cannot be redacted and are refused (414): personal data past the
    # pieces scanned one by one (its place is not known), and a target that the markers make
    # longer than the HTTP client can send.
    unplaced = any(not finding.placed for finding in findings)
    new_chars = _target_chars(new_path, pairs)
    too_long = new_chars > sent_chars and new_chars > MAX_REDACTED_TARGET_CHARS
    action = "BLOCKED" if policy == "block" or unplaced or too_long else "REDACTED"
    # One record per URL part, however many segments or pairs carry personal data: a long
    # URL of them must not fill the audit queue (it drops other requests' records when full).
    for part in ("path", "query"):
        in_part = [finding for finding in findings if finding.part == part]
        if in_part:
            AuditLogger.log_request_path_pii(
                route=route,
                part=part,
                segment_indexes=[finding.index for finding in in_part[:MAX_RECORDED_INDEXES]],
                findings=len(in_part),
                entity_types=[entity for finding in in_part for entity in finding.entity_types],
                action=action,
                virtual_key_id=virtual_key_id,
                request_id=request_id,
            )
    _warn_path_once(route, action, findings)
    if policy != "block" and (unplaced or too_long):
        types = ", ".join(sorted({entity for finding in findings for entity in finding.entity_types}))
        reason = (
            f"has more than {MAX_URL_PIECES_ONE_BY_ONE} path segments and query names or values to scan one by one"
            if unplaced
            else f"would be longer than {MAX_REDACTED_TARGET_CHARS} characters after redaction"
        )
        raise _refused(
            414,
            f"Request URL {reason}, and carries personal data ({types}). Shorten the URL or remove the personal "
            "data from it, or set REQUEST_PATH_PII_POLICY=pass.",
            "request_path_pii",
        )
    if action == "BLOCKED":
        first = findings[0]
        raise _refused(
            400,
            f"Request {'path segment' if first.part == 'path' else 'query parameter'} {first.index} carries "
            f"personal data ({', '.join(sorted(set(first.entity_types)))}). Remove it from the URL, or set "
            "REQUEST_PATH_PII_POLICY=redact.",
            "request_path_pii",
        )
    return new_path, pairs, findings


# Longest request target `target_for_log` scans. It runs on the event loop (the access line
# is written there), so a longer one is not scanned and not written.
MAX_LOGGED_TARGET_CHARS = 2048

# Targets already scanned for a log line and found clean (`/v1/chat/completions`, `/health`).
# Bounded, and emptied when full. Only short targets are kept.
_CLEAN_TARGETS: set = set()
_CLEAN_TARGETS_LOCK = threading.Lock()
MAX_CLEAN_TARGETS = 1024
_MAX_CACHED_TARGET_CHARS = 256

# Characters a logged target keeps as they are; everything else (spaces, line breaks,
# non-ASCII, `%`) is percent-encoded again, so a decoded target cannot split a log line.
_LOG_TARGET_SAFE = "/?&=;:,+!$'()*[]@"

# (the policies map it was computed for, whether any key asks for a path scan)
_ANY_KEY_SCANS: Tuple[Any, bool] = (None, False)


def _profile_fingerprint(profile: Optional[CompiledProfile]) -> Tuple[Any, ...]:
    """The detector patterns a scan with `profile` uses (None: the engine's default), as a
    tuple of (name, compiled pattern): a cached "clean" result is valid only for equal
    patterns (a compiled pattern compares by its source and flags). A copy, so a list
    changed in place later does not change a key already stored."""
    return tuple((profile or pii_engine._global_strict_profile).tier1_patterns)


def _log_targets_scanned() -> bool:
    """Whether a log line outside the request scan writes a scanned target.

    Yes unless REQUEST_PATH_PII_POLICY is `pass` globally and no role in policies.yaml sets
    another value: uvicorn's access logger runs outside the request's context and cannot
    know which key sent the request. The global value is read even inside a request, so a
    role with `pass` under a global `redact` does not turn the scan off; a role that sets
    nothing has the global value.
    """
    global _ANY_KEY_SCANS
    if settings._base.REQUEST_PATH_PII_POLICY != "pass":
        return True
    policies = getattr(settings, "_flattened_policies", None) or {}
    seen, answer = _ANY_KEY_SCANS
    if seen is not policies:
        answer = any(
            isinstance(role, dict) and role.get("REQUEST_PATH_PII_POLICY", "pass") != "pass"
            for role in policies.values()
        )
        _ANY_KEY_SCANS = (policies, answer)
    return answer


def _decoded_target(target: str) -> Tuple[str, str]:
    """(the target decoded the way the forwarding scan decodes it, the same with each
    separator the forwarding scan splits on written as a space). Each path segment is
    percent-decoded, each query name and value `+`-decoded, on its own, so both strings
    have the same length and differ only at those separators."""
    raw_path, sep, raw_query = target.partition("?")
    segments = [unquote(segment) for segment in raw_path.split("/")]
    decoded, scanned = ["/".join(segments)], [" ".join(segments)]
    if sep:
        pairs = []
        for piece in raw_query.split("&"):
            name, equals, value = piece.partition("=")
            pairs.append((unquote_plus(name), equals, unquote_plus(value)))
        decoded.append("?" + "&".join(name + equals + value for name, equals, value in pairs))
        scanned.append(" " + " ".join(name + (" " if equals else "") + value for name, equals, value in pairs))
    return "".join(decoded), "".join(scanned)


def target_for_log(target: str) -> str:
    """A request target (path and query) safe to write to a log: personal data replaced by
    `REDACTED_<TYPE>`, whatever REQUEST_PATH_PII_POLICY says, unless no key scans paths
    (see `_log_targets_scanned`).

    For log lines written outside the request scan (the ASGI server's access line, the
    error handlers before the scan). It runs on the event loop, so its work is bounded:
    one detector call over the whole percent-decoded target, never one per segment or
    query piece, and clean short targets are remembered. The detectors see the target
    with its separators as spaces (`_decoded_target`), so a segment or query value is a
    token of its own, as in the forwarding scan (a base64 value included). A target with a detection is
    written decoded, redacted and percent-encoded again. Never raises: a target that
    cannot be scanned, or is longer than MAX_LOGGED_TARGET_CHARS, is not logged.
    """
    try:
        if not _log_targets_scanned():
            return target
        if len(target) > MAX_LOGGED_TARGET_CHARS:
            return "[path not logged: too long]"
        key = (_profile_fingerprint(None), target)
        if key in _CLEAN_TARGETS:
            return target
        decoded, scanned = _decoded_target(target)
        with request_scan_budget(separate=True):
            redacted, types = scan_log_target(decoded, scanned, None, replacement=lambda entity: _path_marker([entity]))
        if not types:
            if len(target) <= _MAX_CACHED_TARGET_CHARS:
                with _CLEAN_TARGETS_LOCK:
                    if len(_CLEAN_TARGETS) >= MAX_CLEAN_TARGETS:
                        _CLEAN_TARGETS.clear()
                    _CLEAN_TARGETS.add(key)
            return target
        return quote(redacted, safe=_LOG_TARGET_SAFE)
    except Exception:  # noqa: BLE001
        return "[path not logged]"


class AccessLogPathFilter(logging.Filter):
    """Rewrites the path in the ASGI server's access log line (`uvicorn.access`).

    uvicorn writes the request target as the client sent it, query included, at INFO for
    every request. The record's arguments are (client, method, target, http version,
    status); the target is replaced by `target_for_log(target)`.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = (*args[:2], target_for_log(args[2]), *args[3:])
        return True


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
            text = orjson.dumps(payload).decode("utf-8")
            redacted = pii_engine.redact_text(text, vault)
        orjson.loads(redacted)
        return redacted.encode("utf-8")
    except (ScanBudgetExceeded, VaultEntryLimitExceeded):
        raise
    except Exception as exc:  # noqa: BLE001
        if isinstance(exc, session_vaults.STORE_ERRORS):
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
    except session_vaults.STORE_ERRORS as store_error:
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


def _scan_post_object(
    payload: Dict[str, Any],
    vault: Any,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
    session_id: Optional[str],
    masking_mode: Any,
    client_format: str,
) -> ScannedRequest:
    """A provider-route POST with a JSON object body: the shape walk or the stateless branch."""
    from llm_shield_proxy.engines.masking import MaskingMode

    scanned = ScannedRequest(route=ROUTE_CATCH_ALL, method="POST", body_kind="json-object")
    is_streaming = bool(payload.get("stream", False))
    # The client picks the stateless branch with `"jsonrpc": "2.0"`. It is restorable by
    # design: a SCRUB or HMAC mode must never hand values back, so those requests take the
    # normal one-way path. Its SSE rehydrator has no response PII scan, so a streamed
    # request with ENABLE_RESPONSE_PII_REDACTION on takes the normal path as well.
    is_json_rpc = payload.get("jsonrpc") == "2.0"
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
                scanned.body = pii_engine.redact_payload(payload, vault, profile)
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
        if isinstance(error, session_vaults.STORE_ERRORS):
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
        scanned.body = orjson.loads(_fail_open_fallback(payload, vault, virtual_key_id, request_id, client_format))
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
        redacted_bytes, entities = mutator._mutate_counted_sync(orjson.dumps(rewritten))
    except ASTDepthExceededException:
        raise RequestRefused(
            400,
            {"type": "about:blank", "title": "Bad Request", "status": 400, "detail": "JSON Payload nested too deeply"},
            headers={"Content-Type": "application/problem+json"},
        ) from None
    return orjson.loads(redacted_bytes), entities, cipher


def _redact_any_json(body: Any, vault: Any, profile: Optional[CompiledProfile]) -> Any:
    """A request body of any JSON type: objects by request shape, the rest by walk."""
    if isinstance(body, dict):
        return pii_engine.redact_payload(body, vault, profile)
    with request_scan_budget():
        return pii_engine._redact_unexpected(body, vault, profile, 0, 20, "$")


def _scan_json_value(
    body: Any,
    method: str,
    vault: Any,
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
    client_format: str,
) -> ScannedRequest:
    """Any JSON body outside the POST-object branch (every other method, any POST root that
    is not an object): walked, or refused, or under FAIL_OPEN the text-level fallback."""
    scanned = ScannedRequest(
        route=ROUTE_CATCH_ALL, method=method, body_kind="json-object" if isinstance(body, dict) else "json-other"
    )
    before = _vault_count(vault)
    try:
        redacted = _redact_any_json(body, vault, profile)
    except UnmappedBlobError as blob_error:
        raise _unmapped_blob_refusal(
            blob_error, virtual_key_id, request_id, f"Uninspectable payload at '{blob_error.json_path}'."
        ) from None
    except ScanBudgetExceeded as budget_error:
        raise budget_refusal(budget_error, virtual_key_id, request_id) from None
    except VaultEntryLimitExceeded as limit_error:
        raise vault_limit_refusal(limit_error) from None
    except ValueError as error:
        if str(error) == "Maximum payload nesting depth exceeded":
            raise _nesting_refusal() from None
        raise _uninspectable() from None
    except CLIENT_SHAPE_ERRORS as error:
        logger.warning("Request body could not be inspected (%s)", type(error).__name__)
        raise _uninspectable() from None
    except Exception as error:  # noqa: BLE001
        if isinstance(error, session_vaults.STORE_ERRORS):
            raise store_failure_refusal(error, client_format) from None
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            logger.error("PII Engine failure (FAIL_CLOSED): %s", type(error).__name__)
            raise _dlp_failure() from None
        logger.error("PII Engine failure (FAIL_OPEN): %s", type(error).__name__)
        scanned.content = _fail_open_fallback(body, vault, virtual_key_id, request_id, client_format)
        scanned.body = orjson.loads(scanned.content)
        scanned.fail_open_fallback = True
        return scanned
    scanned.body = redacted
    scanned.content = orjson.dumps(redacted)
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
    except session_vaults.STORE_ERRORS as store_error:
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
) -> ScannedRequest:
    if method == "POST":
        try:
            payload = orjson.loads(raw_body) if raw_body else {}
        except orjson.JSONDecodeError:
            raise _refused(400, "Invalid JSON body", "invalid_request_error") from None
        if isinstance(payload, dict):
            # The breaker compares requests as received: a value replaced by the same token
            # (SCRUB) or by a random one (STATELESS_CRYPTO) must not merge or split steps.
            # Only keyed digests leave the entry.
            digests = request_digests(payload, breaker_key) if breaker_key is not None else None
            scanned = _scan_post_object(
                payload, vault, profile, virtual_key_id, request_id, session_id, masking_mode, client_format
            )
            scanned.breaker_digests = digests
            return scanned
        # A JSON root that is not an object: scanned like the same body on any other method.
        return _scan_json_value(payload, method, vault, profile, virtual_key_id, request_id, client_format)
    if not raw_body.strip():
        # Nothing to scan (GET, DELETE, HEAD, most others): forwarded as received.
        return ScannedRequest(route=ROUTE_CATCH_ALL, method=method, body_kind="empty", content=raw_body)
    try:
        body = orjson.loads(raw_body)
    except orjson.JSONDecodeError:
        return _scan_text_body(raw_body, method, vault, virtual_key_id, request_id, client_format)
    return _scan_json_value(body, method, vault, profile, virtual_key_id, request_id, client_format)


def _scan_ext_proc_body(raw_body: bytes, vault: Any) -> ScannedRequest:
    """The Envoy body phase: any JSON root walked; anything unreadable replaced by an error
    body, never forwarded. ScanBudgetExceeded propagates (Envoy answers 413)."""
    scanned = ScannedRequest(route=ROUTE_EXT_PROC)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
        redacted = _redact_any_json(payload, vault, None)
        scanned.body = redacted
        scanned.body_kind = "json-object" if isinstance(payload, dict) else "json-other"
        scanned.content = json.dumps(redacted).encode("utf-8")
    except ScanBudgetExceeded:
        raise
    except json.JSONDecodeError:
        # Type name only: a decode error names a position, and some name a fragment.
        logger.error("Malformed JSON payload blocked (%s)", "JSONDecodeError")
        # Do not fail open: a body that cannot be read is replaced, never forwarded.
        scanned.content = json.dumps({"error": "Malformed JSON payload blocked by LLM-Shield"}).encode("utf-8")
    except Exception as error:  # noqa: BLE001
        # Type name only: the message of an error raised by the walk can quote the body.
        logger.error("Failed to redact request payload: %s", type(error).__name__)
        scanned.content = b'{"error": "Internal Shield Processing Error"}'
    return scanned


# MCP.

# JSON-RPC 2.0 "Invalid params".
JSONRPC_INVALID_PARAMS = -32602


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


# The entry.


def scan_request_sync(
    *,
    route: str,
    method: str = "",
    path: Optional[str] = None,
    query: Optional[List[Tuple[str, str]]] = None,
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
    ext_proc headers phase does). Raises RequestRefused on the catch-all and ext_proc
    routes; on the MCP and guard routes the scanners' own errors propagate.
    """
    with request_scan_budget(separate=separate_budget):
        if route == ROUTE_GUARD:
            return ScannedRequest(route=route, method=method, body=_scan_texts(texts or [], vault, profile), body_kind="texts")
        if route == ROUTE_MCP:
            walked = _scan_mcp_call(method, body, vault, profile, virtual_key_id, max_depth, mcp_scan_keys)
            return ScannedRequest(route=route, method=method, body=walked, body_kind="jsonrpc")
        if route == ROUTE_EXT_PROC and raw_body is not None:
            return _scan_ext_proc_body(raw_body, vault)

        forwarded: Dict[str, str] = {}
        findings: List[Any] = []
        if headers is not None:
            forwarded, header_findings = _scan_headers(
                route, headers, profile, virtual_key_id, request_id, drop_hop_by_hop
            )
            findings.extend(header_findings)
        try:
            scanned_path, scanned_query, path_findings = _scan_url(
                route, path, query, profile, virtual_key_id, request_id
            )
        except RequestRefused as refusal:
            refusal.path = PATH_NOT_RECORDED
            raise
        findings.extend(path_findings)
        if route == ROUTE_CATCH_ALL and raw_body is not None:
            try:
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
                )
            except RequestRefused as refusal:
                refusal.path = scanned_path
                raise
        else:
            scanned = ScannedRequest(route=route, method=method)
        scanned.route = route
        scanned.method = method
        scanned.path = scanned_path
        scanned.query = scanned_query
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
