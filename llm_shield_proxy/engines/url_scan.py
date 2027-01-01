"""The URL path and query of a request: scanned once, piece by piece, by the request scan entry.

Called by `request_scan.scan_request_sync` only (the catch-all and the Envoy ext_proc
`:path`); nothing else scans a URL. REQUEST_PATH_PII_POLICY (per key) decides:

- each piece (a path segment, a query name, a query value) is percent-decoded and scanned on
  its own with the identifier rules (`identifier_entities`, `token_bound`), never joined with
  another piece, so no match spans two pieces. A piece of digits only is an id and is not
  scanned, unless it is a query value under a name that says what it holds (below). No result is cached: the answer for a URL never depends on earlier requests;
- more than MAX_URL_PIECES pieces or MAX_URL_CHARS characters of path and query: 414 under
  `redact` and `block`, before any detector call;
- a query value of digits only is checked when its name says what it holds
  (`named_digits_kind`): a card number (prefix, length, check digit) under a payment name, a
  9-digit SSN under an SSN or national id name, a phone number under a phone name. Every
  other digits-only piece is an id;
- `redact` replaces a piece with personal data by `REDACTED_<TYPE>`; `block` answers 400; a
  detector error answers 503 in both failure modes; `pass` forwards and logs the URL as sent;
- a credential is forwarded as sent, since the upstream needs it, and replaced in the logged
  target: the value of a SIGNED_URL_PARAMETERS name, which is not scanned at all; a detected
  key or token (URL_CREDENTIAL_ENTITIES: a presigned link's key id, a JWT, a GitHub token);
  and a key format of _LOGGED_KEY_FORMATS in any piece. The value of any other credential
  query name (`is_credential_query_name`: `session_id=`, `auth_email=`) is scanned like any
  value and, when clean, replaced in the logged target only.

The result is used everywhere: the forwarded URL, the access-log line, error lines and the
traffic record (`logged`). Under `pass` nothing is rewritten and they are written exactly as
1.8.0 wrote them (LOGGED_AS_SENT). Log lines written outside a scanned request name
PATH_NOT_RECORDED.
"""

from __future__ import annotations

import contextvars
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, unquote_plus

from llm_shield_proxy.core.config import is_credential_query_name, settings
from llm_shield_proxy.engines import sent_values
from llm_shield_proxy.engines.header_scan import _card_shaped, _exempt_names, identifier_entities
from llm_shield_proxy.engines.pii_engine import CompiledProfile
from llm_shield_proxy.engines.query_scan import _KEY_PREFIXES
from llm_shield_proxy.observability.audit import AuditLogger

PATH_NOT_RECORDED = "[path not recorded]"
# A stored result meaning "write the target as the line would without the scan" (`pass`).
LOGGED_AS_SENT = "[as sent]"
# State key: the name of an EXTRA_PROVIDERS entry, which was taken off the path before the scan.
LOG_PREFIX_KEY = "url_log_prefix"
MAX_URL_PIECES = 128
MAX_URL_CHARS = 8192
MAX_RECORDED_INDEXES = 20
# Where a request keeps its logged target (`request.state`, the ASGI scope's "state").
LOG_TARGET_KEY = "url_log_target"
# Credentials a client puts in a URL on purpose; the upstream needs them as sent.
URL_CREDENTIAL_ENTITIES = frozenset(
    {"AWS_API_KEY", "GITHUB_PAT", "SLACK_TOKEN", "JWT_TOKEN", "SSH_PRIVATE_KEY", "SECRET_KEY"}
)
# Query parameters whose values are forwarded without a scan (compared in lower case). A signed
# URL works at the signing service only when every signed parameter reaches it byte for byte,
# and a key id can be a service account email. Closed list: every other name is scanned.
SIGNED_URL_PARAMETERS = frozenset(
    name.lower()
    for name in (
        # GCS V4 signed URLs (X-Goog-Credential holds the service account email).
        "X-Goog-Algorithm", "X-Goog-Credential", "X-Goog-Date", "X-Goog-Expires", "X-Goog-SignedHeaders",
        "X-Goog-Signature",
        # GCS V2 signed URLs (GoogleAccessId is the service account email); CloudFront uses
        # Signature, Expires and Policy too.
        "GoogleAccessId", "Signature", "Expires",
        # S3 presigned URLs (SigV4 query signing).
        "X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders",
        "X-Amz-Signature", "X-Amz-Security-Token",
        # Azure SAS tokens: the signature, the signing key's object and tenant ids, its start,
        # expiry, service and version, and the signed version, expiry, start, permissions,
        # resource and protocol.
        "sig", "skoid", "sktid", "skt", "ske", "sks", "skv", "sv", "se", "st", "sp", "sr", "spr",
        # CloudFront signed URLs: the key pair and the policy.
        "Key-Pair-Id", "Policy",
        # API keys and bearer tokens sent in the query (Gemini key=, WebSocket access_token=).
        "key", "token", "access_token",
    )
)
# Key formats replaced in logged pieces (never in the forwarded URL): the query_scan prefixes,
# AWS key ids, GitHub tokens, Slack tokens, JWTs, Replicate and Perplexity keys, also when
# glued to a word (`file_AKIA...`).
_LOGGED_KEY_FORMATS = re.compile(
    r"(?:A(?:KIA|SIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"
    r"|r8_[A-Za-z0-9]{30,}|pplx-[A-Za-z0-9]{30,})"
)
_CREDENTIAL_MARKER = "REDACTED_CREDENTIAL"
_DIGITS = re.compile(r"[0-9]+")
# Query names whose digits-only value is checked (`named_digits_kind`). Name parts are split
# on - _ . [ ] and spaces and at camelCase; a part, or the whole name with separators removed,
# must match. The payment parts mirror the payment header names (header_scan._PAYMENT_NAME);
# REQUEST_QUERY_PAYMENT_NAMES adds names, as REQUEST_HEADER_PAYMENT_NAMES does for headers.
_PAYMENT_PARTS = frozenset({"card", "cc", "ccn", "pan", "payment", "credit", "cardnumber", "creditcard", "cardno"})
_SSN_PARTS = frozenset({"ssn", "tin", "itin", "nino", "socialsecurity", "socialsecuritynumber", "nationalid"})
_PHONE_PARTS = frozenset({"phone", "mobile", "tel", "telephone", "msisdn", "cell", "phonenumber", "mobilenumber"})
_NAME_SPLIT = re.compile(r"[-_.\[\]\s]+")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_MARKER_UNSAFE = re.compile(r"[^A-Z0-9_]")
# Characters a logged piece keeps; anything else (space, line break, non-ASCII) is encoded.
_LOG_SAFE = "!$&'()*+,;=:@~%"


class UrlRefused(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(status_code)
        self.status_code = status_code
        self.message = message


@dataclass
class UrlResult:
    path: str  # forwarded path
    query: Optional[str]  # forwarded raw query (None without "?")
    logged: str  # the target as logs and records name it, with its leading "/"
    flagged: frozenset = field(default_factory=frozenset)  # raw query segments with personal data


def marker(entity_types: List[str]) -> str:
    """Capital letters, digits and `_` only: needs no encoding and adds no delimiter."""
    return "REDACTED_" + _MARKER_UNSAFE.sub("_", entity_types[0].upper())[:40]


def _log_piece(raw: str, safe: str = _LOG_SAFE) -> str:
    return quote(raw, safe=safe, errors="surrogateescape")


def named_digits_kind(name: str) -> str:
    """CREDIT_CARD, SSN or PHONE for a query name that says its value is one; "" otherwise."""
    parts = [part.lower() for piece in _NAME_SPLIT.split(name) for part in _CAMEL.split(piece) if part]
    names = set(parts) | {"".join(parts)}
    exact, prefixes = _exempt_names(settings.REQUEST_QUERY_PAYMENT_NAMES)
    lowered = name.lower()
    if names & _PAYMENT_PARTS or lowered in exact or (bool(prefixes) and lowered.startswith(prefixes)):
        return "CREDIT_CARD"
    if names & _SSN_PARTS or "socialsecurity" in "".join(parts):
        return "SSN"
    if names & _PHONE_PARTS:
        return "PHONE"
    return ""


def _named_digits(digits: str, kind: str) -> bool:
    """Whether a digits-only value has the shape its name says."""
    if kind == "CREDIT_CARD":
        return 13 <= len(digits) <= 19 and _card_shaped(digits)
    if kind == "SSN":
        area, group, serial = digits[:3], digits[3:5], digits[5:]
        return len(digits) == 9 and area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000"
    return kind == "PHONE" and 7 <= len(digits) <= 15


class _Pieces:
    def __init__(self, profile: Optional[CompiledProfile]) -> None:
        self.profile = profile
        self.found: Dict[str, List[Tuple[int, List[str]]]] = {"path": [], "query": []}

    def scan(self, raw: str, decode: Callable[[str], str], kind: str = "") -> Tuple[str, str, List[str]]:
        """(forwarded piece, logged piece, personal data types) for one piece. `kind` is what
        the query name says a digits-only value is (`named_digits_kind`)."""
        # Bytes that are not UTF-8 (ext_proc keeps them as surrogates) are scanned as U+FFFD.
        text = decode(raw).encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        if not raw or not text.strip():
            return raw, _log_piece(raw), []
        if _DIGITS.fullmatch(text.strip()):
            if kind and _named_digits(text.strip(), kind):
                return marker([kind]), marker([kind]), [kind]
            return raw, _log_piece(raw), []
        types = identifier_entities(text, self.profile, token_bound=True)
        personal = [entity for entity in types if entity not in URL_CREDENTIAL_ENTITIES]
        if personal:
            return marker(personal), marker(personal), personal
        if types:
            return raw, marker(types), []
        key = _KEY_PREFIXES.search(text) or _LOGGED_KEY_FORMATS.search(text)
        return raw, _CREDENTIAL_MARKER if key else _log_piece(raw), []


def _count(path: str, query: Optional[str]) -> int:
    pieces = sum(1 for segment in path.split("/") if segment)
    for segment in (query or "").split("&"):
        name, _sep, value = segment.partition("=")
        pieces += bool(name) + bool(value)
    return pieces


def scan_url(
    route: str,
    path: str,
    query: Optional[str],
    profile: Optional[CompiledProfile],
    virtual_key_id: str,
    request_id: Optional[str],
) -> UrlResult:
    """`path` (decoded once on the catch-all, raw on ext_proc) and the raw `query` as the
    policy says. Raises UrlRefused (400, 414) and what the detectors raise."""
    leading = "/" if path.startswith("/") else ""
    policy = settings.REQUEST_PATH_PII_POLICY
    if policy == "pass":
        return UrlResult(path, query, LOGGED_AS_SENT)
    if len(path) + len(query or "") > MAX_URL_CHARS or _count(path, query) > MAX_URL_PIECES:
        raise UrlRefused(
            414,
            f"Request URL has more than {MAX_URL_PIECES} path segments and query names or values, or more "
            f"than {MAX_URL_CHARS} characters; the proxy does not forward a URL it has not scanned. "
            "Shorten the URL, or set REQUEST_PATH_PII_POLICY=pass.",
        )
    pieces = _Pieces(profile)
    forwarded, logged = [], []
    for index, segment in enumerate(path[len(leading):].split("/")):
        sent, written, types = pieces.scan(segment, unquote)
        forwarded.append(sent)
        logged.append(written)
        if types:
            pieces.found["path"].append((index, types))
    new_path = leading + "/".join(forwarded)
    logged_target = "/" + "/".join(logged)
    new_query = query
    flagged = set()
    if query is not None:
        sent_pairs, written_pairs = [], []
        for index, segment in enumerate(query.split("&")):
            name, sep, value = segment.partition("=")
            sent_name, written_name, name_types = pieces.scan(name, unquote_plus)
            plain_name = unquote_plus(name)
            if value and plain_name.lower() in SIGNED_URL_PARAMETERS:
                # A signed parameter, a key or a token: the upstream needs it byte for byte.
                sent_value, written_value, value_types = value, _CREDENTIAL_MARKER, []
            else:
                sent_value, written_value, value_types = pieces.scan(value, unquote_plus, named_digits_kind(plain_name))
                if value and written_value == _log_piece(value) and is_credential_query_name(plain_name):
                    written_value = _CREDENTIAL_MARKER  # scanned and clean; never written
            sent_pairs.append(sent_name + sep + sent_value)
            written_pairs.append(written_name + sep + written_value)
            if name_types or value_types:
                pieces.found["query"].append((index, name_types + value_types))
                flagged.add(segment)
        new_query = "&".join(sent_pairs)
        logged_target += "?" + "&".join(written_pairs)
    _audit(route, pieces.found, "BLOCKED" if policy != "redact" else "REDACTED", virtual_key_id, request_id)
    if policy != "redact" and (pieces.found["path"] or pieces.found["query"]):
        part = "path" if pieces.found["path"] else "query"
        index, types = pieces.found[part][0]
        raise UrlRefused(
            400,
            f"Request {'path segment' if part == 'path' else 'query parameter'} {index} carries personal data "
            f"({', '.join(sorted(set(types)))}). Remove it from the URL, or set REQUEST_PATH_PII_POLICY=redact.",
        )
    return UrlResult(new_path, new_query, logged_target, frozenset(flagged))


def _audit(
    route: str,
    found: Dict[str, List[Tuple[int, List[str]]]],
    action: str,
    virtual_key_id: str,
    request_id: Optional[str],
) -> None:
    """One REQUEST_PATH_PII record per URL part, however many pieces carry personal data."""
    for part, hits in found.items():
        if hits:
            AuditLogger.log_request_path_pii(
                route=route,
                part=part,
                segment_indexes=[index for index, _types in hits[:MAX_RECORDED_INDEXES]],
                findings=len(hits),
                entity_types=[entity for _index, types in hits for entity in types],
                action=action,
                virtual_key_id=virtual_key_id,
                request_id=request_id,
            )


# Log lines written outside the scan.

# The ASGI scope "state" of the request being served (set by `LogStateMiddleware`).
_REQUEST_STATE: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "url_scan_request_state", default=None
)
# (the policies map it was computed for, whether any key scans URLs)
_ANY_KEY_SCANS: Tuple[Any, bool] = (None, False)


def _targets_scanned() -> bool:
    """False only when REQUEST_PATH_PII_POLICY is `pass` globally and in every role: then
    targets are written as sent, as in 1.8.0. Never scans."""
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


def logged_target(state: Any, target: str, fixed_paths: frozenset = frozenset()) -> str:
    """What a log line or record names for a request: the stored scan result (`target`
    itself for LOGGED_AS_SENT), else the target as sent when no key scans URLs or it is a
    fixed route path without a query, else PATH_NOT_RECORDED. Never scans."""
    stored = state.get(LOG_TARGET_KEY) if isinstance(state, dict) else None
    if stored == LOGGED_AS_SENT:
        return target
    if isinstance(stored, str):
        return stored
    if target in fixed_paths or not _targets_scanned():
        return target
    return PATH_NOT_RECORDED


class LogStateMiddleware:
    """ASGI layer around the routes: makes the request's scope state readable by the access-log
    filter, which uvicorn calls in the request's task when the answer starts. It also opens and
    empties the values the request sent as written (sent_values): the layers inside it that are
    HTTP middlewares return before a streamed reply is sent."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            _REQUEST_STATE.set(scope.setdefault("state", {}))
            with sent_values.request_values():
                await self.app(scope, receive, send)
            return
        await self.app(scope, receive, send)


class AccessLogPathFilter(logging.Filter):
    """Writes the scanned target in the ASGI server's access line (`uvicorn.access`, whose
    arguments are client, method, target, http version, status). Never scans."""

    def __init__(self, fixed_paths: Callable[[], frozenset]) -> None:
        super().__init__()
        self._fixed_paths = fixed_paths

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            try:
                state = _REQUEST_STATE.get() or {}
                target = logged_target(state, args[2], self._fixed_paths())
                if state.get(LOG_PREFIX_KEY) and target.startswith("/") and state.get(LOG_TARGET_KEY) == target:
                    target = f"/{state[LOG_PREFIX_KEY]}{target}"  # the scanned path, with the name it was called by
            except Exception:  # noqa: BLE001 - a log line never fails the request
                target = PATH_NOT_RECORDED
            record.args = (*args[:2], target, *args[3:])
        return True
