"""Request headers bound for the provider: what is removed, what is scanned, what is kept.

The provider routes copy the client's headers into the upstream request. A header can carry
personal data (an end-user email in `X-End-User-Email`, an email used as a session id, a
client IP in `X-Forwarded-For`), so header values are scanned like request text, with three
differences:

- Credentials are never scanned or logged, and protocol headers are never scanned: changing
  either breaks the request and neither holds personal data the proxy can redact.
- Only Tier 1 and its decoders run, and only the detections that are precise on short machine
  values (see `_keep`). Ids, timestamps and hashes are what headers carry, and the entropy
  tier, bare digit runs and digit groups inside a UUID would rewrite them.
- A detected value is replaced by a fixed marker and never restored: a header is not shown
  back to the user, so nothing is put in the vault.

The proxy's own control headers (`X-Shield-*`, `X-Upstream-Base-Url`, and `X-Session-ID`
unless FORWARD_SESSION_ID_HEADER is on) are never forwarded.
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import (
    CompiledProfile,
    _is_payment_iin,
    _luhn_ok,
    classify_tier1_match,
    normalize_and_desmuggle,
    pii_engine,
)

# Read by the proxy and meaningless to the provider.
CONTROL_HEADERS: frozenset[str] = frozenset({"x-upstream-base-url", "x-virtual-key-id"})
CONTROL_PREFIXES: Tuple[str, ...] = ("x-shield-",)
SESSION_HEADER = "x-session-id"

# Hop-by-hop headers (RFC 9110 7.6.1) describe the client's connection to the proxy, not the
# proxy's connection to the provider, and `expect` asks the proxy, not the provider. Never
# forwarded by the HTTP proxy, together with every header `connection` names. The upstream
# client frames the body itself, so exactly one framing header reaches the provider.
HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
        "expect",
    }
)

# Credentials: forwarded as the proxy's credential handling leaves them, never scanned, never
# named with a value anywhere. Gateways put their own keys in headers named like these.
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "cookie",
        "ocp-apim-subscription-key",
        "x-functions-key",
        "x-portkey-virtual-key",
    }
)
CREDENTIAL_SUFFIXES: Tuple[str, ...] = (
    "api-key",
    "apikey",
    "-token",
    "-secret",
    "-auth",
    "-authorization",
    "-password",
    "-credential",
    "-credentials",
    "-signature",
    "-jwt",
)

# Protocol, SDK and tracing headers. They hold versions, formats, ids and trace context, not
# personal data, and the provider or the trace backend needs them byte for byte.
PROTOCOL_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-type",
        "content-length",
        "content-encoding",
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "pragma",
        "anthropic-version",
        "anthropic-beta",
        "openai-beta",
        "idempotency-key",
        "x-idempotency-key",
        "x-request-id",
        "request-id",
        "x-correlation-id",
        "x-client-request-id",
        "traceparent",
        "b3",
        "sentry-trace",
        "x-cloud-trace-context",
        "x-amzn-trace-id",
        "grpc-trace-bin",
        "x-amz-cf-id",
        "x-ms-client-request-id",
        "x-ms-request-id",
        "cf-ray",
        "x-vercel-id",
        "fly-request-id",
        "api-version",
    }
)
# Prefixes: tracing (`x-b3-`, `x-datadog-`, `x-envoy-`), the SDKs' own telemetry
# (`x-stainless-`), and the provider and cloud SDK namespaces (`openai-`, `anthropic-`,
# `x-goog-`, `x-amz-`, `x-ms-`), whose values are versions, feature flags, project and
# request ids, dates and hashes the SDK writes. Credentials in these namespaces
# (`x-goog-api-key`, `x-amz-security-token`) are credentials first and stay unscanned.
#
# Exempting a header protects against accidental leaks, not deliberate ones: a caller who
# puts a value in an exempt header on purpose can equally put it anywhere the proxy cannot
# see. What exempting prevents is the failure a user cannot debug: an id or a trace header
# rewritten by mistake, now and then, and an upstream that complains about it.
PROTOCOL_PREFIXES: Tuple[str, ...] = (
    "x-stainless-",
    "x-datadog-",
    "x-b3-",
    "x-envoy-",
    "openai-",
    "anthropic-",
    "x-goog-",
    "x-amz-",
    "x-ms-",
)

# Headers that carry the end user's IP address. Elsewhere an IP-shaped value is far more
# often a version number ("Chrome/131.0.0.0"), so IP_ADDRESS is only acted on here.
CLIENT_IP_HEADERS: frozenset[str] = frozenset(
    {
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
        "true-client-ip",
        "cf-connecting-ip",
        "x-client-ip",
        "x-cluster-client-ip",
        "fastly-client-ip",
        "x-original-forwarded-for",
    }
)

# List-structured values: each piece between these delimiters is scanned on its own, so a
# replacement can never swallow a delimiter and the header stays valid.
_LIST_HEADERS: frozenset[str] = frozenset({"baggage", "tracestate", "forwarded"})
_LIST_DELIMITERS = re.compile(r"([,;=])")

# Detections that are not acted on in a header value: generic digit runs (ids, timestamps).
_IGNORED_ENTITIES: frozenset[str] = frozenset({"LONG_DIGIT_RUN", "SECRET_KEY"})
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")

NAME_REDACTED = "[redacted header name]"

# A bare digit run is acted on as a card number only with a length its issuer uses, a valid
# Luhn check digit, and either the whole value to itself or a header name about payment.
# Numeric ids (snowflakes, epoch milliseconds, decimal span ids) are bare digit runs too.
_CARD_LENGTHS: Tuple[Tuple[Tuple[str, ...], frozenset[int]], ...] = (
    (("34", "37"), frozenset({15})),
    (("4",), frozenset({13, 16, 19})),
    (("51", "52", "53", "54", "55"), frozenset({16})),
    (("2",), frozenset({16})),  # Mastercard 2-series; the IIN range is checked separately
    (("6011", "64", "65", "62", "35"), frozenset({16, 17, 18, 19})),
    (("30", "36", "38", "39"), frozenset({14, 15, 16, 17, 18, 19})),
)
_PAYMENT_NAME = re.compile(r"(?:^|-)(?:card|cc|pan|payment|credit)(?:-|$)")

logger = logging.getLogger(__name__)

# Header names already reported in the log by this process, so an operator sees once why a
# header changed without one line per request. Bounded: past the cap no new names are added.
_WARNED_NAMES: set = set()
_WARNED_LOCK = threading.Lock()
MAX_WARNED_NAMES = 256


def _warn_once(finding: "HeaderFinding") -> None:
    """One WARNING per header name and outcome per process. Never the value."""
    key = f"{finding.action}:{finding.header}"
    with _WARNED_LOCK:
        if key in _WARNED_NAMES or len(_WARNED_NAMES) > MAX_WARNED_NAMES:
            return
        _WARNED_NAMES.add(key)
        if len(_WARNED_NAMES) > MAX_WARNED_NAMES:
            logger.warning("More request header names changed than are logged; see the REQUEST_HEADER_* audit records")
            return
    if finding.action == "POSSIBLE_CARD":
        logger.warning(
            "Request header %s holds a bare number shaped like a card number. It was forwarded "
            "unchanged: bare digits are only redacted in payment headers. If this header carries "
            "card numbers, list it in REQUEST_HEADER_PAYMENT_NAMES. Logged once per header name.",
            finding.header,
        )
        return
    logger.warning(
        "Request header %s %s before forwarding (%s); see REQUEST_HEADER_PII_POLICY and "
        "REQUEST_HEADER_SCAN_EXEMPT. Logged once per header name.",
        finding.header,
        {"REDACTED": "had a value redacted", "BLOCKED": "made the request refused", "DROPPED": "was removed"}.get(
            finding.action, finding.action
        ),
        ", ".join(sorted(set(finding.entity_types))) or "not scanned",
    )


def _card_shaped(digits: str) -> bool:
    """A card prefix, a length that card network uses, and a valid Luhn check digit."""
    if not _luhn_ok(digits) or not _is_payment_iin(digits):
        return False
    return any(digits.startswith(prefixes) and len(digits) in lengths for prefixes, lengths in _CARD_LENGTHS)


def is_payment_header(name: str) -> bool:
    """A header whose name says it carries payment data, or one REQUEST_HEADER_PAYMENT_NAMES lists."""
    lowered = name.lower()
    if _PAYMENT_NAME.search(lowered):
        return True
    exact, prefixes = _exempt_names(settings.REQUEST_HEADER_PAYMENT_NAMES)
    return lowered in exact or (bool(prefixes) and lowered.startswith(prefixes))


def marker(entity_type: str) -> str:
    """The fixed text a detected header value is replaced with.

    Brackets, letters and underscores only: valid in any header value, a baggage value and a
    tracestate value.
    """
    return f"[REDACTED_{entity_type}]"


@dataclass
class HeaderFinding:
    """One header whose name or value carried personal data. Never holds the value."""

    header: str
    entity_types: List[str]
    action: str  # REDACTED, BLOCKED, DROPPED, or POSSIBLE_CARD (forwarded unchanged, reported)


@dataclass
class HeaderScanResult:
    """The headers to forward, what was found in them, and whether the request is refused."""

    headers: Dict[str, str]
    findings: List[HeaderFinding] = field(default_factory=list)
    refusal: Optional[HeaderFinding] = None
    refusal_reason: str = ""


def is_control_header(name: str, forward_session: bool) -> bool:
    lowered = name.lower()
    if lowered == SESSION_HEADER:
        return not forward_session
    return lowered in CONTROL_HEADERS or lowered.startswith(CONTROL_PREFIXES)


def is_credential_header(name: str) -> bool:
    lowered = name.lower()
    return lowered in CREDENTIAL_HEADERS or lowered.endswith(CREDENTIAL_SUFFIXES)


def _exempt_names(configured: str) -> Tuple[frozenset[str], Tuple[str, ...]]:
    exact: List[str] = []
    prefixes: List[str] = []
    for part in (configured or "").split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name.endswith("*"):
            prefixes.append(name[:-1])
        else:
            exact.append(name)
    return frozenset(exact), tuple(prefixes)


def _is_unscanned(name: str, exempt: Tuple[frozenset[str], Tuple[str, ...]]) -> bool:
    lowered = name.lower()
    exact, prefixes = exempt
    return (
        is_credential_header(lowered)
        or lowered in PROTOCOL_HEADERS
        or lowered.startswith(PROTOCOL_PREFIXES)
        or lowered in exact
        or (bool(prefixes) and lowered.startswith(prefixes))
    )


def _connection_named(headers: Mapping[str, str]) -> frozenset[str]:
    """The headers the client's `connection` header names: hop-by-hop too."""
    named: set = set()
    for name, value in headers.items():
        if name.lower() == "connection" and isinstance(value, str):
            named.update(part.strip().lower() for part in value.split(",") if part.strip())
    return frozenset(named)


def _signed_headers(headers: Mapping[str, str]) -> frozenset[str]:
    """Headers an AWS SigV4 `Authorization` signs: rewriting one breaks the signature."""
    for name, value in headers.items():
        if name.lower() != "authorization" or not value.startswith("AWS4-"):
            continue
        match = re.search(r"SignedHeaders=([A-Za-z0-9\-;]+)", value)
        if match:
            return frozenset(part.lower() for part in match.group(1).split(";") if part)
    return frozenset()


def _keep(
    span: Tuple[int, int, str, str],
    uuids: List[Tuple[int, int]],
    client_ip: bool,
    whole: str = "",
    payment_name: bool = False,
) -> bool:
    """Whether a detection in a header value is acted on (see the module docstring)."""
    start, end, entity_type, matched = span
    if entity_type in _IGNORED_ENTITIES:
        return False
    if any(u_start < end and start < u_end for u_start, u_end in uuids):
        return False
    if entity_type == "IP_ADDRESS":
        return client_ip
    if entity_type == "PHONE":
        return not matched.isdigit()  # a formatted number, not a bare id or timestamp
    if entity_type == "CREDIT_CARD":
        if matched.isdigit():
            # Bare digits are acted on only in a payment header. Elsewhere a numeric id with
            # a card prefix, length and check digit (0.4 to 3 percent of random ids) would be
            # rewritten for the same user on every request. A whole-value one is reported.
            return payment_name and _card_shaped(matched)
        return classify_tier1_match("CREDIT_CARD", matched)[1] == "high"
    return True


def _scan_piece(
    text: str, profile: Optional[CompiledProfile], client_ip: bool, payment_name: bool = False
) -> Tuple[str, List[str], bool]:
    """(text with detections replaced, entity types, possible card); `text` itself when nothing is found.

    "Possible card": the whole value is a bare digit run shaped like a card number, in a header
    that is not a payment header. It is forwarded unchanged and reported, never rewritten.
    """
    if not text.strip():
        return text, [], False
    working = normalize_and_desmuggle(text)
    uuids = [match.span() for match in _UUID.finditer(working)]
    whole = working.strip()
    # The header's rule is applied to each detection before overlaps are resolved, so a
    # detection it ignores (an IPv6 address in a header that is not a client-IP header, a
    # card below high confidence) never hides another value (see detect_spans `keep`).
    spans: List[Tuple[int, int, str, str]] = []
    kept = pii_engine.detect_spans(
        working,
        profile,
        tier1_only=True,
        keep=lambda span: _keep(span, uuids, client_ip, whole, payment_name),
        unfiltered=spans,
    )
    if not spans:
        return text, [], False
    possible = not payment_name and any(
        span[2] == "CREDIT_CARD" and span[3].isdigit() and span[3] == whole and _card_shaped(span[3])
        for span in spans
    )
    if not kept:
        return text, [], possible
    pieces: List[str] = []
    cursor = 0
    for start, end, entity_type, _matched in kept:
        pieces.append(working[cursor:start])
        pieces.append(marker(entity_type))
        cursor = end
    pieces.append(working[cursor:])
    return "".join(pieces), [span[2] for span in kept], possible


def _scan_value(name: str, value: str, profile: Optional[CompiledProfile]) -> Tuple[str, List[str], bool]:
    lowered = name.lower()
    client_ip = lowered in CLIENT_IP_HEADERS
    payment_name = is_payment_header(lowered)
    if lowered not in _LIST_HEADERS:
        return _scan_piece(value, profile, client_ip, payment_name)
    parts = _LIST_DELIMITERS.split(value)
    found: List[str] = []
    possible = False
    for index in range(0, len(parts), 2):  # even indexes are text, odd ones delimiters
        parts[index], types, piece_possible = _scan_piece(parts[index], profile, client_ip, payment_name)
        found.extend(types)
        possible = possible or piece_possible
    return ("".join(parts), found, possible) if found else (value, [], possible)


def _name_has_pii(name: str, profile: Optional[CompiledProfile]) -> List[str]:
    """Entity types in a header name. A name is a token (no `@`), so this is mostly digits."""
    return _scan_piece(name, profile, client_ip=False)[1]


def _record(result: HeaderScanResult, finding: HeaderFinding) -> None:
    result.findings.append(finding)
    _warn_once(finding)


def scan_request_headers(
    headers: Mapping[str, str],
    profile: Optional[CompiledProfile] = None,
    *,
    scan_failed_drops: bool = False,
    drop_hop_by_hop: bool = True,
) -> HeaderScanResult:
    """Applies the header rules to `headers` (the copy about to be forwarded).

    Reads REQUEST_HEADER_PII_POLICY, REQUEST_HEADER_SCAN_EXEMPT and FORWARD_SESSION_ID_HEADER
    through the per-key settings. Detector work is charged to the request's scan budget.

    `scan_failed_drops` is the FAIL_OPEN fallback after a detector error: every header that
    would have been scanned is removed instead, so nothing unscanned is forwarded.

    `drop_hop_by_hop` False keeps hop-by-hop headers, unscanned, for Envoy ext_proc: there
    Envoy owns the connections and removes them itself.

    Raises whatever the detectors raise (ScanBudgetExceeded included); the caller decides.
    """
    policy = settings.REQUEST_HEADER_PII_POLICY
    forward_session = bool(settings.FORWARD_SESSION_ID_HEADER)
    exempt = _exempt_names(settings.REQUEST_HEADER_SCAN_EXEMPT)
    signed = _signed_headers(headers)
    result = HeaderScanResult(headers={})
    hop_by_hop = HOP_BY_HOP_HEADERS | _connection_named(headers)

    for name, value in headers.items():
        if is_control_header(name, forward_session):
            continue
        if name.lower() in hop_by_hop:
            if not drop_hop_by_hop:
                result.headers[name] = value
            continue
        if policy == "pass" or _is_unscanned(name, exempt) or not isinstance(value, str):
            result.headers[name] = value
            continue
        if scan_failed_drops:
            _record(result, HeaderFinding(header=name, entity_types=[], action="DROPPED"))
            continue

        name_types = _name_has_pii(name, profile)
        if name_types:
            finding = HeaderFinding(header=NAME_REDACTED, entity_types=name_types, action="DROPPED")
            if policy == "block":
                finding.action = "BLOCKED"
                _record(result, finding)
                result.refusal = finding
                result.refusal_reason = "name"
                return result
            _record(result, finding)
            continue

        new_value, types, possible_card = _scan_value(name, value, profile)
        if possible_card and not types:
            # Forwarded unchanged; reported so an operator can make the proxy act on it.
            _record(result, HeaderFinding(header=name, entity_types=["CREDIT_CARD"], action="POSSIBLE_CARD"))
        if not types:
            result.headers[name] = value
            continue
        if name.lower() in signed:
            finding = HeaderFinding(header=name, entity_types=types, action="BLOCKED")
            _record(result, finding)
            result.refusal = finding
            result.refusal_reason = "signed"
            return result
        if policy == "block":
            finding = HeaderFinding(header=name, entity_types=types, action="BLOCKED")
            _record(result, finding)
            result.refusal = finding
            result.refusal_reason = "policy"
            return result
        _record(result, HeaderFinding(header=name, entity_types=types, action="REDACTED"))
        result.headers[name] = new_value
    return result


def refusal_message(result: HeaderScanResult) -> str:
    """Client-facing text for a refused request: the header and entity types, never the value."""
    finding = result.refusal
    if finding is None:
        return ""
    types = ", ".join(sorted(set(finding.entity_types)))
    if result.refusal_reason == "signed":
        return (
            f"Request header '{finding.header}' carries personal data ({types}) and is covered by "
            "the request's AWS signature, so it cannot be redacted. Remove the value from the header."
        )
    return (
        f"Request header '{finding.header}' carries personal data ({types}). Remove it, list the "
        "header in REQUEST_HEADER_SCAN_EXEMPT, or set REQUEST_HEADER_PII_POLICY=redact."
    )
