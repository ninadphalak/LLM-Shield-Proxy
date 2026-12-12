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
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import (
    CompiledProfile,
    _decode_base64_candidate,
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

# Forwarded under REQUEST_HEADER_FORWARD=allowlist like protocol headers, but still scanned:
# AWS service headers such as the Bedrock guardrail ones (`x-amzn-bedrock-guardrailidentifier`).
# Under `scan` they are scanned as before.
ALLOWLIST_FORWARDED_PREFIXES: Tuple[str, ...] = ("x-amzn-",)

# A header name with a run of this many digits is not written to a record or a log line
# under allowlist: the header rules do not detect a bare phone number.
_NAME_DIGIT_RUN = re.compile(r"\d{7,}")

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
    if finding.action == "NOT_ALLOWLISTED":
        logger.warning(
            "Request header %s was not forwarded: REQUEST_HEADER_FORWARD=allowlist and the header is "
            "not a credential, protocol, REQUEST_HEADER_SCAN_EXEMPT or REQUEST_HEADER_FORWARD_ALLOW "
            "header. Logged once per header name.",
            finding.header,
        )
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
    # REDACTED, BLOCKED, DROPPED, POSSIBLE_CARD (forwarded unchanged, reported), or
    # NOT_ALLOWLISTED (removed under REQUEST_HEADER_FORWARD=allowlist).
    action: str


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


def _is_forwardable(
    name: str, exempt: Tuple[frozenset[str], Tuple[str, ...]], allowed: Tuple[frozenset[str], Tuple[str, ...]]
) -> bool:
    """Under REQUEST_HEADER_FORWARD=allowlist: credential, protocol, exempt and allowed headers.

    The session header reaches here only when FORWARD_SESSION_ID_HEADER is on, which is the
    operator listing it.
    """
    lowered = name.lower()
    exact, prefixes = allowed
    return (
        lowered == SESSION_HEADER
        or _is_unscanned(lowered, exempt)
        or lowered.startswith(ALLOWLIST_FORWARDED_PREFIXES)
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
    text: str,
    profile: Optional[CompiledProfile],
    client_ip: bool,
    payment_name: bool = False,
    replacement: Callable[[str], str] = marker,
    also_keep: Optional[Callable[[Tuple[int, int, str, str], str], bool]] = None,
) -> Tuple[str, List[str], bool]:
    """(text with detections replaced, entity types, possible card); `text` itself when nothing is found.

    "Possible card": the whole value is a bare digit run shaped like a card number, in a header
    that is not a payment header. It is forwarded unchanged and reported, never rewritten.
    """
    if not text.strip():
        return text, [], False
    working = normalize_and_desmuggle(text)
    # The 1.8.0 formats and overlap rule: a header value or an identifier is read as 1.8.0
    # read it; the formats added since apply to text values only.
    spans = pii_engine.detect_spans(working, profile, tier1_only=True, formats_of_1_8=True)
    if not spans:
        return text, [], False
    uuids = [match.span() for match in _UUID.finditer(working)]
    whole = working.strip()

    def acted_on(span: Tuple[int, int, str, str]) -> bool:
        return _keep(span, uuids, client_ip, whole, payment_name) and (also_keep is None or also_keep(span, working))

    kept: List[Tuple[int, int, str, str]] = []
    rescan = _Rescan(working, profile, acted_on, uuids)
    for span in spans:
        kept.extend([span] if acted_on(span) else rescan.beaten(span))
    kept = _without_overlaps(working, kept)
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
        pieces.append(replacement(entity_type))
        cursor = end
    pieces.append(working[cursor:])
    return "".join(pieces), [span[2] for span in kept], possible


class _Rescan:
    """The detections dropped matches hid, for one value.

    Under the 1.8.0 overlap rule the first match wins, so in `1299 415-555-0132` a card match
    covers the phone number and is then not acted on (not high confidence), and in
    `123-45-6789 1234` it covers the SSN. A dropped card or phone match of more than one word
    is scanned again twice: from its second word on (reading a little past its end, for a
    value it cut) and without its last word. A match of one word hides nothing, and nothing
    inside a UUID is acted on. Each window is read once; past _MAX_RESCANS windows a dropped
    match is acted on as it is (fail closed).
    """

    def __init__(
        self,
        working: str,
        profile: Optional[CompiledProfile],
        acted_on: Callable[[Tuple[int, int, str, str]], bool],
        uuids: List[Tuple[int, int]],
    ) -> None:
        self.working = working
        self.profile = profile
        self.acted_on = acted_on
        self.uuids = uuids
        self.windows: set = set()

    def beaten(self, dropped: Tuple[int, int, str, str]) -> List[Tuple[int, int, str, str]]:
        working = self.working
        start, end = dropped[0], dropped[1]
        if dropped[2] not in ("CREDIT_CARD", "PHONE") or any(u[0] < end and start < u[1] for u in self.uuids):
            return []
        second = start
        while second < end and working[second].isalnum():
            second += 1
        while second < end and not working[second].isalnum():
            second += 1
        if second >= end:
            return []
        cut = end
        while cut > start and working[cut - 1].isalnum():
            cut -= 1
        while cut > start and not working[cut - 1].isalnum():
            cut -= 1
        found: List[Tuple[int, int, str, str]] = []
        for window in ((second, min(len(working), end + _BEATEN_WINDOW)), (start, cut)):
            if window in self.windows or window[0] >= window[1]:
                continue
            if len(self.windows) >= _MAX_RESCANS:
                return [dropped]
            self.windows.add(window)
            offset = window[0]
            for inner in pii_engine.detect_spans(working[offset:window[1]], self.profile, tier1_only=True, formats_of_1_8=True):
                span = (offset + inner[0], offset + inner[1], inner[2], inner[3])
                if span[0] < end and span != dropped:
                    found.extend([span] if self.acted_on(span) else self.beaten(span))
        return found


# How far past a dropped match the second scan reads: the longest phone, card or SSN.
_BEATEN_WINDOW = 32
# Windows read again for one value (each at most a dropped match plus _BEATEN_WINDOW).
_MAX_RESCANS = 64


def _without_overlaps(working: str, spans: List[Tuple[int, int, str, str]]) -> List[Tuple[int, int, str, str]]:
    """Overlapping spans (a second scan's finds) become one, typed as the longest of them, so
    no part of a value is left out. Spans that do not overlap are returned as they are."""
    merged: List[Tuple[int, int, str, str]] = []
    longest = 0
    for span in sorted(spans):
        if merged and span[0] < merged[-1][1]:
            last = merged[-1]
            kind = span[2] if span[1] - span[0] > longest else last[2]
            longest = max(longest, span[1] - span[0])
            end = max(last[1], span[1])
            merged[-1] = (last[0], end, kind, working[last[0]:end])
        else:
            merged.append(span)
            longest = span[1] - span[0]
    return merged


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


# Detections that are part of an id when they sit inside a longer token: a timestamp and the
# next digit of `gen-1743464097-8jzPde0IgxLd6GncfBAe` match the phone pattern.
_TOKEN_BOUND_ENTITIES: frozenset[str] = frozenset({"PHONE", "CREDIT_CARD"})


def _inside_token(start: int, end: int, text: str) -> bool:
    """Whether text[start:end] continues a longer token on either side: a letter or digit
    next to it, or a `-` or `_` joining it to one."""

    def joined(index: int, step: int) -> bool:
        if not 0 <= index < len(text):
            return False
        character = text[index]
        if character.isalnum():
            return True
        nxt = index + step
        return character in "-_" and 0 <= nxt < len(text) and text[nxt].isalnum()

    return joined(start - 1, -1) or joined(end, 1)


def _decodes_to_text(
    span: Tuple[int, int, str, str],
    profile: Optional[CompiledProfile] = None,
    token_bound: bool = False,
    decoded_finding: bool = True,
) -> bool:
    """For a base64 detection in an identifier: whether the run decodes to readable text
    that has a finding of its own under the identifier rules.

    Provider ids are random base62 (`run_M1M4aUCgj1cuymvddGezoSyE`). About 2 in 100,000 of
    them decode, as base64, to bytes in which a short `x@y.zz` appears among unprintable
    bytes, and the decoder reports an email. Base64 that really encodes a value decodes to
    text that is almost all printable: at least 90 percent printable characters or
    whitespace (`echo value | base64` adds a line break), a byte that is not UTF-8 counting
    as unprintable. A paging cursor such as `{"id":"batch_1","created_at":1734567890}`
    decodes to text too; its numbers are ids under the identifier rules (bare digits), so it
    is kept only when the decoded text itself has a finding (`decoded_finding`; without it,
    any readable text counts, as in 1.8.0). Other detections are kept as they are.
    """
    if span[2] != "BASE64_OBFUSCATED_PII":
        return True
    decoded = _decode_base64_candidate(span[3])
    if decoded is None:
        return True
    text = decoded.decode("utf-8", errors="replace")
    readable = sum(character != "\ufffd" and (character.isprintable() or character.isspace()) for character in text)
    if not text or readable < 0.9 * len(text):
        return False
    return not decoded_finding or bool(identifier_entities(text, profile, token_bound=token_bound))


def _identifier_keep(
    token_bound: bool, profile: Optional[CompiledProfile] = None, decoded_finding: bool = True
) -> Callable[[Tuple[int, int, str, str], str], bool]:
    def keep(span: Tuple[int, int, str, str], working: str) -> bool:
        if token_bound and span[2] in _TOKEN_BOUND_ENTITIES and _inside_token(span[0], span[1], working):
            return False
        return _decodes_to_text(span, profile, token_bound, decoded_finding)

    return keep


# Values that are only written (session ids, tool names and JSON paths in records): every
# detection counts, a number joined to a longer name included.
_IDENTIFIER_KEEP = _identifier_keep(token_bound=False)
# Values that must still work after the scan (a tool name the server matches): a phone or
# card match inside a longer token is part of an id.
_TOKEN_KEEP = _identifier_keep(token_bound=True)


def identifier_entities(
    text: str, profile: Optional[CompiledProfile] = None, token_bound: bool = False, decoded_finding: bool = True
) -> List[str]:
    """Entity types in a short machine value (a session id, a tool name, a header name, a
    JSON path) under the header rules: Tier 1 and its decoders, without the detections
    `_keep` leaves alone (digit runs, UUIDs, bare-digit phone and card numbers, IP addresses),
    and without a base64 detection whose run does not decode to text (see `_decodes_to_text`).

    `token_bound` (a value that must still work after the scan: a tool name) also leaves
    alone a phone or card match inside a longer token (`_inside_token`), such as the
    timestamp in `gen-1743464097-8jzPde0IgxLd6GncfBAe`. A value that is only written (a
    session id in a record) keeps it: there it is personal data.

    `decoded_finding` False counts a base64 run that decodes to any readable text, as 1.8.0
    did: for a query value the provider routes forward, where a cursor may be dropped but a
    card or SSN in one must never pass.

    Charged to the request's scan budget like a header value. Raises what the detectors raise.
    """
    if profile is None and decoded_finding:
        keep = _TOKEN_KEEP if token_bound else _IDENTIFIER_KEEP
    else:
        keep = _identifier_keep(token_bound, profile, decoded_finding)
    return _scan_piece(text, profile, client_ip=False, also_keep=keep)[1]


def replace_identifier_spans(text: str, replacement: str, profile: Optional[CompiledProfile] = None) -> str:
    """`text` with each detection `identifier_entities` would report replaced by `replacement`."""
    keep = _IDENTIFIER_KEEP if profile is None else _identifier_keep(False, profile)
    return _scan_piece(text, profile, client_ip=False, replacement=lambda _entity_type: replacement, also_keep=keep)[0]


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

    Reads REQUEST_HEADER_PII_POLICY, REQUEST_HEADER_SCAN_EXEMPT, FORWARD_SESSION_ID_HEADER,
    REQUEST_HEADER_FORWARD and REQUEST_HEADER_FORWARD_ALLOW through the per-key settings.
    Detector work is charged to the request's scan budget.

    REQUEST_HEADER_FORWARD=allowlist removes every header that is not a credential, protocol,
    exempt or REQUEST_HEADER_FORWARD_ALLOW header (or the session header when
    FORWARD_SESSION_ID_HEADER is on), and reports each removed name. Allowed headers are then
    handled as under `scan`.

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
    allowlist = settings.REQUEST_HEADER_FORWARD == "allowlist"
    allowed = _exempt_names(settings.REQUEST_HEADER_FORWARD_ALLOW)

    for name, value in headers.items():
        if is_control_header(name, forward_session):
            continue
        if name.lower() in hop_by_hop:
            if not drop_hop_by_hop:
                result.headers[name] = value
            continue
        if allowlist and not _is_forwardable(name, exempt, allowed) and name.lower() not in signed:
            # A header a SigV4 signature covers is never removed (the upstream would refuse
            # the request); it is scanned below like an allowed header. The name is reported,
            # unless it carries personal data itself, holds a long digit run (a bare phone
            # number the rules do not detect), or cannot be scanned because the detectors failed.
            name_types = [] if scan_failed_drops else _name_has_pii(name, profile)
            reported = NAME_REDACTED if scan_failed_drops or name_types or _NAME_DIGIT_RUN.search(name) else name
            _record(result, HeaderFinding(header=reported, entity_types=name_types, action="NOT_ALLOWLISTED"))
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
