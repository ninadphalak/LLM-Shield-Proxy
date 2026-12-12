"""URL query parameters bound for the provider: which are forwarded, and when one is dropped.

Called by the request scan entry only (`request_scan.scan_request_sync`); nothing else reads
the raw query. Under QUERY_FORWARD=allowlist a pair is forwarded when:

- its name, after one percent-decoding, is exactly a built-in name
  (`config.QUERY_VALUE_SHAPES`) or a QUERY_FORWARD_ALLOW name, and is not a credential name
  (`config.is_credential_query_name`);
- it is one of the first QUERY_MAX_PAIRS such pairs among the first QUERY_MAX_SEGMENTS
  segments of a query of at most QUERY_MAX_QUERY_CHARS characters (past either bound the rest
  is counted in one `too_many` record, never read; a longer query forwards nothing, one
  `too_long` record);
- its value, after one decoding, is at most QUERY_MAX_VALUE_CHARS characters and holds no
  `&`, `%` or control character (a second decoding could make a new parameter or hide a
  value) (`too_long`, `unsafe_characters`);
- the value matches no key or token format the proxy knows (`credential`);
- it has no finding under the identifier rules, is not a bare card number and holds no card
  number joined to other text (`personal_data`);
- for a built-in name, the value has that name's shape; for a cursor or object id
  (`config.OPAQUE_QUERY_PARAMETERS`) it is also not only digits nor an IPv4 address
  (`unexpected_value`).

A forwarded pair keeps its bytes and its position. An allowlisted pair that fails is dropped
with one QUERY_PARAMETER_DROPPED audit record naming the parameter and the reason, never the
value; a detector error drops it too. Every other pair is dropped silently, as in 1.8.0; a
debug line counts them and names those whose name is a plain lower-case word.

A random-looking secret in a cursor or id cannot be told from a cursor and is forwarded.
"""

from __future__ import annotations

import functools
import logging
import re
import threading
from typing import Any, List, Optional, Tuple
from urllib.parse import unquote_plus

from llm_shield_proxy.core.config import (
    BUILTIN_QUERY_PARAMETERS,
    OPAQUE_QUERY_PARAMETERS,
    QUERY_VALUE_SHAPES,
    is_credential_query_name,
    query_allow_names,
    settings,
)
from llm_shield_proxy.engines.header_scan import _card_shaped, identifier_entities
from llm_shield_proxy.engines.pii_engine import (
    CompiledProfile,
    _decode_base64_candidate,
    pii_engine,
    request_scan_budget,
)
from llm_shield_proxy.observability.audit import AuditLogger

logger = logging.getLogger(__name__)

QUERY_MAX_PAIRS = 32
# Segments (name=value pieces) looked at per request; the rest are counted, not read.
QUERY_MAX_SEGMENTS = 256
# A query longer than this is not read at all: nothing is forwarded. Above the request-line
# limit of common servers (uvicorn answers 400 well below it), so it bounds direct ASGI callers.
QUERY_MAX_QUERY_CHARS = 256 * 1024
# Names kept for the too_many record.
_MAX_RECORDED_NAMES = 4
QUERY_MAX_VALUE_CHARS = 256
# Characters a query may hold as sent (RFC 3986): httpx forwards these unchanged.
_RAW_SEGMENT = re.compile(r"[A-Za-z0-9\-._~!$'()*+,;=:@/?%\[\]]*")
_UNSAFE_DECODED = re.compile(r"[&%\x00-\x1f\x7f]")
_SHAPES = {name: re.compile(shape) for name, shape in QUERY_VALUE_SHAPES.items()}
# Key and token formats of Tier 1. Not the entropy tier: cursors and ids are random strings.
_CREDENTIAL_TYPES = frozenset({"AWS_API_KEY", "GITHUB_PAT", "SLACK_TOKEN", "SSH_PRIVATE_KEY", "JWT_TOKEN"})
# Prefixed key formats Tier 1 does not cover: Google, Anthropic OAuth and admin, OpenRouter, a
# plain sk- key, an OpenAI project, service-account or admin key, Stripe, Hugging Face, Groq,
# xAI, GitLab. A cursor is told from them by the prefix.
_KEY_PREFIXES = re.compile(
    r"(?<![A-Za-z0-9])(?:AIza[0-9A-Za-z_\-]{30,}|sk-ant-[a-z]+\d{2}-|sk-or-v\d-|sk-[A-Za-z0-9]{20,}"
    r"|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"
    r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|hf_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_\-]{20,})"
)
_DIGIT_RUN = re.compile(r"(?<!\d)\d{13,19}(?!\d)")
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
# Names written to the debug line: lower-case words only. A name can carry data too, and the
# identifier rules do not see a key (a client's key sent as a bare segment is mixed case or
# has digits) or a bare phone number, so anything else is counted, not named.
_LOGGABLE_NAME = re.compile(r"[a-z][a-z_.\-\[\]]{0,31}")

# (raw name, raw value or None when the pair had no `=`), as the client sent them.
QueryPair = Tuple[str, Optional[str]]

_WARNED_KEYS: set = set()
_WARNED_LOCK = threading.Lock()


def forwarded_names(configured: Any, virtual_key_id: str = "") -> frozenset[str]:
    """The built-in names and the QUERY_FORWARD_ALLOW names (a string or a list), credential
    names left out. Another type adds no name, with one warning per key."""
    if configured is None or isinstance(configured, str):
        return _forwarded_names(configured or "")
    if isinstance(configured, (list, tuple)):
        return _forwarded_names(tuple(str(name) for name in configured))
    with _WARNED_LOCK:
        warn = virtual_key_id not in _WARNED_KEYS and len(_WARNED_KEYS) < 256
        _WARNED_KEYS.add(virtual_key_id)
    if warn:
        logger.warning(
            "QUERY_FORWARD_ALLOW for virtual key %s is a %s, not a comma-separated string or a list; "
            "only the built-in query parameters are forwarded for it.",
            virtual_key_id,
            type(configured).__name__,
        )
    return BUILTIN_QUERY_PARAMETERS


@functools.lru_cache(maxsize=64)
def _forwarded_names(configured: Any) -> frozenset[str]:
    names = query_allow_names(list(configured) if isinstance(configured, tuple) else configured)
    return BUILTIN_QUERY_PARAMETERS | {name for name in names if not is_credential_query_name(name)}


def query_string(pairs: List[QueryPair]) -> str:
    return "&".join(name if value is None else f"{name}={value}" for name, value in pairs)


def _value_problem(raw_value: str, profile: Optional[CompiledProfile], name: str) -> Tuple[str, List[str]]:
    """("", []) for a value that may be forwarded, else (reason, entity types)."""
    if len(raw_value) > 3 * QUERY_MAX_VALUE_CHARS:
        return "too_long", []
    if not _RAW_SEGMENT.fullmatch(raw_value):
        return "unsafe_characters", []
    value = unquote_plus(raw_value, errors="strict")
    if len(value) > QUERY_MAX_VALUE_CHARS:
        return "too_long", []
    if _UNSAFE_DECODED.search(value):
        return "unsafe_characters", []
    with request_scan_budget(separate=True):
        keys = {span[2] for span in pii_engine.detect_spans(value, None, tier1_only=True)} & _CREDENTIAL_TYPES
        if keys or _KEY_PREFIXES.search(value):
            return "credential", sorted(keys)
        # Base64 counts whenever it decodes to readable text, as in 1.8.0: a cursor holding a
        # bare card number, SSN digits or an IP address is dropped, not forwarded.
        types = set(identifier_entities(value, profile, token_bound=True, decoded_finding=False))
        # A card number joined to an id ("file-4111...") is still a card number.
        types |= set(identifier_entities(value, profile, decoded_finding=False)) & {"CREDIT_CARD"}
    # A card number in base64 (a bare digit run, or JSON holding one) is still a card number:
    # the identifier rules read bare digits as an id.
    decoded = _decode_base64_candidate(value) if len(value) >= 16 else None
    readable = decoded.decode("utf-8", "ignore") if decoded else ""
    if any(_card_shaped(run) for text in (value, readable) for run in _DIGIT_RUN.findall(text)):
        types.add("CREDIT_CARD")
    if types:
        return "personal_data", sorted(types)
    shape = _SHAPES.get(name)
    if shape is not None and not shape.fullmatch(value):
        return "unexpected_value", []
    if name in OPAQUE_QUERY_PARAMETERS and (value.isdigit() or _IPV4.fullmatch(value)):
        # A cursor or an id is never a bare number (a phone, an account) or an IP address.
        return "unexpected_value", []
    return "", []


def scan_query(
    raw_query: Optional[str], profile: Optional[CompiledProfile], virtual_key_id: str, request_id: Optional[str]
) -> List[QueryPair]:
    """The pairs of `raw_query` (the query as sent, without `?`) that may reach the provider."""
    if not raw_query or settings.QUERY_FORWARD != "allowlist":
        return []
    if len(raw_query) > QUERY_MAX_QUERY_CHARS:
        AuditLogger.log_query_parameter_dropped(
            "*", "too_long", [], virtual_key_id, request_id, count=raw_query.count("&") + 1
        )
        return []
    allowed = forwarded_names(settings.QUERY_FORWARD_ALLOW, virtual_key_id)
    forwarded: List[QueryPair] = []
    checked = 0
    over = 0
    over_names: set = set()
    not_listed = 0
    sample: List[str] = []
    segments = raw_query.split("&", QUERY_MAX_SEGMENTS)
    # The segments past the bound are counted in one pass, never split or decoded.
    unread = segments.pop().count("&") + 1 if len(segments) > QUERY_MAX_SEGMENTS else 0
    for segment in segments:
        if not segment:
            continue
        raw_name, separator, raw_value = segment.partition("=")
        name = unquote_plus(raw_name) if _RAW_SEGMENT.fullmatch(raw_name) else ""
        if name not in allowed:
            not_listed += 1
            if len(sample) < QUERY_MAX_PAIRS:
                sample.append(name)
            continue
        if checked >= QUERY_MAX_PAIRS:
            over += 1
            if len(over_names) < _MAX_RECORDED_NAMES:
                over_names.add(name)
            continue
        checked += 1
        try:
            reason, types = _value_problem(raw_value, profile, name)
        except Exception:  # noqa: BLE001 - fail closed: a value that cannot be checked is dropped
            reason, types = "scan_failed", []
        if reason:
            AuditLogger.log_query_parameter_dropped(name, reason, types, virtual_key_id, request_id)
            continue
        forwarded.append((raw_name, raw_value if separator else None))
    if over or unread:
        AuditLogger.log_query_parameter_dropped(
            ",".join(sorted(over_names)) or "*", "too_many", [], virtual_key_id, request_id, count=over + unread
        )
    if not_listed and logger.isEnabledFor(logging.DEBUG):
        names = [name for name in dict.fromkeys(sample) if _LOGGABLE_NAME.fullmatch(name)]
        logger.debug("Query parameters not forwarded: %d (%s)", not_listed, ", ".join(names))
    return forwarded
