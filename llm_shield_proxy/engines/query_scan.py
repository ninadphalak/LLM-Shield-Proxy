"""URL query parameters bound for the provider: which are forwarded, and when one is dropped.

Called by the request scan entry only (`request_scan.scan_request_sync`); nothing else reads
the raw query. Under QUERY_FORWARD=allowlist a pair is forwarded when:

- its name, after one percent-decoding, is exactly a built-in name
  (`config.BUILTIN_QUERY_PARAMETERS`) or a QUERY_FORWARD_ALLOW name, and is not a credential
  name (`config.is_credential_query_name`);
- it is one of the first QUERY_MAX_PAIRS such pairs;
- its value is at most QUERY_MAX_VALUE_CHARS characters after one decoding, holds no `&`, `%`
  or control character after it (a second decoding could make a new parameter or hide a
  value), matches no key or token format (`credential`), and has no finding under the
  identifier rules, nor is it a bare card number; a built-in name's value also keeps to the
  plain characters of `_BUILTIN_VALUE`.

A forwarded pair keeps its bytes and its position. An allowlisted pair that fails is dropped
with one QUERY_PARAMETER_DROPPED audit record naming the parameter and the reason, never the
value; a detector error drops it too. Every other pair is dropped silently, as in 1.8.0; a
debug line counts them and names those whose name is a plain lower-case word.
"""

from __future__ import annotations

import logging
import re
from typing import List, Optional, Tuple
from urllib.parse import unquote_plus

from llm_shield_proxy.core.config import BUILTIN_QUERY_PARAMETERS, is_credential_query_name, settings
from llm_shield_proxy.engines.header_scan import _card_shaped, identifier_entities
from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine, request_scan_budget
from llm_shield_proxy.observability.audit import AuditLogger

logger = logging.getLogger(__name__)

QUERY_MAX_PAIRS = 32
QUERY_MAX_VALUE_CHARS = 256
# Characters a query may hold as sent (RFC 3986): httpx forwards these unchanged.
_RAW_SEGMENT = re.compile(r"[A-Za-z0-9\-._~!$'()*+,;=:@/?%\[\]]*")
_UNSAFE_DECODED = re.compile(r"[&%\x00-\x1f\x7f]")
# A built-in parameter's value is an enum, a number, an id, a cursor or field paths, never
# free text: letters, digits and . _ - : , [ ] / *, and = + for base64 cursors.
_BUILTIN_VALUE = re.compile(r"[A-Za-z0-9._\-:,\[\]/*=+]*")
# Key and token formats of Tier 1. Not the entropy tier: cursors and ids are random strings.
_CREDENTIAL_TYPES = frozenset({"AWS_API_KEY", "GITHUB_PAT", "SLACK_TOKEN", "SSH_PRIVATE_KEY", "JWT_TOKEN"})
# Google API keys have no Tier 1 pattern.
_GOOGLE_KEY = re.compile(r"AIza[0-9A-Za-z_\-]{35}")
# Names written to the debug line: lower-case words only. A name can carry data too, and the
# identifier rules do not see a key (a client's key sent as a bare segment is mixed case or
# has digits) or a bare phone number, so anything else is counted, not named.
_LOGGABLE_NAME = re.compile(r"[a-z][a-z_.\-\[\]]{0,31}")

# (raw name, raw value or None when the pair had no `=`), as the client sent them.
QueryPair = Tuple[str, Optional[str]]


def forwarded_names(configured: Optional[str]) -> frozenset[str]:
    extra = {part.strip() for part in (configured or "").split(",") if part.strip()}
    return BUILTIN_QUERY_PARAMETERS | {name for name in extra if not is_credential_query_name(name)}


def query_string(pairs: List[QueryPair]) -> str:
    return "&".join(name if value is None else f"{name}={value}" for name, value in pairs)


def _value_problem(raw_value: str, profile: Optional[CompiledProfile], built_in: bool) -> Tuple[str, List[str]]:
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
        if keys or _GOOGLE_KEY.search(value):
            return "credential", sorted(keys) or ["GOOGLE_API_KEY"]
        types = identifier_entities(value, profile, token_bound=True)
    if not types and value.isdigit() and _card_shaped(value):
        types = ["CREDIT_CARD"]
    if types:
        return "personal_data", sorted(set(types))
    if built_in and not _BUILTIN_VALUE.fullmatch(value):
        return "unsafe_characters", []
    return "", []


def scan_query(
    raw_query: Optional[str], profile: Optional[CompiledProfile], virtual_key_id: str, request_id: Optional[str]
) -> List[QueryPair]:
    """The pairs of `raw_query` (the query as sent, without `?`) that may reach the provider."""
    if not raw_query or settings.QUERY_FORWARD != "allowlist":
        return []
    allowed = forwarded_names(settings.QUERY_FORWARD_ALLOW)
    forwarded: List[QueryPair] = []
    checked = 0
    over: List[str] = []
    not_listed = 0
    sample: List[str] = []
    for segment in raw_query.split("&"):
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
            over.append(name)
            continue
        checked += 1
        try:
            reason, types = _value_problem(raw_value, profile, name in BUILTIN_QUERY_PARAMETERS)
        except Exception:  # noqa: BLE001 - fail closed: a value that cannot be checked is dropped
            reason, types = "scan_failed", []
        if reason:
            AuditLogger.log_query_parameter_dropped(name, reason, types, virtual_key_id, request_id)
            continue
        forwarded.append((raw_name, raw_value if separator else None))
    if over:
        AuditLogger.log_query_parameter_dropped(
            ",".join(sorted(set(over))), "too_many", [], virtual_key_id, request_id, count=len(over)
        )
    if not_listed and logger.isEnabledFor(logging.DEBUG):
        names = [name for name in dict.fromkeys(sample) if _LOGGABLE_NAME.fullmatch(name)]
        logger.debug("Query parameters not forwarded: %d (%s)", not_listed, ", ".join(names))
    return forwarded
