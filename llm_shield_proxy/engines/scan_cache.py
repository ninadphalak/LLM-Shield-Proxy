"""Per-session cache of detector results for request text (SCAN_CACHE_ENABLED).

A coding agent sends the whole conversation again on every turn, so the proxy scanned the
same strings again on every turn. With the cache on, a provider-route request with
X-Session-ID keeps, for each string it scanned, where the detectors found something: span
offsets, entity type names, and how many detections REDACTION_ALLOW_VALUES kept per type.
Never the text, a value or a token. On a hit the matched text is read from the request
itself and every value is minted through the live vault, so the output is the output of a
scan: vault TTL, the entry cap, Redis and every masking mode behave as without the cache.

An entry's key is a keyed BLAKE2b-256 digest of the virtual key, the session id, a
fingerprint of everything detection depends on, and the text. The key of the digest is a
random secret of this process. One session never hits another session's entries, and a
change to the profile, a detector setting, the role, the masking mode or the version gives
new keys; old entries are never hit again and age out.

The cache is opened by `session_scope` around the request walk of the provider routes only
(engines/request_scan.py) and read by `PIIEngine.redact_text_counted`.
"""

from __future__ import annotations

import contextvars
import hashlib
import os
import struct
import sys
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Iterator, Optional, Tuple

from llm_shield_proxy.core.config import _global_settings, request_policy_ctx, settings
from llm_shield_proxy.observability import metrics

FORMAT = 1
# A shorter string costs less to scan than an entry costs to keep.
MIN_CHARS = 32
# Accounted bytes, within about 1 % of what tracemalloc measures (tests/test_session_scan_cache.py):
# the key, the entry and its place in the LRU, then per span two packed offsets and a type
# reference, and per allowed-value count a (type, number) pair.
ENTRY_BYTES = 400
SPAN_BYTES = 20
COUNT_BYTES = 128

# Every setting the detectors read for request text (PIIEngine.detect_spans and its helpers).
# tests/test_session_scan_cache.py records the settings a scan reads and fails on one missing here.
DETECTOR_SETTINGS = (
    "ENABLE_TIER2_ENTROPY",
    "SHANNON_MIN_LENGTH",
    "SHANNON_ENTROPY_THRESHOLD",
    "SYNTAX_HASHES",
    "REDACT_LOOKALIKES",
    "DETECT_IPV6_ADDRESSES",
    "DETECT_PASSWORDS",
    "DETECT_EU_IDS",
    "DETECT_LABELED_SECRETS",
    "DETECT_DATES_OF_BIRTH",
    "DETECT_VAT_NUMBERS",
    "DETECT_POSTAL_ADDRESSES",
    "DETECT_EUROPEAN_ADDRESSES",
    "REDACTION_ALLOW_VALUES",
    "DETECT_OTHER_EU_VAT_NUMBERS",
    "REDACTION_DISABLED_TYPES",
    "DETECT_NATIONAL_PHONES",
    "ENABLE_TIER3_ONNX_NER",
    "DETECT_ID_DOCUMENTS",
    "ONNX_MODEL_PATH",
    "ONNX_MAX_WINDOWS_PER_TEXT",
    "ENABLE_RESPONSE_PII_REDACTION",  # with it on, an entry also holds what is sent as written
)

_SECRET = os.urandom(32)  # never logged or stored; a restart empties the cache anyway
try:
    _VERSION = version("llm-shield-proxy")
except PackageNotFoundError:  # pragma: no cover - a source tree that was not installed
    _VERSION = "unknown"

Spans = Tuple[Tuple[int, int, str], ...]
Counts = Tuple[Tuple[str, int], ...]


def _now() -> float:
    return time.monotonic()


def skipped(reason: str) -> None:
    """A scan that was not stored. `reason` is one of metrics.SCAN_CACHE_SKIP_REASONS."""
    metrics.llm_shield_scan_cache_stores_skipped_total.labels(reason=reason).inc()


class ScanCache:
    """One LRU per process: key -> (packed offsets, type names, allowed counts, accounted
    bytes, last use). Offsets are packed so an entry costs about what it is accounted at.

    Scans run in the executor's threads, so two requests of one session can use it at once.
    Every access is O(1) under one lock.
    """

    def __init__(self) -> None:
        self._entries: "OrderedDict[bytes, Tuple[bytes, Tuple[str, ...], Counts, int, float]]" = OrderedDict()
        self._lock = threading.Lock()
        self.size = 0
        self.hits = 0
        self.misses = 0

    def _publish(self) -> None:
        metrics.llm_shield_scan_cache_bytes.set(self.size)
        metrics.llm_shield_scan_cache_entries.set(len(self._entries))

    def get(self, key: bytes) -> Optional[Tuple[Spans, Counts]]:
        now = _now()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and now - entry[4] > int(_global_settings.SESSION_TTL_SECONDS):
                del self._entries[key]
                self.size -= entry[3]
                entry = None
                metrics.llm_shield_scan_cache_evictions_total.labels(reason="expired").inc()
                self._publish()
            if entry is None:
                self.misses += 1
                metrics.llm_shield_scan_cache_misses_total.inc()
                return None
            self._entries[key] = (*entry[:4], now)
            self._entries.move_to_end(key)
            self.hits += 1
            metrics.llm_shield_scan_cache_hits_total.inc()
        offsets, types, allowed = entry[0], entry[1], entry[2]
        return tuple((start, end, t) for (start, end), t in zip(struct.iter_unpack("<II", offsets), types)), allowed

    def put(self, key: bytes, spans: Spans, allowed: Counts) -> None:
        limit = int(_global_settings.SCAN_CACHE_MAX_BYTES)
        ttl = int(_global_settings.SESSION_TTL_SECONDS)
        size = ENTRY_BYTES + SPAN_BYTES * len(spans) + COUNT_BYTES * len(allowed)
        if size > limit:
            skipped("too_large")
            return
        try:
            offsets = struct.pack(f"<{2 * len(spans)}I", *(n for start, end, _t in spans for n in (start, end)))
        except struct.error:  # an offset past 4 GiB characters: not stored
            skipped("offset")
            return
        types = tuple(sys.intern(t) for _start, _end, t in spans)
        now = _now()
        with self._lock:
            old = self._entries.pop(key, None)
            if old is not None:
                self.size -= old[3]
            self._entries[key] = (offsets, types, allowed, size, now)
            self.size += size
            # Least recently used first; that is also the order of last use, so expired
            # entries are at the front.
            while self._entries:
                oldest, entry = next(iter(self._entries.items()))
                expired = now - entry[4] > ttl
                if self.size <= limit and not expired:
                    break
                del self._entries[oldest]
                self.size -= entry[3]
                metrics.llm_shield_scan_cache_evictions_total.labels(reason="expired" if expired else "size").inc()
            self._publish()


cache = ScanCache()


class Scope:
    """The cache of one request: its session's key prefix, the profile it was opened for, and
    the detector state its key was made from."""

    __slots__ = ("cache", "profile", "_prefix", "_state", "_closed", "incomplete")

    def __init__(self, scan_cache: ScanCache, profile: Any, prefix: Any, state: Tuple[Any, ...]) -> None:
        self.cache = scan_cache
        self.profile = profile
        self._prefix = prefix
        self._state = state
        self._closed = False
        # Set by a scan that did not run in full (a failed NER inference): not stored.
        self.incomplete = False

    def unchanged(self) -> bool:
        """False from the first time the detector state differs from the one the key was made
        from (a settings reload during the walk), and for the rest of the request: the scope
        is then closed, nothing is read from or stored in the cache, and every string is
        scanned with the settings in force."""
        # Tuple equality checks identity first, item by item, so an unchanged state costs no deep compare.
        if not self._closed and _detector_state() != self._state:
            self._closed = True
        return not self._closed

    def key(self, text: str) -> bytes:
        digest = self._prefix.copy()
        digest.update(text.encode("utf-8", "surrogatepass"))
        return digest.digest()


_scope: contextvars.ContextVar[Optional[Scope]] = contextvars.ContextVar("scan_cache_scope", default=None)


def current() -> Optional[Scope]:
    return _scope.get()


def scan_incomplete() -> None:
    """Called by a scan that produced less than it should have; its result is not stored."""
    scope = _scope.get()
    if scope is not None:
        scope.incomplete = True


def _detector_state() -> Tuple[Any, ...]:
    """What a reload can change under a running walk: the settings values (settings.reload()
    replaces them in one piece), the engine's type names and threshold, and the value of
    every detector setting as this request reads it."""
    from llm_shield_proxy.engines.pii_engine import pii_engine

    # What `settings.NAME` returns (the role's value, else the process value), read straight
    # from the two dicts: this runs for every string the cache is asked about.
    role = request_policy_ctx.get() or {}
    values = vars(_global_settings)
    return (
        values,
        pii_engine.entity_types,
        pii_engine.entropy_threshold,
        *(role[name] if name in role else values[name] for name in DETECTOR_SETTINGS),
    )


def state_digest(state: Tuple[Any, ...]) -> str:
    """The same for the same `_detector_state` in every process."""
    return hashlib.blake2b(repr((sorted(state[1]), *state[2:])).encode("utf-8", "surrogatepass"), digest_size=8).hexdigest()


def _fingerprint(profile: Any, masking_mode: Any) -> bytes:
    """A digest of everything the detectors' result depends on, besides the text."""
    from llm_shield_proxy.engines.pii_engine import pii_engine

    patterns = tuple(
        (
            entity_type,
            type(pattern).__name__,
            getattr(pattern, "pattern", None),
            getattr(pattern, "flags", None),
            getattr(pattern, "needs", None),
            getattr(getattr(pattern, "anchor", None), "pattern", None),
            getattr(pattern, "back", None),
        )
        for entity_type, pattern in profile.tier1_patterns
    )
    role = request_policy_ctx.get() or {}
    parts = (
        FORMAT,
        _VERSION,
        profile.name,
        patterns,
        sorted(profile.tier3_ner_entities),
        tuple(repr(getattr(settings, name)) for name in DETECTOR_SETTINGS),
        pii_engine.enable_tier2,
        pii_engine.enable_tier3,
        pii_engine.entropy_threshold,
        pii_engine.name_redaction_active,
        sorted(pii_engine.entity_types),
        # Any role change gives new keys, even one that does not touch detection.
        repr(sorted(role.items(), key=lambda item: str(item[0]))),
        str(masking_mode),
    )
    return hashlib.blake2b(repr(parts).encode("utf-8", "surrogatepass"), digest_size=32).digest()


@contextmanager
def session_scope(virtual_key_id: str, session_id: Optional[str], profile: Any, masking_mode: Any) -> Iterator[None]:
    """Opens the cache for one request's walk, when SCAN_CACHE_ENABLED (the role's value) is
    on, SCAN_CACHE_MAX_BYTES is not 0 and the request has a session id. Otherwise closes it
    for the walk, so a nested walk never uses an outer request's scope."""
    scope = None
    if session_id and profile is not None and settings.SCAN_CACHE_ENABLED and int(_global_settings.SCAN_CACHE_MAX_BYTES):
        state = _detector_state()  # before the fingerprint: a reload in between is then seen at store time
        prefix = hashlib.blake2b(key=_SECRET, digest_size=32)
        for part in (virtual_key_id, session_id):
            data = part.encode("utf-8", "surrogatepass")
            prefix.update(len(data).to_bytes(8, "big") + data)
        prefix.update(_fingerprint(profile, masking_mode))
        scope = Scope(cache, profile, prefix, state)
    token = _scope.set(scope)
    try:
        yield
    finally:
        _scope.reset(token)
