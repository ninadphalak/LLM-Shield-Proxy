"""Prometheus Metrics Instrumentation for LLM-Shield-Proxy."""

import re
import threading
from typing import Any, Dict, FrozenSet, Optional, Set, Tuple

from prometheus_client import Counter, Gauge, Histogram

OTHER_LABEL = "other"

# The characters model ids are written with (gpt-4o, meta-llama/Llama-3, ft:gpt-4o:org::id,
# claude@20240620). At least one letter, so a phone or card number is not a model name.
_MODEL_NAME = re.compile(r"(?=[^A-Za-z]*[A-Za-z])[A-Za-z0-9._\-:/@]+")
# What else those characters can spell: an email address, or a provider key. This is a rule
# for a label, not a detector: other text in those characters passes.
_NOT_A_MODEL_NAME = re.compile(r"[^/@]@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}|^sk-")
# An address the cut went through: its end is gone, so it no longer has the shape above.
_CUT_IN_AN_ADDRESS = re.compile(r"[^/@]@[A-Za-z0-9.\-]*$")
_MODEL_NAME_LENGTH = 128
# (key, model) pairs with a series of their own, two series each: 16 MB measured when full.
_MAX_TOKEN_PAIRS = 10_000


def model_label(model: Any) -> str:
    """`model` as it may be written to a metric, an audit record or telemetry: cut to 128
    characters, or "other" when it is not written like a model id. Providers and local
    servers can echo the model text a client typed."""
    if model is None or model == "":
        return "unknown"
    if not isinstance(model, str):
        return OTHER_LABEL
    name = model[:_MODEL_NAME_LENGTH]  # cut first: the checks never read a long text
    if not _MODEL_NAME.fullmatch(name) or _NOT_A_MODEL_NAME.search(name):
        return OTHER_LABEL
    if len(model) > _MODEL_NAME_LENGTH and _CUT_IN_AN_ADDRESS.search(name):
        return OTHER_LABEL
    return name


# Above any real count: a longer number, such as an SSN or a card number, is not one.
_MAX_TOKEN_COUNT = 100_000_000


def token_count(value: Any) -> Optional[int]:
    """`value` as it may be written to a metric, an audit record or telemetry: a whole number
    from 0 to 100,000,000, or None. A provider's reply can hold any JSON value where a count belongs."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_TOKEN_COUNT:
        return None
    return value


class _TokensCounter(Counter):
    """llm_shield_tokens_total, with a limit on the series that requests can create.

    A client picks the model name and, with its own provider key, the key fingerprint. The
    first METRICS_MAX_MODEL_LABELS models and METRICS_MAX_VIRTUAL_KEY_LABELS keys get their
    own series; later ones are counted as "other". Keys in VALID_VIRTUAL_KEYS always keep
    theirs. The limit lives in labels() so that every place that counts tokens has it.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self._labelvalues:
            return  # one series: prometheus_client makes each with this class too
        self._admission = threading.Lock()
        self._models: Set[str] = set()
        self._keys: Set[str] = set()
        self._pairs: Set[Tuple[str, str]] = set()
        self._configured: Tuple[FrozenSet[str], FrozenSet[str]] = (frozenset(), frozenset())

    def labels(self, *labelvalues: Any, **labelkwargs: Any) -> Any:
        if labelvalues and not labelkwargs and len(labelvalues) == len(self._labelnames):
            labelvalues, labelkwargs = (), dict(zip(self._labelnames, labelvalues))
        if "virtual_key_id" in labelkwargs and "model" in labelkwargs:
            key, model = self._admit(str(labelkwargs["virtual_key_id"]), model_label(labelkwargs["model"]))
            labelkwargs.update(virtual_key_id=key, model=model)
        return super().labels(*labelvalues, **labelkwargs)

    def inc(self, amount: Any = 1, exemplar: Optional[Dict[str, str]] = None) -> None:
        """Adds `amount` when it is a token count (see `token_count`); nothing otherwise."""
        count = token_count(amount)
        if count is not None:
            super().inc(count, exemplar)

    def _is_configured(self, key: str) -> bool:
        """Whether `key` is the fingerprint of a key in VALID_VIRTUAL_KEYS."""
        from llm_shield_proxy.core.config import _global_settings
        from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id

        keys = _global_settings.valid_virtual_keys_set
        if self._configured[0] is not keys:
            self._configured = (keys, frozenset(get_virtual_key_id(raw) for raw in keys))
        return key in self._configured[1]

    def _admit(self, key: str, model: str) -> Tuple[str, str]:
        from llm_shield_proxy.core.config import _global_settings

        max_keys = _global_settings.METRICS_MAX_VIRTUAL_KEY_LABELS
        max_models = _global_settings.METRICS_MAX_MODEL_LABELS
        with self._admission:
            if (key, model) in self._pairs:
                return key, model
            if max_models and model not in self._models and model != OTHER_LABEL:
                if len(self._models) >= max_models:
                    model = OTHER_LABEL
                else:
                    self._models.add(model)
            if max_keys and key not in self._keys and not self._is_configured(key):
                if len(self._keys) >= max_keys:
                    key = OTHER_LABEL
                else:
                    self._keys.add(key)
            if model != OTHER_LABEL and (key, model) not in self._pairs:
                if max_models and len(self._pairs) >= _MAX_TOKEN_PAIRS:
                    model = OTHER_LABEL
                else:
                    self._pairs.add((key, model))
        return key, model


llm_shield_requests_total = Counter(
    "llm_shield_requests_total",
    "Total number of HTTP proxy requests handled",
    ["status_code"],
)

llm_shield_pii_redacted_total = Counter(
    "llm_shield_pii_redacted_total",
    "Total count of PII entities redacted",
    ["entity_type"],
)

llm_shield_guard_restore_without_vault_total = Counter(
    "llm_shield_guard_restore_without_vault_total",
    (
        "Guard API restores (/v1/guard/rehydrate and each /v1/guard/rehydrate/stream step) "
        "that found no stored values for their session in this process, so the text came back "
        "unchanged. Counted without REDIS_URL only. Above zero usually means several workers or "
        "replicas, a restart or eviction: set REDIS_URL."
    ),
    ["route"],
)

llm_shield_ext_proc_listener = Gauge(
    "llm_shield_ext_proc_listener",
    (
        "State of the Envoy ext_proc listener since startup: 1 for the current state, 0 for "
        "the others. not_installed and not_started mean an Envoy that points at this proxy "
        "gets no answer from it; alert on them where Envoy uses ext_proc."
    ),
    ["state"],
)

llm_shield_sse_active_streams = Gauge(
    "llm_shield_sse_active_streams",
    "Number of active SSE streaming responses currently being rehydrated",
)

llm_shield_sse_sibling_paths_evicted_total = Counter(
    "llm_shield_sse_sibling_paths_evicted_total",
    (
        "Total sibling JSON paths dropped from a stream's bounded cross-event tail map. "
        "An evicted path loses its memory of what it already emitted, so a value split "
        "across events on that path stops being detectable: nonzero means a stream "
        "carried more distinct sibling paths than the cap, and coverage was reduced "
        "rather than memory grown. Alert on nonzero."
    ),
)

llm_shield_latency_seconds_bucket = Histogram(
    "llm_shield_latency_seconds",
    "End-to-end request processing latency in seconds",
)

try:
    from prometheus_client import REGISTRY
    if "llm_shield_tokens_total" in REGISTRY._names_to_collectors:
        llm_shield_tokens_total: Counter = REGISTRY._names_to_collectors["llm_shield_tokens_total"]  # type: ignore
    else:
        llm_shield_tokens_total = _TokensCounter(
            "llm_shield_tokens_total",
            "Total number of tokens consumed by the virtual key. A model or key past "
            "METRICS_MAX_MODEL_LABELS or METRICS_MAX_VIRTUAL_KEY_LABELS, and a model that is not "
            "written like a model id, is counted as other",
            ["virtual_key_id", "model", "type"],
        )
except ValueError:
    pass

llm_shield_vault_refresh_errors_total = Counter(
    "llm_shield_vault_refresh_errors_total",
    "Total number of background Vault secret refresh errors",
)

audit_events_dropped_total = Counter(
    "audit_events_dropped_total",
    "Total number of audit/WORM log records dropped because a sink queue was full (compliance-relevant: alert on nonzero)",
    ["sink"],
)

llm_shield_access_refused_total = Counter(
    "llm_shield_access_refused_total",
    (
        "Requests refused because of their key, by route and reason (no_key, unknown_key, "
        "key_without_role). Counts every one; ACCESS_REFUSED audit records are limited to 60 a "
        "minute per process and 5 per key."
    ),
    ["route", "reason"],
)

shield_proxy_tokens_saved_total = Counter(
    "shield_proxy_tokens_saved_total",
    "Total prompt and completion tokens saved via local masking/caching",
    ["model", "tenant_id"]
)

# PDF and Word documents read under DOCUMENT_SCAN (engines/document_scan.py). kind: pdf or
# docx. outcome: clean (nothing found, sent as it was), redacted (replaced by its redacted
# text), refused_pii (DOCUMENT_SCAN=block), unreadable_refused, unreadable_forwarded.
llm_shield_documents_scanned_total = Counter(
    "llm_shield_documents_scanned_total",
    "PDF and Word documents in requests read by DOCUMENT_SCAN, by format and outcome",
    ["kind", "outcome"],
)

# Per-session scan cache (SCAN_CACHE_ENABLED). Fixed label sets only: never a session id, key or text.
SCAN_CACHE_SKIP_REASONS = ("reload", "incomplete", "too_large", "mismatch", "offset")
SCAN_CACHE_EVICT_REASONS = ("size", "expired")

llm_shield_scan_cache_hits_total = Counter(
    "llm_shield_scan_cache_hits_total",
    "Strings of request text whose scan was answered from the session scan cache",
)

llm_shield_scan_cache_misses_total = Counter(
    "llm_shield_scan_cache_misses_total",
    "Strings of request text looked up in the session scan cache and scanned in full",
)

llm_shield_scan_cache_stores_skipped_total = Counter(
    "llm_shield_scan_cache_stores_skipped_total",
    (
        "Scans of request text that were not stored in the session scan cache. reload: the "
        "detector settings changed during the request. incomplete: a detector did not run in "
        "full. too_large: one entry is larger than SCAN_CACHE_MAX_BYTES. mismatch: a found span "
        "did not match the text at its offsets. offset: an offset did not fit the entry format."
    ),
    ["reason"],
)

llm_shield_scan_cache_evictions_total = Counter(
    "llm_shield_scan_cache_evictions_total",
    (
        "Entries dropped from the session scan cache. size: least recently used, to stay under "
        "SCAN_CACHE_MAX_BYTES. expired: unused for SESSION_TTL_SECONDS. A high size rate means "
        "SCAN_CACHE_MAX_BYTES is too small for the sessions in use."
    ),
    ["reason"],
)

llm_shield_scan_cache_bytes = Gauge(
    "llm_shield_scan_cache_bytes",
    "Accounted size in bytes of the session scan cache of this process",
)

llm_shield_scan_cache_entries = Gauge(
    "llm_shield_scan_cache_entries",
    "Number of entries in the session scan cache of this process",
)

for _reason in SCAN_CACHE_SKIP_REASONS:
    llm_shield_scan_cache_stores_skipped_total.labels(reason=_reason)
for _reason in SCAN_CACHE_EVICT_REASONS:
    llm_shield_scan_cache_evictions_total.labels(reason=_reason)
