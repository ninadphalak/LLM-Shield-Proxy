"""Prometheus Metrics Instrumentation for LLM-Shield-Proxy."""

from prometheus_client import Counter, Gauge, Histogram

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
        llm_shield_tokens_total = Counter(
            "llm_shield_tokens_total",
            "Total number of tokens consumed by the virtual key",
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
