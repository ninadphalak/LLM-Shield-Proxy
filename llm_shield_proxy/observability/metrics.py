"""Prometheus Metrics Instrumentation for LLM-Shield-Proxy."""

from typing import Optional

from prometheus_client import Counter, Gauge, Histogram

from llm_shield_proxy.observability.metric_labels import BoundedLabelValues

# Every label below takes its values from a fixed list (observability/metric_labels.py) or a
# capped set (BoundedLabelValues). Names are never renamed: dashboards and the chart's alert
# rules depend on them. New labels are added after the existing ones.

# Buckets for calls to a language model: a short embedding call answers in tens of
# milliseconds, a long completion in minutes.
LLM_LATENCY_BUCKETS = (0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0)

llm_shield_requests_total = Counter(
    "llm_shield_requests_total",
    (
        "Total number of HTTP proxy requests handled. route is the family of the route the "
        "client called (chat_completions, messages, embeddings ...), provider the provider "
        "of the upstream host the request was bound for (none when the proxy answered before "
        "it chose one)"
    ),
    ["status_code", "route", "provider"],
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
    (
        "End-to-end request processing latency in seconds, until the response headers are "
        "ready (for a stream, see llm_shield_stream_ttfb_seconds for the first byte)"
    ),
    ["route", "provider"],
)

llm_shield_upstream_latency_seconds = Histogram(
    "llm_shield_upstream_latency_seconds",
    (
        "Time from sending one attempt to the provider until its response headers arrived "
        "(status_class 2xx..5xx) or the attempt failed without a response (status_class "
        "error). Each retry and failover attempt is observed on its own; the proxy's own "
        "scanning time is not included"
    ),
    ["provider", "route", "status_class"],
    buckets=LLM_LATENCY_BUCKETS,
)

llm_shield_stream_ttfb_seconds = Histogram(
    "llm_shield_stream_ttfb_seconds",
    (
        "Time from the proxy receiving a streamed request until the first byte of the "
        "streamed reply was handed to the client: the time to first token a client sees, "
        "including scanning, the provider's own time to first byte and rehydration"
    ),
    ["route", "provider"],
    buckets=LLM_LATENCY_BUCKETS,
)

llm_shield_requests_refused_total = Counter(
    "llm_shield_requests_refused_total",
    (
        "Requests the proxy answered itself with an error, without the provider answering "
        "them: a security refusal (dlp_failure, blast_radius, forbidden, request_header_pii, "
        "unmapped_blob ...), an authentication failure or an invalid request. reason is from "
        "a fixed list; see website/docs/metrics-and-siem.md"
    ),
    ["reason", "route"],
)

try:
    from prometheus_client import REGISTRY
    if "llm_shield_tokens_total" in REGISTRY._names_to_collectors:
        llm_shield_tokens_total: Counter = REGISTRY._names_to_collectors["llm_shield_tokens_total"]  # type: ignore
    else:
        llm_shield_tokens_total = Counter(
            "llm_shield_tokens_total",
            (
                "Total number of tokens consumed by the virtual key. virtual_key_id is the key's "
                "fingerprint, never the key. Past METRICS_MAX_VIRTUAL_KEY_LABELS distinct keys or "
                "METRICS_MAX_MODEL_LABELS distinct models in one process, further ones read other"
            ),
            ["virtual_key_id", "model", "type"],
        )
except ValueError:
    pass


def _label_limit(name: str, default: int) -> int:
    try:
        from llm_shield_proxy.core.config import settings

        return int(getattr(settings, name, default))
    except Exception:
        return default


_token_key_labels = BoundedLabelValues(_label_limit("METRICS_MAX_VIRTUAL_KEY_LABELS", 500))
_token_model_labels = BoundedLabelValues(_label_limit("METRICS_MAX_MODEL_LABELS", 200))


def record_tokens(virtual_key_id: str, model: Optional[str], prompt_tokens: int, completion_tokens: int) -> None:
    """Counts a reply's prompt and completion tokens on llm_shield_tokens_total.

    The key fingerprint and the model name are capped (BoundedLabelValues): a BYOK client
    brings a new fingerprint with every key and a provider can echo any model string, and
    neither may grow the number of series without bound. Raises what the counter raises; the
    caller logs it.
    """
    counter = llm_shield_tokens_total
    key = _token_key_labels(virtual_key_id)
    mdl = _token_model_labels(model if model is not None else "unknown")
    counter.labels(virtual_key_id=key, model=mdl, type="prompt").inc(prompt_tokens)
    counter.labels(virtual_key_id=key, model=mdl, type="completion").inc(completion_tokens)

llm_shield_vault_refresh_errors_total = Counter(
    "llm_shield_vault_refresh_errors_total",
    "Total number of background Vault secret refresh errors",
)

audit_events_dropped_total = Counter(
    "audit_events_dropped_total",
    (
        "Total number of audit/WORM log records dropped because a sink queue was full, or a "
        "SIEM sink gave up on them after its retries (compliance-relevant: alert on nonzero). "
        "sink is stdout_queue, worm_chain_queue, siem_queue or siem_delivery"
    ),
    ["sink"],
)

llm_shield_audit_siem_events_total = Counter(
    "llm_shield_audit_siem_events_total",
    (
        "Audit records the SIEM sink (AUDIT_SIEM_SINK) handled. outcome: sent (the receiver "
        "acknowledged them), retried (a send failed and was tried again), dropped (counted in "
        "audit_events_dropped_total too)"
    ),
    ["sink", "outcome"],
)

llm_shield_audit_siem_queue_depth = Gauge(
    "llm_shield_audit_siem_queue_depth",
    "Audit records waiting in the SIEM sink's queue of this process",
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
