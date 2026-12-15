"""Bounded label values for the proxy's Prometheus metrics.

Every label a request metric carries comes from a fixed list in this module. A request
can choose its path, its upstream host (with ALLOW_CLIENT_UPSTREAM_OVERRIDE), its model
string and its key; none of them reaches a label as sent. Each is first reduced to one of
a few dozen names, so a client cannot grow the number of time series, and a label never
carries a key, a session id, a model string or any request text.

The lists are part of the metrics contract (see website/docs/metrics-and-siem.md): a value
is added, never renamed, so dashboards and alerts keep working across releases.
"""

from __future__ import annotations

import ipaddress
import threading
from typing import Dict, FrozenSet, Optional, Tuple

# ---------------------------------------------------------------------------
# Route family: what kind of call the client made, read from the path it called
# ---------------------------------------------------------------------------

ROUTE_FAMILIES: Tuple[str, ...] = (
    "chat_completions",
    "completions",
    "responses",
    "messages",
    "embeddings",
    "models",
    "gemini_generate",
    "ollama",
    "audio",
    "images",
    "moderations",
    "files",
    "batches",
    "other",
)

# Checked in order: the first suffix or segment that matches names the family.
_SUFFIX_FAMILIES: Tuple[Tuple[str, str], ...] = (
    ("chat/completions", "chat_completions"),
    ("messages/count_tokens", "messages"),
    ("v1/messages", "messages"),
    ("completions", "completions"),
    ("embeddings", "embeddings"),
    ("moderations", "moderations"),
)
_SEGMENT_FAMILIES: Tuple[Tuple[str, str], ...] = (
    ("responses", "responses"),
    ("models", "models"),
    ("audio", "audio"),
    ("images", "images"),
    ("files", "files"),
    ("batches", "batches"),
)
_OLLAMA_ROUTES = frozenset({"api/chat", "api/generate", "api/embed", "api/embeddings", "api/tags", "api/show"})


def route_family(path: Optional[str]) -> str:
    """The family of the route the client called, from ROUTE_FAMILIES."""
    text = (path or "").strip().strip("/").lower()
    if not text:
        return "other"
    # A Gemini generate call names the model and the method in its last segment.
    last = text.rsplit("/", 1)[-1]
    if ":" in last and last.split(":", 1)[1] in {
        "generatecontent",
        "streamgeneratecontent",
        "counttokens",
        "embedcontent",
        "batchembedcontents",
    }:
        return "gemini_generate"
    if text in _OLLAMA_ROUTES:
        return "ollama"
    for suffix, family in _SUFFIX_FAMILIES:
        if text == suffix or text.endswith("/" + suffix):
            return family
    segments = text.split("/")
    for segment, family in _SEGMENT_FAMILIES:
        if segment in segments:
            return family
    return "other"


# ---------------------------------------------------------------------------
# Provider: who the request went to, read from the upstream host
# ---------------------------------------------------------------------------

PROVIDERS: Tuple[str, ...] = (
    "openai",
    "anthropic",
    "azure_openai",
    "bedrock",
    "vertex_ai",
    "gemini",
    "openrouter",
    "mistral",
    "cohere",
    "groq",
    "together",
    "deepseek",
    "fireworks",
    "xai",
    "perplexity",
    "local",
    "private_network",
    "other",
    "none",
)

# Exact host, or a genuine subdomain of it (never a bare `endswith`, which would let
# `notopenai.com` pass for `openai.com`).
_PROVIDER_DOMAINS: Tuple[Tuple[str, str], ...] = (
    ("openai.com", "openai"),
    ("anthropic.com", "anthropic"),
    ("openai.azure.com", "azure_openai"),
    ("cognitiveservices.azure.com", "azure_openai"),
    ("services.ai.azure.com", "azure_openai"),
    ("aiplatform.googleapis.com", "vertex_ai"),
    ("generativelanguage.googleapis.com", "gemini"),
    ("openrouter.ai", "openrouter"),
    ("mistral.ai", "mistral"),
    ("cohere.ai", "cohere"),
    ("cohere.com", "cohere"),
    ("groq.com", "groq"),
    ("together.xyz", "together"),
    ("together.ai", "together"),
    ("deepseek.com", "deepseek"),
    ("fireworks.ai", "fireworks"),
    ("x.ai", "xai"),
    ("perplexity.ai", "perplexity"),
)
_LOCAL_NAMES = frozenset({"localhost", "host.docker.internal", "ollama"})
_PRIVATE_SUFFIXES = (".svc", ".cluster.local", ".internal", ".local", ".lan", ".localdomain")


def _is_domain_or_subdomain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def provider_class(host: Optional[str]) -> str:
    """The provider behind an upstream host, from PROVIDERS. `none` when there is no host."""
    name = (host or "").strip().lower().rstrip(".")
    if not name:
        return "none"
    # A Host header or netloc may carry a port, and an IPv6 literal its brackets.
    if name.startswith("["):
        name = name[1:].split("]", 1)[0]
    elif name.count(":") == 1:
        name = name.split(":", 1)[0]
    # Bedrock runtime hosts are regional: bedrock-runtime.<region>.amazonaws.com and the like.
    if name.endswith(".amazonaws.com") and name.split(".", 1)[0].startswith("bedrock"):
        return "bedrock"
    # Vertex AI hosts are regional too: us-central1-aiplatform.googleapis.com. Every name
    # under googleapis.com is Google's, so the label part may carry the region.
    if name.endswith(".googleapis.com") and name.split(".", 1)[0].endswith("aiplatform"):
        return "vertex_ai"
    for domain, provider in _PROVIDER_DOMAINS:
        if _is_domain_or_subdomain(name, domain):
            return provider
    if name in _LOCAL_NAMES:
        return "local"
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        address = None
    if address is not None:
        if address.is_loopback:
            return "local"
        if address.is_private or address.is_link_local:
            return "private_network"
        return "other"
    if "." not in name or name.endswith(_PRIVATE_SUFFIXES):
        return "private_network"
    return "other"


# ---------------------------------------------------------------------------
# Status class
# ---------------------------------------------------------------------------

STATUS_CLASSES: Tuple[str, ...] = ("1xx", "2xx", "3xx", "4xx", "5xx", "error")


def status_class(status_code: Optional[int]) -> str:
    """`2xx`, `4xx` and so on; `error` when no HTTP status came back."""
    if not isinstance(status_code, int) or not 100 <= status_code <= 599:
        return "error"
    return f"{status_code // 100}xx"


# ---------------------------------------------------------------------------
# Why the proxy answered a request itself, without forwarding it
# ---------------------------------------------------------------------------

REFUSAL_REASONS: Tuple[str, ...] = (
    "unauthenticated",
    "forbidden",
    "dlp_failure",
    "blast_radius",
    "circuit_breaker",
    "canary_tripwire",
    "rate_limited",
    "scan_budget_exceeded",
    "unmapped_blob",
    "request_header_pii",
    "mcp_tool_name_pii",
    "vault_entry_limit",
    "invalid_request",
    "payload_too_large",
    "request_timeout",
    "misconfigured",
    "unavailable",
    "proxy_error",
    "other",
)

# The error `type` of the proxy's own error bodies. Only these strings become a reason; any
# other type falls back to the status code, so a label never takes a value the code did not
# write.
_ERROR_TYPE_REASONS: Dict[str, str] = {
    "authentication_error": "unauthenticated",
    "permission_denied": "forbidden",
    "security_error": "forbidden",
    "dlp_failure": "dlp_failure",
    "blast_radius_exceeded": "blast_radius",
    "circuit_breaker_tripped": "circuit_breaker",
    "rate_limit_error": "rate_limited",
    "scan_budget_exceeded": "scan_budget_exceeded",
    "unmapped_blob": "unmapped_blob",
    "request_header_pii": "request_header_pii",
    "mcp_tool_name_pii": "mcp_tool_name_pii",
    "vault_entry_limit_exceeded": "vault_entry_limit",
    "invalid_request_error": "invalid_request",
    "security_configuration_error": "misconfigured",
    "proxy_misconfiguration": "misconfigured",
    "server_error": "proxy_error",
}
_STATUS_REASONS: Dict[int, str] = {
    400: "invalid_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "invalid_request",
    405: "invalid_request",
    408: "request_timeout",
    413: "payload_too_large",
    415: "invalid_request",
    422: "invalid_request",
    429: "rate_limited",
    500: "proxy_error",
    502: "unavailable",
    503: "unavailable",
}
_REFUSAL_SET: FrozenSet[str] = frozenset(REFUSAL_REASONS)


def refusal_reason(error_type: Optional[str], status_code: Optional[int]) -> str:
    """The reason label for a request the proxy refused, from REFUSAL_REASONS."""
    if error_type:
        mapped = _ERROR_TYPE_REASONS.get(error_type.strip().lower())
        if mapped:
            return mapped
    if isinstance(status_code, int):
        return _STATUS_REASONS.get(status_code, "other")
    return "other"


def known_refusal_reason(reason: str) -> str:
    """`reason` when it is one of REFUSAL_REASONS, otherwise `other`."""
    return reason if reason in _REFUSAL_SET else "other"


# ---------------------------------------------------------------------------
# A cap on the distinct values of an open-ended label
# ---------------------------------------------------------------------------


class BoundedLabelValues:
    """Admits the first `limit` distinct values of a label; every later one reads `other`.

    For labels whose values come from configuration in normal use but from the client in
    the worst case (a BYOK key's fingerprint, a model name the provider echoed back).
    Within a process the mapping is stable: a value admitted once is always admitted. A
    limit of 0 or less admits every value, the behaviour before the cap existed.
    """

    OVERFLOW = "other"

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def __call__(self, value: Optional[str]) -> str:
        text = "" if value is None else str(value)
        if self.limit is None or self.limit <= 0:
            return text
        if text in self._seen:
            return text
        with self._lock:
            if text in self._seen:
                return text
            if len(self._seen) >= self.limit:
                return self.OVERFLOW
            self._seen.add(text)
            return text

    def reset(self) -> None:
        """Forgets every admitted value (for tests)."""
        with self._lock:
            self._seen.clear()
