"""The header that carries the provider key the proxy adds, and a Gemini key sent as `?key=`.

The key is the one the proxy holds: a virtual key's provider key, the key
OVERRIDE_CLIENT_AUTH injects, or FALLBACK_API_KEY on a failover. Under
UPSTREAM_KEY_HEADER=auto (the default) it goes in:

- `x-goog-api-key` for the Gemini API: the forwarded path is a Gemini generate route
  (`native_reply_format`: `:generateContent`, `:streamGenerateContent`) on any host but
  Vertex AI (a host ending in `aiplatform.googleapis.com`, or a Vertex resource path with
  `/projects/` and `/locations/` segments, as behind Private Service Connect or a gateway;
  Vertex AI takes an OAuth token), or the upstream host is
  `generativelanguage.googleapis.com` and the forwarded path has no `openai` segment (Google's
  OpenAI-compatible endpoint reads `Authorization: Bearer`);
- `api-key` for Azure OpenAI: the upstream host ends with `.openai.azure.com` or
  `.cognitiveservices.azure.com`, or the forwarded path has `/openai/deployments/`;
- `Authorization: Bearer` everywhere else, as in 1.9.0. An Anthropic host keeps its own
  handling (the key moves to `x-api-key` later on the request path).

UPSTREAM_KEY_HEADER=authorization sends `Authorization: Bearer` everywhere, as 1.9.0 did.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
from urllib.parse import unquote_plus

from llm_shield_proxy.adapters.provider_factory import is_anthropic_host
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.streaming.native_formats import GEMINI, native_reply_format

BEARER = "authorization"
GEMINI_KEY_HEADER = "x-goog-api-key"
AZURE_KEY_HEADER = "api-key"
_GEMINI_HOST = "generativelanguage.googleapis.com"
_VERTEX_HOST_SUFFIX = "aiplatform.googleapis.com"
_AZURE_HOST_SUFFIXES = (".openai.azure.com", ".cognitiveservices.azure.com")
_OTHER_KEY_HEADERS = ("x-api-key", GEMINI_KEY_HEADER, AZURE_KEY_HEADER)


def provider_key_header(host: Optional[str], path: str) -> str:
    """The header the provider at `host` reads an API key from, for the forwarded `path`."""
    if settings.UPSTREAM_KEY_HEADER != "auto":
        return BEARER
    name = (host or "").strip().lower().rstrip(".")
    if is_anthropic_host(name):
        return BEARER
    if name.endswith(_AZURE_HOST_SUFFIXES) or "/openai/deployments/" in path:
        return AZURE_KEY_HEADER
    segments = path.strip("/").split("/")
    if name.endswith(_VERTEX_HOST_SUFFIX) or ("projects" in segments and "locations" in segments):
        return BEARER
    if name == _GEMINI_HOST:
        return BEARER if "openai" in segments else GEMINI_KEY_HEADER
    return GEMINI_KEY_HEADER if native_reply_format(path) == GEMINI else BEARER


def put_provider_key(headers: Dict[str, Any], key: str, header: str) -> None:
    """Puts `key` in `header` as the request's only credential.

    The Bearer case keeps 1.9.0's order of operations, so those requests are unchanged byte
    for byte.
    """
    if header == BEARER:
        headers[BEARER] = f"Bearer {key}"
    else:
        headers.pop(BEARER, None)
        headers[header] = key
    for name in _OTHER_KEY_HEADERS:
        if name != header:
            headers.pop(name, None)


def take_query_key(raw_query: bytes) -> Tuple[bytes, Optional[str]]:
    """The query without its `key` pairs, and the first `key` value (None when there is none).

    Google's API takes its key as `?key=`. A credential never travels in a forwarded query,
    so the pairs are removed here, before the query is scanned, logged or forwarded.
    A value that is not printable ASCII cannot be a header value (the HTTP client would
    refuse it and could log it at DEBUG), so it is returned as "": no key.
    """
    if not raw_query:
        return raw_query, None
    kept = []
    found: Optional[str] = None
    for segment in raw_query.split(b"&"):
        raw_name, _, raw_value = segment.partition(b"=")
        if unquote_plus(raw_name.decode("latin-1")) == "key":
            if found is None:
                found = unquote_plus(raw_value.decode("latin-1"), encoding="utf-8", errors="replace").strip()
            continue
        kept.append(segment)
    if found is None:
        return raw_query, None
    if not (found.isascii() and found.isprintable()):
        found = ""
    return b"&".join(kept), found
