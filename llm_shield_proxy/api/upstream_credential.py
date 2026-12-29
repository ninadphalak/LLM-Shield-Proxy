"""The header that carries the provider key the proxy adds.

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
  `.cognitiveservices.azure.com`, or ends with `.services.ai.azure.com` (Azure AI Foundry) and
  the forwarded path starts with `/openai/`, or the forwarded path has `/openai/deployments/`;
- `Authorization: Bearer` everywhere else, as in 1.9.0. An Anthropic host keeps its own
  handling (the key moves to `x-api-key` later on the request path).

UPSTREAM_KEY_HEADER=authorization sends `Authorization: Bearer` everywhere, as 1.9.0 did.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional
from urllib.parse import urlsplit

from llm_shield_proxy.adapters.provider_factory import is_anthropic_api, is_anthropic_host
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.streaming.native_formats import GEMINI, native_reply_format

BEARER = "authorization"
GEMINI_KEY_HEADER = "x-goog-api-key"
AZURE_KEY_HEADER = "api-key"
_GEMINI_HOST = "generativelanguage.googleapis.com"
_VERTEX_HOST_SUFFIX = "aiplatform.googleapis.com"
_AZURE_HOST_SUFFIXES = (".openai.azure.com", ".cognitiveservices.azure.com")
# Azure AI Foundry. Its Azure OpenAI routes (/openai/...) read api-key; its project and agent
# routes take a Microsoft Entra token as Bearer, so the rest of the host keeps Bearer.
_FOUNDRY_HOST_SUFFIX = ".services.ai.azure.com"
# Every header a client or the proxy puts an API key in, in the order the proxy reads a client
# key. The request path, the failover, the error relay, AIR_GAPPED_MODE, the CORS preflight
# answer and /v1/guard/* all use this list.
KEY_HEADERS = (BEARER, "x-api-key", GEMINI_KEY_HEADER, AZURE_KEY_HEADER)
_OTHER_KEY_HEADERS = KEY_HEADERS[1:]
# The header for a proxy key only. When it has a value, that value is the client's key on every
# route and KEY_HEADERS are not read, so `Authorization` is free for the token of the agent
# identity check. The request scan removes it, like every X-Shield-* header, before forwarding.
VIRTUAL_KEY_HEADER = "x-shield-virtual-key"
# The two calls of https://api.anthropic.com that Claude Code's claude.ai login may go to.
_LOGIN_PATHS = frozenset({"/v1/messages", "/v1/messages/count_tokens"})


def carries_claude_login(headers: Mapping[str, Any], target_url: str) -> bool:
    """The request keeps its own `Authorization`: a claude.ai login on its way to Anthropic.

    The caller has already matched the key in X-Shield-Virtual-Key. Claude Code marks a request
    that uses a login with an `oauth-` entry in `anthropic-beta`, which Anthropic needs too.
    """
    return (
        settings.ANTHROPIC_LOGIN_PASSTHROUGH
        and not settings.AIR_GAPPED_MODE
        and is_anthropic_api(target_url)
        and urlsplit(target_url).path in _LOGIN_PATHS
        and _has_login(headers)
    )


def _has_login(headers: Mapping[str, Any]) -> bool:
    return str(headers.get(BEARER, "")).startswith("Bearer ") and any(
        entry.strip().startswith("oauth-") for entry in str(headers.get("anthropic-beta", "")).split(",")
    )


def no_usable_login_message(headers: Mapping[str, Any], key_name: str, path: str) -> str:
    """Why a request under ANTHROPIC_LOGIN_PASSTHROUGH is refused, and what to do. Holds its path and no other value."""
    if _has_login(headers):
        return (
            "A claude.ai login is sent to https://api.anthropic.com only, for /v1/messages and "
            f"/v1/messages/count_tokens, and not in air-gapped mode. For this request to {path[:200]}, set {key_name} for the proxy."
        )
    got = "no claude.ai login"
    if headers.get("x-api-key"):
        got = "an API key (from a Claude Console account or an apiKeyHelper), not a claude.ai login"
    return (
        f"The proxy received {got} with the request to {path[:200]}, and it has no provider key of its own. Sign in to Claude Code with a "
        f"claude.ai account (/login), or set {key_name} for the proxy."
    )


def provider_key_header(host: Optional[str], path: str) -> str:
    """The header the provider at `host` reads an API key from, for the forwarded `path`."""
    if settings.UPSTREAM_KEY_HEADER != "auto":
        return BEARER
    name = (host or "").strip().lower().rstrip(".")
    if is_anthropic_host(name):
        return BEARER
    segments = path.strip("/").split("/")
    if name.endswith(_AZURE_HOST_SUFFIXES) or "/openai/deployments/" in path:
        return AZURE_KEY_HEADER
    if name.endswith(_FOUNDRY_HOST_SUFFIX) and segments[0] == "openai":
        return AZURE_KEY_HEADER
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
