"""Cross-origin replies for browser clients: CORS_ALLOWED_ORIGINS, the preflight and every reply."""

from __future__ import annotations

import re
from typing import Dict, Optional

from starlette.requests import Request
from starlette.responses import Response

from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import settings

# A browser client may send its key in any of the key headers.
_ALLOW_HEADERS = ", ".join(("Authorization", "Content-Type", *KEY_HEADERS[1:], "x-session-id"))
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
# The most header names, and characters, a page may ask for. An SDK asks for about 15.
_MAX_ASKED_HEADERS = 50
_MAX_ASKED_CHARS = 2048


def allowed_origins() -> frozenset:
    """The listed origins. A browser never sends an origin's trailing slash, so one is dropped."""
    entries = (o.strip().removesuffix("/") for o in settings.CORS_ALLOWED_ORIGINS.split(","))
    return frozenset(entry for entry in entries if entry)


def _is_allowed(request: Request, allowed: frozenset) -> bool:
    origin = request.headers.get("origin", "")
    return bool(origin) and ("*" in allowed or origin in allowed)


def _allow_headers(request: Request) -> Optional[str]:
    """The key headers and, for an allowed origin, the header names its page asks to send.

    The provider SDKs add headers of their own in a browser (`x-stainless-lang`,
    `anthropic-version`), and a browser stops the call when one of them is not allowed.
    None for a page that asks for too many: the answer then allows no header, and the browser
    reports a CORS error.
    """
    if not _is_allowed(request, allowed_origins()):
        return _ALLOW_HEADERS
    asked_text = request.headers.get("access-control-request-headers", "")
    if len(asked_text) > _MAX_ASKED_CHARS or asked_text.count(",") >= _MAX_ASKED_HEADERS:
        return None
    known = _ALLOW_HEADERS.lower().split(", ")
    asked = (name.strip() for name in asked_text.split(","))
    return ", ".join((_ALLOW_HEADERS, *(n for n in asked if _HEADER_NAME.fullmatch(n) and n.lower() not in known)))


def preflight_response(request: Request) -> Response:
    """The answer to a preflight. With CORS_ALLOWED_ORIGINS empty it allows no site; with it
    set, `apply_cors_headers` replaces the origin by the allowed one, or by none."""
    headers: Dict[str, str] = {
        "Access-Control-Allow-Origin": "null",
        "Vary": "Origin",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS, PUT, DELETE",
    }
    allow_headers = _allow_headers(request)
    if allow_headers is not None:
        headers["Access-Control-Allow-Headers"] = allow_headers
    headers["Access-Control-Max-Age"] = "86400"
    return Response(status_code=204, headers=headers)


def _route_path(request: Request) -> str:
    """The path the router matches: without the prefix a server adds with --root-path."""
    path, root = request.scope.get("path", ""), request.scope.get("root_path", "").rstrip("/")
    return path[len(root):] if root and path.startswith(root + "/") else path


def apply_cors_headers(request: Request, response: Response, own_pages: frozenset) -> Response:
    """Names the caller's origin on its reply when CORS_ALLOWED_ORIGINS lists it (`*`: any).

    A browser checks the reply itself, not only the preflight, so this runs for every reply:
    in the HTTP middleware, and in the handler of an unexpected error, which answers outside
    the middleware. A provider's own CORS headers are dropped before, where its reply is
    forwarded. Credentials (cookies) are never allowed. With the setting empty the reply is
    left as it is.

    `own_pages` are the paths where the proxy reports on itself (/metrics, /docs, health).
    They need no key by default, so no page of another site may read them, listed or not.
    """
    allowed = allowed_origins()
    if not allowed:
        return response
    if "access-control-allow-origin" in response.headers:  # the preflight's "null"
        del response.headers["access-control-allow-origin"]
    if _route_path(request) in own_pages:
        return response
    if "origin" not in (name.strip() for name in response.headers.get("vary", "").lower().split(",")):
        response.headers.add_vary_header("Origin")
    if _is_allowed(request, allowed):
        response.headers["Access-Control-Allow-Origin"] = "*" if "*" in allowed else request.headers["origin"]
    return response
