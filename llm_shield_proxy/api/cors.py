"""Cross-origin replies for browser clients: CORS_ALLOWED_ORIGINS, the preflight and every reply."""

from __future__ import annotations

import re

from starlette.requests import Request
from starlette.responses import Response

from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import settings

# A browser client may send its key in any of the key headers.
_ALLOW_HEADERS = ", ".join(("Authorization", "Content-Type", *KEY_HEADERS[1:], "x-session-id"))
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


def allowed_origins() -> frozenset:
    return frozenset(o.strip() for o in settings.CORS_ALLOWED_ORIGINS.split(",") if o.strip())


def _is_allowed(request: Request, allowed: frozenset) -> bool:
    origin = request.headers.get("origin", "")
    return bool(origin) and ("*" in allowed or origin in allowed)


def _allow_headers(request: Request) -> str:
    """The key headers and, for an allowed origin, the header names its page asks to send.

    The provider SDKs add headers of their own in a browser (`x-stainless-lang`,
    `anthropic-version`), and a browser stops the call when one of them is not allowed.
    """
    if not _is_allowed(request, allowed_origins()):
        return _ALLOW_HEADERS
    known = _ALLOW_HEADERS.lower().split(", ")
    asked = (name.strip() for name in request.headers.get("access-control-request-headers", "").split(","))
    return ", ".join((_ALLOW_HEADERS, *(n for n in asked if _HEADER_NAME.fullmatch(n) and n.lower() not in known)))


def preflight_response(request: Request) -> Response:
    """The answer to a preflight. With CORS_ALLOWED_ORIGINS empty it allows no site; with it
    set, `apply_cors_headers` replaces the origin by the allowed one, or by none."""
    return Response(
        status_code=204,
        headers={
            "Access-Control-Allow-Origin": "null",
            "Vary": "Origin",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS, PUT, DELETE",
            "Access-Control-Allow-Headers": _allow_headers(request),
            "Access-Control-Max-Age": "86400",
        },
    )


def apply_cors_headers(request: Request, response: Response) -> Response:
    """Names the caller's origin on its reply when CORS_ALLOWED_ORIGINS lists it (`*`: any).

    A browser checks the reply itself, not only the preflight, so this runs for every reply:
    in the HTTP middleware, and in the handler of an unexpected error, which answers outside
    the middleware. A provider's own allow headers never decide. Credentials (cookies) are
    never allowed. With the setting empty the reply is left as it is.
    """
    allowed = allowed_origins()
    if not allowed:
        return response
    for name in ("access-control-allow-origin", "access-control-allow-credentials"):
        if name in response.headers:
            del response.headers[name]
    if "origin" not in (name.strip() for name in response.headers.get("vary", "").lower().split(",")):
        response.headers.add_vary_header("Origin")
    if _is_allowed(request, allowed):
        response.headers["Access-Control-Allow-Origin"] = "*" if "*" in allowed else request.headers["origin"]
    return response
