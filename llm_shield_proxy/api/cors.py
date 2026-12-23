"""Cross-origin replies for browser clients: CORS_ALLOWED_ORIGINS, the preflight and every reply."""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import Response

from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from llm_shield_proxy.core.config import settings

# A browser client may send its key in any of the key headers.
_ALLOW_HEADERS = ", ".join(("Authorization", "Content-Type", *KEY_HEADERS[1:], "x-session-id"))


def allowed_origins() -> frozenset:
    return frozenset(o.strip() for o in settings.CORS_ALLOWED_ORIGINS.split(",") if o.strip())


def preflight_response() -> Response:
    """The answer to a preflight. With CORS_ALLOWED_ORIGINS empty it allows no site; with it
    set, `apply_cors_headers` replaces the origin by the allowed one, or by none."""
    return Response(
        status_code=204,
        headers={
            "Access-Control-Allow-Origin": "null",
            "Vary": "Origin",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS, PUT, DELETE",
            "Access-Control-Allow-Headers": _ALLOW_HEADERS,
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
    origin = request.headers.get("origin", "")
    if origin and ("*" in allowed or origin in allowed):
        response.headers["Access-Control-Allow-Origin"] = "*" if "*" in allowed else origin
    return response
