"""What a log line or an audit record may say about a provider URL: scheme, host and port.

The path and the query of an upstream URL can carry a key (Gemini's `?key=`), an account or
tenant segment, or a personal value from the client's path, and user info can carry a
password. A log line names the error type, the status and the origin; never the rest.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

_UNPARSED = "<unparsed URL>"


def url_origin(url: Any) -> str:
    """`scheme://host[:port]` of `url` (a str or an httpx.URL), or a fixed placeholder."""
    try:
        parsed = url if isinstance(url, httpx.URL) else httpx.URL(str(url))
        # The ASCII (punycode) form, as httpx printed it: a log handler may not take non-ASCII.
        host = parsed.raw_host.decode("ascii")
        if not parsed.scheme or not host:
            return _UNPARSED
        if ":" in host:
            host = f"[{host}]"
        return f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
    except Exception:  # noqa: BLE001  # a log line must never fail the request
        return _UNPARSED


class _UrlOriginFilter(logging.Filter):
    """Replaces each httpx.URL argument of a record with its origin.

    httpx logs every exchange at INFO as `HTTP Request: POST <url> "HTTP/1.1 503 ..."`,
    with the full URL. This keeps the method, origin and status of that line.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and any(isinstance(arg, httpx.URL) for arg in args):
            record.args = tuple(url_origin(arg) if isinstance(arg, httpx.URL) else arg for arg in args)
        return True


_HTTPX_FILTER = _UrlOriginFilter()


def install_httpx_url_filter() -> None:
    """Attach the filter to the `httpx` logger (once; addFilter ignores a repeat)."""
    logging.getLogger("httpx").addFilter(_HTTPX_FILTER)
