"""What a log line or an audit record may say about a provider URL and about an error.

The path and the query of an upstream URL can carry a key (Gemini's `?key=`), an account or
tenant segment, or a personal value from the client's path, and user info can carry a
password. A log line names the error type, the status and the origin; never the rest.

An exception message can quote request or reply text, and a formatted traceback ends with
the message. A log line names the type and where it was raised; never the message.
"""

from __future__ import annotations

import logging
import re
import traceback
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


# The innermost frames: where the error was raised, not the server's own frames above it.
_FRAME_LIMIT = 20


def error_frames(exc: BaseException) -> str:
    """`file:line in function` for each frame of `exc`: no message and no source lines."""
    try:
        summary = traceback.StackSummary.extract(
            traceback.walk_tb(exc.__traceback__),
            limit=-_FRAME_LIMIT,
            lookup_lines=False,
        )
    except Exception:  # noqa: BLE001
        return "<traceback unavailable>"
    if not summary:
        return "<no frames>"
    return "\n".join(f"  {frame.filename}:{frame.lineno} in {frame.name}" for frame in summary)


# How uvicorn begins its record of an app that failed in start-up or shutdown.
_START_UP_FAILURE = "Exception in 'lifespan' protocol"


class _ErrorTypeFilter(logging.Filter):
    """Replaces a record's traceback with the error's type name and frames.

    The web server, asyncio and the gRPC server log an error that leaves a handler or a
    task with its full traceback. A server start-up error is left as it is: it is raised
    before any request is read, and its text says what to fix.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        error = record.exc_info[1] if isinstance(record.exc_info, tuple) else None
        if error is None:
            return True
        if record.name == "uvicorn.error" and str(record.msg).startswith(_START_UP_FAILURE):
            return True
        # asyncio puts the task (its repr quotes the error) on the lines after the first,
        # and a callback's arguments in parentheses on the first.
        what = re.split(r"[\n(]", record.getMessage(), maxsplit=1)[0].strip()
        record.msg = "%s (%s)\n%s"
        record.args = (what, type(error).__name__, error_frames(error))
        record.exc_info = None
        record.exc_text = None
        return True


_ERROR_TYPE_FILTER = _ErrorTypeFilter()


def install_error_type_filter() -> None:
    """Attach the filter to the loggers that write other code's tracebacks (once)."""
    for name in ("uvicorn.error", "asyncio", "grpclib.server"):
        logging.getLogger(name).addFilter(_ERROR_TYPE_FILTER)
