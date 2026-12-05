"""Bounded reads from the provider, and the errors a client sees when the provider fails.

Every read from the provider has a limit in time and in size, and every failure reaches
the client as an error in the API shape the client spoke:

* OpenAI shape: ``{"error": {"message", "type", "code"}}``; on a stream, one
  ``data: {"error": ...}`` event and then ``data: [DONE]``.
* Anthropic shape (the client called ``/v1/messages``): the same body with
  ``"type": "error"`` at the top; on a stream, one ``event: error`` frame.

Messages are fixed strings. They never quote the provider's address, an exception
message or any part of the request.
"""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple, TypeVar

import httpx

from llm_shield_proxy.core.config import settings

_Piece = TypeVar("_Piece", bytes, str)

# Fixed client-facing messages, one per way the provider can fail.
UPSTREAM_UNREACHABLE = "Could not connect to the upstream provider."
UPSTREAM_DISCONNECTED = "The upstream provider closed the connection before the reply was complete."
UPSTREAM_REPLY_TOO_LARGE = (
    "The upstream provider's reply is larger than MAX_UPSTREAM_RESPONSE_BYTES ({limit} bytes). "
    "Raise MAX_UPSTREAM_RESPONSE_BYTES to accept it."
)
STREAM_DEADLINE = (
    "The stream was stopped after STREAM_MAX_DURATION_SECONDS ({limit:g} s). Raise "
    "STREAM_MAX_DURATION_SECONDS for longer streams."
)
STREAM_SHUTDOWN = "The proxy is shutting down and stopped this stream. Retry the request."


def upstream_timeout_message() -> str:
    return (
        "The upstream provider did not answer within HTTP_TIMEOUT_SECONDS "
        f"({settings.HTTP_TIMEOUT_SECONDS:g} s)."
    )


def message_for_request_error(error: BaseException) -> str:
    """The client's message for a request that got no complete reply."""
    if isinstance(error, httpx.TimeoutException) and not isinstance(error, httpx.ConnectTimeout):
        return upstream_timeout_message()
    if isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout)):
        return UPSTREAM_UNREACHABLE
    return UPSTREAM_DISCONNECTED


def error_body(client_format: str, message: str, error_type: str, code: Any) -> Dict[str, Any]:
    """An error body in the client's API shape."""
    body: Dict[str, Any] = {"error": {"message": message, "type": error_type, "code": code}}
    if client_format == "anthropic":
        body = {"type": "error", **body}
    return body


class UpstreamReplyTooLarge(Exception):
    """A successful reply passed MAX_UPSTREAM_RESPONSE_BYTES."""


async def read_capped(response: httpx.Response, limit: int) -> Tuple[bytes, bool]:
    """Up to `limit` bytes of a streamed reply, decoded; True when there was more.

    Reads in pieces and stops at the limit, so a reply of any size costs at most
    `limit` bytes plus one piece. The caller closes the response.
    """
    pieces: List[bytes] = []
    total = 0
    async for piece in response.aiter_bytes(chunk_size=65536):
        pieces.append(piece)
        total += len(piece)
        if total > limit:
            return b"".join(pieces)[:limit], True
    return b"".join(pieces), False


@asynccontextmanager
async def _attempt_deadline(request: httpx.Request) -> AsyncIterator[None]:
    """HTTP_TIMEOUT_SECONDS for one attempt, counted from when the request starts to go out.

    The clock starts when the request headers are sent, not before: opening the connection
    is bounded by HTTP_CONNECT_TIMEOUT_SECONDS, and cancelling a TLS handshake from outside
    leaves its socket open. Past the limit, `httpx.ReadTimeout` is raised, as for a
    provider that stops answering.
    """
    timeout = settings.HTTP_TIMEOUT_SECONDS
    if not timeout or timeout <= 0:
        yield
        return
    try:
        async with asyncio.timeout(None) as scope:
            earlier = request.extensions.get("trace")

            async def start_clock(event: str, info: Dict[str, Any]) -> None:
                if event.endswith("send_request_headers.started") and scope.when() is None:
                    scope.reschedule(asyncio.get_running_loop().time() + timeout)
                if earlier is not None:
                    await earlier(event, info)

            request.extensions["trace"] = start_clock
            yield
    except TimeoutError as exc:
        raise httpx.ReadTimeout("total time limit reached", request=request) from exc


async def send_bounded(
    client: httpx.AsyncClient,
    request: httpx.Request,
    error_body_limit: int,
) -> Tuple[httpx.Response, bytes]:
    """Sends a non-streamed request and reads its reply with a total time and size limit.

    One attempt, from sending to the last byte of the reply, takes at most
    HTTP_TIMEOUT_SECONDS (see `_attempt_deadline`). A successful body larger than
    MAX_UPSTREAM_RESPONSE_BYTES raises `UpstreamReplyTooLarge`; an error body (status 400
    or more) is cut at `error_body_limit`, because only its start is relayed. The
    connection is closed before this returns.
    """
    limit = settings.MAX_UPSTREAM_RESPONSE_BYTES
    response: Optional[httpx.Response] = None
    try:
        async with _attempt_deadline(request):
            response = await client.send(request, stream=True)
            if response.status_code >= 400:
                body, _ = await read_capped(response, error_body_limit)
                return response, body
            if limit and limit > 0:
                body, more = await read_capped(response, limit)
                if more:
                    raise UpstreamReplyTooLarge()
            else:
                body = await response.aread()
            return response, body
    finally:
        if response is not None:
            await response.aclose()


async def send_stream_bounded(client: httpx.AsyncClient, request: httpx.Request) -> httpx.Response:
    """Sends a streamed request; its response headers must arrive within HTTP_TIMEOUT_SECONDS.

    The read timeout alone restarts on every byte, so a provider that sent its headers
    one byte at a time could hold the request open without limit.
    """
    async with _attempt_deadline(request):
        return await client.send(request, stream=True)


class UpstreamStreamStopped(Exception):
    """A stream from the provider ended early; `message` is the client's text."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(code)
        self.message = message
        self.code = code


async def guarded_stream(source: AsyncIterator[_Piece], is_shutting_down: Any = None) -> AsyncIterator[_Piece]:
    """The provider's stream, stopped with `UpstreamStreamStopped` when it fails.

    Stops it when the provider errors or stalls past its read timeout, when it runs
    longer than STREAM_MAX_DURATION_SECONDS, and when `is_shutting_down()` turns true
    (checked between pieces and once a second while waiting).
    """
    limit = settings.STREAM_MAX_DURATION_SECONDS
    deadline = time.monotonic() + limit if limit and limit > 0 else None
    iterator = source.__aiter__()
    pending: Optional[asyncio.Future] = None
    try:
        while True:
            if is_shutting_down is not None and is_shutting_down():
                raise UpstreamStreamStopped(STREAM_SHUTDOWN, "proxy_shutting_down")
            if pending is None:
                pending = asyncio.ensure_future(iterator.__anext__())
            wait = 1.0 if is_shutting_down is not None else None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise UpstreamStreamStopped(STREAM_DEADLINE.format(limit=limit), "stream_deadline")
                wait = remaining if wait is None else min(wait, remaining)
            done, _ = await asyncio.wait({pending}, timeout=wait)
            if not done:
                continue
            future, pending = pending, None
            try:
                piece = future.result()
            except StopAsyncIteration:
                return
            except httpx.TimeoutException as exc:
                raise UpstreamStreamStopped(upstream_timeout_message(), "upstream_timeout") from exc
            except httpx.HTTPError as exc:
                raise UpstreamStreamStopped(UPSTREAM_DISCONNECTED, "upstream_disconnected") from exc
            yield piece
    finally:
        if pending is not None and not pending.done():
            pending.cancel()
            try:
                await pending
            except BaseException:  # noqa: BLE001  # the read is being abandoned
                pass


def stream_error_frames(client_format: str, stopped: UpstreamStreamStopped) -> bytes:
    """The frames that end a stream that failed, in the client's API shape."""
    body = error_body(client_format, stopped.message, "upstream_error", stopped.code)
    data = json.dumps(body, separators=(",", ":"))
    if client_format == "anthropic":
        return f"event: error\ndata: {data}\n\n".encode()
    return f"data: {data}\n\ndata: [DONE]\n\n".encode()
