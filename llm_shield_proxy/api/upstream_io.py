"""Bounded reads from the provider, and the errors a client sees when the provider fails.

Every read from the provider has a limit in time and in size, and every failure reaches
the client as an error in the API shape the client spoke:

* OpenAI shape: ``{"error": {"message", "type", "code"}}``; on a stream, one
  ``data: {"error": ...}`` event and then ``data: [DONE]``.
* Anthropic shape (the client called ``/v1/messages``): the same body with
  ``"type": "error"`` at the top; on a stream, one ``event: error`` frame.
* Gemini and Ollama native streams end with one error event of their own
  (``native_formats.native_error_frame``).

Messages are fixed strings. They never quote the provider's address, an exception
message or any part of the request.
"""

from __future__ import annotations

import asyncio
import json
import math
import weakref
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Tuple, TypeVar

import anyio
import httpx
from starlette.types import Receive

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.streaming.native_formats import GEMINI, OLLAMA, native_error_frame

_Piece = TypeVar("_Piece", bytes, str)
_Result = TypeVar("_Result")

# Fixed client-facing messages, one per way the provider can fail.
UPSTREAM_UNREACHABLE = "Could not connect to the upstream provider."
UPSTREAM_DISCONNECTED = "The upstream provider closed the connection before the reply was complete."
UPSTREAM_REPLY_TOO_LARGE = (
    "The upstream provider's reply is larger than MAX_UPSTREAM_RESPONSE_BYTES ({limit} bytes). "
    "Raise MAX_UPSTREAM_RESPONSE_BYTES to accept it."
)
# (type, message, code) of the 502 for a reply whose scan failed under FAIL_CLOSED.
REPLY_SCAN_FAILED = (
    "shield_reply_stopped",
    "The reply was stopped by LLM-Shield-Proxy because it could not be scanned.",
    "reply_scan_failed",
)
# The same for a reply labelled JSON whose bytes are not text, with reply scanning on.
REPLY_JSON_NOT_TEXT = (
    "shield_reply_stopped",
    "The provider's reply was labelled JSON and was not valid text, so LLM-Shield-Proxy could not scan it. "
    "Nothing of it was passed on.",
    "reply_json_not_text",
)
STREAM_DEADLINE = (
    "The stream was stopped after STREAM_MAX_DURATION_SECONDS ({limit:g} s). Raise "
    "STREAM_MAX_DURATION_SECONDS for longer streams."
)
STREAM_SHUTDOWN = "The proxy is shutting down and stopped this request. Retry it."


def upstream_timeout_message() -> str:
    return (
        "The upstream provider did not answer within HTTP_TIMEOUT_SECONDS "
        f"({settings.HTTP_TIMEOUT_SECONDS:g} s)."
    )


def attempt_limit() -> Tuple[float, str]:
    """The total time one attempt may take, and the setting that sets it.

    UPSTREAM_ATTEMPT_TIMEOUT_SECONDS when set; otherwise HTTP_TIMEOUT_SECONDS. 0 or less
    means no total limit: only the read timeout applies, as in 1.8.0.
    """
    own = getattr(settings, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS", None)
    if own is None:
        return settings.HTTP_TIMEOUT_SECONDS, "HTTP_TIMEOUT_SECONDS"
    return own, "UPSTREAM_ATTEMPT_TIMEOUT_SECONDS"


class AttemptTimeout(httpx.ReadTimeout):
    """One attempt passed its total time limit (see `attempt_limit`)."""


class SharedConnectionLost(httpx.ReadError):
    """Another request's timeout ended the HTTP/2 connection this request shared with it."""

    client_message = "The connection to the upstream provider was lost before the reply was complete."


# A timer may fire this much before its time (Windows' clock moves in steps of 16 ms).
_TIMER_SLACK_SECONDS = 0.05


def _classified_timeout(exc: httpx.TimeoutException, request: httpx.Request, waiting_since: Optional[float]) -> httpx.TransportError:
    """What a read or write timeout means for this request. `waiting_since` is when it began to
    go out, or when its provider last sent it something.

    Not sent yet (a company proxy that did not answer CONNECT, a new connection that did not
    take its first bytes): a failed connect. Sent, but this request has not waited for its
    whole read or write limit: httpcore raises one stream's timeout in every stream of an
    HTTP/2 connection, so this one lost its connection. Both are retried as connection
    errors. Otherwise the provider did not answer this request in time. How long the request
    has run in total does not matter here: that is the attempt limit, an `AttemptTimeout`.
    """
    if waiting_since is None:
        return httpx.ConnectTimeout("the request was not sent", request=request)
    kind = "write" if isinstance(exc, httpx.WriteTimeout) else "read"
    limit = (request.extensions.get("timeout") or {}).get(kind)
    if limit is not None and anyio.current_time() - waiting_since < limit - _TIMER_SLACK_SECONDS:
        return SharedConnectionLost("the shared connection failed", request=request)
    return exc


def message_for_request_error(error: BaseException) -> str:
    """The client's message for a request that got no complete reply."""
    # An error that says itself what the client is told (a Bedrock request that could not be
    # signed, see bedrock_sigv4). Its text never holds a credential.
    own = getattr(error, "client_message", None)
    if isinstance(own, str) and own:
        return own
    if isinstance(error, AttemptTimeout):
        limit, name = attempt_limit()
        if name != "HTTP_TIMEOUT_SECONDS":
            return f"The upstream provider did not finish its reply within {name} ({limit:g} s)."
        return upstream_timeout_message()
    if isinstance(error, httpx.TimeoutException) and not isinstance(error, httpx.ConnectTimeout):
        return upstream_timeout_message()
    if isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout)):
        return UPSTREAM_UNREACHABLE
    return UPSTREAM_DISCONNECTED


def client_api_format(path: str) -> str:
    """The API the client spoke, read from the path it called: "anthropic" or "openai".

    A reply is shaped for the client that will parse it. The upstream's own format, or
    the provider the request was routed to, does not decide it: an Anthropic SDK client
    can reach any upstream through the proxy and still reads Anthropic events.
    """
    return "anthropic" if path.strip("/").endswith("v1/messages") else "openai"


def error_body(client_format: str, message: str, error_type: str, code: Any) -> Dict[str, Any]:
    """An error body in the client's API shape."""
    body: Dict[str, Any] = {"error": {"message": message, "type": error_type, "code": code}}
    if client_format == "anthropic":
        body = {"type": "error", **body}
    return body


class _NotedStream(httpx.AsyncByteStream):
    """A reply's body that calls `on_piece` for each piece the provider sent."""

    def __init__(self, stream: httpx.AsyncByteStream, on_piece: Callable[[], None]) -> None:
        self._stream = stream
        self._on_piece = on_piece

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for piece in self._stream:
            self._on_piece()
            yield piece

    async def aclose(self) -> None:
        await self._stream.aclose()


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


async def read_event(response: httpx.Response, limit: int, is_answer: Callable[[bytes], bool]) -> bytes:
    """The data of the first server-sent event that `is_answer` takes; the events before it are dropped.

    Reading stops there, because a server may keep its stream open. `limit` (0: none) holds for
    all bytes read. The caller closes the response.
    """
    total = 0
    after_cr = False
    line: List[bytes] = []
    data: List[bytes] = []
    async for piece in response.aiter_bytes():  # no chunk size: that would wait for a full chunk
        total += len(piece)
        if limit and limit > 0 and total > limit:
            raise UpstreamReplyTooLarge()
        if after_cr and piece.startswith(b"\n"):  # the second half of a CR LF
            piece = piece[1:]
        after_cr = piece.endswith(b"\r")
        for part in piece.splitlines(keepends=True):  # bytes: at CR, LF and CR LF only
            line.append(part)
            if not part.endswith((b"\r", b"\n")):
                continue
            whole = b"".join(line).rstrip(b"\r\n")
            line.clear()
            if whole:
                name, _, value = whole.partition(b":")
                if name == b"data":
                    data.append(value.removeprefix(b" "))
            elif data:
                event = b"\n".join(data)
                data.clear()
                if is_answer(event):
                    return event
    raise httpx.RemoteProtocolError("the event stream ended without the answer")


@asynccontextmanager
async def _attempt_deadline(request: httpx.Request) -> AsyncIterator[Callable[[], None]]:
    """The total limit for one attempt (`attempt_limit`), counted from when the request
    starts to go out.

    The clock starts when the request headers are sent, not before: opening the connection
    is bounded by HTTP_CONNECT_TIMEOUT_SECONDS, and cancelling a TLS handshake from outside
    leaves its socket open. Past the limit, `AttemptTimeout` (an `httpx.ReadTimeout`) is
    raised, as for a provider that stops answering. An anyio cancel scope, like httpx's
    own timeouts, so httpcore can still close the connection when the limit cuts a read.
    Through a company proxy, CONNECT has the same limit, and the clock starts again with the
    request itself. httpx's own read and write timeouts are sorted by `_classified_timeout`;
    the caller calls the yielded function whenever a piece of the reply arrives.
    """
    timeout, _ = attempt_limit()
    waiting_since: Optional[float] = None

    def heard() -> None:
        nonlocal waiting_since
        waiting_since = anyio.current_time()

    with anyio.CancelScope() as scope:
        earlier = request.extensions.get("trace")

        async def start_clock(event: str, info: Dict[str, Any]) -> None:
            if event.endswith("send_request_headers.started") and waiting_since is None:
                if timeout and timeout > 0:
                    scope.deadline = anyio.current_time() + timeout
                if getattr(info.get("request"), "method", b"") != b"CONNECT":
                    heard()
            if earlier is not None:
                await earlier(event, info)

        request.extensions["trace"] = start_clock
        try:
            yield heard
        except (httpx.ReadTimeout, httpx.WriteTimeout) as exc:
            raise _classified_timeout(exc, request, waiting_since) from exc
    if scope.cancelled_caught:
        if waiting_since is None:
            raise httpx.ConnectTimeout("the request was not sent", request=request)
        raise AttemptTimeout("total time limit reached", request=request)


class ClientGone(Exception):
    """The client closed its connection while the proxy waited for the provider."""


class _ClientWatch:
    """Stops one exchange when its client disconnects, but never inside a TLS handshake.

    httpcore closes a socket whose handshake fails with an error, not one whose handshake
    is cancelled: a cancel there would leave the socket to the provider open for good. A
    disconnect seen during the handshake is held; the handshake ends on its own (bounded
    by the connect timeout), and the exchange then stops before the first request byte
    is written (`ClientGone` raised from the request's trace hook).
    """

    def __init__(self, scope: anyio.CancelScope, request: httpx.Request) -> None:
        self.scope = scope
        self.in_handshake = False
        self.gone = False
        earlier = request.extensions.get("trace")

        async def trace(event: str, info: Dict[str, Any]) -> None:
            if event.endswith("start_tls.started"):
                self.in_handshake = True
            elif event.endswith(("start_tls.complete", "start_tls.failed")):
                self.in_handshake = False
            elif event.endswith("send_request_headers.started") and self.gone:
                raise ClientGone()
            if earlier is not None:
                await earlier(event, info)

        request.extensions["trace"] = trace

    async def until_disconnect(self, receive: Receive) -> None:
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                self.gone = True
                if not self.in_handshake:
                    self.scope.cancel()
                return


async def _run_guarded(
    work: Callable[[], Awaitable[_Result]], client_receive: Optional[Receive], request: httpx.Request
) -> _Result:
    """Runs one provider exchange so that it can be stopped from outside.

    `stop_all_exchanges()` (the drain) stops it with `UpstreamStreamStopped`. With
    `client_receive` (the ASGI receive of a request whose body was already read), a
    client that disconnects stops it with `ClientGone` (see `_ClientWatch`).
    """
    result: Optional[_Result] = None
    guard = _Guard()
    _active.add(guard)
    watch: Optional[_ClientWatch] = None
    try:
        with anyio.CancelScope() as scope:
            guard.scope = scope
            watcher = None
            if client_receive is not None:
                watch = _ClientWatch(scope, request)
                watcher = asyncio.ensure_future(watch.until_disconnect(client_receive))
            try:
                result = await work()
            except Exception:
                # A handshake that failed or timed out after the client left: the client
                # is told nothing, so this is recorded as the client leaving.
                if watch is not None and watch.gone and guard.stopped is None:
                    raise ClientGone() from None
                raise
            finally:
                if watcher is not None:
                    watcher.cancel()
    finally:
        _active.discard(guard)
    if result is None:
        if guard.stopped is not None:
            raise guard.stopped
        raise ClientGone()
    return result


async def send_bounded(
    client: httpx.AsyncClient,
    request: httpx.Request,
    error_body_limit: int,
    client_receive: Optional[Receive] = None,
    is_answer: Optional[Callable[[bytes], bool]] = None,
) -> Tuple[httpx.Response, bytes]:
    """Sends a non-streamed request and reads its reply with a total time and size limit.

    One attempt, from sending to the last byte of the reply, takes at most the attempt
    limit (see `_attempt_deadline`). A successful body larger than
    MAX_UPSTREAM_RESPONSE_BYTES raises `UpstreamReplyTooLarge`; an error body (status 400
    or more) is cut at `error_body_limit`, because only its start is relayed. The drain
    and, with `client_receive`, a client that disconnects stop the exchange (see
    `_run_guarded`). The connection to the provider is closed before this returns.
    With `is_answer`, a successful reply that is an event stream is read up to the event it
    takes, under the same limits, and the body returned is that event's data (`read_event`).
    """
    return await _run_guarded(lambda: _send_bounded(client, request, error_body_limit, is_answer), client_receive, request)


async def _send_bounded(
    client: httpx.AsyncClient,
    request: httpx.Request,
    error_body_limit: int,
    is_answer: Optional[Callable[[bytes], bool]] = None,
) -> Tuple[httpx.Response, bytes]:
    limit = settings.MAX_UPSTREAM_RESPONSE_BYTES
    response: Optional[httpx.Response] = None
    try:
        async with _attempt_deadline(request) as heard:
            response = await client.send(request, stream=True)
            heard()
            if isinstance(response.stream, httpx.AsyncByteStream):
                response.stream = _NotedStream(response.stream, heard)
            if response.status_code >= 400:
                body, _ = await read_capped(response, error_body_limit)
                return response, body
            media_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
            if is_answer is not None and media_type == "text/event-stream":
                return response, await read_event(response, limit, is_answer)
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


async def send_stream_bounded(
    client: httpx.AsyncClient,
    request: httpx.Request,
    error_body_limit: int,
    client_receive: Optional[Receive] = None,
) -> Tuple[httpx.Response, Optional[bytes]]:
    """Sends a streamed request; returns the open response, or a closed error response and
    the start of its body.

    The response headers, and for a status of 400 or more the first `error_body_limit`
    bytes of the error body, must arrive within the attempt limit (see
    `_attempt_deadline`): the read timeout alone restarts on every byte, so a provider
    that sent its headers or its error one byte at a time could hold the request open
    without limit. The drain and a client that disconnects stop the wait (see
    `_run_guarded`). A successful response is returned open, for the caller to stream.
    """
    return await _run_guarded(lambda: _send_stream(client, request, error_body_limit), client_receive, request)


async def _send_stream(
    client: httpx.AsyncClient, request: httpx.Request, error_body_limit: int
) -> Tuple[httpx.Response, Optional[bytes]]:
    response: Optional[httpx.Response] = None
    keep_open = False
    try:
        async with _attempt_deadline(request):
            response = await client.send(request, stream=True)
            if response.status_code < 400:
                keep_open = True
                return response, None
            body, _ = await read_capped(response, error_body_limit)
            return response, body
    finally:
        if response is not None and not keep_open:
            await response.aclose()


class UpstreamStreamStopped(Exception):
    """A stream from the provider ended early; `message` is the client's text."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(code)
        self.message = message
        self.code = code


class _Guard:
    """One provider exchange in progress: its current read can be stopped from outside."""

    def __init__(self) -> None:
        self.scope: Optional[anyio.CancelScope] = None
        self.stopped: Optional[UpstreamStreamStopped] = None

    def stop(self, reason: UpstreamStreamStopped) -> None:
        self.stopped = reason
        if self.scope is not None:
            self.scope.cancel()


_active: "weakref.WeakSet[_Guard]" = weakref.WeakSet()


def stop_all_exchanges() -> int:
    """Stops every provider exchange in progress, as the proxy shuts down. Returns how many.

    A stream ends with an error event (code `proxy_shutting_down`); a request still
    waiting for a non-streamed reply is answered with HTTP 503.
    """
    guards = list(_active)
    for guard in guards:
        guard.stop(UpstreamStreamStopped(STREAM_SHUTDOWN, "proxy_shutting_down"))
    return len(guards)


async def guarded_stream(source: AsyncIterator[_Piece]) -> AsyncIterator[_Piece]:
    """The provider's stream, stopped with `UpstreamStreamStopped` when it fails.

    Stops it when the provider errors or stalls past its read timeout, when it runs
    longer than STREAM_MAX_DURATION_SECONDS, and when `stop_all_exchanges()` is called.
    Each read runs in the caller's task under an anyio cancel scope, never across a
    `yield`, so a cancelled read still lets httpcore close the connection.
    """
    limit = settings.STREAM_MAX_DURATION_SECONDS
    deadline = anyio.current_time() + limit if limit and limit > 0 else math.inf
    guard = _Guard()
    _active.add(guard)
    iterator = source.__aiter__()
    try:
        while True:
            if guard.stopped is not None:
                raise guard.stopped
            piece: Optional[_Piece] = None
            with anyio.CancelScope(deadline=deadline) as scope:
                guard.scope = scope
                try:
                    piece = await iterator.__anext__()
                except StopAsyncIteration:
                    return
                except httpx.TimeoutException as exc:
                    raise UpstreamStreamStopped(upstream_timeout_message(), "upstream_timeout") from exc
                except httpx.HTTPError as exc:
                    raise UpstreamStreamStopped(UPSTREAM_DISCONNECTED, "upstream_disconnected") from exc
                finally:
                    guard.scope = None
            if scope.cancelled_caught:
                if guard.stopped is not None:
                    raise guard.stopped
                raise UpstreamStreamStopped(STREAM_DEADLINE.format(limit=limit), "stream_deadline")
            if piece is not None:
                yield piece
    finally:
        _active.discard(guard)


def stream_error_frames(client_format: str, stopped: UpstreamStreamStopped) -> bytes:
    """The frames that end a stream that failed, in the client's API shape."""
    if client_format in (GEMINI, OLLAMA):
        return native_error_frame(client_format, stopped.message, stopped.code)
    body = error_body(client_format, stopped.message, "upstream_error", stopped.code)
    data = json.dumps(body, separators=(",", ":"))
    if client_format == "anthropic":
        return f"event: error\ndata: {data}\n\n".encode()
    return f"data: {data}\n\ndata: [DONE]\n\n".encode()
