"""Envoy ext_proc gRPC service for configured LLM payload transformation over UDS."""

import asyncio
import contextvars
import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, AsyncIterator, List, Optional, Tuple
from urllib.parse import unquote

import betterproto
import grpclib
import grpclib.server

from llm_shield_proxy.api import file_upload, upstream_io, websocket_refusal
from llm_shield_proxy.api.ext_proc_pb import (
    BodyMutation,
    BodyResponse,
    CommonResponse,
    CommonResponseStatus,
    ExternalProcessorBase,
    HeaderMutation,
    HeadersResponse,
    HeaderValue,
    HeaderValueOption,
    HeaderValueOptionHeaderAppendAction,
    HttpHeaders,
    HttpStatus,
    ImmediateResponse,
    ProcessingRequest,
    ProcessingResponse,
    TrailersResponse,
)
from llm_shield_proxy.api.upstream_io import client_api_format
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import request_scan, sent_values
from llm_shield_proxy.engines.crypto_vault import TOKEN_PREFIX, StatelessCryptoVault
from llm_shield_proxy.engines.pii_engine import ScanBudgetExceeded, scan_budget_error_message
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.security.canary import reply_may_be_text
from llm_shield_proxy.streaming.native_formats import (
    OLLAMA,
    native_reply_format,
    native_reply_streams,
    rehydrate_native_stream,
)
from llm_shield_proxy.streaming.provider_values import reply_place
from llm_shield_proxy.streaming.reply_scan import ReplyScanFailed
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

logger = logging.getLogger(__name__)

# Global threadpool for offloading CPU-bound tasks (Tier 1/2/3 cascade)
# Dynamically sized to prevent event loop starvation under high concurrency.
MAX_WORKERS = os.cpu_count() or 4
thread_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="ext_proc_pool")


_FIELD_LINES = (b"event:", b"id:", b"retry:")


class _StreamedReply:
    """A streamed reply, read as events by the HTTP proxy's stream reader.

    The reader pulls its input and Envoy pushes: `feed` gives it the lines of one message and
    returns what it wrote before it asked for more. Lines in which it changed nothing go on with
    the provider's own bytes, not written again.
    """

    def __init__(self, vault: Any, path: Optional[str]) -> None:
        self._vault = vault
        self._route = unquote((path or "").partition("?")[0])
        self._lines: "asyncio.Queue[Optional[bytes]]" = asyncio.Queue()
        self._asks = asyncio.Event()
        self._written: List[bytes] = []
        self._unread = b""
        self._reader: "Optional[asyncio.Task[None]]" = None

    def _start(self, lines: bytes) -> "asyncio.Task[None]":
        """Starts the reader. `lines` hold the first event of the reply."""
        native = native_reply_format(self._route)
        if native:
            reader = rehydrate_native_stream(self._source(), self._vault, native, self._route)
        else:
            # The listener converts no request, so Messages events are for a client that reads
            # them, whatever path Envoy gave the route.
            client_format = "anthropic" if _messages_event(lines) else client_api_format(self._route)
            reader = rehydrate_sse_stream(self._source(), self._vault, path=self._route, client_format=client_format)
        return asyncio.create_task(self._read(reader))

    async def _source(self) -> AsyncIterator[bytes]:
        while True:
            self._asks.set()
            lines = await self._lines.get()
            if lines is None:
                return
            yield lines

    async def _read(self, reader: AsyncIterator[bytes]) -> None:
        try:
            async for piece in reader:
                self._written.append(piece)
        finally:
            self._asks.set()

    async def feed(self, body: bytes, is_final: bool) -> bytes:
        """What the client gets for `body`. The start of a line, and field lines whose data has not
        arrived, wait for the next message."""
        self._unread += body
        end = len(self._unread)
        if not is_final and end <= settings.MAX_SSE_LINE_LENGTH:
            end = self._unread.rfind(b"\n") + 1
            while end:
                start = self._unread.rfind(b"\n", 0, end - 1) + 1
                if not self._unread[start:end].startswith(_FIELD_LINES):
                    break
                end = start
        lines, self._unread = self._unread[:end], self._unread[end:]
        if self._reader is None:
            if not is_final and all(line[:1] in (b"", b":", b"\r") for line in lines.split(b"\n")):
                return lines  # comments that keep the connection open, before the first event
            self._reader = self._start(lines)
        if self._reader.done():
            self._reader.result()
            return b""  # the reader ended the stream: nothing after its last event is sent
        if not lines and not is_final:
            return b""
        # A last line without a line break is read like any other.
        ending = b"\n\n" if is_final and lines and not lines.endswith(b"\n") else b""
        await self._asks.wait()
        self._asks.clear()
        self._lines.put_nowait(lines + ending)
        if is_final:
            self._lines.put_nowait(None)
            await self._reader
        else:
            await self._asks.wait()
            if self._reader.done():
                self._reader.result()
        written = b"".join(self._written)
        self._written.clear()
        return lines if _same_events(lines + ending, written) else written

    def close(self) -> None:
        if self._reader is not None:
            self._reader.cancel()


def _messages_event(lines: bytes) -> bool:
    """Whether the first event in `lines` is one of the Messages API."""
    data = next((line for line in lines.split(b"\n") if line.startswith(b"data:")), b"")
    try:
        event = json.loads(data.removeprefix(b"data:"))
    except (ValueError, RecursionError):
        return False
    return isinstance(event, dict) and str(event.get("type")).startswith(("message_", "content_block_"))


def _same_events(lines: bytes, written: bytes) -> bool:
    """Whether the reader changed nothing but how the JSON of an event is spaced or escaped."""
    if lines == written:
        return True
    if settings.ENABLE_RESPONSE_PII_REDACTION:
        return False  # a key that is there twice was scanned once
    before, after = lines.split(b"\n"), written.split(b"\n")
    return len(before) == len(after) and all(map(_same_line, before, after))


def _same_line(before: bytes, after: bytes) -> bool:
    before, after = before.strip(), after.strip()
    if before == after:
        return True
    try:
        return json.loads(before.removeprefix(b"data:")) == json.loads(after.removeprefix(b"data:"))
    except (ValueError, RecursionError):
        return False


def _asks_for_a_stream(path: Optional[str], payload: Any) -> Optional[bool]:
    """Whether the client reads the reply as a stream, whatever type the provider gives it.

    The HTTP proxy's rule, on the request's own `stream` member. None when it cannot be known: the
    request has no such member, and no path that says which API's default counts.
    """
    route, _, query = (path or "").partition("?")
    route = unquote(route)
    native = native_reply_format(route)
    if native:
        pairs: List[Tuple[str, Optional[str]]] = []
        for pair in query.split("&"):
            name, _, value = pair.partition("=")
            pairs.append((name, value))
        return native_reply_streams(native, route, payload, pairs)
    if not route and not (isinstance(payload, dict) and "stream" in payload):
        return None
    return isinstance(payload, dict) and bool(payload.get("stream", False))


def _header(http_headers: Any, name: str) -> str:
    for entry in getattr(getattr(http_headers, "headers", None), "headers", None) or []:
        if (entry.key or "").lower() == name:
            return (entry.raw_value.decode("latin-1") if entry.raw_value else entry.value).strip().lower()
    return ""


class ExtProcService(ExternalProcessorBase):
    """Envoy External Processor handling HTTP requests and responses."""

    def __init__(self) -> None:
        pass

    async def process(self, stream: "grpclib.server.Stream[ProcessingRequest, ProcessingResponse]") -> None:
        """Bidirectional async generator handling the Envoy stream, one request with its reply."""
        with sent_values.request_values():
            await self._process(stream)

    async def _process(self, stream: "grpclib.server.Stream[ProcessingRequest, ProcessingResponse]") -> None:

        # Using StatelessCryptoVault by default for high-throughput UDS deployments.
        # ext_proc carries no principal, so the vault gets a random per-stream context:
        # tokens decrypt only on the stream that minted them.
        vault: "Vault" = StatelessCryptoVault()  # type: ignore
        vault.restores_arguments = True  # type: ignore[attr-defined]
        path: Optional[str] = None  # `:path` as the client sent it
        asks_for_a_stream: Optional[bool] = False
        is_stream: Optional[bool] = None  # not known before the reply starts
        is_json = False
        is_read = True  # False: the reply goes on as the provider sent it
        reply: Optional[_StreamedReply] = None
        pieces: List[bytes] = []  # a reply that is no stream, held until it is complete
        held = 0

        try:
            while True:
                request = await stream.recv_message()
                if request is None:
                    break

                # Dispatch on the field Envoy set. Reading another field of the oneof
                # raises AttributeError on betterproto 2, and a test on the body's bytes
                # skipped empty bodies: either way Envoy got no answer and waited for its
                # message_timeout. Every message gets exactly one answer in its phase.
                phase, message = betterproto.which_one_of(request, "request")
                body: bytes = getattr(message, "body", b"") or b""
                end_of_stream = bool(getattr(message, "end_of_stream", False))

                if phase == "request_headers":
                    path = _request_path(request.request_headers)
                    # Envoy forwards the client's headers itself: the reply says which to
                    # remove and which to rewrite, or answers the client and forwards nothing.
                    try:
                        headers_res = await asyncio.get_running_loop().run_in_executor(
                            thread_pool, _request_headers_response, request.request_headers
                        )
                    except Exception as error:  # noqa: BLE001
                        # Answer the client: a stream that ends with no answer leaves the
                        # request to Envoy's failure_mode_allow, and `true` forwards it.
                        logger.error("ext_proc request headers phase failed: %s", type(error).__name__)
                        await stream.send_message(_dlp_failure_immediate_response())
                        break
                    if betterproto.which_one_of(headers_res, "response")[0] == "immediate_response":
                        await stream.send_message(headers_res)
                        break
                    if _has_content_length(message):
                        _remove_content_length(headers_res.request_headers.response)
                    await stream.send_message(headers_res)

                elif phase == "request_body" and body:
                    # Request Body Phase (Prompt)
                    # Offload the 3-Tier cascade to threadpool
                    try:
                        redacted_body, streams = await asyncio.get_running_loop().run_in_executor(
                            thread_pool,
                            contextvars.copy_context().run,
                            self._process_request_body,
                            body,
                            vault,  # type: ignore
                            path,
                        )
                    except request_scan.RequestRefused as refusal:
                        # Envoy answers the client itself; nothing goes upstream.
                        await stream.send_message(_refusal_immediate_response(refusal))
                        break
                    except ScanBudgetExceeded as budget_error:
                        await stream.send_message(_scan_budget_immediate_response(budget_error))
                        break
                    except Exception as error:  # noqa: BLE001
                        # Type name only: the error can quote the body.
                        logger.error("ext_proc request body phase failed: %s", type(error).__name__)
                        await stream.send_message(_dlp_failure_immediate_response())
                        break

                    asks_for_a_stream = asks_for_a_stream or streams
                    body_mutation = BodyMutation()
                    body_mutation.body = redacted_body
                    common_res = CommonResponse()
                    common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                    common_res.body_mutation = body_mutation
                    await stream.send_message(ProcessingResponse(request_body=BodyResponse(response=common_res)))

                elif phase == "request_body":
                    # No bytes (the end of a body sent in pieces): nothing to redact.
                    common_res = CommonResponse(status=CommonResponseStatus.CONTINUE)
                    await stream.send_message(ProcessingResponse(request_body=BodyResponse(response=common_res)))

                elif phase == "response_body":
                    # Every message is answered, and one whose text is held is cleared. Runs on an
                    # empty final message too, so what is held is sent at the end.
                    is_final = end_of_stream
                    if is_stream is None:  # Envoy was told to send no response headers
                        # Not known: read as a stream, since that reader takes a whole reply too.
                        is_stream = asks_for_a_stream is not False
                    if is_stream and is_json and reply is None and body.lstrip()[:1] in (b"{", b"["):
                        is_stream = False  # one JSON reply to a request for a stream
                    restored: Optional[bytes] = body
                    if not is_read:
                        pass
                    elif is_stream:
                        reply = reply or _StreamedReply(vault, path)
                        restored = await reply.feed(body, is_final)
                    else:
                        restored = b""
                        pieces.append(body)
                        held += len(body)
                        if _passes_reply_limit(held):
                            await stream.send_message(_reply_too_large_immediate_response())
                            break
                        if is_final:
                            try:
                                restored = await asyncio.get_running_loop().run_in_executor(
                                    thread_pool, contextvars.copy_context().run, _restore_whole_reply, b"".join(pieces), vault, path
                                )
                            except ReplyScanFailed:
                                await stream.send_message(_immediate_json(502, *upstream_io.REPLY_SCAN_FAILED))
                                break
                            if restored is None:
                                message = "The upstream reply expands past the gateway's rehydration limit."
                                await stream.send_message(_immediate_json(502, "upstream_error", message))
                                break

                    common_res = CommonResponse()
                    if restored == body:
                        common_res.status = CommonResponseStatus.CONTINUE
                    elif restored:
                        body_mutation = BodyMutation()
                        body_mutation.body = restored
                        common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                        common_res.body_mutation = body_mutation
                    else:
                        # Hold the chunk (don't emit incomplete tokens)
                        body_mutation = BodyMutation()
                        body_mutation.clear_body = True
                        common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                        common_res.body_mutation = body_mutation
                    await stream.send_message(ProcessingResponse(response_body=BodyResponse(response=common_res)))

                elif phase == "response_headers":
                    kind = _header(message, "content-type")
                    is_stream = bool(asks_for_a_stream) or kind.startswith(("text/event-stream", "application/x-ndjson"))
                    is_stream = is_stream and _header(message, ":status") < "4"
                    # As on the HTTP proxy: one JSON body is no stream, except on the Ollama routes.
                    route = unquote((path or "").partition("?")[0])
                    is_json = kind.partition(";")[0].strip() == "application/json" and native_reply_format(route) != OLLAMA
                    # Audio, images and files are not read, nor is a body still compressed.
                    is_read = reply_may_be_text(kind) and _header(message, "content-encoding") in ("", "identity")
                    length = _header(message, "content-length")
                    if is_read and not is_stream and length.isdecimal() and _passes_reply_limit(int(length)):
                        await stream.send_message(_reply_too_large_immediate_response())
                        break
                    common_res = CommonResponse(status=CommonResponseStatus.CONTINUE)
                    if is_read and length:  # the body is restored, so its length changes
                        _remove_content_length(common_res)
                    # A provider upload address would send the client's file around the proxy.
                    _remove_upload_url_headers(message, common_res)
                    await stream.send_message(ProcessingResponse(response_headers=HeadersResponse(response=common_res)))

                elif phase == "request_trailers":
                    await stream.send_message(ProcessingResponse(request_trailers=TrailersResponse()))

                elif phase == "response_trailers":
                    await stream.send_message(ProcessingResponse(response_trailers=TrailersResponse()))

        except Exception as exc:
            # Type name only, no traceback: the stream carries request and reply text,
            # and an exception raised while handling it can quote that text.
            logger.error("Error in ext_proc stream: %s", type(exc).__name__)
            # To Envoy a stream that ends without an error means "no more changes", and the
            # request goes on as the client sent it. An error status refuses it.
            raise grpclib.GRPCError(grpclib.Status.INTERNAL, "ext_proc failure") from None
        finally:
            if reply is not None:
                reply.close()

    def _process_request_body(self, raw_body: bytes, vault: Any, path: Optional[str] = None) -> Tuple[bytes, Optional[bool]]:
        """The body to send upstream, from the request scan (runs in the thread pool), and whether
        it asks for a stream.

        Any JSON root is scanned. A body that cannot be read or scanned raises
        RequestRefused, with the HTTP listener's status and body: Envoy answers the client
        with it and nothing goes upstream.
        """
        scanned = request_scan.scan_request_sync(
            route=request_scan.ROUTE_EXT_PROC, path=path, raw_body=raw_body, vault=vault
        )
        return scanned.content, _asks_for_a_stream(path, scanned.body)


def _request_path(http_headers: Any) -> Optional[str]:
    entries = getattr(getattr(http_headers, "headers", None), "headers", None) or []
    for entry in entries:
        if entry.key == ":path":
            return entry.raw_value.decode("utf-8", "surrogateescape") if entry.raw_value else entry.value
    return None


def _passes_reply_limit(size: int) -> bool:
    return 0 < settings.MAX_UPSTREAM_RESPONSE_BYTES < size


def _reply_too_large_immediate_response() -> ProcessingResponse:
    """The HTTP proxy's 502. Envoy sends it when the reply has not started, else cuts the reply off."""
    message = upstream_io.UPSTREAM_REPLY_TOO_LARGE.format(limit=settings.MAX_UPSTREAM_RESPONSE_BYTES)
    return _immediate_json(502, "upstream_error", message, "upstream_reply_too_large")


def _restore_whole_reply(content: bytes, vault: Any, path: Optional[str] = None) -> Optional[bytes]:
    """A reply that is no stream, as the HTTP proxy restores one; `content` itself when there is
    nothing to do, None when the values restored in it pass the proxy's limit."""
    from llm_shield_proxy.api.main import RehydratedOutputTooLarge, _redact_passthrough_reply

    redact = bool(settings.ENABLE_RESPONSE_PII_REDACTION)
    if not redact and TOKEN_PREFIX.encode() not in content:
        return content
    try:
        place = reply_place(unquote((path or "").partition("?")[0]))
        return _redact_passthrough_reply(content, vault, redact, True, place)
    except RehydratedOutputTooLarge:
        return None


def _has_content_length(http_headers: Any) -> bool:
    entries = getattr(getattr(http_headers, "headers", None), "headers", None) or []
    return any((entry.key or "").lower() == "content-length" for entry in entries)


def _remove_content_length(common: CommonResponse) -> None:
    """Adds `content-length` to the headers the answer removes: the proxy rewrites bodies
    (redacted going out, restored coming back), so the length Envoy saw no longer holds."""
    mutation = common.header_mutation if common.header_mutation is not None else HeaderMutation()
    if "content-length" not in [name.lower() for name in mutation.remove_headers]:
        mutation.remove_headers = [*mutation.remove_headers, "content-length"]
    common.header_mutation = mutation


def _remove_upload_url_headers(http_headers: Any, common: CommonResponse) -> None:
    """Adds every provider upload address header the reply carries to the headers removed."""
    entries = getattr(getattr(http_headers, "headers", None), "headers", None) or []
    present = {(entry.key or "").lower() for entry in entries} & file_upload.PROVIDER_UPLOAD_URL_HEADERS
    if not present:
        return
    mutation = common.header_mutation if common.header_mutation is not None else HeaderMutation()
    mutation.remove_headers = [*mutation.remove_headers, *sorted(present)]
    common.header_mutation = mutation


def _immediate_json(status: int, error_type: str, message: str, code: Optional[str] = None) -> ProcessingResponse:
    error = {"message": message, "type": error_type, **({"code": code} if code else {})}
    body = json.dumps({"error": error}).encode("utf-8")
    content_type = HeaderValueOption(header=HeaderValue(key="content-type", value="application/json"))
    immediate = ImmediateResponse(
        status=HttpStatus(code=status),
        headers=HeaderMutation(set_headers=[content_type]),
        body=body,
        details=error_type,
    )
    return ProcessingResponse(immediate_response=immediate)


def _request_headers_response(http_headers: HttpHeaders) -> ProcessingResponse:
    """The headers-phase reply: the request scan's header rules (engines/request_scan.py).

    Runs in the thread pool. `:path` (with its query) is scanned as REQUEST_PATH_PII_POLICY
    says; a changed one is sent back as a header mutation and Envoy is told to pick the route
    again. A second `:path` entry is ignored. Other pseudo-headers are Envoy's and are left
    alone. A header sent more than once is combined with ", " for the scan and, if a value in
    it changes, written back combined. The headers phase is its own message, so it is charged to a scan budget of its
    own; Envoy bounds the header block (60 KiB by default).
    """
    raw_values = {}
    names: dict = {}
    path: Optional[str] = None
    path_raw = False
    protocol = ""  # of a websocket over HTTP/2, where Envoy has not turned it into an Upgrade header
    for entry in http_headers.headers.headers:
        if entry.key == ":path" and path is None:
            # surrogateescape: bytes that are not UTF-8 come back unchanged when encoded the
            # same way, so a piece the scan does not change keeps its bytes.
            path = entry.raw_value.decode("utf-8", "surrogateescape") if entry.raw_value else entry.value
            path_raw = bool(entry.raw_value)
        if entry.key == ":protocol":
            protocol = entry.raw_value.decode("utf-8", "replace") if entry.raw_value else entry.value
        if not entry.key or entry.key.startswith(":"):
            continue
        value = entry.raw_value.decode("utf-8", "replace") if entry.raw_value else entry.value
        raw_values.setdefault(entry.key.lower(), bool(entry.raw_value))
        names.setdefault(entry.key.lower(), []).append(value)
    headers = {name: ", ".join(values) for name, values in names.items()}

    # A Gemini file upload is refused, as on the HTTP listener (see file_upload). The path
    # is percent-decoded there.
    if file_upload.is_gemini_upload((path or "").partition("?")[0], headers):
        return _immediate_json(400, "invalid_request_error", file_upload.UPLOAD_REFUSED_MESSAGE)
    if file_upload.is_multipart(headers.get("content-type")):
        return _immediate_json(
            400, "invalid_request_error", file_upload.MULTIPART_REFUSED_MESSAGE, file_upload.MULTIPART_REFUSED_CODE
        )

    if websocket_refusal.opens_websocket(headers.get("upgrade", ""), protocol):
        return _immediate_json(
            websocket_refusal.STATUS, "invalid_request_error", websocket_refusal.MESSAGE, websocket_refusal.CODE
        )

    try:
        scanned = request_scan.scan_request_sync(
            route=request_scan.ROUTE_EXT_PROC, path=path, headers=headers, drop_hop_by_hop=False, separate_budget=True
        )
    except request_scan.RequestRefused as refusal:
        return _refusal_immediate_response(refusal)
    # Replies are read, so they must arrive plain: the HTTP proxy drops this header too.
    forwarded = {name: value for name, value in scanned.headers.items() if name != "accept-encoding"}

    mutation = HeaderMutation(
        set_headers=[
            HeaderValueOption(
                header=(
                    HeaderValue(key=name, raw_value=value.encode("utf-8"))
                    if raw_values.get(name)
                    else HeaderValue(key=name, value=value)
                ),
                append_action=HeaderValueOptionHeaderAppendAction.OVERWRITE_IF_EXISTS_OR_ADD,
            )
            for name, value in forwarded.items()
            if value != headers[name]
        ],
        remove_headers=[name for name in headers if name not in forwarded],
    )
    common = CommonResponse(status=CommonResponseStatus.CONTINUE)
    if path is not None and scanned.path != path:
        new_path = scanned.path or ""
        mutation.set_headers.append(
            HeaderValueOption(
                header=(
                    HeaderValue(key=":path", raw_value=new_path.encode("utf-8", "surrogateescape"))
                    if path_raw
                    else HeaderValue(key=":path", value=new_path)
                ),
                append_action=HeaderValueOptionHeaderAppendAction.OVERWRITE_IF_EXISTS_OR_ADD,
            )
        )
        # Envoy matched the route on the path as sent.
        common.clear_route_cache = True
    if mutation.set_headers or mutation.remove_headers:
        common.header_mutation = mutation
    return ProcessingResponse(request_headers=HeadersResponse(response=common))


def _refusal_immediate_response(refusal: "request_scan.RequestRefused") -> ProcessingResponse:
    """A request the scan refused, answered to the client by Envoy; nothing goes upstream.

    The status, the JSON body and the headers are the refusal's, as the HTTP listener sends
    them: a body in another shape (problem+json, the session store's) keeps its shape.
    """
    headers = {"content-type": "application/json"}
    headers.update({name.lower(): value for name, value in refusal.headers.items()})
    immediate = ImmediateResponse(
        status=HttpStatus(code=refusal.status_code),
        headers=HeaderMutation(
            set_headers=[
                HeaderValueOption(header=HeaderValue(key=name, value=value)) for name, value in headers.items()
            ]
        ),
        body=json.dumps(refusal.content).encode("utf-8"),
        # Envoy's response code details take no whitespace.
        details=re.sub(r"[^A-Za-z0-9_.-]", "_", refusal.error_type) or "request_refused",
    )
    return ProcessingResponse(immediate_response=immediate)


def _dlp_failure_immediate_response() -> ProcessingResponse:
    """503 dlp_failure for a phase that failed with no refusal of its own: the body the
    scan's own 503 has (request_scan._dlp_failure)."""
    return _immediate_json(503, "dlp_failure", "DLP Inspection Failure: Request blocked by security policy")


def _scan_budget_immediate_response(error: ScanBudgetExceeded) -> ProcessingResponse:
    """413 scan_budget_exceeded sent to the client by Envoy, the same body as the proxy's."""
    body = json.dumps(
        {"error": {"message": scan_budget_error_message(error.limit), "type": "scan_budget_exceeded"}}
    ).encode("utf-8")
    content_type = HeaderValueOption(header=HeaderValue(key="content-type", value="application/json"))
    immediate = ImmediateResponse(
        status=HttpStatus(code=413),
        headers=HeaderMutation(set_headers=[content_type]),
        body=body,
        details="scan_budget_exceeded",
    )
    return ProcessingResponse(immediate_response=immediate)


async def serve_ext_proc(sock_path: str = "/var/run/llm-shield/ext_proc.sock") -> grpclib.server.Server:
    """Instantiates and starts the grpclib ext_proc server over UDS or TCP."""
    server = grpclib.server.Server([ExtProcService()])
    import os

    if os.name == "nt":
        await server.start(host="127.0.0.1", port=50051)
        logger.info("gRPC ext_proc server listening on 127.0.0.1:50051 (Windows)")
    else:
        await server.start(path=sock_path)
        logger.info(f"gRPC ext_proc server listening on {sock_path}")
    return server
