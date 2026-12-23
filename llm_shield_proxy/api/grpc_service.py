"""Envoy ext_proc gRPC service for configured LLM payload transformation over UDS."""

import asyncio
import codecs
import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

import betterproto
import grpclib
import grpclib.server

from llm_shield_proxy.api import file_upload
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
from llm_shield_proxy.engines import request_scan
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
from llm_shield_proxy.engines.pii_engine import ScanBudgetExceeded, scan_budget_error_message
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer

logger = logging.getLogger(__name__)

# Global threadpool for offloading CPU-bound tasks (Tier 1/2/3 cascade)
# Dynamically sized to prevent event loop starvation under high concurrency.
MAX_WORKERS = os.cpu_count() or 4
thread_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="ext_proc_pool")


class ExtProcService(ExternalProcessorBase):
    """Envoy External Processor handling HTTP requests and responses."""

    def __init__(self) -> None:
        pass

    async def process(self, stream: "grpclib.server.Stream[ProcessingRequest, ProcessingResponse]") -> None:
        """Bidirectional async generator handling the Envoy stream."""

        # Instantiate a stateful SSERehydrationBuffer per Envoy stream
        # Using StatelessCryptoVault by default for high-throughput UDS deployments.
        # ext_proc carries no principal, so the vault gets a random per-stream context:
        # tokens decrypt only on the stream that minted them.
        vault: "Vault" = StatelessCryptoVault()  # type: ignore
        vault.json_text = True  # the reply is restored in its raw body
        sse_buffer = SSERehydrationBuffer(vault)
        # Stateful decoder to prevent multibyte UTF-8 character splitting across chunk boundaries
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        path: Optional[str] = None  # `:path` as the client sent it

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
                        redacted_body = await asyncio.get_running_loop().run_in_executor(
                            thread_pool,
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
                    # Response Body Phase (SSE Chunks)
                    # Use stateful decoder to prevent data corruption on chunked multibyte sequences
                    is_final = end_of_stream
                    chunk_text = decoder.decode(body, final=is_final)

                    # Runs on an empty final chunk too, so text held back for a split
                    # placeholder is sent at the end of the stream.
                    rehydrated_text = sse_buffer.process_delta_text(chunk_text, is_final=is_final)

                    common_res = CommonResponse()
                    if rehydrated_text:
                        body_mutation = BodyMutation()
                        body_mutation.body = rehydrated_text.encode("utf-8")
                        common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                        common_res.body_mutation = body_mutation
                    elif body:
                        # Hold the chunk (don't emit incomplete tokens)
                        body_mutation = BodyMutation()
                        body_mutation.clear_body = True
                        common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                        common_res.body_mutation = body_mutation
                    else:
                        common_res.status = CommonResponseStatus.CONTINUE
                    await stream.send_message(ProcessingResponse(response_body=BodyResponse(response=common_res)))

                elif phase == "response_headers":
                    # The reply body is restored, so its length changes.
                    common_res = CommonResponse(status=CommonResponseStatus.CONTINUE)
                    if _has_content_length(message):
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

    def _process_request_body(self, raw_body: bytes, vault: Any, path: Optional[str] = None) -> bytes:
        """The body to send upstream, from the request scan (runs in the thread pool).

        Any JSON root is scanned. A body that cannot be read or scanned raises
        RequestRefused, with the HTTP listener's status and body: Envoy answers the client
        with it and nothing goes upstream.
        """
        return request_scan.scan_request_sync(
            route=request_scan.ROUTE_EXT_PROC, path=path, raw_body=raw_body, vault=vault
        ).content


def _request_path(http_headers: Any) -> Optional[str]:
    entries = getattr(getattr(http_headers, "headers", None), "headers", None) or []
    for entry in entries:
        if entry.key == ":path":
            return entry.raw_value.decode("utf-8", "surrogateescape") if entry.raw_value else entry.value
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


def _immediate_json(status: int, error_type: str, message: str) -> ProcessingResponse:
    body = json.dumps({"error": {"message": message, "type": error_type}}).encode("utf-8")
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
    for entry in http_headers.headers.headers:
        if entry.key == ":path" and path is None:
            # surrogateescape: bytes that are not UTF-8 come back unchanged when encoded the
            # same way, so a piece the scan does not change keeps its bytes.
            path = entry.raw_value.decode("utf-8", "surrogateescape") if entry.raw_value else entry.value
            path_raw = bool(entry.raw_value)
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

    try:
        scanned = request_scan.scan_request_sync(
            route=request_scan.ROUTE_EXT_PROC, path=path, headers=headers, drop_hop_by_hop=False, separate_budget=True
        )
    except request_scan.RequestRefused as refusal:
        return _refusal_immediate_response(refusal)
    forwarded = scanned.headers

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
