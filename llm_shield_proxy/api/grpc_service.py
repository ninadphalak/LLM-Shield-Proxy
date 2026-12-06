"""Envoy ext_proc gRPC service for configured LLM payload transformation over UDS."""

import asyncio
import codecs
import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import betterproto
import grpclib
import grpclib.server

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
)
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
from llm_shield_proxy.engines.header_scan import refusal_message, scan_request_headers
from llm_shield_proxy.engines.pii_engine import (
    ScanBudgetExceeded,
    pii_engine,
    request_scan_budget,
    scan_budget_error_message,
)
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability.audit import AuditLogger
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
        sse_buffer = SSERehydrationBuffer(vault)
        # Stateful decoder to prevent multibyte UTF-8 character splitting across chunk boundaries
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

        try:
            while True:
                request = await stream.recv_message()
                if request is None:
                    break

                if betterproto.which_one_of(request, "request")[0] == "request_headers":
                    # Envoy forwards the client's headers itself: the reply says which to
                    # remove and which to rewrite, or answers the client and forwards nothing.
                    headers_res = await asyncio.get_running_loop().run_in_executor(
                        thread_pool, _request_headers_response, request.request_headers
                    )
                    await stream.send_message(headers_res)
                    if betterproto.which_one_of(headers_res, "response")[0] == "immediate_response":
                        break

                elif request.request_body.body:
                    # Request Body Phase (Prompt)
                    # Offload the 3-Tier cascade to threadpool
                    try:
                        redacted_body = await asyncio.get_running_loop().run_in_executor(
                            thread_pool,
                            self._process_request_body,
                            request.request_body.body,
                            vault,  # type: ignore
                        )
                    except ScanBudgetExceeded as budget_error:
                        # Envoy answers the client itself; nothing goes upstream.
                        await stream.send_message(_scan_budget_immediate_response(budget_error))
                        break

                    body_mutation = BodyMutation()
                    body_mutation.body = redacted_body
                    common_res = CommonResponse()
                    common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                    common_res.body_mutation = body_mutation
                    body_res = BodyResponse()
                    body_res.response = common_res
                    proc_res = ProcessingResponse()
                    proc_res.request_body = body_res
                    await stream.send_message(proc_res)

                elif request.response_body.body:
                    # Response Body Phase (SSE Chunks)
                    # Use stateful decoder to prevent data corruption on chunked multibyte sequences
                    is_final = request.response_body.end_of_stream
                    chunk_text = decoder.decode(request.response_body.body, final=is_final)

                    rehydrated_text = sse_buffer.process_delta_text(chunk_text, is_final=is_final)

                    if rehydrated_text:
                        body_mutation = BodyMutation()
                        body_mutation.body = rehydrated_text.encode("utf-8")
                        common_res = CommonResponse()
                        common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                        common_res.body_mutation = body_mutation
                    else:
                        # Hold the chunk (don't emit incomplete tokens)
                        body_mutation = BodyMutation()
                        body_mutation.clear_body = True
                        common_res = CommonResponse()
                        common_res.status = CommonResponseStatus.CONTINUE_AND_REPLACE
                        common_res.body_mutation = body_mutation

                    body_res = BodyResponse()
                    body_res.response = common_res
                    proc_res = ProcessingResponse()
                    proc_res.response_body = body_res
                    await stream.send_message(proc_res)

                else:
                    # Pass-through for headers/trailers if forwarded
                    # In this minimal integration, we just CONTINUE
                    common_res = CommonResponse()
                    common_res.status = CommonResponseStatus.CONTINUE
                    if request.request_headers.headers:
                        head_res = HeadersResponse()
                        head_res.response = common_res
                        proc_res = ProcessingResponse()
                        proc_res.request_headers = head_res
                        await stream.send_message(proc_res)
                    elif request.response_headers.headers:
                        head_res = HeadersResponse()
                        head_res.response = common_res
                        proc_res = ProcessingResponse()
                        proc_res.response_headers = head_res
                        await stream.send_message(proc_res)

        except Exception as exc:
            # Type name only, no traceback: the stream carries request and reply text,
            # and an exception raised while handling it can quote that text.
            logger.error("Error in ext_proc stream: %s", type(exc).__name__)

    def _process_request_body(self, raw_body: bytes, vault: Any) -> bytes:
        """Executes the 3-Tier cascade on the request body (Runs in threadpool)."""
        try:
            payload = json.loads(raw_body.decode("utf-8"))
            # redact_payload opens the scan budget for this body: one body per request.
            redacted_payload = pii_engine.redact_payload(payload, vault)  # type: ignore
            return json.dumps(redacted_payload).encode("utf-8")
        except ScanBudgetExceeded:
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Malformed JSON payload blocked: {e}")
            # CRITICAL: Do not fail open! Return safe sanitized error to prevent smuggling.
            return json.dumps({"error": "Malformed JSON payload blocked by LLM-Shield"}).encode("utf-8")
        except Exception as e:
            # Type name only: the message of an error raised by the walk can quote the body.
            logger.error("Failed to redact request payload: %s", type(e).__name__)
            # Failsafe drop
            return b'{"error": "Internal Shield Processing Error"}'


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
    """The headers-phase reply: the same header rules as the proxy routes (engines/header_scan.py).

    Runs in the thread pool. Pseudo-headers (`:path`, `:authority`) are Envoy's and are left
    alone. A header sent more than once is combined with ", " for the scan and, if a value in
    it changes, written back combined. The headers phase is its own message, so it is charged
    to a scan budget of its own; Envoy bounds the header block (60 KiB by default).
    """
    raw_values = {}
    names: dict = {}
    for entry in http_headers.headers.headers:
        if not entry.key or entry.key.startswith(":"):
            continue
        value = entry.raw_value.decode("utf-8", "replace") if entry.raw_value else entry.value
        raw_values.setdefault(entry.key.lower(), bool(entry.raw_value))
        names.setdefault(entry.key.lower(), []).append(value)
    headers = {name: ", ".join(values) for name, values in names.items()}

    try:
        with request_scan_budget(separate=True):
            result = scan_request_headers(headers, drop_hop_by_hop=False)
    except ScanBudgetExceeded as budget_error:
        return _scan_budget_immediate_response(budget_error)
    except Exception as exc:  # noqa: BLE001
        if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED":
            logger.error("ext_proc header scan failed (FAIL_CLOSED): %s", type(exc).__name__)
            return _immediate_json(
                503, "dlp_failure", "DLP Inspection Failure: Request blocked by security policy"
            )
        logger.error("ext_proc header scan failed (FAIL_OPEN), unscanned headers removed: %s", type(exc).__name__)
        result = scan_request_headers(headers, scan_failed_drops=True, drop_hop_by_hop=False)

    for finding in result.findings:
        AuditLogger.log_request_header_pii(
            header=finding.header, entity_types=finding.entity_types, action=finding.action
        )
    if result.refusal is not None:
        return _immediate_json(400, "request_header_pii", refusal_message(result))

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
            for name, value in result.headers.items()
            if value != headers[name]
        ],
        remove_headers=[name for name in headers if name not in result.headers],
    )
    common = CommonResponse(status=CommonResponseStatus.CONTINUE)
    if mutation.set_headers or mutation.remove_headers:
        common.header_mutation = mutation
    return ProcessingResponse(request_headers=HeadersResponse(response=common))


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
