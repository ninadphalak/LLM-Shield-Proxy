"""Behind Envoy, a request the proxy refuses is answered to the client; nothing goes upstream.

Until 1.12.0 the `ext_proc` body phase handled a body it could not read or scan by replacing
it with an error body (`{"error": "Internal Shield Processing Error"}` or "Malformed JSON
payload blocked") and telling Envoy to continue. Envoy then sent that error body to the
provider, and the client got whatever the provider said about it. A refused unmapped blob
(`UNMAPPED_BLOB_POLICY=block`), a vault that is full and an engine failure all took that path,
and the operator's error metrics counted a provider 400 instead of the proxy's refusal.

Now every refusal in the body phase is an immediate response: Envoy answers the client with
the status and body the HTTP listener sends for the same body, and stops the stream. A phase
that fails in any other way (the thread pool, a bug) answers 503 `dlp_failure` instead of
ending the stream with no answer, which left the request to Envoy's `failure_mode_allow`.

Each test runs the bytes through the `ext_proc` stream, with a fake Envoy stream, and where
the HTTP listener has the same refusal, through `POST /v1/chat/completions` with no provider
registered, so a forward would show up as a request.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from typing import Any, List

import betterproto
import pytest

pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")

from fastapi.testclient import TestClient  # noqa: E402

from llm_shield_proxy.api import grpc_service  # noqa: E402
from llm_shield_proxy.api.ext_proc_pb import (  # noqa: E402
    HeaderMap,
    HeaderValue,
    HttpBody,
    HttpHeaders,
    ProcessingRequest,
    ProcessingResponse,
)
from llm_shield_proxy.api.main import app  # noqa: E402
from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines import request_scan  # noqa: E402
from llm_shield_proxy.engines.pii_engine import pii_engine  # noqa: E402
from llm_shield_proxy.engines.vault import VaultEntryLimitExceeded  # noqa: E402

OPENAI = "https://api.openai.com"
EMAIL = "carol.jones@example.com"
KEY = "vk-ext-proc-refusals"

client = TestClient(app)


@pytest.fixture(autouse=True)
def proxy(monkeypatch):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", KEY)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", False)
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", False)
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")


class _Stream:
    def __init__(self, requests: List[ProcessingRequest]):
        self.requests = list(requests)
        self.responses: List[ProcessingResponse] = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response: ProcessingResponse) -> None:
        self.responses.append(response)


def _body(data: bytes) -> ProcessingRequest:
    return ProcessingRequest(request_body=HttpBody(body=data, end_of_stream=True))


def _request_headers() -> ProcessingRequest:
    pairs = {":method": "POST", ":path": "/v1/chat/completions", "content-type": "application/json"}
    headers = HeaderMap(headers=[HeaderValue(key=k, value=v) for k, v in pairs.items()])
    return ProcessingRequest(request_headers=HttpHeaders(headers=headers))


def _response_headers() -> ProcessingRequest:
    headers = HeaderMap(headers=[HeaderValue(key=":status", value="200")])
    return ProcessingRequest(response_headers=HttpHeaders(headers=headers))


def _run(requests: List[ProcessingRequest]) -> List[ProcessingResponse]:
    stream = _Stream(requests)
    asyncio.run(grpc_service.ExtProcService().process(stream))  # type: ignore[arg-type]
    return stream.responses


def _phase(response: ProcessingResponse) -> str:
    return betterproto.which_one_of(response, "response")[0]


def _immediate(response: ProcessingResponse) -> tuple:
    """(status, JSON body, headers) of an immediate response."""
    assert _phase(response) == "immediate_response", _phase(response)
    immediate = response.immediate_response
    headers = {option.header.key: option.header.value for option in immediate.headers.set_headers}
    return immediate.status.code, json.loads(immediate.body), headers


def _http(data: bytes, httpx_mock) -> Any:
    response = client.post(
        "/v1/chat/completions",
        content=data,
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"},
    )
    assert httpx_mock.get_requests() == [], "the HTTP listener forwarded a refused request"
    return response


def _chat(content: Any = f"Write to {EMAIL}") -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": content}]}


def _nested(depth: int) -> Any:
    value: Any = f"Write to {EMAIL}"
    for _ in range(depth):
        value = {"x": value}
    return value


# A base64 blob of binary data past PAYLOAD_MAX_REDACT_STRING_LENGTH, in a field no policy
# claims: UNMAPPED_BLOB_POLICY decides it (see test_unmapped_blob_edge_scan.py).
BLOB = base64.b64encode(EMAIL.encode() + b" " + b"\x80\x81\x82" * 3000).decode()


def _raise(error: BaseException):
    def raiser(*_args: Any, **_kwargs: Any):
        raise error

    return raiser


class _QuotingError(RuntimeError):
    """An engine error whose message quotes the request, as some library errors do."""


# Each case: the body, the setup, and the status and error type both listeners answer.
CASES = {
    "malformed_json": (b'{"messages": [{"content": "Write to ' + EMAIL.encode() + b'"', None, 400, "invalid_request_error"),
    "not_utf8": (b'{"content": "\xff\xfe ' + EMAIL.encode() + b'"}', None, 400, "invalid_request_error"),
    "too_deep": (json.dumps(_nested(40)).encode(), None, 400, "invalid_request_error"),
    "unmapped_blob_block": (
        json.dumps({**_chat(), "vendor_extra": BLOB}).encode(),
        ("setting", "UNMAPPED_BLOB_POLICY", "block"),
        413,
        "unmapped_blob",
    ),
    "unmapped_blob_block_list_root": (
        json.dumps([{"vendor_extra": BLOB}]).encode(),
        ("setting", "UNMAPPED_BLOB_POLICY", "block"),
        413,
        "unmapped_blob",
    ),
    "vault_full": (json.dumps(_chat()).encode(), ("engine", VaultEntryLimitExceeded(5)), 413, "vault_entry_limit_exceeded"),
    "engine_failure": (json.dumps(_chat()).encode(), ("engine", _QuotingError(EMAIL)), 503, "dlp_failure"),
    "client_shape_error": (json.dumps(_chat()).encode(), ("engine", TypeError(EMAIL)), 400, "invalid_request_error"),
}


def _setup(monkeypatch, setup) -> None:
    if setup is None:
        return
    if setup[0] == "setting":
        monkeypatch.setattr(settings, setup[1], setup[2])
    else:
        monkeypatch.setattr(pii_engine, "redact_payload", _raise(setup[1]))
        monkeypatch.setattr(pii_engine, "redact_json_value", _raise(setup[1]))


@pytest.mark.parametrize("case", sorted(CASES))
def test_a_refused_body_is_answered_to_the_client_and_never_sent_upstream(case, monkeypatch, caplog, httpx_mock):
    data, setup, status, error_type = CASES[case]
    _setup(monkeypatch, setup)
    caplog.set_level(logging.DEBUG)

    # A response message queued after the body: the stream must stop at the refusal.
    responses = _run([_body(data), _response_headers()])

    # One answer, and it is an immediate response: Envoy sends nothing upstream.
    assert len(responses) == 1
    code, body, headers = _immediate(responses[0])
    assert code == status
    assert body["error"]["type"] == error_type
    assert headers["content-type"] == "application/json"
    assert responses[0].immediate_response.details == error_type
    assert EMAIL not in responses[0].immediate_response.body.decode("utf-8", "replace")
    assert EMAIL not in "\n".join(record.getMessage() for record in caplog.records)

    # The same status and body as the HTTP listener for the same bytes.
    http = _http(data, httpx_mock)
    assert http.status_code == status
    assert http.json() == body


@pytest.mark.parametrize("mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_an_engine_failure_is_refused_in_both_failure_modes(mode, monkeypatch):
    """ext_proc has no FAIL_OPEN text-level fallback: the body phase refuses in both modes."""
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", mode)
    monkeypatch.setattr(pii_engine, "redact_payload", _raise(_QuotingError(EMAIL)))

    [response] = _run([_body(json.dumps(_chat()).encode())])

    code, body, _ = _immediate(response)
    assert (code, body["error"]["type"]) == (503, "dlp_failure")


def test_the_body_phase_after_the_headers_phase_is_refused_the_same_way(monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")

    responses = _run([_request_headers(), _body(json.dumps({**_chat(), "vendor_extra": BLOB}).encode())])

    assert [_phase(response) for response in responses] == ["request_headers", "immediate_response"]
    assert _immediate(responses[1])[0] == 413


def test_a_readable_body_is_still_replaced_and_sent_on():
    responses = _run([_body(json.dumps(_chat()).encode())])

    assert [_phase(response) for response in responses] == ["request_body"]
    sent = responses[0].request_body.response.body_mutation.body.decode("utf-8")
    assert EMAIL not in sent
    assert json.loads(sent)["model"] == "gpt-4o"


def test_the_scan_budget_refusal_keeps_its_body():
    """413 scan_budget_exceeded comes through RequestRefused now; its body is unchanged."""
    long_text = "word " * (settings.PAYLOAD_MAX_SCAN_CHARS // 5 + 10)

    [response] = _run([_body(json.dumps(_chat(long_text)).encode())])

    code, body, _ = _immediate(response)
    assert code == 413
    assert body["error"]["type"] == "scan_budget_exceeded"


# A phase that fails with no refusal of its own still answers the client.


def test_a_body_phase_that_fails_outside_the_scan_answers_503(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(grpc_service.ExtProcService, "_process_request_body", _raise(_QuotingError(EMAIL)))

    responses = _run([_body(json.dumps(_chat()).encode()), _response_headers()])

    assert len(responses) == 1
    code, body, _ = _immediate(responses[0])
    # The same 503 body as a scan failure.
    assert (code, body) == (503, request_scan._dlp_failure().content)
    assert EMAIL not in "\n".join(record.getMessage() for record in caplog.records)


def test_a_headers_phase_that_fails_outside_the_scan_answers_503(monkeypatch, caplog):
    """Before, the stream ended with no answer: Envoy's failure_mode_allow then decided, and
    `true` forwards the request unprocessed."""
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(grpc_service, "_request_headers_response", _raise(_QuotingError(EMAIL)))

    responses = _run([_request_headers(), _body(json.dumps(_chat()).encode())])

    assert len(responses) == 1
    code, body, _ = _immediate(responses[0])
    assert (code, body["error"]["type"]) == (503, "dlp_failure")
    assert EMAIL not in "\n".join(record.getMessage() for record in caplog.records)


# The immediate response carries the refusal as the HTTP listener sends it.


def test_a_refusal_in_another_shape_keeps_its_body_and_content_type():
    refusal = request_scan.RequestRefused(
        400,
        {"type": "about:blank", "title": "Bad Request", "status": 400, "detail": "JSON Payload nested too deeply"},
        headers={"Content-Type": "application/problem+json"},
    )

    code, body, headers = _immediate(grpc_service._refusal_immediate_response(refusal))

    assert code == 400
    assert body == refusal.content
    assert headers == {"content-type": "application/problem+json"}
    # Envoy's response code details take no whitespace or colon.
    assert grpc_service._refusal_immediate_response(refusal).immediate_response.details == "about_blank"


def test_a_header_refusal_body_is_unchanged():
    refusal = request_scan.RequestRefused(400, {"error": {"message": "m", "type": "request_header_pii"}})

    response = grpc_service._refusal_immediate_response(refusal)

    assert response.immediate_response.body == json.dumps({"error": {"message": "m", "type": "request_header_pii"}}).encode()
    assert response.immediate_response.details == "request_header_pii"
