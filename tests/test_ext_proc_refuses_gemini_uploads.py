"""The Envoy ext_proc listener refuses a Gemini file upload, as the HTTP listener does.

Google answers an upload's first request with `x-goog-upload-url`, an absolute address on its
own host, and the client sends the file's bytes there, past the proxy. Under ext_proc, Envoy
forwards what the processor lets through: the upload is answered 400 in the headers phase, so
nothing goes upstream, and no reply passes on a provider upload address.
"""

from __future__ import annotations

import json
from typing import List

import pytest

pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")

import betterproto  # noqa: E402

from llm_shield_proxy.api.ext_proc_pb import (  # noqa: E402
    HeaderMap,
    HeaderValue,
    HttpBody,
    HttpHeaders,
    ProcessingRequest,
    ProcessingResponse,
)
from llm_shield_proxy.api.grpc_service import ExtProcService  # noqa: E402

UPLOAD_URL = "https://generativelanguage.googleapis.com/upload/v1beta/files?upload_id=ABC123"


class _Stream:
    def __init__(self, requests: List[ProcessingRequest]):
        self.requests = list(requests)
        self.responses: List[ProcessingResponse] = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response: ProcessingResponse) -> None:
        self.responses.append(response)


def _headers(field: str, pairs: dict) -> ProcessingRequest:
    message = HttpHeaders(headers=HeaderMap(headers=[HeaderValue(key=k, value=v) for k, v in pairs.items()]))
    return ProcessingRequest(**{field: message})


async def _run(requests: List[ProcessingRequest]) -> List[ProcessingResponse]:
    stream = _Stream(requests)
    await ExtProcService().process(stream)  # type: ignore[arg-type]
    return stream.responses


START = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start", "content-type": "application/json"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "headers"),
    [
        ("/upload/v1beta/files", START),
        ("/upload/v1beta/files?uploadType=media", {}),
        ("/v1/upload/v1beta/files?uploadType=media", {}),
        ("/%75pload/v1beta/files?uploadType=media", {}),
        ("/upload//v1beta/files?uploadType=media", {}),
        ("/v1beta/files", START),
    ],
    ids=["start", "media", "v1-prefix", "pct-encoded", "double-slash", "headers-only"],
)
async def test_an_upload_request_is_answered_400_and_nothing_goes_upstream(path, headers):
    body = ProcessingRequest(
        request_body=HttpBody(body=b'{"file": {"display_name": "jane.doe.4821@example.com"}}', end_of_stream=True)
    )
    responses = await _run([_headers("request_headers", {":path": path, ":method": "POST", **headers}), body])

    # One answer: Envoy replies to the client itself, and the stream ends there.
    [response] = responses
    phase, immediate = betterproto.which_one_of(response, "response")
    assert phase == "immediate_response"
    assert immediate.status.code == 400
    error = json.loads(immediate.body)["error"]
    assert error["type"] == "invalid_request_error"
    assert "File uploads to the Gemini API are refused" in error["message"]


@pytest.mark.asyncio
async def test_no_reply_passes_on_a_provider_upload_address():
    responses = await _run(
        [
            _headers(
                "response_headers",
                {":status": "200", "x-goog-upload-url": UPLOAD_URL, "X-Goog-Upload-Control-URL": UPLOAD_URL,
                 "x-goog-upload-status": "active", "content-length": "12"},
            )
        ]
    )

    [response] = responses
    removed = [name.lower() for name in response.response_headers.response.header_mutation.remove_headers]
    assert "x-goog-upload-url" in removed
    assert "x-goog-upload-control-url" in removed
    assert "content-length" in removed
    assert "x-goog-upload-status" not in removed


@pytest.mark.asyncio
async def test_a_generate_request_is_still_forwarded():
    path = "/v1beta/models/gemini-2.5-flash:generateContent"
    responses = await _run(
        [
            _headers("request_headers", {":path": path, ":method": "POST", "content-type": "application/json"}),
            _headers("response_headers", {":status": "200", "x-goog-upload-status": "final"}),
        ]
    )

    assert [betterproto.which_one_of(r, "response")[0] for r in responses] == ["request_headers", "response_headers"]
    mutation = responses[1].response_headers.response.header_mutation
    assert mutation is None or list(mutation.remove_headers) == []
