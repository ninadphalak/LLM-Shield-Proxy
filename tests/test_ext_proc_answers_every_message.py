"""The Envoy ext_proc listener answers every message, flushes the held tail, fixes lengths.

Envoy sends one message per phase and waits for one answer to each. A message left
unanswered holds the request until Envoy's `message_timeout` (120 s in the shipped
filter config) and then fails it. Three ways that happened:

* a body message with an empty body, which is how Envoy marks the end of a streamed
  body (`end_of_stream: true`, no bytes);
* trailers, and header messages with no headers;
* so the reply text the restore buffer held back for a split placeholder was never sent.

And when the proxy rewrites a body, its length changes: the `content-length` Envoy saw
in the headers no longer matches, so the headers answer removes it.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import List

import pytest

pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")

from llm_shield_proxy.api.ext_proc_pb import (  # noqa: E402
    HeaderMap,
    HeaderValue,
    HttpBody,
    HttpHeaders,
    ProcessingRequest,
    ProcessingResponse,
)
from llm_shield_proxy.api.grpc_service import ExtProcService  # noqa: E402


class _Stream:
    def __init__(self, requests: List[ProcessingRequest]):
        self.requests = list(requests)
        self.responses: List[ProcessingResponse] = []

    async def recv_message(self):
        return self.requests.pop(0) if self.requests else None

    async def send_message(self, response: ProcessingResponse) -> None:
        self.responses.append(response)


def _headers(field: str, pairs: dict, end: bool = False) -> ProcessingRequest:
    message = HttpHeaders(
        headers=HeaderMap(headers=[HeaderValue(key=k, value=v) for k, v in pairs.items()]), end_of_stream=end
    )
    return ProcessingRequest(**{field: message})


def _body(field: str, data: bytes, end: bool) -> ProcessingRequest:
    return ProcessingRequest(**{field: HttpBody(body=data, end_of_stream=end)})


async def _run(requests: List[ProcessingRequest]) -> List[ProcessingResponse]:
    stream = _Stream(requests)
    await ExtProcService().process(stream)  # type: ignore[arg-type]
    return stream.responses


def _phase(response: ProcessingResponse) -> str:
    import betterproto

    return betterproto.which_one_of(response, "response")[0]


def _body_text(response: ProcessingResponse, phase: str, original: bytes) -> bytes:
    """What Envoy forwards for one body chunk, given the answer."""
    common = getattr(response, phase).response
    import betterproto

    which, value = betterproto.which_one_of(common.body_mutation, "mutation")
    if which == "body":
        return value
    if which == "clear_body":
        return b""
    return original


@pytest.mark.asyncio
async def test_every_message_gets_exactly_one_answer_in_its_phase():
    requests = [
        _headers("request_headers", {"content-type": "application/json", "content-length": "10"}),
        _body("request_body", json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode(), False),
        _body("request_body", b"", True),
        _headers("request_trailers", {}),
        _headers("response_headers", {"content-type": "text/event-stream", "content-length": "99"}),
        _body("response_body", b"data: hello\n\n", False),
        _body("response_body", b"", True),
        _headers("response_trailers", {}),
    ]
    phases = [__import__("betterproto").which_one_of(r, "request")[0] for r in requests]
    responses = await _run(requests)
    assert [_phase(r) for r in responses] == phases


@pytest.mark.asyncio
async def test_held_reply_text_is_sent_at_the_end_of_the_stream():
    chunks = [b"data: Hello [EN", b"C_v2_notatoken"]
    requests = [_body("response_body", chunks[0], False), _body("response_body", b"", True)]
    responses = await _run(requests)
    assert len(responses) == 2
    forwarded = b"".join(_body_text(r, "response_body", c) for r, c in zip(responses, [chunks[0], b""]))
    assert forwarded == chunks[0]


@pytest.mark.asyncio
async def test_a_final_chunk_with_bytes_still_flushes_as_before():
    """Control: the 1.7.3 path for a non-empty final chunk is unchanged."""
    first, last = b"data: Hello [EN", b"D]\n\n"
    responses = await _run([_body("response_body", first, False), _body("response_body", last, True)])
    forwarded = b"".join(_body_text(r, "response_body", c) for r, c in zip(responses, [first, last]))
    assert forwarded == first + last


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["request_headers", "response_headers"])
async def test_content_length_is_removed_because_the_body_may_change(field):
    responses = await _run([_headers(field, {"content-type": "application/json", "content-length": "42"})])
    mutation = getattr(responses[0], field).response.header_mutation
    assert "content-length" in [name.lower() for name in mutation.remove_headers]


@pytest.mark.asyncio
@pytest.mark.parametrize("streamed", [False, True])
async def test_a_number_the_request_sent_as_written_stays_in_a_scanned_reply(streamed, monkeypatch):
    from llm_shield_proxy.core.config import settings

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    asked = {"stream": streamed, "messages": [{"role": "user", "content": "Where is order 857436502?"}]}
    said = "Order 857436502 is late, order 857436503 is not."
    message = {"delta" if streamed else "message": {"role": "assistant", "content": said}, "index": 0}
    reply = json.dumps({"choices": [message]}).encode()
    if streamed:
        reply = b"data: " + reply + b"\n\ndata: [DONE]\n\n"
    kind = "text/event-stream" if streamed else "application/json"
    responses = await _run([
        _headers("request_headers", {":path": "/v1/chat/completions"}),
        _body("request_body", json.dumps(asked).encode(), True),
        _headers("response_headers", {"content-type": kind}),
        _body("response_body", reply, True),
    ])
    text = _body_text(responses[-1], "response_body", reply).decode()
    assert "857436502" in text and "857436503" not in text


@pytest.mark.asyncio
@pytest.mark.parametrize("ends", ["whole", "cancelled"])
async def test_what_the_request_sent_as_written_is_gone_when_the_stream_ends(ends, monkeypatch):
    from llm_shield_proxy.core.config import settings
    from llm_shield_proxy.engines import sent_values

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    seen = []

    class Stream(_Stream):
        async def recv_message(self):
            if len(self.requests) == 1:  # the request is read, its reply is not
                seen.append((sent_values.current(), "857436502" in sent_values.current()))
                if ends == "cancelled":
                    raise asyncio.CancelledError
            return await super().recv_message()

    stream = Stream([
        _headers("request_headers", {":path": "/v1/chat/completions"}),
        _body("request_body", b'{"messages": [{"role": "user", "content": "Where is order 857436502?"}]}', True),
        _headers("response_headers", {"content-type": "application/json"}),
    ])
    with pytest.raises(asyncio.CancelledError) if ends == "cancelled" else contextlib.nullcontext():
        await ExtProcService().process(stream)
    [(kept, was_kept)] = seen
    assert was_kept and "857436502" not in kept and not kept._values
