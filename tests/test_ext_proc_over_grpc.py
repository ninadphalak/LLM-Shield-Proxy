"""The Envoy ext_proc listener over a real gRPC connection, with messages turned into bytes.

The other ext_proc tests hand the service its messages in place of the stream. These run it on
an in-memory gRPC channel, so every request and answer crosses as bytes, and a stream that
fails has the status Envoy reads: a stream that ends without an error lets the request go on
unchanged. scripts/verify_envoy.py is the same check behind a real Envoy.
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")

import betterproto  # noqa: E402
import grpclib  # noqa: E402
from grpclib.client import StreamStreamMethod  # noqa: E402
from grpclib.testing import ChannelFor  # noqa: E402

from llm_shield_proxy.api import grpc_service  # noqa: E402
from llm_shield_proxy.api.ext_proc_pb import (  # noqa: E402
    CommonResponse,
    HeaderMap,
    HeaderValue,
    HeaderValueOption,
    HeaderValueOptionHeaderAppendAction,
    HttpBody,
    HttpHeaders,
    ProcessingRequest,
    ProcessingResponse,
)
from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines.crypto_vault import zeroize_crypto_material  # noqa: E402

EMAIL = "maria.keller@example.com"
METHOD = "/envoy.service.ext_proc.v3.ExternalProcessor/Process"


@pytest.fixture(autouse=True)
def no_encryption_key(monkeypatch):
    """The listener needs no SHIELD_ENCRYPTION_KEY."""
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", None)
    monkeypatch.setattr(settings, "ENABLE_VAULT_SECRETS", False)
    zeroize_crypto_material()
    yield
    zeroize_crypto_material()


def _headers(phase: str, pairs: dict) -> ProcessingRequest:
    entries = [HeaderValue(key=name, value=value) for name, value in pairs.items()]
    return ProcessingRequest(**{phase: HttpHeaders(headers=HeaderMap(headers=entries))})


def _body(phase: str, data: bytes, end: bool = True) -> ProcessingRequest:
    return ProcessingRequest(**{phase: HttpBody(body=data, end_of_stream=end)})


def _chat(text: str) -> bytes:
    return json.dumps({"model": "m", "messages": [{"role": "user", "content": text}]}).encode()


START = {":path": "/v1/chat/completions", "content-type": "application/json", "content-length": "9"}


class _Envoy:
    """One HTTP request as Envoy runs it: a message per phase, and the answer to each."""

    def __init__(self, stream):
        self.stream = stream

    async def ask(self, message: ProcessingRequest) -> ProcessingResponse:
        await self.stream.send_message(message)
        answer = await self.stream.recv_message()
        assert answer is not None, "the stream ended without an answer or an error"
        return answer


async def _run(talk) -> None:
    async with ChannelFor([grpc_service.ExtProcService()]) as channel:
        method = StreamStreamMethod(channel, METHOD, ProcessingRequest, ProcessingResponse)
        async with method.open() as stream:
            await talk(_Envoy(stream))
            await stream.end()
            assert await stream.recv_message() is None


@pytest.mark.asyncio
async def test_every_kind_of_answer_reaches_envoy():
    async def talk(envoy):
        answer = await envoy.ask(_headers("request_headers", {**START, "x-customer": EMAIL}))
        mutation = answer.request_headers.response.header_mutation
        assert "content-length" in mutation.remove_headers
        assert [option.header.key for option in mutation.set_headers] == ["x-customer"]
        assert EMAIL not in mutation.set_headers[0].header.value

        answer = await envoy.ask(_body("request_body", _chat(f"write to {EMAIL}")))
        sent = answer.request_body.response.body_mutation.body
        assert EMAIL.encode() not in sent
        text = json.loads(sent)["messages"][0]["content"]
        assert text.startswith("write to [ENC_v2_")

        for phase in ("request_trailers", "response_headers", "response_trailers"):
            answer = await envoy.ask(_headers(phase, {"x-one": "1"}))
            assert betterproto.which_one_of(answer, "response")[0] == phase

        reply = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
        answer = await envoy.ask(_body("response_body", reply))
        restored = json.loads(answer.response_body.response.body_mutation.body)
        assert restored["choices"][0]["message"]["content"] == f"write to {EMAIL}"

    await _run(talk)


# The shape of a key and no key: the header in parts, and a filler word as the body.
FILLER = "EXAMPLE" * 6
KEY_BLOCK = "\n".join(
    ["-----" + "BEGIN PRIVATE KEY" + "-----", FILLER[:40], FILLER[:24], "-----" + "END PRIVATE KEY" + "-----"]
)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["application/json", "text/plain"])
async def test_a_value_with_line_breaks_is_written_as_the_reply_needs_it(kind):
    async def talk(envoy):
        await envoy.ask(_headers("request_headers", START))
        answer = await envoy.ask(_body("request_body", _chat(KEY_BLOCK)))
        text = json.loads(answer.request_body.response.body_mutation.body)["messages"][0]["content"]
        assert "EXAMPLE" not in text
        await envoy.ask(_headers("response_headers", {"content-type": kind}))
        reply = text if kind == "text/plain" else json.dumps({"content": text})
        answer = await envoy.ask(_body("response_body", reply.encode()))
        restored = answer.response_body.response.body_mutation.body.decode()
        assert (restored if kind == "text/plain" else json.loads(restored)["content"]) == KEY_BLOCK

    await _run(talk)


async def _reply(kind: dict, write, pieces: int = 1):
    """The answers to a reply of these headers; `write(stand-in)` is its body."""
    answers: list = []

    async def talk(envoy):
        answers.append(await envoy.ask(_headers("request_headers", {**START, "accept-encoding": "gzip, br"})))
        answer = await envoy.ask(_body("request_body", _chat(KEY_BLOCK)))
        text = json.loads(answer.request_body.response.body_mutation.body)["messages"][0]["content"]
        body = write(text)
        size = -(-len(body) // pieces)
        answers.append(await envoy.ask(_headers("response_headers", {":status": "200", **kind})))
        for start in range(0, len(body), size):
            if betterproto.which_one_of(answers[-1], "response")[0] == "immediate_response":
                return
            part = body[start : start + size]
            answers.append(await envoy.ask(_body("response_body", part, start + size >= len(body))))

    await _run(talk)
    return answers


def _json_reply(text: str) -> bytes:
    call = {"function": {"name": "send", "arguments": json.dumps({"key": text})}}
    return json.dumps({"filler": "x" * 200_000, "choices": [{"message": {"content": text, "tool_calls": [call]}}]}).encode()


@pytest.mark.asyncio
@pytest.mark.parametrize("pieces", [1, 7])
async def test_a_large_json_reply_is_restored_with_its_tool_arguments(pieces):
    start, _, *answers = await _reply({"content-type": "application/json"}, _json_reply, pieces)
    assert "accept-encoding" in start.request_headers.response.header_mutation.remove_headers
    *held, last = [answer.response_body.response.body_mutation for answer in answers]
    assert len(held) == pieces - 1 and all(mutation.clear_body for mutation in held)
    message = json.loads(last.body)["choices"][0]["message"]
    assert message["content"] == KEY_BLOCK
    assert json.loads(message["tool_calls"][0]["function"]["arguments"]) == {"key": KEY_BLOCK}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind", [{"content-type": "audio/mpeg"}, {"content-type": "application/json", "content-encoding": "gzip"}]
)
async def test_a_binary_or_compressed_reply_is_not_touched(kind):
    _, headers, *answers = await _reply({**kind, "content-length": "10240"}, lambda _text: bytes(range(256)) * 40, 3)
    assert "content-length" not in headers.response_headers.response.header_mutation.remove_headers
    for answer in answers:
        assert betterproto.which_one_of(answer.response_body.response.body_mutation, "mutation")[0] == ""


@pytest.mark.asyncio
@pytest.mark.parametrize("length", [{}, {"content-length": "200500"}])
async def test_a_reply_past_the_size_limit_is_answered_as_on_the_http_proxy(monkeypatch, length):
    monkeypatch.setattr(settings, "MAX_UPSTREAM_RESPONSE_BYTES", 100_000)
    answers = await _reply({"content-type": "application/json", **length}, _json_reply, 4)
    refusal = answers[-1].immediate_response
    assert refusal.status.code == 502
    assert json.loads(refusal.body)["error"]["code"] == "upstream_reply_too_large"
    assert len(answers) == (2 if length else 4)


@pytest.mark.asyncio
async def test_a_refusal_reaches_envoy_as_an_immediate_response():
    async def talk(envoy):
        await envoy.ask(_headers("request_headers", START))
        answer = await envoy.ask(_body("request_body", b"not json"))
        assert answer.immediate_response.status.code == 400
        assert json.loads(answer.immediate_response.body)["error"]

    await _run(talk)


@pytest.mark.asyncio
async def test_the_answers_that_carry_no_body_reach_envoy():
    async def talk(envoy):
        await envoy.ask(_headers("request_headers", START))
        answer = await envoy.ask(_body("request_body", b""))
        assert betterproto.which_one_of(answer, "response")[0] == "request_body"
        # Text held back for a placeholder that is not complete: the piece is cleared.
        answer = await envoy.ask(_body("response_body", b"[ENC_v2_abc", end=False))
        assert answer.response_body.response.body_mutation.clear_body is True

    await _run(talk)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
async def test_an_error_in_the_listener_ends_the_stream_with_an_error(monkeypatch, failure_mode):
    def broken(*args):
        raise RuntimeError(EMAIL)

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)
    monkeypatch.setattr(grpc_service, "_has_content_length", broken)
    with pytest.raises(grpclib.GRPCError) as failed:
        await _run(lambda envoy: envoy.ask(_headers("request_headers", START)))
    assert failed.value.status is grpclib.Status.INTERNAL
    assert EMAIL not in str(failed.value)


def test_field_numbers_are_those_of_envoys_api():
    """(field number << 3 | wire type), then the value, from Envoy's v3 proto files."""
    overwrite = HeaderValueOptionHeaderAppendAction.OVERWRITE_IF_EXISTS_OR_ADD
    assert bytes(HeaderValueOption(append_action=overwrite)) == b"\x18\x02"
    assert bytes(CommonResponse(clear_route_cache=True)) == b"\x28\x01"
    assert HttpHeaders().parse(b"\x18\x01").end_of_stream is True
