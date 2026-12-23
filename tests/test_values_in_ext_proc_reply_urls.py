"""On the Envoy listener a stand-in inside a URL of the reply stays, and one beside it is restored.

A streamed reply is read as events by the HTTP proxy's reader, so a URL or a stand-in that goes on
from one event to the next is one text. Every message still gets one answer, and events in which
nothing is restored keep the provider's bytes.
"""

from __future__ import annotations

import json
import re
import secrets

import pytest

pytest.importorskip("grpclib", reason="ext_proc needs the ext-proc extra")

import betterproto  # noqa: E402

from llm_shield_proxy.api.grpc_service import ExtProcService  # noqa: E402
from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines import crypto_vault  # noqa: E402
from tests.test_ext_proc_answers_every_message import _body, _body_text, _headers, _Stream  # noqa: E402
from tests.test_text_sent_past_a_stream_window import CHANNELS, _texts  # noqa: E402
from tests.test_values_in_reply_urls import KEPT, RESTORED  # noqa: E402

EMAIL = "maria.lindqvist@example.org"


class _Provider(_Stream):
    """Envoy's side of one exchange: the reply is written with the stand-in the request got."""

    reply = b""

    async def recv_message(self):
        if len(self.responses) == 1:
            sent = self.responses[0].request_body.response.body_mutation.body.decode()
            tag = re.search(r"mail (\S+) end", json.loads(sent)["messages"][0]["content"])[1]
            text = {"content": f"see https://e.example/{tag}", "to": tag, "note": f"line\nto {tag}"}
            self.tag, self.reply = tag, json.dumps(text, separators=(",", ":")).encode()
            self.requests = [_body("response_body", self.reply[:40], False), _body("response_body", self.reply[40:], True)]
        return await super().recv_message()


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", secrets.token_hex(32))
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    crypto_vault.zeroize_crypto_material()
    yield
    crypto_vault.zeroize_crypto_material()


class _Streaming(_Stream):
    """One exchange whose reply is a stream: `events(stand-in)` is its messages from the provider."""

    def __init__(self, path, events, kind="text/event-stream", value=EMAIL, body=None):
        message = {"role": "user", "content": f"mail {value} end"}
        request = json.dumps({"model": "m", "messages": [message], **({"stream": True} if body is None else body)})
        super().__init__([_headers("request_headers", {":path": path}), _body("request_body", request.encode(), True)])
        self.events, self.kind, self.sent = events, kind, []

    async def recv_message(self):
        if len(self.responses) == 2 and not self.sent:
            sent = self.responses[1].request_body.response.body_mutation.body.decode()
            self.tag = re.search(r"mail (\S+) end", sent)[1]
            self.sent = [*self.events(self.tag), b""]
            self.requests = [_headers("response_headers", {":status": "200", "content-type": self.kind})]
            self.requests += [_body("response_body", piece, piece == b"") for piece in self.sent]
        return await super().recv_message()

    async def run_without_response_headers(self) -> bytes:
        """The same exchange when Envoy is told to send no response headers."""
        receive = self.recv_message

        async def recv_message():
            message = await receive()
            return await receive() if message and betterproto.which_one_of(message, "request")[0] == "response_headers" else message

        self.recv_message = recv_message  # type: ignore[method-assign]
        await ExtProcService().process(self)  # type: ignore[arg-type]
        assert len(self.responses) == 2 + len(self.sent)
        return b"".join(_body_text(a, "response_body", s) for a, s in zip(self.responses[2:], self.sent))

    async def run(self) -> bytes:
        await ExtProcService().process(self)  # type: ignore[arg-type]
        assert len(self.responses) == 3 + len(self.sent)  # one answer to each message
        return b"".join(_body_text(a, "response_body", s) for a, s in zip(self.responses[3:], self.sent))


def _frames(channel, texts):
    write = CHANNELS[channel][1]
    events = [json.dumps(write(text), separators=(",", ":"), ensure_ascii=False) for text in texts]
    return [(f"{event}\n" if channel == "ollama" else f"data: {event}\n\n").encode() for event in events]


def _said(body: bytes) -> str:
    lines = [line.strip().removeprefix("data: ") for line in body.decode().split("\n")]
    return "".join(text for line in lines if line.startswith("{") for text in _texts(json.loads(line)))


def _cut(text, size):
    return [text[i : i + size] for i in range(0, len(text), size)]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [1, 8, 100_000])
async def test_the_reply_shapes_follow_the_rule_in_a_stream(size):
    # A token differs each time it is made, so the caller's own URL is another text here.
    restored = [text for text in RESTORED if "crm.example" not in text]
    reply = "\n\n".join(KEPT + restored)
    stream = _Streaming("/v1/chat/completions", lambda tag: _frames("chat", _cut(reply.replace("{}", tag), size)))
    said = _said(await stream.run())
    expected = [text.replace("{}", stream.tag) for text in KEPT] + [text.replace("{}", EMAIL) for text in restored]
    assert said.split("\n\n") == "\n\n".join(expected).split("\n\n")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["text/event-stream", "application/json"])
@pytest.mark.parametrize("messages", [0, 1, 50])
@pytest.mark.parametrize("channel", sorted(CHANNELS))
async def test_a_url_and_a_value_split_over_events(channel, messages, kind):
    """`messages` is the size of Envoy's messages; 0: one event each. The type the provider names
    does not decide: the client asked for a stream."""
    text = '{"a":"see https://e.example/%s\\nto %s ok"}' if "tool" in channel else "see https://e.example/%s\nto %s ok "

    def events(tag):
        whole = text % (tag, tag)
        for parts in ([whole[:15], whole[15:]], _cut(whole, 3)):
            frames = _frames(channel, parts)
            yield from frames if not messages else _cut(b"".join(frames), messages)

    stream = _Streaming(CHANNELS[channel][0], events, kind)
    assert _said(await stream.run()) == text % (stream.tag, EMAIL) * 2


@pytest.mark.asyncio
async def test_a_value_with_a_quote_keeps_the_arguments_parseable(monkeypatch):
    vaults = []
    scan = ExtProcService._process_request_body
    monkeypatch.setattr(ExtProcService, "_process_request_body", lambda *a: (vaults.append(a[2]), scan(*a))[1])

    def events(_tag):
        token = vaults[0].get_or_create_token('Ann "Bo" Lee\\', "PERSON")
        return _frames("chat tool", _cut('{"a":"%s"}' % token, 9))

    assert json.loads(_said(await _Streaming("/v1/chat/completions", events).run())) == {"a": 'Ann "Bo" Lee\\'}


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [0, 1, 37])
@pytest.mark.parametrize("ending", [b"data: [DONE]\n\n", b"data: [DONE]", b": bye\r\n\r\n"])
async def test_an_ordinary_stream_keeps_its_bytes(size, ending):
    texts = ["Hello", " caf\u00e9", " a/b", "\n", "see https://a.example/x and 5 < 6"]
    frames = _frames("chat", texts) + [b'data: {"id": "c",  "caf": "\\u00e9", "choices": [ ]}\n\n', b": ping\n\n", b"event: x\ndata: hi\n\n", ending]
    body = b"".join(frames)
    stream = _Streaming("/v1/chat/completions", lambda _tag: _cut(body, size) if size else frames)
    assert await stream.run() == body


@pytest.mark.asyncio
@pytest.mark.parametrize("indent", [None, 2])
async def test_a_whole_json_reply_to_a_request_for_a_stream_is_restored(indent):
    reply = lambda tag: {"choices": [{"message": {"content": f"to {tag}, see https://e.example/{tag}"}}]}  # noqa: E731
    events = lambda tag: _cut(json.dumps(reply(tag), indent=indent).encode(), 30)  # noqa: E731
    stream = _Streaming("/v1/chat/completions", events, "application/json")
    answer = json.loads(await stream.run())
    assert answer["choices"][0]["message"]["content"] == f"to {EMAIL}, see https://e.example/{stream.tag}"


@pytest.mark.asyncio
async def test_a_stream_is_read_as_events_without_the_response_headers():
    stream = _Streaming("/v1/chat/completions", lambda tag: _frames("chat", _cut(f"https://e.example/{tag} {tag}", 7)))
    body = await stream.run_without_response_headers()
    assert _said(body) == f"https://e.example/{stream.tag} {EMAIL}"


def _tools(value):
    """A tool with a parameter named `stream`."""
    return {"tools": [{"type": "function", "function": {"name": "play", "parameters": {"type": "object", "stream": value}}}]}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "channel, body",
    [
        ("ollama", {}),
        ("ollama", _tools(False)),
        ("ollama", {"stream": True, **_tools(False)}),
        ("chat", {"stream": True, **_tools(False)}),
        ("chat", {**_tools(False), "stream": True}),
        ("gemini", _tools(False)),
        ("no path", {}),
    ],
)
async def test_the_request_says_whether_the_reply_is_a_stream(channel, body):
    path = "" if channel == "no path" else CHANNELS[channel][0]
    write = "chat" if channel == "no path" else channel
    stream = _Streaming(path, lambda tag: _frames(write, ["see https://e.example/", tag, f" {tag} ok"]), body=body)
    if not path:
        del stream.requests[0]
        stream.responses.append(None)  # type: ignore[arg-type]
    assert _said(await stream.run_without_response_headers()) == f"see https://e.example/{stream.tag} {EMAIL} ok"


@pytest.mark.asyncio
@pytest.mark.parametrize("path, body", [("/api/chat", {"stream": False}), ("/v1/chat/completions", {"stream": False}), ("/v1/chat/completions", {})])
async def test_a_member_of_the_same_name_deeper_in_the_request_asks_for_no_stream(path, body, monkeypatch):
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 200)  # a whole reply is not read as lines
    reply = lambda tag: [json.dumps({"message": {"content": f"{'x' * 300} {tag}"}}).encode()]  # noqa: E731
    stream = _Streaming(path, reply, body={**_tools(True), **body})
    assert json.loads(await stream.run_without_response_headers()) == {"message": {"content": f"{'x' * 300} {EMAIL}"}}


@pytest.mark.asyncio
async def test_a_whole_reply_without_a_request_path_is_read_as_its_type_says(monkeypatch):
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 200)
    reply = lambda tag: [json.dumps({"message": {"content": f"{'x' * 300} {tag}"}}).encode()]  # noqa: E731
    stream = _Streaming("", reply, "application/json", body={})
    assert json.loads(await stream.run()) == {"message": {"content": f"{'x' * 300} {EMAIL}"}}


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["responses", "chat"])
async def test_the_last_text_of_a_responses_stream_leaves_in_an_event_the_client_reads(channel):
    """`channel`: a server that takes Responses calls can answer in chat events."""
    events = lambda tag: [*_frames("responses", [f"to {tag}"]), *_frames(channel, ["bye " + tag[:12]])]  # noqa: E731
    stream = _Streaming("/v1/responses", events)
    body = await stream.run()
    assert _said(body) == f"to {EMAIL}bye {stream.tag[:12]}" and b"content_block" not in body


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/v1/projects/p/locations/l/publishers/anthropic/models/m:streamRawPredict", "/claude", ""])
async def test_messages_events_keep_their_shape_on_any_path(path):
    start = b'event: message_start\ndata: {"type":"message_start","message":{"id":"i"}}\n\n'
    events = lambda tag: [b": wait\n\n", start, *_frames("messages", [f"to {tag} "])]  # noqa: E731
    stream = _Streaming(path, events)
    assert await stream.run() == b": wait\n\n" + start + _frames("messages", [f"to {EMAIL} "])[0]


@pytest.mark.asyncio
async def test_a_stream_that_cannot_be_read_ends_with_an_error(monkeypatch):
    monkeypatch.setattr(settings, "MAX_SSE_LINE_LENGTH", 1_000)
    stream = _Streaming("/v1/chat/completions", lambda tag: _frames("chat", ["ok "]) + [b"data: " + b"x" * 2_000, tag.encode()])
    body = await stream.run()
    assert _said(body).startswith("ok ") and b"shield_stream_aborted" in body and body.endswith(b"data: [DONE]\n\n")


@pytest.mark.asyncio
async def test_a_compact_json_body_is_read_as_json():
    request = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL} end"}]})
    stream = _Provider([_body("request_body", request.encode(), True)])
    await ExtProcService().process(stream)  # type: ignore[arg-type]
    parts = zip(stream.responses[1:], [stream.reply[:40], stream.reply[40:]])
    answer = json.loads(b"".join(_body_text(response, "response_body", part) for response, part in parts))
    assert answer == {"content": f"see https://e.example/{stream.tag}", "to": EMAIL, "note": f"line\nto {EMAIL}"}
