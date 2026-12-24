"""What one request sent as written is kept for its own reply, and is gone when both are over.

The connection to the provider keeps a copy of the context of the request that opened it, for as
long as it is open. So the stub provider takes such a copy, and the test reads it after the reply.
"""

from __future__ import annotations

import asyncio
import contextvars
import json

import httpx
import pytest

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import sent_values

NUMBER = "857436502"
ANSWER = f"Order {NUMBER} is late. " + "It is on its way. " * 12


class _Reply(httpx.AsyncByteStream):
    """The provider's events. With `stops` it says nothing more after them and leaves the stream open."""

    def __init__(self, stops: bool) -> None:
        self.stops = stops

    async def __aiter__(self):
        for at in range(0, len(ANSWER), 9):
            event = {"choices": [{"index": 0, "delta": {"content": ANSWER[at : at + 9]}}]}
            yield f"data: {json.dumps(event)}\n\n".encode()
        if self.stops:
            await asyncio.Event().wait()
        yield b"data: [DONE]\n\n"


async def _ask(streamed: bool, leaves: str) -> bytes:
    """One request to the app as the server runs it. The client reads all of it, says that it is
    gone, or its connection breaks, both in the middle of the reply."""
    body = json.dumps({"model": "m", "stream": streamed, "messages": [{"role": "user", "content": f"Where is order {NUMBER}?"}]})
    asked, gone, got = [{"type": "http.request", "body": body.encode(), "more_body": False}], asyncio.Event(), b""

    async def receive():
        if asked:
            return asked.pop()
        await gone.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal got
        got += message.get("body", b"")
        if NUMBER.encode() in got and leaves == "gone":
            gone.set()
        if NUMBER.encode() in got and leaves == "broken":
            raise OSError("the connection is broken")

    headers = [(b"host", b"test"), (b"content-type", b"application/json"), (b"authorization", b"Bearer sk-proj-abc123")]
    path = "/v1/chat/completions"
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http", "path": path,
        "raw_path": path.encode(), "query_string": b"", "headers": headers, "client": ("127.0.0.1", 1), "server": ("test", 80),
    }  # fmt: skip
    try:
        await asyncio.wait_for(app(scope, receive, send), 20)
    except Exception as error:  # a broken connection may reach the server, alone or in a group
        if leaves != "broken" or isinstance(error, asyncio.TimeoutError):
            raise
    return got


@pytest.mark.asyncio
@pytest.mark.parametrize("streamed, leaves", [(False, ""), (True, ""), (True, "gone"), (False, "broken"), (True, "broken")])
async def test_nothing_is_kept_after_the_reply(streamed, leaves, monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    contexts, kept_then = [], []

    def provider(_request):
        contexts.append(contextvars.copy_context())
        kept_then.append(NUMBER in sent_values.current())
        if streamed:
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_Reply(leaves == "gone"))
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": ANSWER}}]})

    httpx_mock.add_callback(provider)
    got = await _ask(streamed, leaves)
    assert kept_then == [True] and NUMBER.encode() in got  # it was there for the reply
    kept = contexts[0].run(sent_values.current)
    assert NUMBER not in kept and not kept._values
    assert sent_values.current() is None


def test_a_thread_that_ends_later_adds_nothing():
    def span(value):
        return (0, len(value), "PHONE", value)

    with sent_values.request_values():
        kept = sent_values.current()
        kept.add([span(NUMBER)], [])
        assert NUMBER in kept

        def slow():  # the request ends while this text is being added
            yield span("1204500")
            kept.close()
            yield (20, 27, "PHONE", "1204501")

        kept.add(slow(), [])
    kept.add([span("1204502")], [])
    assert not kept._values and not any(value in kept for value in (NUMBER, "1204500", "1204501", "1204502"))
