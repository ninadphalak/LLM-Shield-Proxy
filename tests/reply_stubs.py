"""Stub-provider helpers for the reply tests: chunked upstream bodies and SSE parsing.

The parser follows the SSE rules in the WHATWG HTML standard (section 9.2): an event is
the lines up to a blank line, `event:` names it, `data:` lines are joined with newlines,
a line starting with `:` is a comment. It checks framing strictly so a test fails when the
proxy merges two events or leaves a header without its data.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, List, Optional, Tuple

import httpx


class ChunkedBody(httpx.AsyncByteStream):
    """An upstream body delivered `width` bytes per read (all at once for None)."""

    def __init__(self, raw: bytes, width: Optional[int] = None) -> None:
        self._raw = raw
        self._width = width or len(raw) or 1

    async def __aiter__(self):
        for start in range(0, len(self._raw), self._width):
            yield self._raw[start : start + self._width]

    async def aclose(self) -> None:
        return None


def sse_response(raw: bytes, width: Optional[int] = None) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=ChunkedBody(raw, width))


def encode_named(events: Iterable[dict]) -> bytes:
    """Each event under an `event:` header naming its `type`, as OpenAI Responses and Anthropic send."""
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def encode_unnamed(events: Iterable[Any], done: bool = False) -> bytes:
    body = "".join(f"data: {json.dumps(e)}\n\n" for e in events)
    if done:
        body += "data: [DONE]\n\n"
    return body.encode()


def parse_sse(text: str) -> List[Tuple[Optional[str], str]]:
    """(event name or None, data) for every dispatched event, in order."""
    events: List[Tuple[Optional[str], str]] = []
    name: Optional[str] = None
    data: List[str] = []
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if line == "":
            if data:
                events.append((name, "\n".join(data)))
            name, data = None, []
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            assert name is None, f"two event: lines in one event ({name}, {value})"
            name = value
        elif field == "data":
            data.append(value)
    assert not data and name is None, "the stream ended inside an event"
    return events


def tokens_in(text: str, kind: str = "EMAIL") -> List[str]:
    """The structural placeholders of one entity type in a forwarded body, in order."""
    return re.findall(r"\[" + kind + r"_\d+\]", text)


def sdk_http_client(sdk_base_client_module: Any, reply) -> Any:
    """An HTTP client an official SDK accepts, answering every request offline.

    `reply(content: bytes) -> (content type, body bytes)` is given the request body. SDKs
    differ in which HTTP library they take (some moved to `httpx2`), so the client is
    built from the one the SDK imports.
    """
    library = getattr(sdk_base_client_module, "httpx2", None) or httpx

    def handler(request: Any) -> Any:
        content_type, body = reply(request.content)
        return library.Response(200, headers={"content-type": content_type}, content=body)

    return library.Client(transport=library.MockTransport(handler))
