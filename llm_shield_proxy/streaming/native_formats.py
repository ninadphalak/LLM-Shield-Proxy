"""Restores the caller's values in Gemini native and Ollama native replies.

Which format a reply has is decided by the path the client called (`native_reply_format`),
never guessed from the reply body:

- Gemini: the last path segment is `<model>:generateContent` or `<model>:streamGenerateContent`
  (`/v1beta/models/...`, `/v1/models/...`, tuned models, Vertex AI publisher models). The reply
  is one GenerateContentResponse, a JSON array of them (`:streamGenerateContent` without
  `alt=sse`), or one per SSE `data:` line (with `alt=sse`).
- Ollama: `/api/chat` or `/api/generate`. The reply is one JSON object, or one per line
  (`application/x-ndjson`) when streamed, which is Ollama's default.

Restored: Gemini `candidates[].content.parts[].text` (answer and thought text), the strings
inside `functionCall.args` and `functionResponse.response`, `executableCode.code` and
`codeExecutionResult.output`; Ollama `message.content`, `message.thinking`, `response`,
`thinking`, and the strings inside `message.tool_calls[].function.arguments`. Text is an
ordered channel (one per candidate and kind, answer or thought) and goes through the stream
window the chat path uses, so a stand-in cut at any character comes back whole. Everything else
passes through as sent: ids, usage, finish reasons, safety ratings, citations, grounding data,
`thoughtSignature`, Ollama totals and `context`.
"""

from __future__ import annotations

import asyncio
import codecs
import logging
from typing import Any, AsyncGenerator, AsyncIterator, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

import orjson as json

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability.tracing import tracer
from llm_shield_proxy.security.canary import json_holds_canary, text_holds_canary
from llm_shield_proxy.streaming.responses_api import RESPONSES_INLINE_EVENT_CHARS
from llm_shield_proxy.streaming.streaming import (
    MAX_STREAM_WINDOWS,
    CanaryTripped,
    SSERehydrationBuffer,
    StreamCapacityExceeded,
    _BoundedOutputCoalescer,
    _redact_sibling_strings,
    _SiblingPathTails,
    redact_model_originated_text,
)

logger = logging.getLogger(__name__)

GEMINI = "gemini"
OLLAMA = "ollama"
_GEMINI_METHODS = frozenset({"generateContent", "streamGenerateContent"})
_OLLAMA_PATHS = ("api/chat", "api/generate")
# Fields of a Gemini part that arrive whole, and the type each must have to be restored.
_GEMINI_WHOLE = (("functionCall", "args", dict), ("functionResponse", "response", dict),
                 ("executableCode", "code", str), ("codeExecutionResult", "output", str))
# Text of a whole (non-streamed) reply is fed to its window in pieces of this size, so a long
# answer stays under the window's 64 KiB ceiling. A stream's events are fed as they come.
_WHOLE_PIECE_CHARS = 16 * 1024
# Decoded tool arguments are walked this deep, as the chat route walks Anthropic tool input.
_MAX_DEPTH = 40
_ABORTED = "The response stream was stopped by LLM-Shield-Proxy because it could not be safely processed."

Key = Tuple[Any, str]  # (candidate index, "text" or "thought")
Slot = Tuple[Key, Dict[str, Any], str]  # (its window, the object holding the text, the field)


def native_reply_format(path: str) -> Optional[str]:
    """"gemini" or "ollama" when the client called that API's generate route, else None."""
    p = path.strip("/")
    last = p.rpartition("/")[2]
    if ":" in last and last.rpartition(":")[2] in _GEMINI_METHODS:
        return GEMINI
    if any(p == route or p.endswith("/" + route) for route in _OLLAMA_PATHS):
        return OLLAMA
    return None


def native_reply_streams(fmt: str, path: str, payload: Any, query: List[Tuple[str, Optional[str]]]) -> bool:
    """True when the provider will stream its reply.

    Gemini streams SSE only for `:streamGenerateContent` with `alt=sse` among the query pairs
    the proxy forwards; without it Google answers one JSON array. Ollama streams unless the
    body says `"stream": false`.
    """
    if fmt == GEMINI:
        return path.rstrip("/").endswith(":streamGenerateContent") and any(
            unquote_plus(name) == "alt" and unquote_plus(value or "") == "sse" for name, value in query
        )
    return not (isinstance(payload, dict) and payload.get("stream") is False)


def native_error_frame(fmt: str, message: str, code: str, status: int = 503) -> bytes:
    """The event that ends a failed stream, in the shape the format's clients raise on."""
    if fmt == OLLAMA:
        return json.dumps({"error": message}) + b"\n"
    error = {"code": status, "message": message, "status": "UNAVAILABLE" if status == 503 else "INTERNAL",
             "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": code}]}
    return b"data: " + json.dumps({"error": error}) + b"\n\n"


def _list(value: Any) -> List[Any]:
    """`value` when the provider sent a list there, else nothing to walk."""
    return value if isinstance(value, list) else []


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


class NativeRestorer:
    """Restores one Gemini or Ollama reply, event by event (a chunk, a line, or the whole object).

    Each text channel has its own `SSERehydrationBuffer`, at most MAX_STREAM_WINDOWS of them.
    A channel's held text goes INTO the event that closes it (a Gemini candidate with
    `finishReason`, an Ollama line with `"done": true`) when that event carries text on the
    channel, else into one extra event just before it; at the end, into extra events (a stream)
    or onto the channel's last text (a whole reply). Whole strings (tool arguments, code) share
    one output budget per event; with `growth_limit` (a whole reply) what restoring adds across
    the reply is bounded too. Every bound raises StreamCapacityExceeded.
    """

    def __init__(self, fmt: str, vault: Any, max_output_bytes: int, canary: Optional[str],
                 growth_limit: Optional[int] = None) -> None:
        self._fmt = fmt
        self._vault = vault
        self._max_output_bytes = max_output_bytes
        self._canary = canary
        self._growth_limit = growth_limit
        self._growth = 0
        self._tails = _SiblingPathTails()
        self._windows: Dict[Key, SSERehydrationBuffer] = {}
        self._last: Dict[Key, Tuple[Dict[str, Any], str]] = {}
        # The response scan of fields outside the text channels borrows this window.
        self._plain = SSERehydrationBuffer(vault, max_output_bytes=max_output_bytes)
        self._ids: Dict[str, Any] = {}  # Ollama model and created_at, for an extra line
        self._chat = True
        self._budget = max_output_bytes
        self._changed = False

    def _slots(self, event: Dict[str, Any]) -> Tuple[List[Slot], List[Key]]:
        """The text channels of one event, in order, and the channels it closes."""
        slots: List[Slot] = []
        if self._fmt == GEMINI:
            closing: List[Key] = []
            for position, candidate in enumerate(_list(event.get("candidates"))):
                if not isinstance(candidate, dict):
                    continue
                index = candidate.get("index")
                index = index if isinstance(index, int) and not isinstance(index, bool) else position
                for part in _list(_dict(candidate.get("content")).get("parts")):
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        slots.append(((index, "thought" if part.get("thought") is True else "text"), part, "text"))
                if isinstance(candidate.get("finishReason"), str):
                    closing += [(index, "text"), (index, "thought")]
            return slots, closing
        message = event.get("message")
        if isinstance(message, dict):
            self._chat = True
        elif "response" in event:
            self._chat = False
        holder = message if isinstance(message, dict) else event
        for field, channel in (("content", "text"), ("response", "text"), ("thinking", "thought")):
            if isinstance(holder.get(field), str):
                slots.append(((0, channel), holder, field))
        return slots, [(0, "text"), (0, "thought")] if event.get("done") is True else []

    def _grow(self, before: str, after: str) -> None:
        """Charges a restore: its output per event on a stream, its growth across a whole reply."""
        if after == before:
            return
        self._changed = True
        if self._growth_limit is None:
            self._budget -= len(after.encode("utf-8"))
            if self._budget < 0:
                raise StreamCapacityExceeded("Rehydrated native reply event exceeded maximum safe length")
            return
        self._growth += len(after.encode("utf-8")) - len(before.encode("utf-8"))
        if self._growth > self._growth_limit:
            raise StreamCapacityExceeded("Rehydrated native reply exceeded maximum safe length")

    def _whole(self, text: str) -> str:
        """One whole string, checked for the canary as the client will read it, then restored."""
        if self._canary and text_holds_canary(text, self._canary):
            raise CanaryTripped("Canary token found in the reply")
        try:
            if getattr(type(self._vault), "rehydrate", None) is Vault.rehydrate:
                out = self._vault.rehydrate(text, retention_length=0, max_output_bytes=self._max_output_bytes)
            else:
                out = self._vault.rehydrate(text, retention_length=0)
        except ValueError as exc:
            if "maximum safe length" in str(exc):
                raise StreamCapacityExceeded("Rehydrated native reply exceeded maximum safe length") from exc
            raise
        self._grow(text, out)
        return out

    def _walk(self, node: Any, depth: int = 0) -> Any:
        """The string leaves of decoded tool arguments, restored; the serializer escapes them."""
        if isinstance(node, str):
            return self._whole(node)
        if depth > _MAX_DEPTH:
            return node
        if isinstance(node, dict):
            return {key: self._walk(value, depth + 1) for key, value in node.items()}
        if isinstance(node, list):
            return [self._walk(item, depth + 1) for item in node]
        return node

    def _restore_whole_fields(self, event: Dict[str, Any]) -> None:
        """Tool arguments and code, which arrive whole in one event."""
        if self._fmt == GEMINI:
            for candidate in _list(event.get("candidates")):
                for part in _list(_dict(_dict(candidate).get("content")).get("parts")):
                    for key, field, kind in _GEMINI_WHOLE:
                        holder = _dict(_dict(part).get(key))
                        if isinstance(holder.get(field), kind):
                            holder[field] = self._walk(holder[field])
            return
        for call in _list(_dict(event.get("message")).get("tool_calls")):
            function = _dict(_dict(call).get("function"))
            if isinstance(function.get("arguments"), dict):
                function["arguments"] = self._walk(function["arguments"])

    def _feed(self, key: Key, text: str, final: bool = False) -> str:
        """Text through its channel's window; with `final`, the window's held text too."""
        window = self._windows.get(key)
        if window is None:
            if len(self._windows) >= MAX_STREAM_WINDOWS:
                raise StreamCapacityExceeded(f"Native reply opened more than {MAX_STREAM_WINDOWS} retention windows")
            window = SSERehydrationBuffer(self._vault, max_output_bytes=self._max_output_bytes, canary=self._canary)
            self._windows[key] = window
        step = _WHOLE_PIECE_CHARS if self._growth_limit is not None else max(len(text), 1)
        try:
            out = "".join(window.process_delta_text(text[i : i + step]) for i in range(0, len(text), step))
            if final:
                out += window.process_delta_text("", is_final=True)
                del self._windows[key]
        except ValueError as exc:
            if "maximum safe length" in str(exc):
                raise StreamCapacityExceeded("Rehydrated native reply exceeded maximum safe length") from exc
            raise
        if out != text:
            self._changed = True
        if self._growth_limit is not None:
            self._grow(text, out)  # a stream's window bounds its own output
        return out

    def _frame(self, key: Key, tail: str) -> Dict[str, Any]:
        """An extra event carrying a channel's held text."""
        index, channel = key
        if self._fmt == GEMINI:
            part = {"text": tail, **({"thought": True} if channel == "thought" else {})}
            return {"candidates": [{"content": {"parts": [part], "role": "model"}, "index": index}]}
        field = "thinking" if channel == "thought" else ("content" if self._chat else "response")
        if self._chat:
            return {**self._ids, "message": {"role": "assistant", "content": "", field: tail}, "done": False}
        return {**self._ids, "response": "", field: tail, "done": False}

    def process(self, event: Any, redact: bool) -> Tuple[List[Dict[str, Any]], Any, bool]:
        """Events to send before `event`, `event` restored, and whether it changed.

        With `redact` (ENABLE_RESPONSE_PII_REDACTION) every string outside the text channels is
        scanned first and the text in its window, so a restored value is never scanned as the
        model's. A field of an unexpected type is scanned and passed on, never restored.
        """
        self._changed = False
        self._budget = self._max_output_bytes
        if not isinstance(event, dict):
            swept = _redact_sibling_strings(event, self._plain, skip_content=False, tails=self._tails) if redact else event
            return [], swept, swept != event
        if self._fmt == OLLAMA:
            self._ids = {k: event[k] for k in ("model", "created_at") if isinstance(event.get(k), str)}
        slots, closing = self._slots(event)
        texts = [holder[field] for _, holder, field in slots]
        if redact:
            for _, holder, field in slots:
                holder[field] = ""
            swept = _redact_sibling_strings(event, self._plain, skip_content=False, tails=self._tails)
            self._changed = swept != event
            event = swept
            slots, closing = self._slots(event)  # the same places in the scanned copy
        for (key, holder, field), text in zip(slots, texts):
            holder[field] = self._feed(key, text)
            if self._growth_limit is not None:
                self._last[key] = (holder, field)  # a whole reply only: a stream never looks back
        frames: List[Dict[str, Any]] = []
        here = {key: (holder, field) for key, holder, field in slots}
        # Thought text ends where the answer text of the same candidate starts: its held text
        # goes out first, so a client shows the thought whole before the answer.
        closing += [(key[0], "thought") for (key, _h, _f), text in zip(slots, texts)
                    if key[1] == "text" and text and (key[0], "thought") not in here]
        for key in [k for k in closing if k in self._windows]:
            tail = self._feed(key, "", final=True)
            if tail and key in here:
                holder, field = here[key]
                holder[field] += tail
            elif tail:
                frames.append(self._frame(key, tail))
        # The held text and the scan above are kept whatever happens below: a shape the walk
        # does not expect leaves the rest of the event unrestored, never unscanned.
        try:
            self._restore_whole_fields(event)
        except (TypeError, KeyError, AttributeError) as exc:
            logger.warning("A native reply event was not fully restored (%s); sent as scanned", type(exc).__name__)
        return frames, event, self._changed

    def finish(self, into_last: bool = False) -> List[Dict[str, Any]]:
        """Closes every open window: its held text as extra events, or onto its last text."""
        frames: List[Dict[str, Any]] = []
        for key in list(self._windows):
            tail = self._feed(key, "", final=True)
            if tail and into_last and key in self._last:
                holder, field = self._last[key]
                holder[field] += tail
            elif tail:
                frames.append(self._frame(key, tail))
        return frames


def restore_native_reply(fmt: str, root: Any, vault: Any, redact: bool, canary: Optional[str], limit: int) -> Any:
    """A whole (non-streamed) reply: one object, or (Gemini) a JSON array of stream chunks.

    Restored as the stream would be, so a stand-in cut across two chunks of an array comes back
    whole, and with `redact` scanned as the stream would be. Restoring may add at most `limit`
    bytes; past it StreamCapacityExceeded.
    """
    restorer = NativeRestorer(fmt, vault, limit, canary, growth_limit=limit)
    out: List[Any] = []
    for event in root if isinstance(root, list) else [root]:
        frames, restored, _changed = restorer.process(event, redact)
        out += frames
        out.append(restored)
    out += restorer.finish(into_last=True)
    return out if isinstance(root, list) else out[-1]


async def rehydrate_native_stream(
    raw_stream: AsyncIterator[bytes], vault: Any, fmt: str, path: str = "", request_id: Optional[str] = None
) -> AsyncGenerator[bytes, None]:
    """A Gemini SSE stream or an Ollama NDJSON stream, restored line by line as it arrives.

    Bounds and failures as on the chat stream: a line longer than MAX_SSE_LINE_LENGTH, more
    than MAX_STREAM_WINDOWS channels or an output piece past its ceiling ends the stream with
    one error event whatever SHIELD_FAILURE_MODE says; another error ends it the same way under
    FAIL_CLOSED and passes the rest through under FAIL_OPEN; the canary ends it with nothing
    more sent. Lines that are not events (blank lines, SSE comments and other fields) pass
    through as sent; a line that is not JSON is scanned, not restored.
    """
    from llm_shield_proxy.api.main import app_state
    from llm_shield_proxy.observability.audit import AuditLogger
    from llm_shield_proxy.security.attestation import StreamDigestReceipt

    ndjson = fmt == OLLAMA
    prefix = "" if ndjson else "data: "
    max_line = settings.MAX_SSE_LINE_LENGTH
    max_piece = settings.MAX_PAYLOAD_SIZE_BYTES + max_line
    canary = settings.CANARY_TOKEN if settings.ENABLE_CANARY_TRIPWIRE else None
    redact = settings.ENABLE_RESPONSE_PII_REDACTION
    restorer = NativeRestorer(fmt, vault, max_piece, canary)

    def encoded(event: Any, eol: str, frame: bool) -> bytes:
        """One event as a line (`frame`: with the blank line that ends an SSE event)."""
        piece = (prefix + json.dumps(event).decode("utf-8") + eol + (eol if frame and not ndjson else "")).encode()
        if len(piece) > max_piece:
            raise StreamCapacityExceeded("Rehydrated native stream output exceeded maximum safe length")
        return piece

    async def handle(line: str) -> List[bytes]:
        eol = "\r\n" if line.endswith("\r") else "\n"
        stripped = line.strip()
        payload = (stripped or None) if ndjson else (stripped[5:].lstrip() if stripped.startswith("data:") else None)
        if payload is None:
            # A blank line, an SSE comment or another field: as sent, scanned when redaction is on.
            scanned = redact_model_originated_text(line, vault) if redact and stripped else line
            return [(scanned + "\n").encode("utf-8")]
        try:
            event = json.loads(payload)
        except json.JSONDecodeError:
            scanned = redact_model_originated_text(payload, vault) if redact else payload
            return [((prefix + scanned + eol) if scanned != payload else line + "\n").encode("utf-8")]
        if canary and "\\" in payload and json_holds_canary(event, canary):
            raise CanaryTripped("Canary token found in a decoded stream event")
        if len(payload) > RESPONSES_INLINE_EVENT_CHARS:
            # A large event is restored in a worker thread, awaited so no later event overtakes it.
            frames, restored, changed = await asyncio.to_thread(restorer.process, event, redact)
        else:
            frames, restored, changed = restorer.process(event, redact)
        out = [encoded(frame, eol, True) for frame in frames]
        out.append(encoded(restored, eol, False) if changed else (line + "\n").encode("utf-8"))
        return out

    async def inner() -> AsyncGenerator[bytes, None]:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        pending = canary_tail = ""
        ended = passing_through = False  # ended: aborted or the client left, nothing is flushed
        try:
            async for chunk in raw_stream:
                if app_state.is_draining:
                    logger.warning("Pod is draining. Ending the stream.")
                    break
                if passing_through:
                    yield chunk
                    continue
                outgoing = _BoundedOutputCoalescer(max_line)
                lines: List[str] = []
                at = 0
                try:
                    text = decoder.decode(chunk, final=False)
                    if canary and (canary in text or canary in canary_tail + text[: len(canary) - 1]):
                        raise CanaryTripped("Canary token found in the stream")
                    if canary:
                        canary_tail = (canary_tail + text)[-(len(canary) - 1):] if len(canary) > 1 else ""
                    pending += text
                    if len(pending) > max_line:
                        raise StreamCapacityExceeded("Line accumulator exceeded maximum safe length")
                    if "\n" in text:
                        *lines, pending = pending.split("\n")
                    for at, line in enumerate(lines):
                        for piece in await handle(line):
                            for ready in outgoing.push(piece):
                                yield ready
                    for ready in outgoing.drain():
                        yield ready
                except Exception as exc:  # noqa: BLE001  # every failure ends in a defined way
                    for ready in outgoing.drain():  # already restored and safe
                        yield ready
                    if isinstance(exc, CanaryTripped):
                        logger.critical("Canary Tripwire triggered in a native reply stream. Aborting connection.")
                        AuditLogger.log_tripwire_event(
                            session_id=getattr(vault, "session_id", "ephemeral"), path=path,
                            virtual_key_id=getattr(vault, "virtual_key_id", "unknown"), request_id=request_id,
                        )
                        ended = True
                        return
                    bound = isinstance(exc, StreamCapacityExceeded)
                    logger.error("Native stream restore failed (%s): %s",
                                 "capacity" if bound else settings.SHIELD_FAILURE_MODE, type(exc).__name__)
                    if settings.SHIELD_FAILURE_MODE == "FAIL_CLOSED" or bound:
                        ended = True
                        yield native_error_frame(fmt, _ABORTED, "shield_stream_aborted", 500)
                        return
                    # FAIL_OPEN, as on the chat stream: the lines after the failing one go out as sent.
                    passing_through = True
                    rest = "".join(line + "\n" for line in lines[at + 1:]) + pending
                    if rest:
                        yield rest.encode("utf-8")
                    pending = ""
        except (GeneratorExit, asyncio.CancelledError):
            ended = True
            raise
        finally:
            if not ended and not passing_through:
                pending += decoder.decode(b"", final=True)
                for frame in restorer.finish():
                    yield encoded(frame, "\n", True)
                if pending:
                    # An upstream that stops mid-line: the fragment is dropped, not sent unscanned.
                    logger.warning("Native stream ended mid-line; dropped %d unterminated bytes", len(pending.encode()))

    attestation = StreamDigestReceipt(session_id=getattr(vault, "session_id", "stateless-session"))
    span = tracer.start_span("buffer_flush")
    try:
        async for piece in inner():
            attestation.update(piece)
            yield piece
    finally:
        span.end()
        attestation.emit_audit_receipt()
