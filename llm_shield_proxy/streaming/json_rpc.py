"""Restores the values of a `"jsonrpc": "2.0"` request in its streamed reply.

Such a request carries each value it replaced as ciphertext beside the replacement
(`_ctx_hash_<name>` next to `<name>`, or a `_shield_val` and `_shield_ctx` pair). Its reply goes
through the stream reader of its route like any other, with the canary check and response redaction,
and each line the reader wrote is restored here, last: a value goes only into the object its own
ciphertext is in, and is never scanned as the model's text.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.engines.stateless_mutation_engine.streaming_lexer import NonStreamingRehydrator
from llm_shield_proxy.streaming.streaming import event_json

logger = logging.getLogger(__name__)

_MARKS = (b"_ctx_hash_", b"_shield_ctx")


def json_rpc_restorer(cipher: Any) -> Callable[[bytes], bytes]:
    """Restores the output of a stream reader, piece by piece. A piece holds whole lines."""
    rehydrator = NonStreamingRehydrator(cipher)

    def restore_line(line: bytes) -> bytes:
        if not any(mark in line for mark in _MARKS):
            return line
        data = line.strip()
        prefix = b""
        if data.startswith(b"data:"):
            prefix, data = b"data: ", data[5:].lstrip()
        try:
            return prefix + event_json(rehydrator.rehydrate(jsonio.loads(data))).encode("utf-8")
        except (ValueError, TypeError, AttributeError) as exc:
            # Not JSON, nested too deep, or no ciphertext: it leaves with the replacements, not the values.
            logger.warning("A JSON-RPC stream line was not restored (%s)", type(exc).__name__)
            return line

    def restore(piece: bytes) -> bytes:
        if not any(mark in piece for mark in _MARKS):
            return piece
        return b"\n".join(restore_line(line) for line in piece.split(b"\n"))

    return restore
