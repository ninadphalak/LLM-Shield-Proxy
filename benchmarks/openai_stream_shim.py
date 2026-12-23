"""Turn the capture's reply into a complete OpenAI stream before a gateway reads it.

WHY. The capture of the response-split profile answers with the smallest frames a client can read:
`{"choices": [{"delta": {...}}]}` and `[DONE]`. A real provider also sends `id`, `object`, `created`,
`model`, `index` and, last, a chunk with a `finish_reason`. A gateway may rely on them. LiteLLM
1.115.0 does: without a `finish_reason` it treats the reply as a broken stream, and passes the chunks
on without putting the masked values back. A run against the bare capture then blames the gateway for
a fault of the test. The capture is part of the pinned instrument behind the published reports, so it
is left as it is and this stands between the two.

A gateway may also ask for a reply that is not streamed, even when its caller asked for a stream (NeMo
Guardrails 0.25.0 does when the request has tools). The capture streams regardless, so that request
gets the same text as one JSON reply.

It changes no text and no chunk boundary: the request goes on byte for byte, each frame keeps its
delta, and only the missing fields and one closing chunk are added.

    python benchmarks/openai_stream_shim.py --port 8798 --capture http://127.0.0.1:8799

Point the gateway's provider URL at port 8798.
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENVELOPE = {"id": "chatcmpl-capture", "object": "chat.completion.chunk", "created": 1700000000}


def complete_stream(body: bytes, model: str) -> bytes:
    """Add what a provider sends around each delta. A frame that is not such a chunk is kept as is."""
    out = []
    for frame in body.split(b"\n\n"):
        if not frame:
            continue
        data = frame.removeprefix(b"data: ")
        if data == b"[DONE]":
            closing = {**ENVELOPE, "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
            out.append(b"data: " + json.dumps(closing).encode())
            out.append(frame)
            continue
        try:
            chunk = json.loads(data)
            choices = [{"index": i, "finish_reason": None, **choice} for i, choice in enumerate(chunk["choices"])]
        except (ValueError, TypeError, KeyError):
            out.append(frame)
            continue
        out.append(b"data: " + json.dumps({**ENVELOPE, "model": model, **chunk, "choices": choices}).encode())
    return b"\n\n".join(out) + b"\n\n"


def single_reply(body: bytes, model: str) -> bytes:
    """The same reply for a request that did not ask for a stream."""
    message: dict[str, str] = {"role": "assistant", "content": ""}
    for frame in body.split(b"\n\n"):
        data = frame.removeprefix(b"data: ")
        if data and data != b"[DONE]":
            for key, value in json.loads(data)["choices"][0]["delta"].items():
                message[key] = message.get(key, "") + value
    reply = {**ENVELOPE, "object": "chat.completion", "model": model,
             "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}
    return json.dumps(reply).encode()


def handler(capture: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            request = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            forward = urllib.request.Request(
                capture + self.path, data=request,
                headers={"Content-Type": "application/json", "Connection": "close"},
            )
            try:
                with urllib.request.urlopen(forward, timeout=30) as response:  # noqa: S310 - local address
                    status, body = response.status, response.read()
                    kind = response.headers.get("Content-Type", "text/event-stream")
                asked = json.loads(request)
                if kind.startswith("text/event-stream"):
                    if asked.get("stream"):
                        body = complete_stream(body, asked.get("model", "capture"))
                    else:
                        body, kind = single_reply(body, asked.get("model", "capture")), "application/json"
            except urllib.error.HTTPError as exc:
                status, body, kind = exc.code, exc.read(), "application/json"
            except OSError as exc:
                status, kind = 502, "application/json"
                body = json.dumps({"shim_error": f"no capture: {exc}"}).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            # One write per frame, so chunk boundaries reach the gateway as the capture made them.
            for frame in body.split(b"\n\n"):
                if frame:
                    self.wfile.write(frame + (b"\n\n" if kind.startswith("text/event-stream") else b""))
                    self.wfile.flush()

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8798)
    parser.add_argument("--capture", default="http://127.0.0.1:8799")
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), handler(args.capture.rstrip("/")))
    print(f"shim on {args.host}:{args.port} -> {args.capture}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
