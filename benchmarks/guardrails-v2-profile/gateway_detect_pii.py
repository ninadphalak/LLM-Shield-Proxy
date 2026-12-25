"""Guardrails AI with its own `DetectPII` validator, behind an OpenAI-style address.

Guardrails AI is a library, so something has to receive the HTTP request. This file does only that:
it hands the request to one `Guard`, which checks the messages, calls the model and checks the reply
as it streams, and it sends each `validated_output` on. That is how the project's streaming guide uses
a guard. The detector, the masking and the way the stream is held back are all Guardrails AI's.

`on_fail="fix"` is the action that replaces a value. The entity list is the four types of the test.

Guardrails AI also ships a server with an OpenAI-style route. It is not used here: when it streams, it
returns the model's own text in `choices` and the checked text beside it, so a client that reads
`choices` would see text the guard had already corrected.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from guardrails import Guard
from guardrails_ai.detect_pii import DetectPII

ENTITIES = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN"]
API_BASE = os.environ.get("GUARDRAILS_API_BASE", "http://host.docker.internal:8798/v1")

guard = Guard()
guard.use(DetectPII(pii_entities=ENTITIES, on_fail="fix"), on="messages")
guard.use(DetectPII(pii_entities=ENTITIES, on_fail="fix"), on="output")
# The guard keeps a history, and the profile sends one request at a time.
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        frames = []
        status = 200
        try:
            with LOCK:
                stream = guard(
                    **{**body, "model": f"openai/{body['model']}", "stream": True},
                    api_base=API_BASE, api_key="sk-not-used-by-the-capture", num_reasks=0,
                )
                for outcome in stream:
                    if outcome.validated_output:
                        frames.append({"choices": [{"index": 0, "delta": {"content": outcome.validated_output}}]})
            payload = b"".join(b"data: " + json.dumps(frame).encode() + b"\n\n" for frame in frames)
            payload += b"data: [DONE]\n\n"
        except Exception as exc:  # noqa: BLE001 - the harness must see a refusal, not a dead socket
            status, payload = 500, json.dumps({"gateway_error": f"{type(exc).__name__}: {exc}"}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream" if status == 200 else "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    print("ready", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()  # noqa: S104 - inside its container
