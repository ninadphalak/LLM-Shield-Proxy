import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HEALTH = {"status": "ok", "name_redaction": "unavailable", "ext_proc": "disabled"}
REPLY = "I will write to sarah@example.com today."


class Shield:
    """A small server that answers like the proxy and keeps what it was sent."""

    def __init__(self):
        self.health = (200, HEALTH)
        self.chat = None
        self.requests = []
        shield = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body, content_type="application/json"):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                shield.requests.append(("GET", self.path, dict(self.headers), None))
                self.reply(*shield.health)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                shield.requests.append(("POST", self.path, dict(self.headers), body))
                if shield.chat:
                    self.reply(*shield.chat)
                elif body.get("stream"):
                    self.reply(200, stream(body), "text/event-stream")
                else:
                    self.reply(200, whole(body))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def posts(self):
        return [r for r in self.requests if r[0] == "POST"]


CALL = {
    "id": "call_Zk3vQ9mXr2TbLw8YhNcE5sJa",
    "type": "function",
    "function": {"name": "send_mail", "arguments": '{"to": "sarah@example.com"}'},
}
USAGE = {"prompt_tokens": 41, "completion_tokens": 9, "total_tokens": 50}


def whole(body):
    message = {"role": "assistant", "content": REPLY}
    if body.get("tools"):
        message = {"role": "assistant", "content": None, "tool_calls": [CALL]}
    return {
        "id": "chatcmpl-B9xKq2vTn7RwYp4LsMd8",
        "object": "chat.completion",
        "model": body["model"],
        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
        "usage": USAGE,
    }


def stream(body):
    deltas = [{"content": REPLY[i : i + 3]} for i in range(0, len(REPLY), 3)]
    if body.get("tools"):
        arguments = CALL["function"]["arguments"]
        first = {**CALL, "index": 0, "function": {"name": "send_mail", "arguments": ""}}
        deltas = [{"tool_calls": [first]}] + [
            {"tool_calls": [{"index": 0, "function": {"arguments": arguments[i : i + 3]}}]}
            for i in range(0, len(arguments), 3)
        ]
    events = [{"choices": [{"index": 0, "delta": d, "finish_reason": None}]} for d in deltas]
    events.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    if (body.get("stream_options") or {}).get("include_usage"):
        events.append({"choices": [], "usage": USAGE})
    text = "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"
    return text.encode()


@pytest.fixture
def shield():
    server = Shield()
    yield server
    server.server.shutdown()
    server.server.server_close()
