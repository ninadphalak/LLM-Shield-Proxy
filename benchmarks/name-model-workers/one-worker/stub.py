"""The stub provider. It sends headers and body in one write.

`../cell.py` sent them in two when these runs were made. The second packet waited about 40 ms for the
acknowledgement of the first one, on a lone request with one worker.

Usage: stub.py PORT. Prints LEAK if a probe name reaches it.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROBE = "Ravi Kumar"
MESSAGE = {"role": "assistant", "content": "ok"}
BODY = json.dumps(
    {
        "id": "c",
        "object": "chat.completion",
        "created": 1,
        "model": "m",
        "choices": [{"index": 0, "message": MESSAGE, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }
).encode()
HEAD = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(BODY)}\r\n\r\n"
ANSWER = HEAD.encode() + BODY


class Stub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        if PROBE in self.rfile.read(int(self.headers["Content-Length"])).decode():
            print("LEAK probe name reached the stub", flush=True)
        self.wfile.write(ANSWER)  # unbuffered: one call, one packet

    def log_message(self, *_args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    Server(("127.0.0.1", int(sys.argv[1])), Stub).serve_forever()
