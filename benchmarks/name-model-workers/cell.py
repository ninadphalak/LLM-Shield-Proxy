"""One cell, inside the container: a stub provider, the proxy command with N workers, and the clients.

Usage: cell.py WORKERS LABEL. Prints one JSON line with 1 client and one with 8 clients.
"""

import http.client
import json
import os
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil

WORKERS, LABEL = sys.argv[1], sys.argv[2]
PROBE = "Ravi Kumar"
MESSAGE = {"role": "assistant", "content": "ok"}
ANSWER = {
    "id": "c", "object": "chat.completion", "created": 1, "model": "m",
    "choices": [{"index": 0, "message": MESSAGE, "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
}  # fmt: skip


class Stub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1  # buffered: headers and body leave in one write, at the flush after do_POST

    def do_POST(self):
        if PROBE in self.rfile.read(int(self.headers["Content-Length"])).decode():
            print("LEAK probe name reached the stub", flush=True)
        answer = json.dumps(ANSWER).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_args):
        pass


if WORKERS == "stub":
    ThreadingHTTPServer(("127.0.0.1", 9000), Stub).serve_forever()

sys.path.insert(0, "/src/benchmarks/scorecard")
import scorecard_corpus  # noqa: E402

texts = [record.text for record in scorecard_corpus.build()]
stub = subprocess.Popen([sys.executable, __file__, "stub", "-"])
env = dict(
    os.environ, PYTHONPATH="/src", ENABLE_TIER3_ONNX_NER="true", ONNX_MODEL_PATH="/model/model.onnx",
    VALID_VIRTUAL_KEYS="bench-client", UPSTREAM_BASE_URL="http://127.0.0.1:9000", UPSTREAM_API_KEY="unused",
    DEFAULT_UPSTREAM_PROVIDER="openai", ENABLE_RATE_LIMITING="false",
)  # fmt: skip
command = [sys.executable, "-m", "llm_shield_proxy.api.cli", "--port", "8000", "--workers", WORKERS]
proxy = subprocess.Popen(
    [*command, "--log-level", "warning"], env=env, cwd="/src", stdout=open("/tmp/p.log", "w"), stderr=subprocess.STDOUT
)
sent, lock = [0], threading.Lock()


def ask(text):
    """One request on a connection and a session of its own: (milliseconds, status)."""
    with lock:
        sent[0] += 1
        session = f"s{sent[0]}"
    body = json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": text}]})
    headers = {"Content-Type": "application/json", "Authorization": "Bearer bench-client"}
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=60)
    start = time.perf_counter()
    connection.request("POST", "/v1/chat/completions", body, {**headers, "X-Session-ID": session, "Connection": "close"})
    response = connection.getresponse()
    response.read()
    connection.close()
    return (time.perf_counter() - start) * 1000, response.status


def cpu_seconds():
    main = psutil.Process(proxy.pid)
    return sum(sum(p.cpu_times()[:2]) for p in [main, *main.children(recursive=True)])


for _ in range(240):
    try:
        urllib.request.urlopen("http://127.0.0.1:8000/healthz", timeout=2)
        break
    except Exception:
        time.sleep(0.5)
time.sleep(12)  # the other workers load the model too
try:
    with ThreadPoolExecutor(8) as pool:  # warm-up, not measured
        list(pool.map(ask, [f"please ask {PROBE} about it"] * 8 + texts[:200]))
    for clients, part in ((1, texts[::4]), (8, texts)):
        cpu, start = cpu_seconds(), time.perf_counter()
        with ThreadPoolExecutor(clients) as pool:
            answers = list(pool.map(ask, part))
        wall = time.perf_counter() - start
        ms = sorted(answer[0] for answer in answers)
        line = {
            "code": LABEL, "workers": int(WORKERS), "clients": clients, "req_s": round(len(part) / wall, 1),
            "median_ms": round(statistics.median(ms), 1), "p95_ms": round(ms[int(0.95 * len(ms))], 1),
            "cpu_ms_per_req": round((cpu_seconds() - cpu) * 1000 / len(part), 1),
            "not_200": sum(answer[1] != 200 for answer in answers),
        }  # fmt: skip
        print(json.dumps(line), flush=True)
except Exception as error:
    print("FAILED", repr(error), open("/tmp/p.log").read()[-1500:], flush=True)
proxy.terminate()
stub.terminate()
