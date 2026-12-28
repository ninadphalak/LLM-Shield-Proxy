"""One cell, in the client container: the stub, the clients, and the processor time of the proxy.

It shares the network and the process list of the proxy container, which alone has the CPU limit,
so 127.0.0.1:8000 is the proxy and process 1 is its command. rounds.py starts both.

Usage: cell.py TEXTS   (scorecard, 300, 4000 or 16000). One JSON line with 1 client, one with 8.
"""

import http.client
import json
import os
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stub as stub_provider  # noqa: E402
import texts as corpus  # noqa: E402

KIND = sys.argv[1]
# measured requests with 1 client and with 8 clients, and warm-up requests
COUNTS = {"scorecard": (290, 1159, 200), "300": (200, 800, 100), "4000": (60, 240, 32), "16000": (30, 80, 8)}
ALONE, TOGETHER, WARM = COUNTS[KIND]
if KIND == "scorecard":
    everything = corpus.scorecard()
    warm, alone, together = everything[:WARM], everything[::4], everything
else:
    size = int(KIND)
    warm, alone, together = (
        corpus.prose(size, count, seed) for count, seed in ((WARM, "warm"), (ALONE, "alone"), (TOGETHER, "together"))
    )

stub = subprocess.Popen([sys.executable, stub_provider.__file__, "9000"])
sent, lock = [0], threading.Lock()


def ask(text):
    """One request on a connection and a session of its own: (milliseconds, status)."""
    with lock:
        sent[0] += 1
        session = f"s{sent[0]}"
    body = json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": text}]})
    headers = {"Content-Type": "application/json", "Authorization": "Bearer bench-client"}
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=120)
    start = time.perf_counter()
    connection.request(
        "POST", "/v1/chat/completions", body, {**headers, "X-Session-ID": session, "Connection": "close"}
    )
    response = connection.getresponse()
    response.read()
    connection.close()
    return (time.perf_counter() - start) * 1000, response.status


def seconds_of(process):
    return sum(sum(p.cpu_times()[:2]) for p in [process, *process.children(recursive=True)])


for _ in range(240):
    try:
        probe = http.client.HTTPConnection("127.0.0.1", 8000, timeout=2)
        probe.request("GET", "/healthz")
        if probe.getresponse().status == 200:
            break
    except OSError:
        time.sleep(0.5)
try:
    proxy, clients_side = psutil.Process(1), psutil.Process()
    with ThreadPoolExecutor(8) as pool:  # warm-up, not measured
        list(pool.map(ask, [f"please ask {stub_provider.PROBE} about it"] * 8 + warm))
    for clients, part in ((1, alone), (8, together)):
        time.sleep(1)
        load = psutil.cpu_percent(3)  # of the whole host, with the proxy up and idle
        cpu, other, start = seconds_of(proxy), seconds_of(clients_side), time.perf_counter()
        with ThreadPoolExecutor(clients) as pool:
            answers = list(pool.map(ask, part))
        wall = time.perf_counter() - start
        cpu, other = seconds_of(proxy) - cpu, seconds_of(clients_side) - other
        ms = sorted(answer[0] for answer in answers)
        line = {
            "clients": clients,
            "requests": len(part),
            "req_s": round(len(part) / wall, 2),
            "p50_ms": round(statistics.median(ms), 1),
            "p95_ms": round(ms[int(0.95 * len(ms))], 1),
            "cpu_ms_per_req": round(cpu * 1000 / len(part), 1),
            "cpus_used": round(cpu / wall, 2),
            "client_and_stub_cpus": round(other / wall, 2),
            "idle_load": load,
            "not_200": sum(answer[1] != 200 for answer in answers),
        }
        print(json.dumps(line), flush=True)
except Exception as error:
    print("FAILED", repr(error), flush=True)
stub.terminate()
