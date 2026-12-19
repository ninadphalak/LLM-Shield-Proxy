"""Measure the time the proxy adds to one chat request, with no model account.

Starts an echo stub that plays the model provider, starts the proxy in front of it, and sends
the same request to each. Prints p50, p95 and p99 for both and the difference, and checks that
no planted value reached the stub and that the client got its original values back.

    pip install llm-shield-proxy
    python benchmarks/added_latency_quick.py --requests 300

Requests are not streamed. The proxy runs with one worker and name detection off: the script
sets that in the proxy's environment, whatever your shell or a .env file says. If the proxy does
not start, its log is printed.
"""

import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time

import httpx

PROMPT = (
    "Hi, I'm writing about account 4111 1111 1111 1111. Email jane.doe@example.com, "
    "phone +1 415 555 0123, SSN 078-05-1120, key AKIAIOSFODNN7EXAMPLE. "
) * 4
VALUES = ["4111 1111 1111 1111", "jane.doe@example.com", "+1 415 555 0123", "078-05-1120", "AKIAIOSFODNN7EXAMPLE"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_stub(port: int, seen: list[str]) -> None:
    import uvicorn
    from fastapi import FastAPI, Request

    app = FastAPI()

    @app.post("/v1/chat/completions")
    async def chat(req: Request):
        body = await req.json()
        text = body["messages"][-1]["content"]
        seen.append(text)
        return {
            "id": "stub",
            "object": "chat.completion",
            "created": 0,
            "model": body.get("model", "stub"),
            "choices": [
                {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "echo: " + text}}
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    @app.get("/leaks")
    async def leaks():
        return sorted({v for v in VALUES for text in seen if v in text})

    @app.post("/reset")
    async def reset():
        seen.clear()
        return {}

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


def wait_ready(url: str, timeout: float = 60, proc: subprocess.Popen | None = None) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            raise SystemExit(f"the process serving {url} exited with status {proc.returncode}")
        try:
            httpx.get(url, timeout=1)
            return
        except httpx.HTTPError:
            time.sleep(0.25)
    raise SystemExit(f"{url} did not answer within {timeout:.0f} s")


def measure(url: str, key: str, n: int) -> tuple[dict[str, float], dict]:
    client = httpx.Client(timeout=10)
    body = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": PROMPT}]}
    headers = {"Authorization": f"Bearer {key}"}
    for _ in range(20):
        client.post(url, json=body, headers=headers)
    times = []
    resp = None
    for _ in range(n):
        start = time.perf_counter()
        resp = client.post(url, json=body, headers=headers)
        times.append((time.perf_counter() - start) * 1000)
        resp.raise_for_status()
    times.sort()

    def pct(p: float) -> float:
        return times[max(0, int(p * len(times)) - 1)]

    return {"p50": statistics.median(times), "p95": pct(0.95), "p99": pct(0.99)}, resp.json()


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure the time the proxy adds per request.")
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--stub-port", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.stub_port:  # child process: run the stub provider only
        run_stub(args.stub_port, [])
        return 0

    # The stub runs in its own process so it does not share the GIL with this client.
    stub_port, proxy_port = free_port(), free_port()
    stub = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--stub-port", str(stub_port)])
    wait_ready(f"http://127.0.0.1:{stub_port}/docs")

    env = dict(
        os.environ,
        UPSTREAM_BASE_URL=f"http://127.0.0.1:{stub_port}",
        UPSTREAM_API_KEY="unused",
        VALID_VIRTUAL_KEYS="sk-bench",
        LOG_LEVEL="warning",
        # One worker, name detection off. Empty values also override a .env file.
        WORKERS="1",
        ENABLE_TIER3_ONNX_NER="false",
        ONNX_MODEL_PATH="",
        NER_PLUGIN_URL="",
    )
    # The proxy's log goes to a file, not a pipe nobody reads, so it can never block the proxy.
    proxy_log = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
    proxy = subprocess.Popen(
        ["llm-shield-proxy", "--host", "127.0.0.1", "--port", str(proxy_port), "--workers", "1"],
        env=env,
        stdout=proxy_log,
        stderr=subprocess.STDOUT,
    )
    try:
        try:
            wait_ready(f"http://127.0.0.1:{proxy_port}/healthz", proc=proxy)
        except SystemExit:
            proxy_log.seek(0)
            sys.stderr.write("The proxy did not start. Its output:\n" + proxy_log.read())
            raise
        direct, _ = measure(f"http://127.0.0.1:{stub_port}/v1/chat/completions", "x", args.requests)
        httpx.post(f"http://127.0.0.1:{stub_port}/reset")
        via, reply = measure(f"http://127.0.0.1:{proxy_port}/v1/chat/completions", "sk-bench", args.requests)
        leaked = httpx.get(f"http://127.0.0.1:{stub_port}/leaks").json()
    finally:
        proxy.terminate()
        stub.terminate()
        proxy.wait(10)
        stub.wait(10)
        proxy_log.close()

    content = reply["choices"][0]["message"]["content"]
    restored = all(v in content for v in VALUES)
    print(
        json.dumps(
            {
                "requests": args.requests,
                "prompt_bytes": len(PROMPT),
                "direct_ms": direct,
                "via_proxy_ms": via,
                "added_ms": {k: via[k] - direct[k] for k in direct},
                "values_reaching_provider": leaked,
                "client_got_originals_back": restored,
            },
            indent=2,
        )
    )
    return 0 if restored and not leaked else 1


if __name__ == "__main__":
    sys.exit(main())
