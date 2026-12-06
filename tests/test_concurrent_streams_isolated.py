"""Many streams at once: each reply carries only its own values, whole, and memory settles.

50 clients stream at the same time for SHIELD_SOAK_SECONDS (5 s by default, 30 s for the
release check), each with a value no other request uses. The provider echoes the
redacted text back split inside the stand-in. Every reply must restore exactly its own
value, end with [DONE], and contain no other request's value. The proxy runs as its own
process so its memory can be read before and after.
"""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List

import httpx
import pytest

from tests.fault_harness import StubConnection, StubProvider, chat_chunk, free_port, sse_events, wait_until

psutil = pytest.importorskip("psutil")

REPO = Path(__file__).resolve().parent.parent
CLIENTS = 50
SECONDS = float(os.environ.get("SHIELD_SOAK_SECONDS", "5"))
EMAIL = re.compile(r"client\d+\.req\d+@example\.com")


async def _echo_in_pieces(conn: StubConnection) -> None:
    text = f"Noted: {conn.json['messages'][-1]['content']} ok"
    await conn.sse_head()
    step = max(1, len(text) // 12)
    for start in range(0, len(text), step):
        await conn.chunk(chat_chunk(text[start : start + step]))
        await asyncio.sleep(0.02)
    await conn.chunk(b"data: [DONE]\n\n")
    await conn.end_chunks()


def _rss(pid: int) -> float:
    return psutil.Process(pid).memory_info().rss / 2**20


def test_concurrent_streams_restore_only_their_own_values(tmp_path):
    stub = StubProvider()
    stub.reset(_echo_in_pieces)
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("SHIELD_")}
    env.update(
        PYTHONPATH=str(REPO), ENABLE_EXT_PROC="false", ENABLE_OPEN_BYOK_PASSTHROUGH="true",
        TELEMETRY_ENABLED="false", TELEMETRY_ENDPOINT_URL="", MAX_RETRIES="0",
        UPSTREAM_BASE_URL=stub.url, LOG_LEVEL="WARNING",
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "llm_shield_proxy.cli", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=tmp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        assert wait_until(lambda: _ok(port), 60)
        url = f"http://127.0.0.1:{port}/v1/chat/completions"
        failures: List[str] = []
        counts: Dict[str, int] = {"done": 0}

        async def client(index: int, http: httpx.AsyncClient, until: float) -> None:
            n = 0
            while time.monotonic() < until:
                n += 1
                email = f"client{index}.req{n}@example.com"
                body = {"model": "m", "stream": True, "messages": [{"role": "user", "content": f"mail {email}"}]}
                response = await http.post(url, json=body, headers={"Authorization": "Bearer sk-proj-soak"})
                events = sse_events(response.text)
                content = "".join(
                    e["choices"][0]["delta"].get("content", "")
                    for e in events
                    if isinstance(e, dict) and e.get("choices")
                )
                if content != f"Noted: mail {email} ok" or events[-1:] != ["[DONE]"]:
                    failures.append(f"{email}: {content!r} {events[-1:]}")
                if set(EMAIL.findall(response.text)) - {email}:
                    failures.append(f"{email}: another request's value in the reply")
                counts["done"] += 1

        async def run(seconds: float) -> None:
            limits = httpx.Limits(max_connections=CLIENTS)
            async with httpx.AsyncClient(timeout=60, limits=limits) as http:
                until = time.monotonic() + seconds
                await asyncio.gather(*(client(i, http, until) for i in range(CLIENTS)))

        asyncio.run(run(2.0))  # warm up
        before = _rss(proc.pid)
        asyncio.run(run(SECONDS))
        time.sleep(1.0)
        after = _rss(proc.pid)
        print(f"\nstreams={counts['done']} rss_before_mib={before:.1f} rss_after_mib={after:.1f}")
        assert not failures, failures[:5]
        assert EMAIL.search(stub.all_received()) is None
        assert counts["done"] >= CLIENTS
        # Memory must settle: a leak per stream would grow with the stream count.
        assert after - before < 150, (before, after)
    finally:
        proc.terminate()
        proc.wait(timeout=30)
        stub.close()


def _ok(port: int) -> bool:
    try:
        return httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2).status_code == 200
    except httpx.HTTPError:
        return False
