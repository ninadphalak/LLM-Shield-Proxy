"""What the per-session scan cache saves on a long coding-agent conversation.

A coding agent sends the whole conversation again on every turn. This builds one synthetic
history (fixed seed, invented data only: example.com addresses, documentation IP ranges,
test card numbers), then redacts the last turns of it twice, each time with a fresh session
vault: once with SCAN_CACHE_ENABLED off, once on. It checks that the redacted body is
byte for byte the same in both runs, and prints the median time per later turn.

Each turn runs `redact_payload` inside `scan_cache.session_scope`, as the provider routes
do for a request with X-Session-ID. It excludes the network, TLS and the model, so use it
to compare the two settings, not as an end-to-end latency figure. Numbers depend on the
machine; the NER model is not loaded, and with it on a miss costs more.

Usage
-----
    python benchmarks/scan_cache_latency.py
    python benchmarks/scan_cache_latency.py --messages 800 --out benchmarks/scan_cache_latency/results-800.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from llm_shield_proxy.core import jsonio  # noqa: E402
from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines import scan_cache  # noqa: E402
from llm_shield_proxy.engines.pii_engine import pii_engine, request_scan_budget  # noqa: E402
from llm_shield_proxy.engines.vault import Vault  # noqa: E402

OWNERS = ["jane.doe.4821@example.com", "+1 415 555 0142", "Mia Wong, 12 Elm St", "4111 1111 1111 1111"]


def _hex(i: int, n: int) -> str:
    return hashlib.sha256(str(i).encode()).hexdigest()[:n]


def tool_output(i: int) -> str:
    """One file a coding agent read: source, config, lock file, git log, CSV, stack trace."""
    kind = i % 6
    if kind == 0:
        return "".join(f'def load_{i}_{n}(db):\n    """Owner: dev.{i}.{n}@example.com. Ticket TCK-{100000 + i}."""\n    return db.get({n})\n\n' for n in range(12))
    if kind == 1:
        return f"database:\n  host: 10.0.{i % 250}.12\n  password: {_hex(i, 24)}Zq\n" + "retries: 3\n" * 40
    if kind == 2:
        return f'"node_modules/pkg-{i}": {{"version": "1.{i}.0", "integrity": "sha512-{_hex(i, 64)}"}}\n' * 30
    if kind == 3:
        return "".join(f"commit {_hex(i * 40 + n, 40)}\nAuthor: Dev {n} <dev.{i}.{n}@example.com>\n\n    fix: retry {n}\n\n" for n in range(10))
    if kind == 4:
        return "name,phone,ssn\n" + "".join(f"Mia Wong,+1 415 555 01{n:02d},219-09-{1000 + i + n}\n" for n in range(40))
    return "".join(f'Traceback (most recent call last):\n  File "/home/dev{i}/app.py", line {n}\nConnectionError: 192.0.2.{n % 250} refused\n' for n in range(15))


def history(n_msgs: int, rng: random.Random) -> list:
    msgs = [{"role": "user", "content": f"The tests fail after the last merge. Find out why. Contact me at {OWNERS[0]}."}]
    i = 0
    while len(msgs) < n_msgs:
        tid = f"toolu_{i:05d}"
        path = f"src/module_{rng.randrange(1000)}.py"
        msgs.append({"role": "assistant", "content": [{"type": "text", "text": f"Looking at {path}."},
                     {"type": "tool_use", "id": tid, "name": "tool_3", "input": {"path": path}}]})
        text = tool_output(i)
        if i % 10 == 0:
            text += "\n# owner: " + rng.choice(OWNERS)
        msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": tid, "content": text}]})
        i += 1
    return msgs


def body(msgs: list) -> dict:
    tools = [{"name": f"tool_{i}", "description": f"Tool {i}. Reads, searches or edits files in the workspace and runs shell commands.",
              "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "command": {"type": "string"}}}}
             for i in range(50)]
    return {"model": "claude-sonnet-4-5", "max_tokens": 4096,
            "system": [{"type": "text", "text": "You are an interactive coding agent. Use the tools to read and edit files."}],
            "tools": tools, "messages": msgs}


def run(full: list, turns: list, profile, cached: bool):
    settings.SCAN_CACHE_ENABLED = cached
    scan_cache.cache = scan_cache.ScanCache()
    vault = Vault(session_id="s-measure", virtual_key_id="BYOK")
    per_turn, outputs = [], []
    for k in turns:
        request = body(full[:k] + [{"role": "user", "content": "continue"}])
        start = time.perf_counter()
        with request_scan_budget(), scan_cache.session_scope("BYOK", "s-measure", profile, "STRUCTURAL_TAG"):
            redacted = pii_engine.redact_payload(request, vault, profile)
        per_turn.append((time.perf_counter() - start) * 1000)
        outputs.append(jsonio.dumps(redacted))
    cache = scan_cache.cache
    return {"ms_per_turn": [round(x, 1) for x in per_turn], "first_ms": round(per_turn[0], 1),
            "later_median_ms": round(statistics.median(per_turn[1:]), 1), "hits": cache.hits, "misses": cache.misses,
            "entries": len(cache._entries), "accounted_bytes": cache.size}, outputs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--messages", type=int, default=200, help="messages in the history at the last turn")
    parser.add_argument("--out", type=Path, default=None, help="write the raw result as JSON here")
    args = parser.parse_args()
    full = history(args.messages, random.Random(11))
    turns = list(range(args.messages - 20, args.messages + 1, 2))  # each turn adds two messages
    profile = pii_engine.get_profile("BYOK")
    size = len(jsonio.dumps(body(full + [{"role": "user", "content": "continue"}])))
    off, out_off = run(full, turns, profile, False)
    on, out_on = run(full, turns, profile, True)
    identical = [a == b for a, b in zip(out_off, out_on)]
    result = {"messages": args.messages, "body_bytes": size, "turns": turns, "cache_off": off, "cache_on": on,
              "identical": identical, "speedup_later_median": round(off["later_median_ms"] / on["later_median_ms"], 1),
              "python": sys.version.split()[0], "ner_active": pii_engine.name_redaction_active}
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print("| messages | body KiB | cache off ms/turn | cache on ms/turn | speed-up | identical |")
    print("| --- | --- | --- | --- | --- | --- |")
    print(f"| {args.messages} | {size // 1024} | {off['later_median_ms']} | {on['later_median_ms']} | "
          f"{result['speedup_later_median']}x | {all(identical)} |")
    return 0 if all(identical) else 1


if __name__ == "__main__":
    raise SystemExit(main())
