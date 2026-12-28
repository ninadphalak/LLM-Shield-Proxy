"""The tables of README.md from a file that rounds.py wrote.

Usage: table.py ROUNDS.jsonl

Each cell shows the three rounds in order. The last column compares off with on, pair by pair.
It gives the range of the change only when all three pairs point the same way, and "not shown"
when they do not.
"""

import json
import sys
from collections import defaultdict

FIELDS = {
    "req_s": "Requests per second",
    "p50_ms": "p50, ms",
    "p95_ms": "p95, ms",
    "cpu_ms_per_req": "CPU ms per request",
}
NAMES = {"scorecard": "scorecard (84)", "300": "300", "4000": "4,000", "16000": "16,000"}

cells, bad = defaultdict(dict), []
for line in open(sys.argv[1], encoding="utf-8"):
    row = json.loads(line)
    if "raw" in row or "error" in row or row.get("not_200"):
        bad.append(line.strip())
    if "req_s" in row:
        cells[row["texts"], row["cpus"], row["clients"], row["spinning"]][row["pair"]] = row


def change(on, off):
    changes = [100 * (b / a - 1) for a, b in zip(on, off)]
    if min(changes) > 0 or max(changes) < 0:
        low, high = sorted(changes, key=abs)[0], sorted(changes, key=abs)[-1]
        return f"{low:+.0f}% to {high:+.0f}%"
    return "not shown"


for field, title in FIELDS.items():
    print(f"\n{title}\n\n| Characters | CPUs | Clients | Spinning on | Spinning off | Off against on |")
    print("| :--- | ---: | ---: | :--- | :--- | :--- |")
    for texts, cpus, clients in sorted({key[:3] for key in cells}, key=lambda k: (list(NAMES).index(k[0]), k[1], k[2])):
        on, off = (cells[texts, cpus, clients, mode] for mode in ("on", "off"))
        pairs = sorted(set(on) & set(off))
        a, b = [on[pair][field] for pair in pairs], [off[pair][field] for pair in pairs]
        verdict = change(a, b) if len(pairs) == 3 else f"{len(pairs)} of 3 pairs"
        print(
            f"| {NAMES[texts]} | {cpus} | {clients} | {', '.join(map(str, a))} | {', '.join(map(str, b))} | {verdict} |"
        )
idle = [row["host_load_before"] for modes in cells.values() for row in modes.values()]
print(
    f"\nCells {len(idle) // 2}, host load before a cell {min(idle, default=0)}% to {max(idle, default=0)}%, bad lines {len(bad)}"
)
print("\n".join(bad))
