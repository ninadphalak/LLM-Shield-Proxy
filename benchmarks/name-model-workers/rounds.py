"""On the host: the cells in the order they were measured, one container each, one JSON line per result.

Usage: rounds.py BEFORE_TREE AFTER_TREE MODEL_FOLDER OUT.jsonl [first N cells only]
"""

import json
import os
import subprocess
import sys
import time

import psutil

HERE = os.path.dirname(os.path.abspath(__file__))
before, after, model = (os.path.abspath(path) for path in sys.argv[1:4])
trees = {"before": before, "after": after}
out = sys.argv[4]
CELLS = [(4, code, number) for number in (1, 2, 3) for code in ("before", "after")]
CELLS += [(1, "before", 1), (1, "after", 1), (1, "after", 2), (1, "before", 2), (1, "before", 3), (1, "after", 3)]


def say(**line):
    with open(out, "a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(line) + "\n")


def now():
    return time.strftime("%H:%M", time.gmtime())


for workers, code, number in CELLS[: int(sys.argv[5]) if len(sys.argv) > 5 else None]:
    for wait in range(5):  # a busy host: wait a minute, at most four times, and note it
        load, free = psutil.cpu_percent(5), round(psutil.virtual_memory().available / 1e9, 1)
        if load <= 20 or wait == 4:
            break
        say(note="load above 20%, waiting a minute", load=load, free_gb=free, at=now())
        time.sleep(60)
    at = now()
    mounts = ["-v", f"{trees[code]}:/src:ro", "-v", f"{HERE}:/bench:ro", "-v", f"{model}:/model:ro"]
    run = subprocess.run(
        ["docker", "run", "--rm", *mounts, "-e", "PYTHONDONTWRITEBYTECODE=1", "name-model-workers"]
        + ["python", "/bench/cell.py", str(workers), code],
        capture_output=True,
        text=True,
    )
    load_after = psutil.cpu_percent(5)
    for line in run.stdout.splitlines():
        try:
            say(round=number, at=at, **json.loads(line), load_before=load, load_after=load_after, free_gb=free)
        except ValueError:
            say(raw=line[:900])
    if run.returncode:
        say(err=run.stderr[-500:])
say(note="DONE")
