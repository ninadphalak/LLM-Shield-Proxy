"""On the host: every cell in the order it was measured, two containers each, one JSON line per result.

Usage: rounds.py TREE MODEL_FOLDER OUT.jsonl [TEXTS ...] [--cpus 2 4] [--pairs 3]
TREE is a checkout of the proxy. TEXTS are of: scorecard 300 4000 16000 (all by default).
Needs Docker and `pip install psutil`. Run nothing else on the machine meanwhile.
"""

import argparse
import json
import os
import subprocess
import time

import psutil

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE = "name-model-workers"
CPU_STAT = "cat /sys/fs/cgroup/cpu.stat 2>/dev/null || cat /sys/fs/cgroup/cpu/cpu.stat"
SETTINGS = {
    "PYTHONPATH": "/src",
    "PYTHONDONTWRITEBYTECODE": "1",
    "ENABLE_TIER3_ONNX_NER": "true",
    "ONNX_MODEL_PATH": "/model/model.onnx",
    "VALID_VIRTUAL_KEYS": "bench-client",
    "UPSTREAM_BASE_URL": "http://127.0.0.1:9000",
    "UPSTREAM_API_KEY": "unused",
    "DEFAULT_UPSTREAM_PROVIDER": "openai",
    "ENABLE_RATE_LIMITING": "false",
}

parser = argparse.ArgumentParser()
parser.add_argument("tree", type=os.path.abspath)
parser.add_argument("model", type=os.path.abspath)
parser.add_argument("out")
parser.add_argument("texts", nargs="*", default=["scorecard", "300", "4000", "16000"])
parser.add_argument("--cpus", nargs="+", default=["2", "4"])
parser.add_argument("--pairs", type=int, default=3)
options = parser.parse_args()


def say(**line):
    with open(options.out, "a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(line) + "\n")


def docker(*arguments):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True)


def cell(texts, cpus, spinning, pair):
    for wait in range(5):  # a busy host: wait a minute, at most four times, and note it
        load = psutil.cpu_percent(3)
        if load <= 10 or wait == 4:
            break
        say(note="load above 10%, waiting a minute", load=load)
        time.sleep(60)
    about = dict(texts=texts, cpus=int(cpus), spinning=spinning, pair=pair, at=time.strftime("%H:%M:%S", time.gmtime()))
    about.update(host_load_before=load, load_average_before=round(os.getloadavg()[0], 2))
    settings = [f"--env={name}={value}" for name, value in SETTINGS.items()]
    mounts = [f"--volume={options.tree}:/src:ro", f"--volume={HERE}:/bench:ro", f"--volume={options.model}:/model:ro"]
    command = ["python", "-m", "llm_shield_proxy.api.cli", "--port", "8000", "--workers", "1", "--log-level", "warning"]
    docker("rm", "--force", "bench-proxy")
    started = docker(
        "run", "--detach", "--name=bench-proxy", f"--cpus={cpus}", "--workdir=/src", *settings, *mounts,
        f"--env=ONNX_ALLOW_SPINNING={'true' if spinning == 'on' else 'false'}", IMAGE, *command,
    )  # fmt: skip
    clients = docker(
        "run", "--rm", "--network=container:bench-proxy", "--pid=container:bench-proxy", *mounts,
        "--env=PYTHONDONTWRITEBYTECODE=1", IMAGE, "python", "/bench/cell.py", texts,
    )  # fmt: skip
    throttled = docker("exec", "bench-proxy", "sh", "-c", CPU_STAT).stdout.split()
    for line in clients.stdout.splitlines():
        try:
            say(**about, **json.loads(line))
        except ValueError:
            say(**about, raw=line[:900])
    # of the whole life of the proxy container, start and warm-up included
    say(**about, cpu_stat=dict(zip(throttled[::2], map(int, throttled[1::2]))))
    if started.returncode or clients.returncode:
        say(**about, error=(started.stderr + clients.stderr + docker("logs", "bench-proxy").stderr)[-900:])
    docker("rm", "--force", "bench-proxy")


commit = subprocess.run(["git", "-C", options.tree, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
say(note="start", at=time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()), commit=commit, host_cpus=os.cpu_count())
for texts in options.texts:
    for cpus in options.cpus:
        for pair in range(1, options.pairs + 1):
            for spinning in ("on", "off"):
                cell(texts, cpus, spinning, pair)
say(note="done", at=time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
