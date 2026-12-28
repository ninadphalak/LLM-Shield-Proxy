"""The Helm chart installed on a real cluster, with the image built from this checkout.

`helm template` shows what the chart asks for. It cannot show that the pod starts: file owners,
volumes and the security context only meet the program in a cluster.

SHIELD_CHART_CONTEXT names the kubectl context to install into. Without it these tests skip: they
create namespaces and must never touch the cluster a developer's kubectl happens to point at.
SHIELD_CHART_IMAGE is an image the cluster already holds.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART = REPO_ROOT / "deploy" / "helm" / "llm-shield-proxy"
DEPLOYMENT_GUIDE = REPO_ROOT / "website" / "docs" / "deployment.md"
CONTEXT = os.environ.get("SHIELD_CHART_CONTEXT", "")
IMAGE = os.environ.get("SHIELD_CHART_IMAGE", "llm-shield-proxy:ci")

pytestmark = pytest.mark.skipif(not CONTEXT, reason="SHIELD_CHART_CONTEXT names no cluster to install into")

DEPLOYMENT = "deployment/llm-shield-llm-shield-proxy"
SERVICE_URL = "http://llm-shield-llm-shield-proxy:8000"
CLIENT_KEY = "chart-install-" + "key-one"
EMAIL = "jordan.casey" + "@" + "northwind-mail.com"

# A provider that answers with the text it was sent, and shows its last request at GET /last.
PROVIDER = """
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

last = b""

class Provider(BaseHTTPRequestHandler):
    def reply(self, body):
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(last)

    def do_POST(self):
        global last
        last = self.rfile.read(int(self.headers["content-length"]))
        text = json.loads(last)["messages"][-1]["content"]
        choice = {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "You wrote: " + text}}
        self.reply(json.dumps({"id": "1", "object": "chat.completion", "model": "stub", "choices": [choice]}).encode())

ThreadingHTTPServer(("0.0.0.0", 8080), Provider).serve_forever()
"""

# Run next to the provider: one chat request to the URL and with the key given as arguments.
CLIENT = """
import json, sys, time, urllib.error, urllib.request

url, key, text = sys.argv[1:]

def call(request):
    # The Service can need a moment after the pod is ready before it accepts connections.
    for attempt in range(30):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()
        except OSError:
            if attempt == 29:
                raise
            time.sleep(1)

body = json.dumps({"model": "stub", "messages": [{"role": "user", "content": text}]}).encode()
headers = {"content-type": "application/json", "authorization": "Bearer " + key}
ready = call(url + "/readyz")
status, answer = call(urllib.request.Request(url + "/v1/chat/completions", data=body, headers=headers))
print(json.dumps({"ready": ready, "status": status, "answer": answer, "sent": call("http://127.0.0.1:8080/last")[1]}))
"""


def _run(*command: str, stdin: str | None = None, timeout: int = 60) -> str:
    result = subprocess.run(
        command, input=stdin, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
    )
    assert result.returncode == 0, f"{' '.join(command[:8])} ... exited {result.returncode}\n{result.stdout}\n{result.stderr}"
    return result.stdout


class Cluster:
    def __init__(self, namespace: str) -> None:
        self.namespace = namespace

    def kubectl(self, *args: str, stdin: str | None = None, timeout: int = 60) -> str:
        return _run("kubectl", "--context", CONTEXT, "-n", self.namespace, *args, stdin=stdin, timeout=timeout)

    def install(self, *args: str) -> None:
        """`helm install` as the deployment guide writes it, with this checkout's image."""
        repository, tag = IMAGE.rsplit(":", 1)
        _run(
            "helm", "--kube-context", CONTEXT, "-n", self.namespace, "install", "llm-shield", str(CHART),
            "--set", "envFrom[0].secretRef.name=llm-shield-keys",
            "--set", f"image.repository={repository}",
            "--set", f"image.tag={tag}",
            *args,
        )  # fmt: skip
        self.kubectl("rollout", "status", DEPLOYMENT, "--timeout=180s", timeout=200)

    def in_proxy(self, script: str) -> str:
        return self.kubectl("exec", DEPLOYMENT, "-c", "llm-shield-proxy", "--", "python", "-c", script)

    def chat(self, key: str) -> dict[str, Any]:
        text = f"Write to {EMAIL} today."
        return json.loads(
            self.kubectl("exec", "provider", "--", "python", "-c", CLIENT, SERVICE_URL, key, text, timeout=120)
        )

    def print_state(self) -> None:
        for args in (
            ("get", "pods,services,persistentvolumeclaims", "-o", "wide"),
            ("describe", "pods"),
            ("get", "events", "--sort-by=.lastTimestamp"),
            ("logs", DEPLOYMENT, "--tail=100"),
            ("logs", DEPLOYMENT, "--tail=100", "--previous"),
        ):
            result = subprocess.run(
                ["kubectl", "--context", CONTEXT, "-n", self.namespace, *args],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            )  # fmt: skip
            print(f"--- kubectl {' '.join(args)}\n{result.stdout}{result.stderr}")


@contextmanager
def _namespace(name: str) -> Iterator[Cluster]:
    """A namespace with the keys Secret and the provider. Its state is printed when the test fails."""
    _run("kubectl", "--context", CONTEXT, "create", "namespace", name)
    cluster = Cluster(name)
    try:
        # UPSTREAM_API_KEY where the guide has OPENAI_API_KEY: that key goes to OpenAI's address only.
        cluster.kubectl(
            "create", "secret", "generic", "llm-shield-keys",
            f"--from-literal=VALID_VIRTUAL_KEYS={CLIENT_KEY}", "--from-literal=UPSTREAM_API_KEY=stub",
        )  # fmt: skip
        container = {
            "name": "provider",
            "image": IMAGE,
            "imagePullPolicy": "Never",
            "command": ["python", "-c", PROVIDER],
            "ports": [{"containerPort": 8080}],
            "readinessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 1},
        }
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "provider", "labels": {"app": "provider"}},
            "spec": {"containers": [container]},
        }
        service = {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "provider"},
            "spec": {"selector": {"app": "provider"}, "ports": [{"port": 8080}]},
        }
        cluster.kubectl("apply", "-f", "-", stdin=yaml.safe_dump_all([pod, service]))
        cluster.kubectl("wait", "--for=condition=ready", "pod/provider", "--timeout=120s", timeout=140)
        yield cluster
    except BaseException:
        cluster.print_state()
        raise
    finally:
        subprocess.run(
            ["kubectl", "--context", CONTEXT, "delete", "namespace", name, "--wait=false"], capture_output=True, timeout=60
        )


def _assert_answered(result: dict[str, Any]) -> None:
    assert result["status"] == 200, result
    assert json.loads(result["answer"])["choices"][0]["message"]["content"] == f"You wrote: Write to {EMAIL} today."
    assert "Write to " in result["sent"] and EMAIL not in result["sent"], result


def test_a_default_install_becomes_ready_and_answers_through_its_service():
    with _namespace("chart-default") as cluster:
        cluster.install("--set", "extraEnv[0].name=UPSTREAM_BASE_URL", "--set", "extraEnv[0].value=http://provider:8080")
        result = cluster.chat(CLIENT_KEY)
        _assert_answered(result)
        status, body = result["ready"]
        assert status == 200 and json.loads(body)["components"]["ext_proc"] == "running", result["ready"]

        # The Envoy listener's socket and its folder are closed to every user but the proxy and its group.
        modes = cluster.in_proxy(
            "import os; p = os.environ['EXT_PROC_SOCK_PATH'];"
            "print([(oct(s.st_mode & 0o1777), s.st_uid, s.st_gid) for s in map(os.stat, (os.path.dirname(p), p))])"
        )
        assert modes.strip() == str([("0o1770", 10001, 10001), ("0o660", 10001, 10001)])


def test_the_files_and_disks_example_of_the_deployment_guide_works(tmp_path):
    guide = DEPLOYMENT_GUIDE.read_text(encoding="utf-8")
    (claim,) = re.findall(r"<<'YAML'\n(.*?)\nYAML\n", guide, re.S)
    (values,) = [block for block in re.findall(r"```yaml\n(.*?)```", guide, re.S) if "extraVolumeMounts:" in block and "audit" in block]
    settings = yaml.safe_load(values)
    settings["extraEnv"].append({"name": "UPSTREAM_BASE_URL", "value": "http://provider:8080"})
    values_file = tmp_path / "values-files.yaml"
    values_file.write_text(yaml.safe_dump(settings), encoding="utf-8")
    policies = tmp_path / "policies.yaml"
    policies.write_text(f"roles:\n  team: {{}}\nvirtual_keys:\n  {CLIENT_KEY}: team\n", encoding="utf-8")

    with _namespace("chart-files") as cluster:
        cluster.kubectl("create", "configmap", "llm-shield-policies", f"--from-file=policies.yaml={policies}")
        cluster.kubectl("apply", "-f", "-", stdin=claim)
        cluster.install("-f", str(values_file))
        _assert_answered(cluster.chat(CLIENT_KEY))
        assert cluster.chat("not-a-listed-key")["status"] == 401

        audit = cluster.in_proxy(
            "import glob; [path] = glob.glob('/var/lib/llm-shield/audit-*.jsonl'); print(open(path).read())"
        )
        assert "PII_REDACTION_EVENT" in audit and EMAIL not in audit, audit
