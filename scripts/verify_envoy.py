#!/usr/bin/env python3
"""Checks the Envoy listener behind a real Envoy: what the provider receives, what the client gets.

    docker build -t llm-shield-proxy:envoy-check .
    python scripts/verify_envoy.py --image llm-shield-proxy:envoy-check

Runs a stub provider, the proxy image and Envoy as containers. Envoy uses the project's own
examples/integrations/envoy/envoy.yaml, with the stub in place of the provider. All values are
made up, and still none is printed, also when a case fails: the lines say what was found, not what it
was. Prints one line per case and exits 1 when a case is not as it must be. Needs Docker and nothing
outside the standard library; removes what it started.
"""

import argparse
import gzip
import http.client
import json
import pathlib
import socket
import subprocess  # nosec B404
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
SAMPLES = ("examples/integrations/envoy/envoy.yaml", "website/docs/envoy-filter.yaml")
# The tag is for the reader; Docker pulls by the digest.
ENVOY_IMAGE = "envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6"
SAMPLE_SOCKET = "/var/run/llm-shield/ext_proc.sock"
PROXY_GROUP = "10001"

EMAIL = "maria.keller@example.com"
PHONE = "415-555-0132"
TEXT = f"Please write to {EMAIL} or call {PHONE} today."
# The shape of a key and no key: the header in parts, and a filler word as the body.
FILLER = "EXAMPLE" * 6
KEY_BLOCK = f"{'-----' + 'BEGIN PRIVATE KEY' + '-----'}\n{FILLER[:40]}\n{FILLER[:24]}\n{'-----' + 'END PRIVATE KEY' + '-----'}"
LINES = f"Use this key:\n{KEY_BLOCK}\nThanks."

LONG = "The report goes on. " * 5000 + TEXT
EMBEDDINGS = {"model": "stub", "input": "words", "dimensions": 4400}
MANY_EMBEDDINGS = {**EMBEDDINGS, "dimensions": 1_600_000}
SPEECH = {"model": "stub", "input": f"Write to {EMAIL}", "voice": "one"}
AUDIO = bytes(range(256)) * 40

# Records every request and answers a chat with the text of its last message. The reply is
# compressed when the request allows it, as providers do.
STUB = r'''
import gzip, json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
seen = []
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def body(self):
        if "chunked" not in self.headers.get("transfer-encoding", ""):
            return self.rfile.read(int(self.headers.get("content-length") or 0))
        out = b""
        while True:
            size = int(self.rfile.readline().split(b";")[0], 16)
            out += self.rfile.read(size)
            self.rfile.readline()
            if not size: return out
    def answer(self, data, kind="application/json"):
        self.send_response(200)
        self.send_header("content-type", kind)
        if self.path.endswith("gzip") or "gzip" in self.headers.get("accept-encoding", ""):
            data = gzip.compress(data)
            self.send_header("content-encoding", "gzip")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.path == "/_seen":
            data = json.dumps(seen).encode()
            seen.clear()
            return self.answer(data)
        seen.append([self.path, self.headers.items(), ""])
        self.answer(b"{}")
    def do_POST(self):
        raw = self.body().decode()
        seen.append([self.path, self.headers.items(), raw])
        chat = json.loads(raw)
        if self.path.startswith("/v1/audio"):
            return self.answer(bytes(range(256)) * 40, "audio/mpeg")
        if self.path.startswith("/v1/embeddings"):
            vector = {"object": "embedding", "index": 0, "embedding": [i / 7 for i in range(chat["dimensions"])]}
            return self.answer(json.dumps({"object": "list", "data": [vector]}).encode())
        text = chat["messages"][-1]["content"]
        if not chat.get("stream"):
            choice = {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
            return self.answer(json.dumps({"object": "chat.completion", "choices": [choice]}).encode())
        size = int(chat["model"].rpartition("-")[2])
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        pieces = [text[i:i + size] for i in range(0, len(text), size)]
        events = [json.dumps({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": p}}]}) for p in pieces]
        for event in events + ["[DONE]"]:
            if chat["model"].startswith("slow"):
                time.sleep(20 / len(events))
            data = ("data: " + event + "\n\n").encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
ThreadingHTTPServer(("0.0.0.0", 9100), Handler).serve_forever()
'''

# The proxy with a step of the listener's request-headers phase that raises.
BROKEN = """
from llm_shield_proxy.api import grpc_service
def broken(*args): raise RuntimeError("made-up failure")
grpc_service._has_content_length = broken
from llm_shield_proxy.cli import main
main()
"""


def docker(*args, check=True):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8")  # nosec B603 B607
    if check and done.returncode:
        raise SystemExit(f"docker {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip() + ("" if check else done.stderr.strip())


def envoy_config(sock):
    """The sample, with the stub in place of the provider and its TLS."""
    text = (ROOT / SAMPLES[0]).read_text(encoding="utf-8")
    start = text.index("      transport_socket:")
    text = text[:start] + text[text.index("    - name: llm_shield_ext_proc", start) :]
    for old, new in (
        ("{address: api.openai.com, port_value: 443}", "{address: stub, port_value: 9100}"),
        (SAMPLE_SOCKET, sock),
        # Not in the sample: without it Envoy refuses a websocket itself, before the listener is asked.
        ("stat_prefix: llm_gateway", "stat_prefix: llm_gateway\n                upgrade_configs: [{upgrade_type: websocket}]"),
    ):
        if old not in text:
            raise SystemExit(f"{SAMPLES[0]} no longer holds {old!r}: update this script")
        text = text.replace(old, new)
    return text


class Setup:
    def __init__(self, options):
        self.options = options
        self.net = "envoy-check-" + uuid.uuid4().hex[:8]
        self.names = {name: f"{self.net}-{name}" for name in ("stub", "proxy", "envoy")}
        self.failed = 0

    def start(self):
        options = self.options
        docker("network", "create", self.net)
        docker("volume", "create", self.net)
        docker(
            *("run", "-d", "--name", self.names["stub"], "--network", self.net, "--network-alias", "stub"),
            *("-p", "127.0.0.1::9100", "--entrypoint", "python", options.image, "-c", STUB),
        )
        self.start_proxy()
        docker(
            *("run", "-d", "--name", self.names["envoy"], "--network", self.net, "-p", "127.0.0.1::8080"),
            *("-e", f"ENVOY_GID={PROXY_GROUP}", "-v", f"{self.net}:/var/run/llm-shield", options.envoy_image),
            *("envoy", "--config-yaml", envoy_config(options.sock)),
        )
        self.stub_port, self.envoy_port = self.port("stub", 9100), self.port("envoy", 8080)
        self.wait_for(self.stub_port, "/_seen")
        self.wait_for(self.envoy_port, "/_seen", any_status=True)  # Envoy listens; the cases judge its answers

    def start_proxy(self, *command):
        docker("rm", "-f", self.names["proxy"], check=False)
        env = {
            "ENABLE_EXT_PROC": "true",
            "EXT_PROC_SOCK_PATH": self.options.sock,
            "VALID_VIRTUAL_KEYS": "vk",
            "UPSTREAM_BASE_URL": "http://stub:9100",
            "UPSTREAM_API_KEY": "k",
        }
        if self.options.key:
            env["SHIELD_ENCRYPTION_KEY"] = uuid.uuid4().hex + uuid.uuid4().hex
        docker(
            *("run", "-d", "--name", self.names["proxy"], "--network", self.net, "-p", "127.0.0.1::8000"),
            *("-v", f"{self.net}:/var/run/llm-shield"),
            *(part for name, value in env.items() for part in ("-e", f"{name}={value}")),
            *(("--entrypoint", "python", self.options.image, "-c", *command) if command else (self.options.image,)),
        )
        self.wait_for(self.port("proxy", 8000), "/healthz")

    def port(self, name, inside):
        return int(docker("port", self.names[name], str(inside)).splitlines()[0].rpartition(":")[2])

    def wait_for(self, port, path, any_status=False):
        """Called before any test value is sent, or for a new proxy, so its logs hold none."""
        for _ in range(120):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5):  # nosec B310
                    return
            except OSError as error:
                if any_status and isinstance(error, urllib.error.HTTPError):
                    return
                time.sleep(0.5)
        raise SystemExit(f"no answer on {path}\n{docker('logs', self.names['proxy'], check=False)}")

    def stop(self):
        for name in self.names.values():
            docker("rm", "-f", name, check=False)
        docker("volume", "rm", self.net, check=False)
        docker("network", "rm", self.net, check=False)

    def seen(self):
        """What the provider received since the last call: [path, headers, body] each."""
        with urllib.request.urlopen(f"http://127.0.0.1:{self.stub_port}/_seen", timeout=10) as reply:  # nosec B310
            return json.load(reply)

    def send(self, body=None, path="/v1/chat/completions", headers=None):
        request = urllib.request.Request(  # nosec B310
            f"http://127.0.0.1:{self.envoy_port}{path}",
            data=body if body is None or isinstance(body, bytes) else json.dumps(body).encode(),
            headers={"content-type": "application/json", "accept-encoding": "gzip", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:  # nosec B310
                try:
                    data = reply.read()
                except http.client.IncompleteRead as cut:
                    return reply.status, cut.partial
                return reply.status, gzip.decompress(data) if reply.headers["content-encoding"] == "gzip" else data
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def open_websocket(self):
        """A handshake to the Realtime API. Its own client: urllib writes its own Connection header."""
        client = http.client.HTTPConnection("127.0.0.1", self.envoy_port, timeout=60)
        handshake = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "eA=="}
        client.request("GET", "/v1/realtime?model=stub", headers=handshake)
        reply = client.getresponse()
        return reply.status, reply.read()

    def send_and_kill_the_listener(self):
        """Half of a chat, then the proxy is killed, then the other half."""
        body = json.dumps(chat(TEXT)).encode()
        half = len(body) // 2
        head = f"POST /v1/chat/completions HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {len(body)}\r\n\r\n"
        with socket.create_connection(("127.0.0.1", self.envoy_port), timeout=60) as client:
            client.sendall(head.encode() + body[:half])
            time.sleep(1)
            docker("kill", self.names["proxy"])
            reply = b""
            try:
                client.sendall(body[half:])
            except OSError:
                pass  # Envoy has already answered and closed
            try:
                while piece := client.recv(65536):
                    reply += piece
            except OSError:
                pass
        return (int(reply.split()[1]) if reply.startswith(b"HTTP/") else 0), b""

    def report(self, case, status, facts, ok):
        self.failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'}  {case:<34} {status}  {facts}", flush=True)

    def protected(self, case, text, stream=None, model="stub"):
        """One chat: the provider gets no real value, the client gets its text back."""
        status, reply = self.send(chat(text, stream, model))
        requests = self.seen()
        values = [value for value in (EMAIL, PHONE, FILLER[:24]) if value in text]
        sent = [value for value in values if value in json.dumps(requests)]
        try:
            back = reply_text(reply.decode(), stream)
        except (ValueError, LookupError, TypeError):  # an error body has no text
            back = None
        restored = "restored" if back == text else "reply is cut or not valid" if back is None else "NOT restored"
        facts = f"{'VALUES SENT' if sent else 'replaced' if requests else 'nothing sent'}, {restored}"
        good = status == 200 and len(requests) == 1 and not sent
        self.report(case, status, facts, good and back == text)

    def intact(self, case, path, body, expected):
        """A reply with nothing to restore arrives byte for byte."""
        status, reply = self.send(body, path)
        self.seen()
        same = status == 200 and reply == expected
        self.report(case, status, f"{len(reply)} bytes, {'intact' if same else 'CHANGED'}", same)

    def refused(self, case, answer, statuses=range(500, 600)):
        """Nothing reaches the provider."""
        status = answer[0]
        requests = self.seen()
        self.report(case, status, "SENT TO THE PROVIDER" if requests else "nothing sent", status in statuses and not requests)

    def url_and_header(self):
        status, _ = self.send(path=f"/v1/models?user={EMAIL}", headers={"x-customer": EMAIL})
        requests = self.seen()
        path, headers, _ = requests[0] if requests else ("", [], "")
        customer = [value for name, value in headers if name.lower() == "x-customer"]
        in_path, in_header = EMAIL in path, any(EMAIL in value for value in customer)
        good = status == 200 and len(requests) == 1 and len(customer) == 1 and not in_path and not in_header
        found = f"{len(requests)} requests, value in the URL: {in_path}, in the header: {in_header}, {len(customer)} such headers"
        self.report("value in the URL and in a header", status, "replaced" if good else found, good)


def chat(text, stream=None, model="stub"):
    messages = [{"role": "user", "content": text}]
    return {"model": f"{model}-{stream or 0}", "messages": messages, **({"stream": True} if stream else {})}


def embeddings(body):
    vector = {"object": "embedding", "index": 0, "embedding": [i / 7 for i in range(body["dimensions"])]}
    return json.dumps({"object": "list", "data": [vector]}).encode()


def reply_text(reply, stream):
    if not stream:
        return json.loads(reply)["choices"][0]["message"]["content"]
    if "data: [DONE]" not in reply:
        raise ValueError("the stream was cut")
    events = [line[6:] for line in reply.splitlines() if line.startswith("data: ") and line != "data: [DONE]"]
    return "".join(json.loads(event)["choices"][0]["delta"]["content"] for event in events)


def main():
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True, help="the proxy image to check")
    parser.add_argument("--envoy-image", default=ENVOY_IMAGE)
    parser.add_argument("--sock", default=SAMPLE_SOCKET, help="EXT_PROC_SOCK_PATH, under /var/run/llm-shield")
    parser.add_argument("--key", action="store_true", help="set a random SHIELD_ENCRYPTION_KEY")
    options = parser.parse_args()

    setup = Setup(options)
    try:
        for sample in SAMPLES:
            text = (ROOT / sample).read_text(encoding="utf-8")
            command = ["docker", "run", "--rm", options.envoy_image, "envoy", "--mode", "validate", "--config-yaml", text]
            done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")  # nosec B603
            good = done.returncode == 0
            setup.report("Envoy loads " + pathlib.Path(sample).name, "   ", "yes" if good else done.stderr[-300:], good)
        setup.start()
        setup.protected("whole reply", TEXT)
        setup.protected("stream, one event", TEXT, stream=9999)
        setup.protected("stream, 8 characters an event", TEXT, stream=8)
        # Longer than the 15 seconds Envoy gives a reply when the route sets no timeout.
        setup.protected("stream of 20 seconds", TEXT, stream=8, model="slow")
        setup.protected("value with line breaks, whole", LINES)
        setup.protected("value with line breaks, stream", LINES, stream=9999)
        setup.protected("100,000 characters, whole", LONG)
        setup.protected("100,000 characters, stream", LONG, stream=1000)
        setup.intact("embeddings, 80 KB", "/v1/embeddings", EMBEDDINGS, embeddings(EMBEDDINGS))
        setup.intact("embeddings, 30 MB", "/v1/embeddings", MANY_EMBEDDINGS, embeddings(MANY_EMBEDDINGS))
        setup.intact("audio", "/v1/audio/speech", SPEECH, AUDIO)
        setup.intact("audio, compressed", "/v1/audio/speech?format=gzip", SPEECH, AUDIO)
        setup.url_and_header()
        setup.refused("body that is not JSON", setup.send(b"write to " + EMAIL.encode()), (400,))
        setup.refused("websocket, allowed in Envoy", setup.open_websocket(), (426,))
        setup.refused("listener killed during a request", setup.send_and_kill_the_listener())
        setup.refused("listener not reachable", setup.send(chat(TEXT)))
        setup.start_proxy(BROKEN)
        setup.refused("listener fails on a request", setup.send(chat(TEXT)))
    except Exception as error:  # noqa: BLE001
        setup.failed += 1  # the type only: a message or a traceback can quote a request or a reply
        print(f"FAIL  the check stopped: {type(error).__name__}", flush=True)
    finally:
        setup.stop()
    return 1 if setup.failed else 0


if __name__ == "__main__":
    sys.exit(main())
