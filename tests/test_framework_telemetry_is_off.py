"""The web framework's own telemetry records nothing about a request to the proxy.

Newer FastAPI releases trace, measure and log every request by themselves whenever an
OpenTelemetry provider is configured, and write the raw path, the raw query and exception
messages. The proxy has its own spans, with scrubbed attributes, and turns all of that off.

Providers are global and can be set once per process, so each case runs in a process of its
own, against a local server that is both the stub provider and the OTLP collector. An
ordinary FastAPI app goes through the same steps as a control: where the installed FastAPI
has telemetry, the control must hold the planted value, or the capture saw nothing.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

import pytest

from llm_shield_proxy.observability.tracing import framework_telemetry_off

PLANTED = "jane.doe.4821"
TARGET = f"/v1/users/{PLANTED}@example.com/profile?user={PLANTED}%40example.com"
FRAMEWORK_HAS_TELEMETRY = importlib.util.find_spec("fastapi.telemetry") is not None

_CHILD = r'''
import json, logging, os, sys

target, planted, which, capture, out = sys.argv[1:]
spans, logs, records, metrics_text = [], [], [], ""

class Keep(logging.Handler):
    def emit(self, record):
        records.append(logging.Formatter("%(name)s %(message)s").format(record) + repr(record.args))

logging.getLogger().addHandler(Keep())

if capture == "providers":
    from opentelemetry import metrics, trace
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    try:
        from opentelemetry.logs import set_logger_provider
        from opentelemetry.sdk.logs import LoggerProvider, LogRecordProcessor
    except ImportError:
        from opentelemetry._logs import set_logger_provider
        from opentelemetry.sdk._logs import LoggerProvider, LogRecordProcessor

    class KeepLogs(LogRecordProcessor):
        def on_emit(self, log_record):
            log_record = getattr(log_record, "log_record", log_record)
            logs.append(repr((log_record.body, dict(log_record.attributes or {}))))
        emit = on_emit
        def shutdown(self, *args, **kwargs): pass
        def force_flush(self, *args, **kwargs): return True

    exporter, reader = InMemorySpanExporter(), InMemoryMetricReader()
    tracer_provider, logger_provider = TracerProvider(), LoggerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(exporter))
    logger_provider.add_log_record_processor(KeepLogs())
    trace.set_tracer_provider(tracer_provider)
    metrics.set_meter_provider(MeterProvider(metric_readers=[reader]))
    set_logger_provider(logger_provider)

from fastapi import FastAPI
from fastapi.testclient import TestClient

def fail(*args, **kwargs):
    raise RuntimeError("could not handle " + planted)

if which == "proxy":
    from llm_shield_proxy.api import main
    app = main.app
    def break_the_route():
        main._proxy_catch_all_internal = fail
else:
    app, state = FastAPI(), {"handle": dict}
    @app.get("/{path:path}")
    def route(path: str):
        return state["handle"]()
    def break_the_route():
        state["handle"] = fail

statuses = []
with TestClient(app, raise_server_exceptions=False) as client:
    headers = {"Authorization": "Bearer sk-proj-test"}
    statuses.append(client.get(target, headers=headers).status_code)
    break_the_route()
    statuses.append(client.get(target, headers=headers).status_code)

if capture == "providers":
    spans = [span.to_json() for span in exporter.get_finished_spans()]
    data = reader.get_metrics_data()
    metrics_text = data.to_json() if data else ""
from prometheus_client import generate_latest
with open(out, "w", encoding="utf-8") as file:
    json.dump({"statuses": statuses, "spans": spans, "logs": logs, "records": records,
               "metrics": metrics_text, "prometheus": generate_latest().decode()}, file)
'''


@pytest.fixture
def server() -> Iterator[Tuple[str, List[Tuple[str, bytes]]]]:
    """The stub provider and an OTLP collector on one port; the posts to /v1/{signal}."""
    posts: List[Tuple[str, bytes]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def _answer(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            signal = self.path in ("/v1/traces", "/v1/metrics", "/v1/logs")
            if signal:
                posts.append((self.path, body))
            reply = b"" if signal else b'{"ok": true}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST = _answer

    http = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{http.server_port}", posts
    finally:
        http.shutdown()
        http.server_close()


def _run(which: str, capture: str, url: str, tmp_path: Path, **extra: str) -> Dict[str, Any]:
    unwanted = ("OTEL_", "FASTAPI_", "TELEMETRY_")
    env = {k: v for k, v in os.environ.items() if not k.startswith(unwanted) and not k.lower().endswith("_proxy")}
    env.update(
        PYTHONPATH=str(Path(__file__).resolve().parents[1]),
        UPSTREAM_BASE_URL=url,
        ENABLE_OPEN_BYOK_PASSTHROUGH="true",
        ENABLE_EXT_PROC="false",
        ANONYMOUS_USAGE_TRACKING="false",
        TELEMETRY_ENABLED="false",
    )
    env.update(extra)
    out = tmp_path / f"{which}.json"
    child = subprocess.run(
        [sys.executable, "-c", _CHILD, TARGET, PLANTED, which, capture, str(out)],
        env=env, cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    assert child.returncode == 0, child.stderr[-3000:]
    seen = json.loads(out.read_text(encoding="utf-8"))
    seen["output"] = child.stdout + child.stderr
    assert seen["statuses"] == [200, 500]
    return seen


def _holding(seen: Dict[str, Any], *names: str) -> List[str]:
    return [name for name in names if PLANTED in json.dumps(seen[name])]


def test_no_span_log_record_or_metric_holds_the_path_the_query_or_the_error(server, tmp_path):
    url, _posts = server
    if FRAMEWORK_HAS_TELEMETRY:
        control = _run("control", "providers", url, tmp_path)
        assert _holding(control, "spans", "logs") == ["spans", "logs"], "the capture misses the framework's telemetry"
        assert "http.server.request.duration" in control["metrics"]

    seen = _run("proxy", "providers", url, tmp_path)

    assert _holding(seen, "spans", "logs", "records", "metrics", "prometheus", "output") == []
    assert seen["spans"], "the proxy's own spans were not recorded, so the span check saw nothing"
    assert not [span for span in seen["spans"] if '"url.path"' in span or '"url.query"' in span]
    assert seen["logs"] == []
    assert "http.server." not in seen["metrics"]


def test_the_environment_cannot_switch_the_frameworks_telemetry_on(server, tmp_path):
    url, posts = server
    env = {"FASTAPI_OTEL_AUTO_CONFIGURE": "true", "OTEL_EXPORTER_OTLP_ENDPOINT": url}
    if FRAMEWORK_HAS_TELEMETRY:
        _run("control", "environment", url, tmp_path, **env)
        assert {path for path, body in posts if PLANTED.encode() in body} == {"/v1/traces", "/v1/logs"}
        posts.clear()

    _run("proxy", "environment", url, tmp_path, **env)

    assert [path for path, _body in posts] == []


def test_the_proxys_own_exporter_sends_only_the_proxys_spans(server, tmp_path):
    url, posts = server

    _run(
        "proxy", "environment", url, tmp_path,
        TELEMETRY_ENABLED="true", TELEMETRY_ENDPOINT_URL=f"{url}/v1/traces", FASTAPI_OTEL_AUTO_CONFIGURE="true",
    )

    assert posts, "the proxy exported no span"
    assert not [path for path, body in posts if PLANTED.encode() in body or b"url.path" in body]


def test_the_argument_is_passed_only_to_a_framework_that_takes_it():
    class Old:
        def __init__(self, title: str = "", **extra: Any) -> None: ...

    class New:
        def __init__(self, title: str = "", telemetry: Any = None, **extra: Any) -> None: ...

    class Wrapped(New):  # as an instrumentation package replaces the class
        def __init__(self, *args: Any, **kwargs: Any) -> None: ...

    assert framework_telemetry_off(Old) == {}
    for app_class in (New, Wrapped):
        off = framework_telemetry_off(app_class)["telemetry"]
        assert off and not any(off.values())
