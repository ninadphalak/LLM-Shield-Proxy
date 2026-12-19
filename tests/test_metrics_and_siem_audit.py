"""Request metrics with bounded labels, the published audit schema, and the SIEM sink.

* Metric labels come from fixed lists: a request's path, host, key, session id and model
  never reach a label as sent.
* The proxy route counts requests by route family and provider, times each provider
  attempt and a stream's first byte, and counts the requests it refused itself.
* Every audit record the proxy writes validates against
  observability/schemas/audit-event.v1.schema.json, with no field the schema does not name.
* The SIEM sink (Splunk HEC, syslog over TLS) forwards those records, raw or mapped to OCSF
  or ECS, follows AUDIT_DURABILITY when the SIEM is slow, and never carries a value found
  in a request.

The provider is pytest-httpx, the SIEM receivers are local servers on 127.0.0.1. No network.
"""

from __future__ import annotations

import datetime
import http.server
import ipaddress
import json
import socket
import ssl
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List

import jsonschema
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from llm_shield_proxy.api.main import app
from llm_shield_proxy.compliance.report import verify_worm_log
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability import metric_labels, metrics, siem_formats, siem_sink
from llm_shield_proxy.observability.audit import (
    _AUDIT_PUBLIC_KEY_PEM,
    AUDIT_SCHEMA_FILE,
    AUDIT_SCHEMA_VERSION,
    AuditLogger,
)
from llm_shield_proxy.observability.audit_sink import AuditPersistenceError

client = TestClient(app, raise_server_exceptions=False)

BASE = "https://api.openai.com/v1"
CHAT = f"{BASE}/chat/completions"
KEY = "sk-proj-metrics-test-0123456789abcdef"
PERSON = "jane.doe@example.com"
SSN = "123-45-6789"
SESSION = "john.roe@example.org"
SSE = b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'
OK = {"model": "gpt-test", "choices": [{"message": {"role": "assistant", "content": "ok"}}]}

SCHEMA = json.loads(AUDIT_SCHEMA_FILE.read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BASE)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False, raising=False)


def _sample(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def _drain_audit() -> None:
    deadline = time.time() + 5
    while AuditLogger._log_queue.unfinished_tasks and time.time() < deadline:
        time.sleep(0.01)


def _chat(content: str = "hello", stream: bool = False, headers: dict | None = None, key: str = KEY):
    return client.post(
        "/v1/chat/completions",
        json={"model": "gpt-test", "stream": stream, "messages": [{"role": "user", "content": content}]},
        headers={"Authorization": f"Bearer {key}", **(headers or {})},
    )


# ---------------------------------------------------------------------------
# Bounded label values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path,family",
    [
        ("v1/chat/completions", "chat_completions"),
        ("/openai/deployments/gpt4/chat/completions", "chat_completions"),
        ("v1/completions", "completions"),
        ("v1/messages", "messages"),
        ("v1/messages/count_tokens", "messages"),
        ("v1/embeddings", "embeddings"),
        ("v1/responses", "responses"),
        ("v1/responses/resp_123/cancel", "responses"),
        ("v1/models", "models"),
        ("v1/models/gpt-4o", "models"),
        ("v1beta/models/gemini-2.0-flash:streamGenerateContent", "gemini_generate"),
        ("api/chat", "ollama"),
        ("v1/audio/transcriptions", "audio"),
        ("v1/jane.doe@example.com/anything", "other"),
        ("", "other"),
    ],
)
def test_route_family_is_one_of_a_fixed_list(path, family):
    assert metric_labels.route_family(path) == family
    assert family in metric_labels.ROUTE_FAMILIES


@pytest.mark.parametrize(
    "host,provider",
    [
        ("api.openai.com", "openai"),
        ("API.OPENAI.COM.", "openai"),
        ("api.anthropic.com", "anthropic"),
        ("myres.openai.azure.com", "azure_openai"),
        ("bedrock-runtime.us-east-1.amazonaws.com", "bedrock"),
        ("us-central1-aiplatform.googleapis.com", "vertex_ai"),
        ("generativelanguage.googleapis.com", "gemini"),
        ("openrouter.ai:443", "openrouter"),
        ("localhost:11434", "local"),
        ("127.0.0.1", "local"),
        ("[::1]:8080", "local"),
        ("10.2.3.4", "private_network"),
        ("litellm.ai-gateway.svc.cluster.local", "private_network"),
        ("litellm", "private_network"),
        ("notopenai.com", "other"),
        ("api.openai.com.attacker.net", "other"),
        ("8.8.8.8", "other"),
        (None, "none"),
    ],
)
def test_provider_class_is_one_of_a_fixed_list(host, provider):
    assert metric_labels.provider_class(host) == provider
    assert provider in metric_labels.PROVIDERS


def test_refusal_reason_takes_only_known_error_types():
    assert metric_labels.refusal_reason("dlp_failure", 503) == "dlp_failure"
    assert metric_labels.refusal_reason("authentication_error", 401) == "unauthenticated"
    assert metric_labels.refusal_reason("circuit_breaker_tripped", 429) == "circuit_breaker"
    # A type the code never wrote falls back to the status, never to the type itself.
    assert metric_labels.refusal_reason(PERSON, 403) == "forbidden"
    assert metric_labels.refusal_reason(PERSON, 418) == "other"
    assert metric_labels.known_refusal_reason(PERSON) == "other"


def test_bounded_label_values_cap_distinct_values():
    cap = metric_labels.BoundedLabelValues(2)
    assert [cap("a"), cap("b"), cap("c"), cap("a"), cap("d")] == ["a", "b", "other", "a", "other"]
    assert metric_labels.BoundedLabelValues(0)("anything") == "anything"


def test_token_counter_caps_key_and_model_labels(monkeypatch):
    monkeypatch.setattr(metrics, "_token_key_labels", metric_labels.BoundedLabelValues(1))
    monkeypatch.setattr(metrics, "_token_model_labels", metric_labels.BoundedLabelValues(1))
    before = _sample("llm_shield_tokens_total", virtual_key_id="other", model="other", type="prompt")
    metrics.record_tokens("vk-first", "model-a", 3, 1)
    metrics.record_tokens("vk-second", "model-b", 5, 2)
    assert _sample("llm_shield_tokens_total", virtual_key_id="vk-first", model="model-a", type="prompt") >= 3
    assert _sample("llm_shield_tokens_total", virtual_key_id="other", model="other", type="prompt") == before + 5


# ---------------------------------------------------------------------------
# Request metrics on the proxy route
# ---------------------------------------------------------------------------


def test_a_forwarded_request_is_counted_by_route_and_provider(httpx_mock):
    httpx_mock.add_response(method="POST", url=CHAT, json=OK)
    labels = {"status_code": "200", "route": "chat_completions", "provider": "openai"}
    upstream = {"provider": "openai", "route": "chat_completions", "status_class": "2xx"}
    before = _sample("llm_shield_requests_total", **labels)
    before_upstream = _sample("llm_shield_upstream_latency_seconds_count", **upstream)
    before_latency = _sample("llm_shield_latency_seconds_count", route="chat_completions", provider="openai")

    assert _chat().status_code == 200

    assert _sample("llm_shield_requests_total", **labels) == before + 1
    assert _sample("llm_shield_upstream_latency_seconds_count", **upstream) == before_upstream + 1
    assert _sample("llm_shield_latency_seconds_count", route="chat_completions", provider="openai") == before_latency + 1


def test_a_provider_error_is_not_a_refusal(httpx_mock):
    httpx_mock.add_response(method="POST", url=CHAT, status_code=400, json={"error": {"message": "bad", "type": "invalid_request_error"}})
    before_refused = _sample("llm_shield_requests_refused_total", reason="invalid_request", route="chat_completions")
    before_upstream = _sample(
        "llm_shield_upstream_latency_seconds_count", provider="openai", route="chat_completions", status_class="4xx"
    )

    assert _chat().status_code == 400

    assert _sample("llm_shield_requests_refused_total", reason="invalid_request", route="chat_completions") == before_refused
    assert (
        _sample("llm_shield_upstream_latency_seconds_count", provider="openai", route="chat_completions", status_class="4xx")
        == before_upstream + 1
    )


def test_an_unauthenticated_request_is_counted_as_refused(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    before = _sample("llm_shield_requests_refused_total", reason="unauthenticated", route="chat_completions")

    assert _chat(key="not-a-key").status_code == 401

    assert _sample("llm_shield_requests_refused_total", reason="unauthenticated", route="chat_completions") == before + 1


def test_a_refused_request_never_reaches_the_upstream_histogram(monkeypatch, httpx_mock):
    monkeypatch.setattr(settings, "ENABLE_OPEN_BYOK_PASSTHROUGH", False)
    total = sum(
        sample.value
        for metric in REGISTRY.collect()
        if metric.name == "llm_shield_upstream_latency_seconds"
        for sample in metric.samples
        if sample.name.endswith("_count")
    )
    _chat(key="not-a-key")
    after = sum(
        sample.value
        for metric in REGISTRY.collect()
        if metric.name == "llm_shield_upstream_latency_seconds"
        for sample in metric.samples
        if sample.name.endswith("_count")
    )
    assert after == total
    assert not httpx_mock.get_requests()


def test_a_stream_records_its_time_to_first_byte(httpx_mock):
    httpx_mock.add_response(method="POST", url=CHAT, headers={"content-type": "text/event-stream"}, content=SSE)
    before = _sample("llm_shield_stream_ttfb_seconds_count", route="chat_completions", provider="openai")

    response = _chat(stream=True)

    assert response.status_code == 200
    assert b"[DONE]" in response.content
    assert _sample("llm_shield_stream_ttfb_seconds_count", route="chat_completions", provider="openai") == before + 1


def test_no_label_ever_carries_a_key_session_or_request_value(httpx_mock):
    httpx_mock.add_response(method="POST", url=CHAT, json=OK, is_reusable=True)
    httpx_mock.add_response(method="GET", json={"data": []}, is_reusable=True)
    _chat(f"My email is {PERSON}", headers={"X-Session-ID": SESSION})
    client.get(f"/v1/{PERSON}/models", headers={"Authorization": f"Bearer {KEY}"})

    for metric in REGISTRY.collect():
        if not metric.name.startswith(("llm_shield_requests", "llm_shield_latency", "llm_shield_upstream", "llm_shield_stream")):
            continue
        for sample in metric.samples:
            for value in sample.labels.values():
                assert PERSON not in value and SESSION not in value and KEY not in value, (metric.name, sample.labels)


# ---------------------------------------------------------------------------
# The audit schema, checked against what the proxy writes
# ---------------------------------------------------------------------------


class _Capture:
    """A SIEM transport that keeps what it is given."""

    name = "capture"

    def __init__(self) -> None:
        self.items: List[Any] = []
        self.lock = threading.Lock()

    def send(self, items):
        with self.lock:
            self.items.extend(items)

    def close(self):
        pass


def _config(**overrides) -> siem_sink.SiemConfig:
    values = dict(
        AUDIT_SIEM_SINK="splunk_hec",
        AUDIT_SIEM_URL="http://127.0.0.1:9/services/collector/event",
        AUDIT_SIEM_ALLOW_INSECURE=True,
        AUDIT_SIEM_TOKEN="hec-token-for-tests",
        AUDIT_SIEM_FLUSH_INTERVAL_SECONDS=0.01,
        AUDIT_SIEM_TIMEOUT_SECONDS=2.0,
        AUDIT_SIEM_MAX_RETRIES=1,
        AUDIT_ENQUEUE_TIMEOUT_SECONDS=1.0,
        AUDIT_SIEM_ENQUEUE_TIMEOUT_SECONDS=0.2,
    )
    values.update(overrides)
    config = siem_sink.load_config(SimpleNamespace(**values))
    assert config is not None
    return config


@pytest.fixture
def capture():
    transport = _Capture()
    siem_sink.install(_config(), transport)
    yield transport
    siem_sink.install(None)


def _records(transport: _Capture) -> list[tuple[str, dict]]:
    _drain_audit()
    assert siem_sink.flush(5)
    return [(item.serialized, json.loads(item.serialized)) for item in transport.items]


def _write_one_record_of_each_kind() -> None:
    AuditLogger.log_startup_event()
    AuditLogger.log_redaction_event("sess-1", {"EMAIL_ADDRESS": 1}, "v1/chat/completions", "vk-1", 200, "req-1")
    AuditLogger.log_proxy_event("sess-1", "v1/models", "GET", "vk-1", 200, "req-2")
    AuditLogger.log_unmapped_blob(json_path="$.input[0]", size_bytes=4_000_000, virtual_key_id="vk-1", request_id="req-3", edge_scan="pii_found")
    AuditLogger.log_unmapped_blob(json_path="$.input[1]", size_bytes=4_000_000, virtual_key_id="vk-1", request_id="req-3", edge_scan="clean")
    for action in ("REDACTED", "BLOCKED", "DROPPED", "POSSIBLE_CARD", "NOT_ALLOWLISTED"):
        AuditLogger.log_request_header_pii("x-customer", ["EMAIL_ADDRESS"], action, "vk-1", "req-4")
    AuditLogger.log_query_parameter_dropped("email", "personal_data", ["EMAIL_ADDRESS"], "vk-1", "req-5")
    AuditLogger.log_request_path_pii("catch_all", "path", [1], 1, ["EMAIL_ADDRESS"], "REDACTED", "vk-1", "req-6")
    AuditLogger.log_tripwire_event("sess-1", "v1/chat/completions", "vk-1", "req-7")
    AuditLogger.log_blast_radius_exceeded("sess-1", "vk-1", 99, "v1/chat/completions", "req-8")
    AuditLogger.log_finops_metered("sess-1", "vk-1", "gpt-test", 3, 1, 4)
    AuditLogger.log_upstream_retry_attempt("sess-1", "req-9", "vk-1", 1, "https://api.openai.com/v1/chat/completions")
    AuditLogger.log_provider_failover_triggered("sess-1", "req-9", "vk-1", "https://fallback.example.net/v1")
    AuditLogger.log_circuit_breaker_tripped("sess-1", "req-10", "vk-1", 5)
    AuditLogger.log_unhandled_exception("req-11", "v1/chat/completions", "POST", RuntimeError("x"))
    AuditLogger.log_security_event("mcp_tool_forbidden", "CRITICAL", {"reason": "Tool forbidden", "method": "tools/call"}, "vk-1")


def test_every_record_kind_validates_against_the_published_schema(capture):
    _write_one_record_of_each_kind()
    records = _records(capture)
    events = {record["event"] for _, record in records}
    assert {"PROXY_STARTUP", "PII_REDACTION_EVENT", "CANARY_TRIPWIRE_TRIGGERED", "mcp_tool_forbidden"} <= events or {
        "PROXY_RESUME"
    } <= events
    for _, record in records:
        errors = sorted(VALIDATOR.iter_errors(record), key=str)
        assert not errors, (record["event"], [e.message for e in errors])
        assert record["schema_version"] == AUDIT_SCHEMA_VERSION


def test_the_schema_rejects_a_field_it_does_not_name(capture):
    AuditLogger.log_proxy_event("sess-1", "v1/models", "GET", "vk-1", 200, "req-2")
    (_, record), = [r for r in _records(capture) if r[1]["event"] == "PROXY_TRAFFIC_EVENT"][-1:]
    assert VALIDATOR.is_valid(record)
    assert not VALIDATOR.is_valid({**record, "prompt": PERSON})
    assert not VALIDATOR.is_valid({k: v for k, v in record.items() if k != "hash"})


def test_requests_carrying_personal_data_leave_none_of_it_in_any_siem_format(capture, httpx_mock):
    httpx_mock.add_response(method="POST", url=CHAT, json=OK, is_reusable=True)
    httpx_mock.add_response(method="GET", json={"data": []}, is_reusable=True)
    _chat(f"Email {PERSON}, SSN {SSN}", headers={"X-Session-ID": SESSION, "X-Customer-Contact": PERSON})
    client.get(f"/v1/models/{PERSON}?email={PERSON}", headers={"Authorization": f"Bearer {KEY}", "X-Session-ID": SESSION})

    records = _records(capture)
    assert any(record["event"] == "PII_REDACTION_EVENT" for _, record in records)
    for raw, record in records:
        assert VALIDATOR.is_valid(record), record["event"]
        for fmt in siem_sink.FORMATS:
            payload, _ = siem_formats.map_record(fmt, raw, "INFO")
            text = payload if isinstance(payload, str) else json.dumps(payload)
            for value in (PERSON, SSN, SESSION, KEY, "jane.doe%40example.com"):
                assert value not in text, (fmt, record["event"])


def test_schema_is_served_by_the_audit_endpoint():
    response = client.get("/api/v1/audit/schema")
    assert response.status_code == 200
    assert response.json()["$id"] == "urn:llm-shield-proxy:audit-event:v1"


# ---------------------------------------------------------------------------
# OCSF and ECS mapping
# ---------------------------------------------------------------------------


def test_ocsf_and_ecs_classes_and_the_signed_record_inside_them(capture, tmp_path):
    _write_one_record_of_each_kind()
    records = {record["event"]: raw for raw, record in _records(capture)}

    redaction = siem_formats.map_record("ocsf", records["PII_REDACTION_EVENT"])[0]
    assert (redaction["class_uid"], redaction["type_uid"], redaction["disposition"]) == (2004, 200401, "Corrected")
    assert redaction["metadata"]["version"] == siem_formats.OCSF_VERSION
    assert redaction["observables"][0]["value"] == "EMAIL_ADDRESS"
    blocked = siem_formats.map_record("ocsf", records["BLAST_RADIUS_EXCEEDED"])[0]
    assert (blocked["action"], blocked["disposition"], blocked["severity_id"]) == ("Denied", "Blocked", 5)
    traffic = siem_formats.map_record("ocsf", records["PROXY_TRAFFIC_EVENT"])[0]
    assert (traffic["class_uid"], traffic["activity_name"], traffic["http_response"]["code"]) == (4002, "Get", 200)
    startup = siem_formats.map_record("ocsf", records.get("PROXY_STARTUP") or records["PROXY_RESUME"])[0]
    assert (startup["class_uid"], startup["type_uid"]) == (6002, 600203)
    usage = siem_formats.map_record("ocsf", records["FINOPS_USAGE_METERED"])[0]
    assert (usage["class_uid"], usage["type_uid"]) == (0, 99)
    forbidden = siem_formats.map_record("ocsf", records["mcp_tool_forbidden"])[0]
    assert forbidden["class_uid"] == 2004 and forbidden["action"] == "Denied"

    ecs = siem_formats.map_record("ecs", records["CANARY_TRIPWIRE_TRIGGERED"])[0]
    assert ecs["event"]["kind"] == "alert" and ecs["event"]["type"] == ["denied"]
    assert ecs["ecs"]["version"] == siem_formats.ECS_VERSION
    assert ecs["@timestamp"] == json.loads(records["CANARY_TRIPWIRE_TRIGGERED"])["timestamp"]
    assert siem_formats.map_record("ecs", records["PROXY_TRAFFIC_EVENT"])[0]["http"]["response"]["status_code"] == 200

    # The record inside a mapped event is the signed record, byte for byte: it verifies.
    log = tmp_path / "from-siem.jsonl"
    chain = [raw for raw, _ in _records(capture)]
    lines = []
    for index, raw in enumerate(chain):
        mapped = siem_formats.map_record("ocsf" if index % 2 else "ecs", raw)[0]
        lines.append(mapped["raw_data"] if "raw_data" in mapped else mapped["event"]["original"])
    assert lines == chain
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = verify_worm_log(str(log), _AUDIT_PUBLIC_KEY_PEM)
    assert summary["signatures_invalid"] == 0
    assert summary["signatures_valid"] == len(lines)


# ---------------------------------------------------------------------------
# Splunk HEC
# ---------------------------------------------------------------------------


class _Hec:
    """A local HTTP Event Collector that answers with the statuses it is given, in turn."""

    def __init__(self, statuses: list[int]) -> None:
        self.statuses = list(statuses)
        self.requests: list[tuple[dict, bytes]] = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("content-length", "0")))
                owner.requests.append((dict(self.headers), body))
                status = owner.statuses.pop(0) if owner.statuses else 200
                self.send_response(status)
                self.end_headers()
                self.wfile.write(b'{"text":"Success","code":0}' if status == 200 else b'{"text":"no"}')

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/services/collector/event"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def events(self) -> list[dict]:
        return [json.loads(line) for _, body in self.requests for line in body.decode().splitlines() if line]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def hec():
    servers: list[_Hec] = []

    def make(statuses=()):
        server = _Hec(list(statuses))
        servers.append(server)
        return server

    yield make
    siem_sink.install(None)
    for server in servers:
        server.close()


def test_splunk_hec_receives_the_signed_records_with_its_token(hec):
    server = hec([503])  # the first send fails and is retried
    siem_sink.install(_config(AUDIT_SIEM_URL=server.url, AUDIT_SIEM_SPLUNK_INDEX="llm_audit"))
    retried = _sample("llm_shield_audit_siem_events_total", sink="siem_splunk_hec", outcome="retried")

    AuditLogger.log_security_event("rbac_fetch_failure", "WARNING", {"reason": "timeout"}, "vk-1")
    _drain_audit()
    assert siem_sink.flush(10)

    headers, _ = server.requests[-1]
    assert headers["Authorization"] == "Splunk hec-token-for-tests"
    event = [e for e in server.events() if "rbac_fetch_failure" in e["event"]][-1]
    assert event["index"] == "llm_audit" and event["sourcetype"] == "llm_shield:audit"
    assert isinstance(event["event"], str)  # raw: the signed bytes, not a re-serialized object
    assert json.loads(event["event"])["signature"]
    assert _sample("llm_shield_audit_siem_events_total", sink="siem_splunk_hec", outcome="retried") > retried


def test_splunk_hec_ocsf_format_sends_mapped_objects(hec):
    server = hec()
    siem_sink.install(_config(AUDIT_SIEM_URL=server.url, AUDIT_SIEM_FORMAT="ocsf"))
    AuditLogger.log_circuit_breaker_tripped("sess-1", "req-1", "vk-1", 4)
    _drain_audit()
    assert siem_sink.flush(10)
    event = [e for e in server.events() if e["sourcetype"] == "llm_shield:audit:ocsf"][-1]
    assert event["event"]["class_uid"] == 2004
    assert json.loads(event["event"]["raw_data"])["event"] == "CIRCUIT_BREAKER_TRIPPED"


def test_best_effort_drops_and_counts_a_batch_the_receiver_rejects(hec):
    server = hec([400])
    siem_sink.install(_config(AUDIT_SIEM_URL=server.url))
    before = _sample("audit_events_dropped_total", sink="siem_delivery")
    AuditLogger.log_security_event("rbac_fetch_failure", "WARNING", {"reason": "timeout"}, "vk-1")
    _drain_audit()
    assert siem_sink.flush(10)
    assert _sample("audit_events_dropped_total", sink="siem_delivery") == before + 1


def test_best_effort_drops_after_its_retries_when_the_receiver_is_down():
    siem_sink.install(_config(AUDIT_SIEM_URL="http://127.0.0.1:9/services/collector/event", AUDIT_SIEM_MAX_RETRIES=0))
    before = _sample("audit_events_dropped_total", sink="siem_delivery")
    try:
        AuditLogger.log_security_event("rbac_fetch_failure", "WARNING", {"reason": "timeout"}, "vk-1")
        _drain_audit()
        assert siem_sink.flush(10)
        assert _sample("audit_events_dropped_total", sink="siem_delivery") == before + 1
    finally:
        siem_sink.install(None)


# ---------------------------------------------------------------------------
# Back pressure and AUDIT_DURABILITY
# ---------------------------------------------------------------------------


class _Stuck:
    name = "stuck"

    def __init__(self):
        self.release = threading.Event()
        self.sent: list = []

    def send(self, items):
        self.release.wait(10)
        self.sent.extend(items)

    def close(self):
        self.release.set()


def _fill(forwarder: siem_sink.SiemForwarder, transport: _Stuck, durability: str) -> None:
    """The sender holds one batch; the queue holds one record more."""
    forwarder.submit('{"event":"one"}', "INFO", durability)
    deadline = time.time() + 5
    while forwarder.queue.qsize() and time.time() < deadline:
        time.sleep(0.01)
    forwarder.submit('{"event":"two"}', "INFO", durability)


def test_best_effort_never_waits_for_a_full_queue():
    transport = _Stuck()
    forwarder = siem_sink.SiemForwarder(_config(AUDIT_SIEM_QUEUE_SIZE=1, AUDIT_SIEM_BATCH_SIZE=1), transport)
    try:
        _fill(forwarder, transport, "best_effort")
        before = _sample("audit_events_dropped_total", sink="siem_queue")
        started = time.monotonic()
        forwarder.submit('{"event":"three"}', "INFO", "best_effort")
        assert time.monotonic() - started < 0.1
        assert _sample("audit_events_dropped_total", sink="siem_queue") == before + 1
    finally:
        forwarder.close(0.1)


def test_durable_waits_then_drops_the_siem_copy():
    transport = _Stuck()
    forwarder = siem_sink.SiemForwarder(_config(AUDIT_SIEM_QUEUE_SIZE=1, AUDIT_SIEM_BATCH_SIZE=1), transport)
    try:
        _fill(forwarder, transport, "durable")
        before = _sample("audit_events_dropped_total", sink="siem_queue")
        started = time.monotonic()
        forwarder.submit('{"event":"three"}', "INFO", "durable")  # does not raise
        assert time.monotonic() - started >= 0.15  # it waited (back pressure)
        assert _sample("audit_events_dropped_total", sink="siem_queue") == before + 1
    finally:
        forwarder.close(0.1)


def test_durable_retries_a_failed_batch_instead_of_dropping_it():
    attempts = []

    class Flaky:
        name = "flaky"

        def send(self, items):
            attempts.append(len(items))
            if len(attempts) < 3:
                raise siem_sink.SiemDeliveryError("down")

        def close(self):
            pass

    forwarder = siem_sink.SiemForwarder(_config(AUDIT_SIEM_MAX_RETRIES=0), Flaky())
    try:
        forwarder.submit('{"event":"one"}', "INFO", "durable")
        assert forwarder.flush(10)
        assert len(attempts) == 3  # best_effort with 0 retries would have stopped at 1
    finally:
        forwarder.close(0.1)


@pytest.fixture
def restore_audit_state():
    original = (
        AuditLogger._durability, AuditLogger._durable_sink, AuditLogger._last_hash,
        AuditLogger._sequence, AuditLogger._chain_id, AuditLogger._recovered,
    )  # fmt: skip
    yield
    _drain_audit()
    (
        AuditLogger._durability, AuditLogger._durable_sink, AuditLogger._last_hash,
        AuditLogger._sequence, AuditLogger._chain_id, AuditLogger._recovered,
    ) = original  # fmt: skip


def test_required_refuses_the_audit_write_when_the_siem_queue_stays_full(tmp_path, restore_audit_state):
    transport = _Stuck()
    forwarder = siem_sink.install(_config(AUDIT_SIEM_QUEUE_SIZE=1, AUDIT_SIEM_BATCH_SIZE=1), transport)
    assert forwarder is not None
    _drain_audit()
    AuditLogger._last_hash, AuditLogger._sequence = "0" * 64, 0
    AuditLogger.configure_durability("required", str(tmp_path / "audit.jsonl"), fsync=False)
    try:
        AuditLogger.log_security_event("rbac_fetch_failure", "WARNING", {"reason": "one"}, "vk-1")
        deadline = time.time() + 5
        while forwarder.queue.qsize() and time.time() < deadline:
            time.sleep(0.01)
        AuditLogger.log_security_event("rbac_fetch_failure", "WARNING", {"reason": "two"}, "vk-1")
        with pytest.raises(AuditPersistenceError):
            AuditLogger.log_security_event("rbac_fetch_failure", "WARNING", {"reason": "three"}, "vk-1")
        # The record is in the durable file and the chain is whole: only the SIEM copy failed.
        assert verify_worm_log(str(tmp_path / "audit.jsonl"), _AUDIT_PUBLIC_KEY_PEM)["chain_valid"] is True
    finally:
        transport.release.set()
        siem_sink.install(None)


# ---------------------------------------------------------------------------
# Syslog over TLS
# ---------------------------------------------------------------------------


def _self_signed(tmp_path: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cert_path, key_path


def _frames(data: bytes) -> list[bytes]:
    frames = []
    while data:
        length, _, rest = data.partition(b" ")
        size = int(length)
        frames.append(rest[:size])
        data = rest[size:]
    return frames


def test_syslog_over_tls_sends_rfc5424_octet_counted_frames(tmp_path):
    cert, key = _self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    received = bytearray()
    done = threading.Event()

    def serve():
        conn, _ = listener.accept()
        with context.wrap_socket(conn, server_side=True) as tls:
            tls.settimeout(5)
            try:
                while not done.is_set():
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    received.extend(chunk)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    siem_sink.install(
        _config(
            AUDIT_SIEM_SINK="syslog",
            AUDIT_SIEM_URL=f"tls://localhost:{port}",
            AUDIT_SIEM_ALLOW_INSECURE=False,
            AUDIT_SIEM_TOKEN=None,
            AUDIT_SIEM_CA_FILE=str(cert),
        )
    )
    try:
        AuditLogger.log_blast_radius_exceeded("sess-1", "vk-1", 42, "v1/chat/completions", "req-1")
        _drain_audit()
        assert siem_sink.flush(10)
        deadline = time.time() + 5
        while b"BLAST_RADIUS_EXCEEDED" not in received and time.time() < deadline:
            time.sleep(0.02)
    finally:
        done.set()
        siem_sink.install(None)
        listener.close()

    frame = [f for f in _frames(bytes(received)) if b"BLAST_RADIUS_EXCEEDED" in f][-1].decode()
    header, record_text = frame.split(" - ", 1)
    pri_version, timestamp, hostname, app_name, procid, msgid = header.split(" ")
    assert pri_version == f"<{13 * 8 + 2}>1"  # facility log audit, severity critical; version 1
    assert (app_name, msgid) == ("llm-shield-proxy", "BLAST_RADIUS_EXCEEDED")
    record = json.loads(record_text)
    assert record["timestamp"] == timestamp and VALIDATOR.is_valid(record)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"AUDIT_SIEM_URL": None}, "AUDIT_SIEM_URL is required"),
        ({"AUDIT_SIEM_URL": "http://splunk.example.com:8088/x", "AUDIT_SIEM_ALLOW_INSECURE": False}, "AUDIT_SIEM_ALLOW_INSECURE"),
        ({"AUDIT_SIEM_URL": "https://admin:hunter2@splunk.example.com/x"}, "may not carry user info"),
        ({"AUDIT_SIEM_TOKEN": None}, "AUDIT_SIEM_TOKEN"),
        ({"AUDIT_SIEM_SINK": "syslog", "AUDIT_SIEM_URL": "tls://siem.example.com"}, "needs a port"),
        ({"AUDIT_SIEM_SINK": "syslog", "AUDIT_SIEM_URL": "tcp://siem.example.com:514", "AUDIT_SIEM_ALLOW_INSECURE": False}, "tcp://"),
        ({"AUDIT_SIEM_SINK": "syslog", "AUDIT_SIEM_URL": "https://siem.example.com:514"}, "tls://host:port"),
        ({"AUDIT_SIEM_FORMAT": "cef"}, "AUDIT_SIEM_FORMAT"),
    ],
)
def test_siem_settings_are_checked_and_never_echo_the_token(overrides, message):
    with pytest.raises(ValueError) as error:
        _config(**overrides)
    assert message in str(error.value)
    assert "hec-token-for-tests" not in str(error.value) and "hunter2" not in str(error.value)


def test_the_siem_sink_is_off_by_default():
    assert settings.AUDIT_SIEM_SINK == "none"
    assert siem_sink.load_config(settings) is None


def test_grafana_dashboard_uses_only_exported_metrics():
    """Every metric a dashboard panel queries is one the proxy exports."""
    import re
    from pathlib import Path

    from prometheus_client import REGISTRY

    import llm_shield_proxy.observability.metrics  # noqa: F401  (registers the metrics)

    dashboard = json.loads(
        (Path(__file__).resolve().parents[1] / "deploy/grafana/llm-shield-proxy-dashboard.json").read_text()
    )
    exported = {metric.name for metric in REGISTRY.collect()}
    exported |= {name + "_total" for name in exported}
    referenced = set()
    for panel in dashboard["panels"]:
        assert panel["targets"], panel["title"]
        for target in panel["targets"]:
            for name in re.findall(r"\b((?:llm_shield|audit)_[a-z_]+)\{", target["expr"]):
                referenced.add(re.sub(r"_(bucket|count|sum)$", "", name))
    assert referenced
    missing = sorted(name for name in referenced if name not in exported)
    assert not missing, missing
