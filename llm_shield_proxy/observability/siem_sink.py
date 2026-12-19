"""Forwards audit records to a SIEM over the network: Splunk HEC or syslog over TLS.

AUDIT_SIEM_SINK turns it on (`splunk_hec` or `syslog`); it is off by default. Each signed
record the audit worker writes is handed to `submit()` after the chain has moved on, so the
SIEM receives exactly what stdout and AUDIT_DURABLE_PATH receive, either as it is
(AUDIT_SIEM_FORMAT=raw) or mapped to OCSF or ECS with the signed record carried inside
(see siem_formats). The sink never builds a record of its own: it can only carry what the
audit log already carries, which is never a value found in a request or a reply.

Delivery runs on one background thread per process, from a bounded queue, in batches. What
happens when the SIEM is slow or down follows AUDIT_DURABILITY:

* best_effort: the audit worker never waits. A full queue drops the record; a batch that
  still fails after AUDIT_SIEM_MAX_RETRIES is dropped. Both are counted in
  audit_events_dropped_total (sink siem_queue or siem_delivery).
* durable: a batch is retried until it is delivered, never dropped for a failed send. A
  full queue holds the audit worker up to AUDIT_SIEM_ENQUEUE_TIMEOUT_SECONDS (back
  pressure), then drops the record and counts it: it is already in AUDIT_DURABLE_PATH.
* required: as durable, but a record the queue cannot take fails the audit write, so the
  request that made it is refused rather than served without its record reaching the SIEM.

A receiver that rejects a batch as malformed (HTTP 400, 413 and other 4xx but 401, 403,
408 and 429) gets it dropped and counted in every mode, since resending the same bytes
cannot succeed. Nothing the sink logs quotes a record, a token or a receiver's reply.
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import queue
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, List, Optional
from urllib.parse import urlparse

from llm_shield_proxy.core.config import settings

logger = logging.getLogger(__name__)

SINKS = ("none", "splunk_hec", "syslog")
FORMATS = ("raw", "ocsf", "ecs")
_SYSLOG_SEVERITY = {"CRITICAL": 2, "WARNING": 4, "INFO": 6}
_APP_NAME = "llm-shield-proxy"


class SiemDeliveryError(Exception):
    """A batch could not be delivered. `retryable` says whether resending it can succeed."""

    def __init__(self, message: str, *, retryable: bool = True) -> None:
        super().__init__(message)
        self.retryable = retryable


class SiemQueueFull(Exception):
    """AUDIT_DURABILITY=required and the SIEM queue could not take a record in time."""


@dataclass
class _Item:
    serialized: str
    severity: str


@dataclass(frozen=True)
class SiemConfig:
    sink: str
    url: str
    fmt: str
    token: Optional[str]
    index: Optional[str]
    sourcetype: Optional[str]
    source: str
    ca_file: Optional[str]
    client_cert_file: Optional[str]
    client_key_file: Optional[str]
    allow_insecure: bool
    facility: int
    queue_size: int
    batch_size: int
    flush_interval: float
    timeout: float
    max_retries: int
    enqueue_timeout: float


def _read_secret_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError as exc:
        raise ValueError(f"AUDIT_SIEM_TOKEN_FILE {path} could not be read ({type(exc).__name__})") from exc


def load_config(source: Any = None) -> Optional[SiemConfig]:
    """The SIEM settings, checked; None when AUDIT_SIEM_SINK is none.

    Raises ValueError naming the setting at fault; the message never holds the token.
    """
    s = source if source is not None else settings
    sink = str(getattr(s, "AUDIT_SIEM_SINK", "none") or "none").lower()
    if sink == "none":
        return None
    if sink not in SINKS:
        raise ValueError(f"AUDIT_SIEM_SINK must be one of {', '.join(SINKS)}")
    url = (getattr(s, "AUDIT_SIEM_URL", None) or "").strip()
    if not url:
        raise ValueError(f"AUDIT_SIEM_URL is required when AUDIT_SIEM_SINK={sink}")
    parsed = urlparse(url)
    allow_insecure = bool(getattr(s, "AUDIT_SIEM_ALLOW_INSECURE", False))
    if parsed.username or parsed.password:
        raise ValueError("AUDIT_SIEM_URL may not carry user info; put the token in AUDIT_SIEM_TOKEN")
    if not parsed.hostname:
        raise ValueError("AUDIT_SIEM_URL has no host")
    if sink == "splunk_hec":
        if parsed.scheme not in ("https", "http"):
            raise ValueError("AUDIT_SIEM_URL for splunk_hec must be an https:// URL")
        if parsed.scheme == "http" and not allow_insecure:
            raise ValueError("AUDIT_SIEM_URL is http://; use https://, or set AUDIT_SIEM_ALLOW_INSECURE=true")
    else:
        if parsed.scheme not in ("tls", "tcp"):
            raise ValueError("AUDIT_SIEM_URL for syslog must be tls://host:port (or tcp:// with AUDIT_SIEM_ALLOW_INSECURE)")
        if parsed.scheme == "tcp" and not allow_insecure:
            raise ValueError("AUDIT_SIEM_URL is tcp://; use tls://, or set AUDIT_SIEM_ALLOW_INSECURE=true")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("AUDIT_SIEM_URL has an invalid port") from exc
        if port is None:
            raise ValueError("AUDIT_SIEM_URL for syslog needs a port, such as tls://siem.example.com:6514")
    token = getattr(s, "AUDIT_SIEM_TOKEN", None)
    token_file = getattr(s, "AUDIT_SIEM_TOKEN_FILE", None)
    if token_file:
        token = _read_secret_file(token_file)
    if sink == "splunk_hec" and not token:
        raise ValueError("AUDIT_SIEM_TOKEN or AUDIT_SIEM_TOKEN_FILE is required when AUDIT_SIEM_SINK=splunk_hec")
    fmt = str(getattr(s, "AUDIT_SIEM_FORMAT", "raw") or "raw").lower()
    if fmt not in FORMATS:
        raise ValueError(f"AUDIT_SIEM_FORMAT must be one of {', '.join(FORMATS)}")
    cert = getattr(s, "AUDIT_SIEM_CLIENT_CERT_FILE", None)
    key = getattr(s, "AUDIT_SIEM_CLIENT_KEY_FILE", None)
    if key and not cert:
        raise ValueError("AUDIT_SIEM_CLIENT_KEY_FILE needs AUDIT_SIEM_CLIENT_CERT_FILE")
    facility = int(getattr(s, "AUDIT_SIEM_SYSLOG_FACILITY", 13))
    if not 0 <= facility <= 23:
        raise ValueError("AUDIT_SIEM_SYSLOG_FACILITY must be 0 to 23")
    queue_size = int(getattr(s, "AUDIT_SIEM_QUEUE_SIZE", 10_000))
    batch_size = int(getattr(s, "AUDIT_SIEM_BATCH_SIZE", 100))
    if queue_size < 1 or batch_size < 1:
        raise ValueError("AUDIT_SIEM_QUEUE_SIZE and AUDIT_SIEM_BATCH_SIZE must be at least 1")
    audit_timeout = float(getattr(s, "AUDIT_ENQUEUE_TIMEOUT_SECONDS", 5.0))
    # Under the audit acknowledgement timeout, so a durable write that drops its SIEM copy
    # still answers before its caller gives up on it.
    enqueue_timeout = min(float(getattr(s, "AUDIT_SIEM_ENQUEUE_TIMEOUT_SECONDS", 1.0)), audit_timeout / 2)
    return SiemConfig(
        sink=sink,
        url=url,
        fmt=fmt,
        token=token,
        index=getattr(s, "AUDIT_SIEM_SPLUNK_INDEX", None),
        sourcetype=getattr(s, "AUDIT_SIEM_SPLUNK_SOURCETYPE", None),
        source=str(getattr(s, "AUDIT_SIEM_SOURCE", _APP_NAME) or _APP_NAME),
        ca_file=getattr(s, "AUDIT_SIEM_CA_FILE", None),
        client_cert_file=cert,
        client_key_file=key,
        allow_insecure=allow_insecure,
        facility=facility,
        queue_size=queue_size,
        batch_size=batch_size,
        flush_interval=max(float(getattr(s, "AUDIT_SIEM_FLUSH_INTERVAL_SECONDS", 1.0)), 0.0),
        timeout=max(float(getattr(s, "AUDIT_SIEM_TIMEOUT_SECONDS", 5.0)), 0.1),
        max_retries=max(int(getattr(s, "AUDIT_SIEM_MAX_RETRIES", 5)), 0),
        enqueue_timeout=max(enqueue_timeout, 0.0),
    )


def _tls_context(config: SiemConfig) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=config.ca_file) if config.ca_file else ssl.create_default_context()
    if config.client_cert_file:
        context.load_cert_chain(config.client_cert_file, config.client_key_file)
    return context


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------


class SplunkHecTransport:
    """Splunk HTTP Event Collector: one POST per batch to /services/collector/event."""

    name = "splunk_hec"

    def __init__(self, config: SiemConfig) -> None:
        import httpx

        self.config = config
        verify: Any = _tls_context(config) if urlparse(config.url).scheme == "https" else True
        self._client = httpx.Client(timeout=config.timeout, verify=verify, follow_redirects=False)
        self._headers = {"Authorization": f"Splunk {config.token}", "Content-Type": "application/json"}
        default_sourcetype = {"raw": "llm_shield:audit", "ocsf": "llm_shield:audit:ocsf", "ecs": "llm_shield:audit:ecs"}
        self._sourcetype = config.sourcetype or default_sourcetype[config.fmt]

    def encode(self, item: _Item) -> str:
        from llm_shield_proxy.observability.siem_formats import map_record

        payload, record = map_record(self.config.fmt, item.serialized, item.severity)
        envelope: dict[str, Any] = {
            "host": str(record.get("instance_id") or "") or None,
            "source": self.config.source,
            "sourcetype": self._sourcetype,
            "event": payload,
        }
        try:
            from datetime import datetime

            envelope["time"] = round(datetime.fromisoformat(str(record.get("timestamp"))).timestamp(), 6)
        except (TypeError, ValueError):
            pass
        if self.config.index:
            envelope["index"] = self.config.index
        return json.dumps({k: v for k, v in envelope.items() if v is not None}, separators=(",", ":"))

    def send(self, items: List[_Item]) -> None:
        import httpx

        body = "\n".join(self.encode(item) for item in items)
        try:
            response = self._client.post(self.config.url, content=body.encode("utf-8"), headers=self._headers)
        except httpx.HTTPError as exc:
            raise SiemDeliveryError(f"Splunk HEC unreachable ({type(exc).__name__})") from None
        status = response.status_code
        if 200 <= status < 300:
            return
        retryable = status in (401, 403, 408, 429) or status >= 500
        raise SiemDeliveryError(f"Splunk HEC answered HTTP {status}", retryable=retryable)

    def close(self) -> None:
        self._client.close()


def _printable(text: str, limit: int) -> str:
    """RFC 5424 header fields: printable US-ASCII without spaces, or `-` when empty."""
    cleaned = "".join(ch for ch in text if 33 <= ord(ch) <= 126)[:limit]
    return cleaned or "-"


class SyslogTransport:
    """RFC 5424 messages over TCP with octet-counting framing (RFC 5425 / RFC 6587), in TLS."""

    name = "syslog"

    def __init__(self, config: SiemConfig) -> None:
        self.config = config
        parsed = urlparse(config.url)
        self._host = parsed.hostname or ""
        self._port = int(parsed.port or 6514)
        self._tls = parsed.scheme == "tls"
        self._context = _tls_context(config) if self._tls else None
        self._socket: Optional[socket.socket] = None

    def encode(self, item: _Item) -> bytes:
        from llm_shield_proxy.observability.siem_formats import map_record

        payload, record = map_record(self.config.fmt, item.serialized, item.severity)
        message = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"), sort_keys=True)
        severity = str(record.get("severity") or item.severity).upper()
        pri = self.config.facility * 8 + _SYSLOG_SEVERITY.get(severity, 6)
        header = " ".join(
            [
                f"<{pri}>1",
                _printable(str(record.get("timestamp") or ""), 64),
                _printable(str(record.get("instance_id") or ""), 255),
                _APP_NAME,
                _printable(str(record.get("process_id") or ""), 128),
                _printable(str(record.get("event") or ""), 32),
                "-",
            ]
        )
        frame = f"{header} {message}".encode("utf-8")
        return f"{len(frame)} ".encode("ascii") + frame

    def _connect(self) -> socket.socket:
        raw = socket.create_connection((self._host, self._port), timeout=self.config.timeout)
        if self._context is None:
            return raw
        try:
            return self._context.wrap_socket(raw, server_hostname=self._host)
        except BaseException:
            raw.close()
            raise

    def send(self, items: List[_Item]) -> None:
        data = b"".join(self.encode(item) for item in items)
        try:
            if self._socket is None:
                self._socket = self._connect()
            self._socket.sendall(data)
        except (OSError, ssl.SSLError) as exc:
            self.close()
            raise SiemDeliveryError(f"syslog receiver unreachable ({type(exc).__name__})") from None

    def close(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None


# ---------------------------------------------------------------------------
# The forwarder: queue, batching, retries and the drop policy
# ---------------------------------------------------------------------------


def _count(metric: str, sink: str, amount: int = 1, **labels: str) -> None:
    try:
        from llm_shield_proxy.observability import metrics

        counter = getattr(metrics, metric)
        counter.labels(sink=sink, **labels).inc(amount)
    except Exception:  # nosec B110 - a metric never stops delivery
        pass


class SiemForwarder:
    def __init__(self, config: SiemConfig, transport: Any = None) -> None:
        self.config = config
        self.transport = transport or (SplunkHecTransport(config) if config.sink == "splunk_hec" else SyslogTransport(config))
        self.sink_label = f"siem_{self.transport.name}"
        self.queue: "queue.Queue[_Item]" = queue.Queue(maxsize=config.queue_size)
        self.durability = "best_effort"
        self._stop = threading.Event()
        self._idle = threading.Event()
        self._idle.set()
        self._last_drop_warning = 0.0
        self._thread = threading.Thread(target=self._run, daemon=True, name="AuditSiemForwarder")
        self._thread.start()

    # -- producer side (the audit worker thread) --------------------------------

    def submit(self, serialized: str, severity: str, durability: str) -> None:
        self.durability = durability
        item = _Item(serialized, severity)
        try:
            if durability == "best_effort":
                self.queue.put_nowait(item)
            else:
                self.queue.put(item, timeout=self.config.enqueue_timeout)
        except queue.Full:
            self._drop(1, "siem_queue")
            if durability == "required":
                raise SiemQueueFull("The SIEM queue stayed full; AUDIT_DURABILITY=required refuses the write") from None
        self._gauge()

    def _drop(self, count: int, reason: str) -> None:
        _count("audit_events_dropped_total", reason, count)
        _count("llm_shield_audit_siem_events_total", self.sink_label, count, outcome="dropped")
        now = time.monotonic()
        if now - self._last_drop_warning >= 60:
            self._last_drop_warning = now
            logger.warning(
                "Audit SIEM sink dropped %d record(s) (%s); counted in audit_events_dropped_total. "
                "Records are still in stdout and, when set, AUDIT_DURABLE_PATH.",
                count,
                reason,
            )

    def _gauge(self) -> None:
        try:
            from llm_shield_proxy.observability.metrics import llm_shield_audit_siem_queue_depth

            llm_shield_audit_siem_queue_depth.labels(sink=self.sink_label).set(self.queue.qsize())
        except Exception:  # nosec B110
            pass

    # -- consumer side ------------------------------------------------------------

    def _next_batch(self) -> List[_Item]:
        try:
            first = self.queue.get(timeout=0.2)
        except queue.Empty:
            return []
        self._idle.clear()
        batch = [first]
        deadline = time.monotonic() + self.config.flush_interval
        while len(batch) < self.config.batch_size:
            remaining = deadline - time.monotonic()
            try:
                batch.append(self.queue.get_nowait() if remaining <= 0 else self.queue.get(timeout=remaining))
            except queue.Empty:
                break
        return batch

    def _deliver(self, batch: List[_Item]) -> None:
        attempt = 0
        while True:
            try:
                self.transport.send(batch)
                _count("llm_shield_audit_siem_events_total", self.sink_label, len(batch), outcome="sent")
                return
            except SiemDeliveryError as exc:
                failure = exc
            except Exception as exc:  # an encoding fault: resending cannot help
                failure = SiemDeliveryError(type(exc).__name__, retryable=False)
            if not failure.retryable:
                logger.error("Audit SIEM sink: a batch of %d was rejected (%s); dropped", len(batch), failure)
                self._drop(len(batch), "siem_delivery")
                return
            give_up = self.durability == "best_effort" and attempt >= self.config.max_retries
            if give_up or (self._stop.is_set() and self.durability == "best_effort"):
                logger.error("Audit SIEM sink: %s; dropped a batch of %d after %d retries", failure, len(batch), attempt)
                self._drop(len(batch), "siem_delivery")
                return
            if self._stop.is_set():
                # Shutting down in durable/required mode: what is left is in AUDIT_DURABLE_PATH.
                logger.error("Audit SIEM sink: %s at shutdown; %d record(s) not delivered", failure, len(batch))
                self._drop(len(batch), "siem_delivery")
                return
            attempt += 1
            _count("llm_shield_audit_siem_events_total", self.sink_label, len(batch), outcome="retried")
            if attempt == 1 or attempt % 10 == 0:
                logger.warning("Audit SIEM sink: %s; retrying (attempt %d)", failure, attempt)
            self._stop.wait(min(0.5 * (2 ** min(attempt - 1, 6)), 30.0))

    def _run(self) -> None:
        while True:
            batch = self._next_batch()
            if not batch:
                self._idle.set()
                if self._stop.is_set():
                    return
                continue
            try:
                self._deliver(batch)
            finally:
                for _ in batch:
                    self.queue.task_done()
                self._gauge()
                if self.queue.empty():
                    self._idle.set()

    def flush(self, timeout: float) -> bool:
        """Waits until every queued record was delivered or dropped. True when it finished."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.queue.unfinished_tasks == 0:
                return True
            time.sleep(0.01)
        return self.queue.unfinished_tasks == 0

    def close(self, timeout: float) -> None:
        self.flush(timeout)
        self._stop.set()
        self._thread.join(timeout=max(timeout, 0.1))
        try:
            self.transport.close()
        except Exception:  # nosec B110
            pass


# ---------------------------------------------------------------------------
# Module interface used by the audit worker
# ---------------------------------------------------------------------------

_lock = threading.Lock()
_forwarder: Optional[SiemForwarder] = None
_forwarder_pid: Optional[int] = None
_config_checked = False
_config: Optional[SiemConfig] = None


def validate_settings() -> None:
    """Checks the SIEM settings at startup; raises ValueError naming what to fix."""
    global _config_checked, _config
    config = load_config()
    if config is not None and (config.url.startswith("https://") or config.url.startswith("tls://")):
        _tls_context(config)  # a missing CA or client certificate file fails here, not on the first record
    _config = config
    _config_checked = True


def configured() -> bool:
    global _config_checked, _config
    if not _config_checked:
        try:
            validate_settings()
        except ValueError:
            _config_checked = True
            _config = None
    return _config is not None


def _get_forwarder() -> Optional[SiemForwarder]:
    global _forwarder, _forwarder_pid
    if _config is None:
        return None
    pid = os.getpid()
    if _forwarder is None or _forwarder_pid != pid:
        with _lock:
            if _forwarder is None or _forwarder_pid != pid:
                # A forked worker starts its own thread; the parent's never runs here.
                _forwarder = SiemForwarder(_config)
                _forwarder_pid = pid
    return _forwarder


def submit(serialized: str, severity: str, durability: str) -> None:
    """Hands one signed record to the SIEM sink. Raises SiemQueueFull only under required."""
    try:
        forwarder = _get_forwarder()
    except Exception as exc:
        logger.error("Audit SIEM sink could not start (%s); record not forwarded", type(exc).__name__)
        _count("audit_events_dropped_total", "siem_queue")
        if durability == "required":
            raise SiemQueueFull("The SIEM sink could not start; AUDIT_DURABILITY=required refuses the write") from None
        return
    if forwarder is not None:
        forwarder.submit(serialized, severity, durability)


def flush(timeout: float = 5.0) -> bool:
    forwarder = _forwarder
    return True if forwarder is None else forwarder.flush(timeout)


def install(config: Optional[SiemConfig], transport: Any = None) -> Optional[SiemForwarder]:
    """Replaces the sink (startup wiring and tests). None turns it off."""
    global _forwarder, _forwarder_pid, _config, _config_checked
    with _lock:
        old = _forwarder
        _forwarder = None
        _config = config
        _config_checked = True
        if config is not None:
            _forwarder = SiemForwarder(config, transport)
            _forwarder_pid = os.getpid()
    if old is not None:
        old.close(timeout=1.0)
    return _forwarder


def _shutdown() -> None:
    forwarder = _forwarder
    if forwarder is not None and _forwarder_pid == os.getpid():
        forwarder.close(timeout=forwarder.config.timeout)


atexit.register(_shutdown)
