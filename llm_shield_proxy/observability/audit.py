"""Enterprise Structured Audit Logger Module.

Provides privacy-safe structured JSON audit logging with segmented
cryptographic hash chaining and optional durable local persistence.
"""

from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import hmac
import json
import logging
import os
import queue
import secrets
import socket
import sys
import threading
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import APIRouter

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, configured_audit_key
from llm_shield_proxy.observability.audit_sink import (
    SINK_ERRORS,
    AuditPersistenceError,
    JSONLFileAuditSink,
    open_durable_sink,
    sink_refusal,
)
from llm_shield_proxy.observability.log_safety import url_origin

logger = logging.getLogger(__name__)

# The rule that chose the provider of this request (api/provider_routes.py), when its path did. The
# request's own records then carry it as `route_rule`. None: no such field.
route_rule_ctx: ContextVar[Optional[str]] = ContextVar("route_rule", default=None)
# The entry of EXTRA_PROVIDERS the request is for (`upstream_provider`). Its name is not in `path`.
upstream_provider_ctx: ContextVar[Optional[str]] = ContextVar("upstream_provider", default=None)


def _route_fields() -> Dict[str, str]:
    fields = {"route_rule": route_rule_ctx.get(), "upstream_provider": upstream_provider_ctx.get()}
    return {name: value for name, value in fields.items() if value}


def _error_names(exc: BaseException) -> str:
    """`Type`, or `Type, ENOSPC` when it or its cause is an OSError: fixed names, no message."""
    for err in (exc, exc.__cause__):
        name = errno.errorcode.get(err.errno) if isinstance(err, OSError) and err.errno is not None else None
        if name:
            return f"{type(exc).__name__}, {name}"
    return type(exc).__name__

# Structured audit logger configuration
audit_logger = logging.getLogger("llm_shield.audit")
audit_logger.setLevel(logging.INFO)

# The queue the stdout listener reads, when this module set it up (see wait_for_pending_output).
_stdout_queue: "Optional[queue.Queue[logging.LogRecord]]" = None

if not audit_logger.handlers:
    import queue
    from logging.handlers import QueueHandler, QueueListener

    # Bounded queue with a strict drop policy: if the stdout sink stalls (slow log
    # collector, container log-driver backpressure, journald hiccup -- all routine
    # ops events, not edge cases), we drop new records instead of growing memory
    # without bound for the life of the process.
    class _BoundedQueueHandler(QueueHandler):
        def enqueue(self, record: logging.LogRecord) -> None:
            try:
                self.queue.put_nowait(record)
            except queue.Full:
                logger.warning(
                    "Audit stdout queue full (sink stalled); dropping log record to bound memory."
                )
                try:
                    from llm_shield_proxy.observability.metrics import audit_events_dropped_total

                    audit_events_dropped_total.labels(sink="stdout_queue").inc()
                except Exception:  # nosec B110 noqa: S110
                    # Security Note: metrics recording must never itself raise inside a drop handler
                    pass

    _log_queue: "queue.Queue[logging.LogRecord]" = queue.Queue(maxsize=10_000)
    _queue_handler = _BoundedQueueHandler(_log_queue)

    _stream_handler = logging.StreamHandler(sys.stdout)
    _stream_handler.setFormatter(logging.Formatter("%(message)s"))

    # The listener runs on a dedicated background thread
    _queue_listener = QueueListener(_log_queue, _stream_handler, respect_handler_level=True)
    _queue_listener.start()
    _stdout_queue = _log_queue

    audit_logger.addHandler(_queue_handler)


def _load_or_generate_signing_key() -> ed25519.Ed25519PrivateKey:
    """The configured audit signing key (see startup_checks.configured_audit_key), or with none
    set a fresh ephemeral key."""
    key = configured_audit_key(settings)
    if key is not None:
        return key

    logger.warning(
        "AUDIT_SIGNING_PRIVATE_KEY is unset; generated an ephemeral Ed25519 audit-signing key. "
        "Signed receipts will not be verifiable against a stable public key across restarts."
    )
    return ed25519.Ed25519PrivateKey.generate()


_AUDIT_SIGNING_KEY: ed25519.Ed25519PrivateKey = _load_or_generate_signing_key()
_AUDIT_PUBLIC_KEY: ed25519.Ed25519PublicKey = _AUDIT_SIGNING_KEY.public_key()
_AUDIT_PUBLIC_KEY_RAW: bytes = _AUDIT_PUBLIC_KEY.public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
)
_AUDIT_PUBLIC_KEY_PEM: str = _AUDIT_PUBLIC_KEY.public_bytes(
    encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode("utf-8")
_AUDIT_PUBLIC_KEY_FINGERPRINT: str = hashlib.sha256(_AUDIT_PUBLIC_KEY_RAW).hexdigest()
# The key session ids are digested under before a record names them (see
# engines/request_scan.session_ref). Derived from the audit signing key, so the digest of one
# session id is stable across restarts exactly when that key is.
_SESSION_REF_KEY: bytes = hmac.new(
    _AUDIT_SIGNING_KEY.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ),
    b"llm-shield/session-ref/v1",
    hashlib.sha256,
).digest()


def session_ref_key() -> bytes:
    """The HMAC key a session id is digested under before an audit record names it."""
    return _SESSION_REF_KEY


def _session_field(session_id: Optional[str]) -> str:
    """What a record writes for a session: its reference (see request_scan.session_ref).

    A reference the request scan already made is written as it is; a raw id (a vault's
    session_id, on the streaming path) is converted here, so no caller can write one.
    """
    if not session_id:
        return "ephemeral"
    from llm_shield_proxy.engines.request_scan import session_ref

    return session_ref(session_id) or "ephemeral"


def get_audit_public_key_info() -> Dict[str, str]:
    """Returns the published Ed25519 public key material used to verify signed audit receipts."""
    return {
        "algorithm": "Ed25519",
        "public_key_pem": _AUDIT_PUBLIC_KEY_PEM,
        "public_key_fingerprint": _AUDIT_PUBLIC_KEY_FINGERPRINT,
        "instance_id": AuditLogger._instance_id,
    }


# Header findings that are not REQUEST_HEADER_PII records.
_HEADER_EVENTS = {
    "POSSIBLE_CARD": "REQUEST_HEADER_POSSIBLE_CARD",
    "NOT_ALLOWLISTED": "REQUEST_HEADER_NOT_FORWARDED",
}

audit_router = APIRouter(prefix="/api/v1/audit", tags=["Audit"])


@audit_router.get("/pubkey")
async def get_audit_public_key() -> Dict[str, str]:
    """Publishes the proxy's Ed25519 audit-signing public key for offline receipt verification."""
    return get_audit_public_key_info()


# ACCESS_REFUSED records one process writes in a minute. Anyone who can reach the proxy can cause
# them, and a flood would push other records out of the queue or fill the disk.
MAX_ACCESS_REFUSED_PER_MINUTE = 60
# Of these, for one key fingerprint: a client that retries one key must not hide the others.
MAX_ACCESS_REFUSED_PER_KEY = 5


class _AccessRefusedLimit:
    """Which refusals are recorded, and how many were not since the last record."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._window_start = float("-inf")
        self._written: Dict[str, int] = {}  # by fingerprint, so at most 60 entries
        self._left_out = 0

    def admit(self, virtual_key_id: str) -> Optional[int]:
        """None: do not record this one. Else the number left out since the last record."""
        now = time.monotonic()
        with self._lock:
            if now - self._window_start >= 60:
                self._window_start, self._written = now, {}
            written = self._written.get(virtual_key_id, 0)
            if written >= MAX_ACCESS_REFUSED_PER_KEY or sum(self._written.values()) >= MAX_ACCESS_REFUSED_PER_MINUTE:
                self._left_out += 1
                return None
            self._written[virtual_key_id] = written + 1
            left_out, self._left_out = self._left_out, 0
            return left_out

    def not_written(self, left_out: int) -> None:
        """An admitted record failed: it and the number it carried go to the next one."""
        with self._lock:
            self._left_out += left_out + 1


class AuditLogger:
    """Enterprise Structured Audit Logger with Segmented Hash Chaining.

    Chains audit events supplied to this logger using SHA-256 predecessor links.
    In zero-dependency mode, the chain is Segmented (per-process in RAM).
    In best-effort mode, a Pod restart creates a new chain. A configured durable
    sink recovers the previous hash, sequence, and chain identifier.
    """

    _last_hash: str = "0000000000000000000000000000000000000000000000000000000000000000"
    _instance_id: str = socket.gethostname()
    _chain_id: str = str(uuid.uuid4())
    _sequence: int = 0
    _recovered: bool = False
    # The key the recovered chain was signed with so far, when it is not this process's key.
    _previous_fingerprint: Optional[str] = None
    _durability: str = "best_effort"
    _durable_sink: Optional[JSONLFileAuditSink] = None
    # Bounded: see _enqueue_log for the drop policy applied when this fills up.
    @dataclass
    class _QueueItem:
        severity: str
        log_entry: Dict[str, Any]
        completion: Optional[threading.Event] = None
        error: list[BaseException] = field(default_factory=list)

    _log_queue: "queue.Queue[AuditLogger._QueueItem]" = queue.Queue(maxsize=10_000)
    _worker_thread: Optional[threading.Thread] = None
    _worker_init_lock = threading.Lock()
    _chain_lock = threading.Lock()
    _access_refused = _AccessRefusedLimit()

    @classmethod
    def configure_durability(
        cls,
        mode: str = "best_effort",
        path: Optional[str] = None,
        *,
        fsync: bool = True,
    ) -> None:
        """Configure an optional append-only durable sink.

        This method exists for startup wiring and tests. Reconfiguration while
        records are actively being emitted is unsupported.
        """
        cls._durability, cls._durable_sink, previous = open_durable_sink(
            mode, path, fsync=fsync, instance_id=cls._instance_id, pid=os.getpid()
        )
        cls._recovered = False
        if previous:
            cls._last_hash = str(previous["hash"])
            cls._sequence = int(previous.get("sequence", 0))
            cls._chain_id = str(previous.get("chain_id") or uuid.uuid4())
            cls._recovered = True
            fingerprint = previous.get("public_key_fingerprint")
            cls._previous_fingerprint = fingerprint if fingerprint != _AUDIT_PUBLIC_KEY_FINGERPRINT else None

    @classmethod
    def _start_worker_if_needed(cls):
        if cls._worker_thread is None or not cls._worker_thread.is_alive():
            with cls._worker_init_lock:
                # Double-checked locking
                if cls._worker_thread is None or not cls._worker_thread.is_alive():
                    cls._worker_thread = threading.Thread(target=cls._worker, daemon=True, name="AuditHashWorker")
                    cls._worker_thread.start()

    @classmethod
    def _worker(cls):
        while True:
            # Bound BEFORE the try. The handler below touches `item`, and if
            # `get()` itself raised, `item` was unbound: the handler then died of
            # UnboundLocalError, the inner bare `except` swallowed that, and
            # `task_done()` never ran. A caller blocking on `item.completion` waited
            # forever and `queue.join()` never returned -- a silent hang in the audit
            # path. Found by pyright's reportPossiblyUnboundVariable.
            item = None
            try:
                item = cls._log_queue.get()
                severity, log_entry = item.severity, item.log_entry

                # agent_identity_claim is extracted from the contextvar by the caller (see
                # _enqueue_log) and embedded into log_entry before it reaches this thread,
                # since contextvars don't propagate across threads.
                with cls._chain_lock:
                    next_sequence = cls._sequence + 1
                    log_entry["chain_id"] = cls._chain_id
                    log_entry["sequence"] = next_sequence
                    log_entry["previous_hash"] = cls._last_hash

                    try:
                        # Single-pass serialization for hashing
                        event_str = json.dumps(log_entry, sort_keys=True)
                    except Exception:
                        # Maintain chain continuity on serialization failures
                        event_str = json.dumps({
                            "event": "AUDIT_SERIALIZATION_FAILURE",
                            "previous_hash": log_entry.get("previous_hash"),
                            "severity": severity
                        }, sort_keys=True)

                    new_hash = hashlib.sha256(event_str.encode("utf-8")).hexdigest()

                    # Avoid double serialization by mutating the JSON string directly
                    final_str = f'{event_str[:-1]}, "hash": "{new_hash}"}}'

                    try:
                        # Sign the canonical hash-chained payload (non-blocking: this already
                        # runs on the dedicated audit background thread, never the ASGI loop).
                        signature_b64 = base64.b64encode(
                            _AUDIT_SIGNING_KEY.sign(final_str.encode("utf-8"))
                        ).decode("ascii")
                        final_str = (
                            f'{final_str[:-1]}, "signature": "{signature_b64}", '
                            f'"public_key_fingerprint": "{_AUDIT_PUBLIC_KEY_FINGERPRINT}"}}'
                        )
                    except Exception:  # nosec B110 noqa: S110
                        # Security Note: Never let signing failures break hash-chain continuity.
                        pass

                    persisted = False
                    if cls._durable_sink is not None:
                        cls._durable_sink.append(final_str)
                        # The record is in the durable file, so the chain moves on now. If
                        # the log stream fails below, the next record must still follow this
                        # one; otherwise it reuses this sequence and previous_hash and the
                        # file reads as tampered from then on.
                        cls._last_hash = new_hash
                        cls._sequence = next_sequence
                        persisted = True

                    try:
                        if severity == "CRITICAL":
                            audit_logger.critical(final_str)
                        elif severity == "WARNING":
                            audit_logger.warning(final_str)
                        else:
                            audit_logger.info(final_str)

                        for handler in audit_logger.handlers:
                            handler.flush()
                        sys.stdout.flush()
                    except Exception as stream_exc:
                        if not persisted:
                            raise
                        # The durable file has the record, which is what the caller waits
                        # for. The type and the OS error name only, as below.
                        logger.error(
                            "Audit record persisted, but writing it to the log stream failed (%s)",
                            _error_names(stream_exc),
                        )

                    cls._last_hash = new_hash
                    cls._sequence = next_sequence

                if item.completion is not None:
                    item.completion.set()
                cls._log_queue.task_done()

            except Exception as exc:  # nosec B110 noqa: S110
                # The type and the OS error name only: a sink's message (and its traceback)
                # can quote the record or the path.
                logger.error("Audit worker failed to persist an event (%s)", _error_names(exc))
                try:
                    if item is None:
                        # The queue read itself failed, so there is no work item to
                        # complete and nothing was taken off the queue to mark done.
                        continue
                    item.error.append(exc)
                    if item.completion is not None:
                        item.completion.set()
                    cls._log_queue.task_done()
                except Exception:  # nosec B110 noqa: S110
                    pass

    @classmethod
    def _enqueue_log(cls, severity: str, log_entry: Dict[str, Any]) -> None:
        from llm_shield_proxy.core.config import agent_identity_ctx
        agent_id = agent_identity_ctx.get()
        if agent_id:
            log_entry["agent_identity_claim"] = agent_id

        cls._start_worker_if_needed()
        completion = threading.Event() if cls._durability != "best_effort" else None
        item = cls._QueueItem(severity=severity, log_entry=log_entry, completion=completion)
        try:
            if cls._durability == "best_effort":
                cls._log_queue.put_nowait(item)
            else:
                cls._log_queue.put(item, timeout=settings.AUDIT_ENQUEUE_TIMEOUT_SECONDS)
        except queue.Full:
            # Best-effort mode never blocks the request path. If the worker cannot
            # keep up, it drops the event rather than growing memory without bound.
            # audit_events_dropped_total makes sustained drops (i.e. audit records
            # compliance can no longer vouch for) observable and alertable, since a
            # single WARNING line in a high-volume log stream is easy to miss. A
            # Durable modes instead wait for an acknowledgement and surface failures.
            if cls._durability != "best_effort":
                raise AuditPersistenceError("Durable audit queue remained full until its configured timeout")
            logger.warning(
                "Audit queue full (worker stalled); dropping best-effort audit event: event=%s",
                log_entry.get("event", "unknown"),
            )
            try:
                from llm_shield_proxy.observability.metrics import audit_events_dropped_total

                audit_events_dropped_total.labels(sink="worm_chain_queue").inc()
            except Exception:  # nosec B110 noqa: S110
                # Security Note: metrics recording must never itself raise inside a drop handler
                pass

        if completion is not None:
            if not completion.wait(timeout=settings.AUDIT_ENQUEUE_TIMEOUT_SECONDS):
                raise AuditPersistenceError("Required audit persistence acknowledgement timed out")
            if item.error:
                raise AuditPersistenceError("Required audit persistence failed") from item.error[0]

    @classmethod
    def wait_for_pending_output(cls, timeout: float = 2.0) -> bool:
        """Waits until every audit event queued so far is written to stdout, at most `timeout`.

        Two background threads write an event: the hash-chain worker, then the stdout
        listener. A line queued before the server reports a refused start could therefore
        come out after "Application startup failed", and the refusal was no longer the last
        thing an operator read. The worker hands a record to the stdout queue before it marks
        its own item done, so the two counts are never both zero while a record is in
        between. Returns False when the time ran out.
        """
        deadline = time.monotonic() + timeout
        queues = [q for q in (cls._log_queue, _stdout_queue) if q is not None]
        while any(q.unfinished_tasks for q in queues):
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        sys.stdout.flush()
        return True

    @classmethod
    def log_startup_event(cls) -> None:
        """Emits a Genesis startup audit event initializing the cryptographic hash chain."""
        initial_hash = cls._last_hash if cls._recovered else secrets.token_hex(32)
        if not cls._recovered:
            cls._last_hash = initial_hash

        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "PROXY_RESUME" if cls._recovered else "PROXY_STARTUP",
            "service": "LLM-Shield",
            "instance_id": cls._instance_id,
            "process_id": os.getpid(),
            "initial_hash": initial_hash,
            "audit_durability": cls._durability,
            "policies_digest": settings._policies_digest or None,
        }
        if cls._recovered and cls._previous_fingerprint:
            # The signing key changed at this restart. The record is signed with the new key: a
            # process never holds the earlier one.
            log_entry["previous_public_key_fingerprint"] = cls._previous_fingerprint
        cls._enqueue_log("INFO", log_entry)

    @staticmethod
    def log_redaction_event(
        session_id: Optional[str],
        entity_counts: Dict[str, int],
        path: str,
        virtual_key_id: str = "BYOK",
        status_code: int = 200,
        request_id: Optional[str] = None,
        patch_operations: Optional[list[Dict[str, Any]]] = None,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event recording entity redaction counts."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "PII_REDACTION_EVENT",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "path": path,
            "status_code": status_code,
            "applied_role_name": applied_role_name,
            "total_entities_redacted": sum(entity_counts.values()),
            "entity_breakdown": entity_counts,
            **_route_fields(),
        }
        # Detections REDACTION_ALLOW_VALUES kept in the request, per type: numbers, never values.
        from llm_shield_proxy.engines.pii_engine import allowed_counts

        allowed = allowed_counts()
        if allowed:
            log_entry["allowed_breakdown"] = allowed

        if settings.AUDIT_LOG_FORMAT == "RFC6902_DIFF" and patch_operations is not None:
            log_entry["patch_operations"] = patch_operations

        AuditLogger._enqueue_log("INFO", log_entry)

        try:
            from llm_shield_proxy.observability.metrics import llm_shield_pii_redacted_total

            for entity_type, count in entity_counts.items():
                llm_shield_pii_redacted_total.labels(entity_type=entity_type).inc(count)
        except Exception as exc:
            audit_logger.debug("Metrics recording exception: %s", type(exc).__name__)

    @staticmethod
    def log_values_deleted(
        session_id: Optional[str],
        session_deleted: bool,
        turns_deleted: int,
        path: str,
        virtual_key_id: str,
        request_id: Optional[str] = None,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event: a caller had the stored values of a session, or of the
        turns of a conversation, deleted. Neither the values nor the ids are in it."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "STORED_VALUES_DELETED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "path": path,
            "applied_role_name": applied_role_name,
            "session_deleted": session_deleted,
            "turns_deleted": turns_deleted,
        }
        AuditLogger._enqueue_log("INFO", log_entry)

    @staticmethod
    def log_proxy_event(
        session_id: Optional[str],
        path: str,
        method: str,
        virtual_key_id: str = "BYOK",
        status_code: int = 200,
        request_id: Optional[str] = None,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event for incoming proxy traffic."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "PROXY_TRAFFIC_EVENT",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "path": path,
            "method": method,
            "status_code": status_code,
            "applied_role_name": applied_role_name,
            **_route_fields(),
        }
        AuditLogger._enqueue_log("INFO", log_entry)

    @staticmethod
    def log_document_refused(
        json_path: str,
        kind: str,
        outcome: str,
        entity_types: List[str],
        reason: str = "",
        virtual_key_id: str = "BYOK",
        request_id: Optional[str] = None,
    ) -> None:
        """Records a request refused for a PDF or Word document it carried (DOCUMENT_SCAN).

        `outcome` is `pii` (personal data found under DOCUMENT_SCAN=block; `entity_types`
        names the types, never a value) or `unreadable` (`reason` says why its text could
        not be read). No document text is written.
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "DOCUMENT_REFUSED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "json_path": json_path,
            "document_kind": kind,
            "outcome": outcome,
            "entity_types": sorted(set(entity_types)),
            "reason": reason or None,
            "severity": "WARNING",
            "action": "REQUEST_REFUSED",
        }
        AuditLogger._enqueue_log("WARNING", log_entry)

    @staticmethod
    def log_unmapped_blob(
        json_path: str,
        size_bytes: int,
        virtual_key_id: str = "BYOK",
        request_id: Optional[str] = None,
        edge_scan: str = "not_run",
    ) -> None:
        """Records a blob from an unclaimed field, and what the edge scan made of it.

        This is the onboarding signal for UNMAPPED_BLOB_POLICY=warn: it names the
        exact JSON path so an operator can add it to that key's `payload_skip_keys`
        and stop paying to walk it, or investigate why a blob is arriving there.

        `edge_scan` separates two events a single record type used to conflate:
        `clean` means the bounded edge probe found nothing and the blob went on
        untouched, `pii_found` means it found PII and the blob was redacted rather
        than forwarded. An operator tuning `payload_skip_keys` needs to tell a noisy
        path apart from a leaking one.
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "UNMAPPED_BLOB_FORWARDED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "json_path": json_path,
            "size_bytes": size_bytes,
            "severity": "CRITICAL" if edge_scan == "pii_found" else "WARNING",
            "edge_scan": edge_scan,
            "action": (
                "REDACTED_EDGE_PII" if edge_scan == "pii_found" else "FORWARDED_UNINSPECTED"
            ),
            "message": (
                "Blob past the inspection ceiling in a field no policy claims, and its edges "
                "carry PII. The blob was redacted rather than forwarded; investigate what is "
                "writing to this path."
                if edge_scan == "pii_found"
                else "Blob past the inspection ceiling in a field no policy claims. Add this "
                "path to payload_skip_keys for this key, or set UNMAPPED_BLOB_POLICY=block "
                "to reject it."
            ),
        }
        AuditLogger._enqueue_log(
            "CRITICAL" if edge_scan == "pii_found" else "WARNING", log_entry
        )

    @staticmethod
    def log_request_header_pii(
        header: str,
        entity_types: List[str],
        action: str,
        virtual_key_id: str = "BYOK",
        request_id: Optional[str] = None,
    ) -> None:
        """Records personal data found in a request header bound for the provider.

        Names the header and the entity types, never the value. `action` is REDACTED (the
        value was replaced), BLOCKED (the request was refused) or DROPPED (the header was
        removed: its name carried the data, or the scan failed under FAIL_OPEN).
        POSSIBLE_CARD writes a REQUEST_HEADER_POSSIBLE_CARD record instead: the whole value was
        a bare number shaped like a card number, outside a payment header, forwarded unchanged.
        NOT_ALLOWLISTED writes a REQUEST_HEADER_NOT_FORWARDED record: the header was removed
        under REQUEST_HEADER_FORWARD=allowlist (entity types are those found in its name).
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": _HEADER_EVENTS.get(action, "REQUEST_HEADER_PII"),
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "header": header,
            "entity_types": sorted(set(entity_types)),
            "severity": "WARNING",
            "action": action,
        }
        AuditLogger._enqueue_log("WARNING", log_entry)

    @staticmethod
    def log_query_parameter_dropped(
        parameter: str,
        reason: str,
        entity_types: List[str],
        virtual_key_id: str = "BYOK",
        request_id: Optional[str] = None,
        count: int = 1,
    ) -> None:
        """Records an allowlisted URL query parameter that was not forwarded to the provider.

        Names the parameter (an allowlisted name) and the reason: personal_data (with the
        entity types), credential (a key or token format), too_long, unsafe_characters,
        unexpected_value (not the name's value shape), scan_failed, or too_many (the names past
        the pair limit, comma-separated, and how many pairs). Never the value.
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "QUERY_PARAMETER_DROPPED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "parameter": parameter,
            "reason": reason,
            "entity_types": sorted(set(entity_types)),
            "count": count,
            "severity": "WARNING",
            "action": "DROPPED",
        }
        AuditLogger._enqueue_log("WARNING", log_entry)

    @staticmethod
    def log_request_path_pii(
        route: str,
        part: str,
        segment_indexes: List[int],
        findings: int,
        entity_types: List[str],
        action: str,
        virtual_key_id: str = "BYOK",
        request_id: Optional[str] = None,
    ) -> None:
        """Records personal data found in the URL of a request: one record per part ("path"
        or "query"), naming how many segments or query pairs carried it (`findings`), the
        first 20 indexes (counted from 0 after the leading slash, or pair by pair) and the
        entity types, never the value. `action` is REDACTED or BLOCKED."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "REQUEST_PATH_PII",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "route": route,
            "part": part,
            "segment_indexes": list(segment_indexes),
            "findings": findings,
            "entity_types": sorted(set(entity_types)),
            "severity": "WARNING",
            "action": action,
        }
        AuditLogger._enqueue_log("WARNING", log_entry)

    @staticmethod
    def log_tripwire_event(
        session_id: Optional[str],
        path: str,
        virtual_key_id: str = "BYOK",
        request_id: Optional[str] = None,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event recording a Canary Tripwire trigger."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "CANARY_TRIPWIRE_TRIGGERED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "path": path,
            "severity": "CRITICAL",
            "action": "CONNECTION_SEVERED",
            "applied_role_name": applied_role_name,
            "message": "Prompt-extraction attack detected. Canary token found in outbound stream.",
        }
        AuditLogger._enqueue_log("CRITICAL", log_entry)

    @staticmethod
    def log_blast_radius_exceeded(
        session_id: Optional[str],
        virtual_key_id: str,
        entities_count: int,
        path: str,
        request_id: Optional[str] = None,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event recording a Blast Radius Circuit Breaker trip."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "BLAST_RADIUS_EXCEEDED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "path": path,
            "severity": "CRITICAL",
            "action": "REQUEST_BLOCKED_HTTP_429",
            "applied_role_name": applied_role_name,
            "total_entities_detected": entities_count,
            "message": f"Data exfiltration threshold exceeded. Detected {entities_count} PII entities in a single request or sliding window.",
        }
        AuditLogger._enqueue_log("CRITICAL", log_entry)

    @staticmethod
    def log_finops_metered(
        session_id: Optional[str],
        virtual_key_id: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event for FinOps chargeback telemetry.

        `model` is written as the metric's label is: a reply can echo text a client typed.
        A count that is not a whole number from 0 to 100,000,000 is written as null.
        """
        from llm_shield_proxy.observability.metrics import model_label, token_count

        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "FINOPS_USAGE_METERED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "severity": "INFO",
            "model": model_label(model),
            "applied_role_name": applied_role_name,
            "prompt_tokens": token_count(prompt_tokens),
            "completion_tokens": token_count(completion_tokens),
            "total_tokens": token_count(total_tokens),
        }
        AuditLogger._enqueue_log("INFO", log_entry)

    @staticmethod
    def log_upstream_retry_attempt(
        session_id: Optional[str],
        request_id: Optional[str],
        virtual_key_id: str,
        attempt: int,
        url: str,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event for an upstream retry attempt.

        `url` is the origin (scheme, host, port) only: the path and query can hold a value.
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "UPSTREAM_RETRY_ATTEMPT",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "severity": "WARNING",
            "attempt": attempt,
            "url": url_origin(url),
            "applied_role_name": applied_role_name,
        }
        AuditLogger._enqueue_log("WARNING", log_entry)

    @staticmethod
    def log_provider_failover_triggered(
        session_id: Optional[str],
        request_id: Optional[str],
        virtual_key_id: str,
        fallback_url: str,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event when an upstream request falls back.

        `fallback_url` is the origin (scheme, host, port) only, as for a retry.
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "PROVIDER_FAILOVER_TRIGGERED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "severity": "CRITICAL",
            "fallback_url": url_origin(fallback_url),
            "applied_role_name": applied_role_name,
        }
        AuditLogger._enqueue_log("CRITICAL", log_entry)

    @staticmethod
    def log_circuit_breaker_tripped(
        session_id: Optional[str],
        request_id: Optional[str],
        virtual_key_id: str,
        consecutive_loops: int,
        applied_role_name: str = "global_env",
    ) -> None:
        """Emits a structured JSON audit event when an agent loop circuit breaker trips."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "CIRCUIT_BREAKER_TRIPPED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "session_id": _session_field(session_id),
            "severity": "CRITICAL",
            "consecutive_loops": consecutive_loops,
            "applied_role_name": applied_role_name,
        }
        AuditLogger._enqueue_log("CRITICAL", log_entry)

    @staticmethod
    def log_unhandled_exception(
        request_id: Optional[str],
        path: str,
        method: str,
        exc: BaseException,
    ) -> None:
        """Emits a structured JSON audit event recording an unhandled request exception.

        Deliberately carries only the exception's type name -- never `str(exc)` or a
        traceback, since either can contain raw request content (a fragment of an
        unredacted prompt, a malformed value under inspection, etc.) that has no
        business entering the "zero raw PII leakage" WORM audit chain. The operational
        application logger (`global_exception_handler` in api/main.py) is the sink for
        root-causing: it adds the frame LOCATIONS (`file:line in function`), which cannot
        carry runtime data, but it withholds `str(exc)` too. Neither sink carries raw
        request content; this one is the stricter of the two.
        """
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "UNHANDLED_EXCEPTION",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "path": path,
            "method": method,
            "severity": "CRITICAL",
            "exception_type": type(exc).__name__,
        }
        AuditLogger._enqueue_log("CRITICAL", log_entry)

    @staticmethod
    async def write_off_loop(write: Callable[[], None]) -> None:
        """Runs a `log_*` call. A durable mode waits for the disk, so there it runs in a
        thread. Raises what the call raises: the request then fails, as it does for every
        record a durable mode cannot write."""
        if AuditLogger._durability == "best_effort":
            write()
        else:
            await asyncio.to_thread(write)

    @staticmethod
    async def log_access_refused(
        route: str, reason: str, status_code: int, virtual_key_id: str, request_id: Optional[str]
    ) -> None:
        """Records a request refused because of its key, within _AccessRefusedLimit.

        `virtual_key_id` is the fingerprint of the value that was sent as the key; nothing
        else of that value is passed here. `route` is the route's fixed template.
        """
        from llm_shield_proxy.observability.metrics import llm_shield_access_refused_total

        llm_shield_access_refused_total.labels(route=route, reason=reason).inc()
        left_out = AuditLogger._access_refused.admit(virtual_key_id)
        if left_out is None:
            return
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "ACCESS_REFUSED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "request_id": request_id or "n/a",
            "virtual_key_id": virtual_key_id,
            "route": route,
            "status_code": status_code,
            "reason": reason,
            "not_recorded": left_out,
            "severity": "WARNING",
            "action": "REQUEST_REFUSED",
        }
        try:
            await AuditLogger.write_off_loop(lambda: AuditLogger._enqueue_log("WARNING", log_entry))
        except AuditPersistenceError:
            AuditLogger._access_refused.not_written(left_out)
            raise

    @staticmethod
    def log_policy_changed(old_digest: Optional[str], new_digest: str) -> None:
        """Records that a changed policies file is in force: SHA-256 of the old and new file."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "POLICY_CHANGED",
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "old_digest": old_digest,
            "new_digest": new_digest,
            "severity": "INFO",
            "action": "APPLIED",
        }
        AuditLogger._enqueue_log("INFO", log_entry)

    @staticmethod
    def log_security_event(
        event_type: str,
        severity: str,
        details: Dict[str, Any],
        virtual_key_id: str = "BYOK",
    ) -> None:
        """Emits a structured JSON audit event for generic security events (e.g., RBAC failure)."""
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            "service": "LLM-Shield",
            "instance_id": AuditLogger._instance_id,
            "process_id": os.getpid(),
            "virtual_key_id": virtual_key_id,
            "severity": severity,
            "details": details,
        }
        AuditLogger._enqueue_log(severity, log_entry)


# Configure once at import/startup. The default remains the historical,
# non-blocking best-effort stdout behavior.
try:
    AuditLogger.configure_durability(
        settings.AUDIT_DURABILITY,
        settings.AUDIT_DURABLE_PATH,
        fsync=settings.AUDIT_DURABLE_FSYNC,
    )
except SINK_ERRORS as _exc:
    raise StartupRefusal(sink_refusal(_exc)) from _exc

