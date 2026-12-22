"""Durable sinks for cryptographically chained audit records."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Optional, Tuple


class AuditPersistenceError(RuntimeError):
    """Raised when an explicitly durable audit record cannot be persisted."""


class JSONLFileAuditSink:
    """Append-only JSONL sink with optional fsync acknowledgement.

    This provides durable local evidence, not storage-level WORM semantics. A
    WORM claim additionally requires an immutable retention mechanism such as
    object lock on the system receiving this file.
    """

    def __init__(self, path: str, *, fsync: bool = True) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fsync = fsync
        self._lock = threading.Lock()

    def append(self, serialized_record: str) -> None:
        if "\n" in serialized_record or "\r" in serialized_record:
            raise AuditPersistenceError("Audit records must be serialized as a single JSONL line")
        try:
            json.loads(serialized_record)
        except json.JSONDecodeError as exc:
            raise AuditPersistenceError("Refusing to persist invalid audit JSON") from exc

        try:
            with self._lock, self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(serialized_record)
                stream.write("\n")
                stream.flush()
                if self.fsync:
                    os.fsync(stream.fileno())
        except OSError as exc:
            raise AuditPersistenceError(f"Unable to persist audit record to {self.path}: {exc}") from exc

    def last_record(self) -> Optional[dict[str, Any]]:
        """Return the last valid record for chain recovery, if any."""
        if not self.path.exists():
            return None
        last: Optional[dict[str, Any]] = None
        try:
            with self._lock, self.path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    if line.strip():
                        last = json.loads(line)
        except (OSError, json.JSONDecodeError) as exc:
            raise AuditPersistenceError(f"Unable to recover audit chain from {self.path}: {exc}") from exc
        return last


def open_durable_sink(
    mode: str, path: Optional[str], *, fsync: bool = True, **names: Any
) -> Tuple[str, Optional[JSONLFileAuditSink], Optional[dict[str, Any]]]:
    """(the mode, the sink, its last record) for the audit settings, or an error naming what is wrong.

    ``names`` fill the {instance_id} and {pid} of the path."""
    normalized = mode.lower()
    if normalized not in {"best_effort", "durable", "required"}:
        raise ValueError("AUDIT_DURABILITY must be best_effort, durable, or required")
    if normalized != "best_effort" and not path:
        raise ValueError(f"AUDIT_DURABLE_PATH is required when AUDIT_DURABILITY={normalized}")
    if not path:
        return normalized, None, None
    sink = JSONLFileAuditSink(path.format(**names), fsync=fsync)
    previous = sink.last_record()
    if previous and not previous.get("hash"):
        raise AuditPersistenceError("Durable audit tail has no hash; refusing unsafe chain recovery")
    return normalized, sink, previous


# What open_durable_sink raises. The texts name settings and the file path, never a record.
SINK_ERRORS = (ValueError, OSError, AuditPersistenceError)


def sink_refusal(exc: Exception) -> str:
    """The start-up refusal line for one of SINK_ERRORS."""
    return (
        f"The audit log could not be set up: {' '.join(str(exc).split())}. "
        "Fix AUDIT_DURABILITY and AUDIT_DURABLE_PATH."
    )
