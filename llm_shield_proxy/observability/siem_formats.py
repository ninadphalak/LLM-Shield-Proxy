"""Audit records mapped to the OCSF and Elastic Common Schema (ECS) layouts.

The proxy's own record (schema: schemas/audit-event.v1.schema.json) is the evidence: it is
hash-chained and signed, and only its exact bytes verify. A mapped event therefore carries
the original record unchanged, as a string, in OCSF `raw_data` and ECS `event.original`, so
a SIEM can both search the mapped fields and verify the signature.

Mapping (see website/docs/metrics-and-siem.md for the full table):

* Detections and refusals (PII_REDACTION_EVENT, REQUEST_HEADER_*, REQUEST_PATH_PII,
  QUERY_PARAMETER_DROPPED, UNMAPPED_BLOB_FORWARDED, CANARY_TRIPWIRE_TRIGGERED,
  BLAST_RADIUS_EXCEEDED, CIRCUIT_BREAKER_TRIPPED, and the lower-case *_forbidden and
  *_violation security events): OCSF Detection Finding (class 2004); ECS
  event.kind=alert, event.category=intrusion_detection.
* PROXY_TRAFFIC_EVENT: OCSF HTTP Activity (class 4002); ECS event.category=web.
* PROXY_STARTUP and PROXY_RESUME: OCSF Application Lifecycle (class 6002, Start); ECS
  event.category=process, event.type=start.
* Everything else (usage, retries, failover, failures): OCSF Base Event (class 0); ECS
  event.kind=event.

Every value the mapping writes comes from the record or from the fixed tables below, so a
mapped event carries nothing the record does not.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

OCSF_VERSION = "1.3.0"
ECS_VERSION = "8.11.0"
PRODUCT_NAME = "LLM-Shield-Proxy"
VENDOR_NAME = "LLM-Shield-Proxy project"


def _product_version() -> str:
    try:
        from importlib.metadata import version

        return version("llm-shield-proxy")
    except Exception:
        return "unknown"


_PRODUCT_VERSION = _product_version()

# OCSF enumerations used here (OCSF 1.3.0).
_SEVERITY_ID = {"INFO": 1, "WARNING": 3, "CRITICAL": 5}
_SEVERITY_NAME = {1: "Informational", 3: "Medium", 5: "Critical", 0: "Unknown"}
# action_id: 1 Allowed, 2 Denied, 3 Observed, 4 Modified.
# disposition_id: 1 Allowed, 2 Blocked, 6 Dropped, 11 Corrected, 15 Detected, 17 Logged.
_ACTION = {1: "Allowed", 2: "Denied", 3: "Observed", 4: "Modified"}
_DISPOSITION = {1: "Allowed", 2: "Blocked", 6: "Dropped", 11: "Corrected", 15: "Detected", 17: "Logged"}

# event -> (action_id, disposition_id, finding type) for Detection Finding records.
_FINDINGS: Dict[str, Tuple[int, int, str]] = {
    "PII_REDACTION_EVENT": (4, 11, "Sensitive data redacted"),
    "REQUEST_PATH_PII": (4, 11, "Sensitive data in request URL"),
    "REQUEST_HEADER_PII": (4, 11, "Sensitive data in request header"),
    "REQUEST_HEADER_POSSIBLE_CARD": (3, 1, "Possible card number in request header"),
    "REQUEST_HEADER_NOT_FORWARDED": (4, 6, "Request header not forwarded"),
    "QUERY_PARAMETER_DROPPED": (4, 6, "Query parameter not forwarded"),
    "UNMAPPED_BLOB_FORWARDED": (3, 1, "Uninspected payload forwarded"),
    "CANARY_TRIPWIRE_TRIGGERED": (2, 2, "Prompt extraction (canary tripwire)"),
    "BLAST_RADIUS_EXCEEDED": (2, 2, "Bulk sensitive data (blast radius)"),
    "CIRCUIT_BREAKER_TRIPPED": (2, 2, "Agent loop (circuit breaker)"),
}
# A record's own `action` field refines the finding's action for these values.
_ACTION_FIELD = {"BLOCKED": (2, 2), "DROPPED": (4, 6), "REDACTED": (4, 11), "REDACTED_EDGE_PII": (4, 11)}
_LIFECYCLE = {"PROXY_STARTUP", "PROXY_RESUME"}
# HTTP Activity activity_id by method (OCSF 4002).
_HTTP_ACTIVITY = {"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5, "POST": 6, "PUT": 7, "TRACE": 8, "PATCH": 9}


def _security_event_finding(event: str) -> Optional[Tuple[int, int, str]]:
    """Lower-case security events that record a refusal are findings."""
    if not event or not event[0].islower():
        return None
    if event.endswith(("_forbidden", "_violation", "_pii")):
        return 2, 2, event.replace("_", " ").capitalize()
    return None


def _finding(record: Dict[str, Any]) -> Optional[Tuple[int, int, str]]:
    event = str(record.get("event", ""))
    found = _FINDINGS.get(event) or _security_event_finding(event)
    if found is None:
        return None
    action, disposition, title = found
    refined = _ACTION_FIELD.get(str(record.get("action", "")))
    if refined is not None:
        action, disposition = refined
    if event == "UNMAPPED_BLOB_FORWARDED" and record.get("edge_scan") == "pii_found":
        action, disposition = 4, 11
    return action, disposition, title


def _severity(record: Dict[str, Any], fallback: str = "INFO") -> str:
    value = str(record.get("severity") or fallback).upper()
    return value if value in _SEVERITY_ID else fallback


def _epoch_ms(timestamp: Any) -> Optional[int]:
    try:
        return int(datetime.fromisoformat(str(timestamp)).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def _detail_fields(record: Dict[str, Any]) -> Dict[str, Any]:
    """The record's own fields, minus those a mapped field already carries."""
    skip = {"timestamp", "service", "signature", "public_key_fingerprint"}
    return {key: value for key, value in record.items() if key not in skip}


def to_ocsf(record: Dict[str, Any], raw: str, severity: str = "INFO") -> Dict[str, Any]:
    """The record as an OCSF 1.3 event. `raw` is the record's serialized, signed form."""
    event = str(record.get("event", ""))
    sev = _severity(record, severity)
    severity_id = _SEVERITY_ID[sev]
    finding = _finding(record)
    ocsf: Dict[str, Any]
    if finding is not None:
        action_id, disposition_id, title = finding
        ocsf = {
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "activity_name": "Create",
            "type_uid": 200401,
            "action_id": action_id,
            "action": _ACTION[action_id],
            "disposition_id": disposition_id,
            "disposition": _DISPOSITION[disposition_id],
            "finding_info": {
                "uid": str(record.get("hash", "")),
                "title": title,
                "types": [event],
                "analytic": {"name": event, "type_id": 1, "type": "Rule"},
            },
        }
        entity_types = record.get("entity_types") or sorted((record.get("entity_breakdown") or {}).keys())
        if entity_types:
            ocsf["finding_info"]["data_sources"] = ["request"]
            ocsf["observables"] = [{"name": "entity_type", "type_id": 99, "type": "Other", "value": t} for t in entity_types]
    elif event == "PROXY_TRAFFIC_EVENT":
        method = str(record.get("method", ""))
        activity_id = _HTTP_ACTIVITY.get(method, 99)
        status = record.get("status_code")
        ocsf = {
            "class_uid": 4002,
            "class_name": "HTTP Activity",
            "category_uid": 4,
            "category_name": "Network Activity",
            "activity_id": activity_id,
            "activity_name": method.capitalize() if activity_id != 99 else "Other",
            "type_uid": 400200 + activity_id,
            "http_request": {"http_method": method, "url": {"path": str(record.get("path", ""))}},
            "http_response": {"code": status},
            "status_id": 1 if isinstance(status, int) and status < 400 else 2,
            "status": "Success" if isinstance(status, int) and status < 400 else "Failure",
        }
    elif event in _LIFECYCLE:
        ocsf = {
            "class_uid": 6002,
            "class_name": "Application Lifecycle",
            "category_uid": 6,
            "category_name": "Application Activity",
            "activity_id": 3,
            "activity_name": "Start",
            "type_uid": 600203,
            "app": {"name": PRODUCT_NAME, "vendor_name": VENDOR_NAME, "version": _PRODUCT_VERSION},
        }
    else:
        ocsf = {
            "class_uid": 0,
            "class_name": "Base Event",
            "category_uid": 0,
            "category_name": "Uncategorized",
            "activity_id": 99,
            "activity_name": event,
            "type_uid": 99,
        }
    ocsf.update(
        {
            "time": _epoch_ms(record.get("timestamp")),
            "severity_id": severity_id,
            "severity": _SEVERITY_NAME[severity_id],
            "message": event,
            "metadata": {
                "version": OCSF_VERSION,
                "product": {"name": PRODUCT_NAME, "vendor_name": VENDOR_NAME, "version": _PRODUCT_VERSION},
                "uid": str(record.get("hash", "")),
                "correlation_uid": str(record.get("request_id", "")) or None,
                "log_name": "llm_shield.audit",
                "original_time": record.get("timestamp"),
                "sequence": record.get("sequence"),
            },
            "device": {"hostname": record.get("instance_id"), "type_id": 99, "type": "Other"},
            "raw_data": raw,
            "unmapped": _detail_fields(record),
        }
    )
    if not ocsf["metadata"]["correlation_uid"] or ocsf["metadata"]["correlation_uid"] == "n/a":
        ocsf["metadata"].pop("correlation_uid")
    return ocsf


def to_ecs(record: Dict[str, Any], raw: str, severity: str = "INFO") -> Dict[str, Any]:
    """The record as an Elastic Common Schema 8.x document. `raw` is the signed record."""
    event = str(record.get("event", ""))
    sev = _severity(record, severity)
    finding = _finding(record)
    ecs_event: Dict[str, Any] = {
        "action": event.lower(),
        "dataset": "llm_shield.audit",
        "module": "llm_shield",
        "provider": "llm-shield-proxy",
        "original": raw,
        "severity": {"INFO": 1, "WARNING": 3, "CRITICAL": 5}[sev],
        "sequence": record.get("sequence"),
        "hash": record.get("hash"),
        "id": record.get("hash"),
        "created": record.get("timestamp"),
    }
    if finding is not None:
        action_id, disposition_id, title = finding
        denied = action_id == 2 or disposition_id in (2, 6)
        ecs_event.update(
            {
                "kind": "alert",
                "category": ["intrusion_detection"],
                "type": ["denied"] if denied else (["change"] if action_id == 4 else ["info"]),
                "outcome": "success",
                "reason": title,
            }
        )
    elif event == "PROXY_TRAFFIC_EVENT":
        status = record.get("status_code")
        ecs_event.update(
            {
                "kind": "event",
                "category": ["web"],
                "type": ["access"],
                "outcome": "success" if isinstance(status, int) and status < 400 else "failure",
            }
        )
    elif event in _LIFECYCLE:
        ecs_event.update({"kind": "event", "category": ["process"], "type": ["start"], "outcome": "success"})
    else:
        ecs_event.update({"kind": "event", "category": ["configuration"] if event.startswith("rbac") else ["web"], "type": ["info"], "outcome": "unknown"})
    if event in {"UNHANDLED_EXCEPTION", "PROVIDER_FAILOVER_TRIGGERED"} or event.endswith("_failure"):
        ecs_event["outcome"] = "failure"

    doc: Dict[str, Any] = {
        "@timestamp": record.get("timestamp"),
        "ecs": {"version": ECS_VERSION},
        "message": event,
        "log": {"level": sev.lower(), "logger": "llm_shield.audit"},
        "event": ecs_event,
        "service": {"name": "llm-shield-proxy", "type": "llm-gateway", "version": _PRODUCT_VERSION},
        "host": {"hostname": record.get("instance_id"), "name": record.get("instance_id")},
        "process": {"pid": record.get("process_id")},
        "observer": {"product": PRODUCT_NAME, "vendor": VENDOR_NAME, "type": "proxy", "version": _PRODUCT_VERSION},
        "llm_shield": _detail_fields(record),
    }
    if finding is not None:
        doc["rule"] = {"name": event, "category": finding[2]}
    if "method" in record or "status_code" in record:
        http: Dict[str, Any] = {}
        if "method" in record:
            http["request"] = {"method": record["method"]}
        if isinstance(record.get("status_code"), int):
            http["response"] = {"status_code": record["status_code"]}
        doc["http"] = http
    if record.get("request_id") and record.get("request_id") != "n/a":
        doc.setdefault("http", {}).setdefault("request", {})["id"] = record["request_id"]
    if "path" in record:
        doc["url"] = {"path": record["path"]}
    return doc


def map_record(fmt: str, raw: str, severity: str = "INFO") -> Tuple[Any, Dict[str, Any]]:
    """(the payload for `fmt`, the parsed record). raw: the signed string itself; ocsf and
    ecs: a mapped dict that carries the signed string."""
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("an audit record is a JSON object")
    if fmt == "ocsf":
        return to_ocsf(record, raw, severity), record
    if fmt == "ecs":
        return to_ecs(record, raw, severity), record
    return raw, record
