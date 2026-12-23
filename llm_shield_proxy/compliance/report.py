"""Compliance-Pack Bundler.

Aggregates NIST OSCAL assessment artifacts, hash-chained/Ed25519-signed audit
log evidence, and a SHA-256 file-integrity manifest into a single
auditor-deliverable .zip archive, alongside a generated Markdown summary.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union

logger = logging.getLogger(__name__)

_FRAMEWORK_NARRATIVES: Dict[str, Dict[str, str]] = {
    "hipaa": {
        "title": "HIPAA Security Rule Compliance Pack",
        "reference": "45 CFR Part 164, Subpart C (Security Rule)",
        "narrative": (
            "This pack evidences technical safeguards under the HIPAA Security Rule: PII/PHI "
            "redaction at the point of egress (45 CFR §164.312(a)/(e)) and an audit-control "
            "mechanism (45 CFR §164.312(b)) implemented as a cryptographically hash-chained "
            "and Ed25519-signed audit trail. Immutable WORM retention, when required, "
            "is configured in the operator's evidence store."
        ),
    },
    "soc2": {
        "title": "SOC 2 Trust Services Criteria Evidence Support Pack",
        "reference": "AICPA Trust Services Criteria – Security & Confidentiality (CC6, CC7)",
        "narrative": (
            "This pack evidences logical access and system-monitoring controls under SOC 2 Trust "
            "Services Criteria CC6 (Logical Access) and CC7 (System Operations): configured "
            "redaction observations plus signed, hash-linked records for instrumented proxy paths. "
            "Completeness and control effectiveness require independent assessment."
        ),
    },
    "nist": {
        "title": "NIST SP 800-53 Rev. 5 Evidence Support Pack",
        "reference": "NIST SP 800-53 Rev. 5 (AU-9, AU-10, PE-19)",
        "narrative": (
            "This pack bundles machine-readable NIST OSCAL assessment-results artifacts (control "
            "family AU: Audit and Accountability; PE-19: Information Leakage) generated from the "
            "proxy's runtime governance decisions, chained to signed tamper-evident audit records."
        ),
    },
}

SUPPORTED_FRAMEWORKS = tuple(sorted(_FRAMEWORK_NARRATIVES))


def _reconstruct_canonical_bytes(record: Dict[str, Any], exclude: tuple) -> bytes:
    """Reconstruct the exact byte string hashed and signed for an audit record.

    llm_shield_proxy.observability.audit appends "hash", then "signature" and
    "public_key_fingerprint", to an already-sorted JSON string rather than re-serializing
    the whole record. Verification must therefore preserve on-disk key order (as produced
    by json.loads, which is insertion order) instead of re-sorting keys.
    """
    stripped = {k: v for k, v in record.items() if k not in exclude}
    return json.dumps(stripped).encode("utf-8")


_GENESIS_HASH = "0" * 64


class _DuplicateJSONKey(ValueError):
    pass


def _object_without_duplicates(pairs: List[tuple[str, Any]]) -> Dict[str, Any]:
    record: Dict[str, Any] = {}
    for key, value in pairs:
        if key in record:
            raise _DuplicateJSONKey(key)
        record[key] = value
    return record


def _is_chain_anchor(record: Dict[str, Any]) -> bool:
    """True when this record legitimately begins a chain.

    Matches AuditLogger: a recovered chain continues the prior hash, while a fresh
    chain emits a startup record whose previous_hash equals its random initial_hash.

    A declared initial_hash is NOT evidence of anything - a forger picks it freely.
    It only makes the record structurally well-formed as a chain start; authenticity
    comes from the signature, and multi-chain abuse is bounded separately.
    """
    previous_hash = record.get("previous_hash")
    if previous_hash == _GENESIS_HASH:
        return True
    initial_hash = record.get("initial_hash")
    return bool(initial_hash) and previous_hash == initial_hash


class ChainLink(NamedTuple):
    """The last record of an earlier file, or of the logs a checkpoint covers, and the key it is signed with."""

    sequence: int
    record_hash: str
    fingerprint: str


def _load_public_keys(pubkey_pem: Union[None, str, Sequence[str]]) -> Dict[str, Any]:
    """The Ed25519 public keys of the PEM texts, by fingerprint."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    keys: Dict[str, Any] = {}
    for pem in [pubkey_pem] if isinstance(pubkey_pem, str) else pubkey_pem or ():
        if not pem:
            continue
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Audit verification requires an Ed25519 public key")
        raw = key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        keys[hashlib.sha256(raw).hexdigest()] = key
    return keys


def verify_worm_log(
    audit_log_path: Optional[str],
    pubkey_pem: Union[None, str, Sequence[str]] = None,
    start: Optional[ChainLink] = None,
    known_hashes: Optional[Mapping[int, str]] = None,
) -> Dict[str, Any]:
    """Parse a hash-chained audit JSONL file, verifying SHA-256 continuity and,
    when public keys are supplied, Ed25519 receipt signatures.

    `start` is the record the file continues; without it the file must begin its chain.
    `known_hashes` are the hashes a checkpoint gives for sequence numbers of this chain."""
    summary: Dict[str, Any] = {
        "source_path": audit_log_path,
        "total_events": 0,
        "chain_valid": True,
        "chain_breaks": [],
        "signature_checked": False,
        "authenticity_verified": False,
        "signatures_valid": 0,
        "signatures_invalid": 0,
        "signatures_unverified": 0,
        "unsigned_events": 0,
        "unanchored_chains": 0,
        "event_counts": {},
        "severity_counts": {},
        "first_timestamp": None,
        "last_timestamp": None,
        "fingerprints_seen": [],
        "chain_ids_seen": [],
        "first_sequence": None,
        "last_sequence": None,
        "terminal_hash": None,
        "signing_keys": [],
    }

    if not audit_log_path:
        summary["chain_valid"] = None
        return summary

    path = Path(audit_log_path)
    if not path.exists():
        summary["chain_valid"] = None
        summary["error"] = f"Audit log not found: {audit_log_path}"
        return summary

    verifier_keys = _load_public_keys(pubkey_pem)
    summary["signature_checked"] = bool(verifier_keys)

    fingerprints_seen: set = set()
    chain_ids_seen: set = set()
    # Continuity is tracked per chain_id. A record must be continuous with the
    # previous record of its OWN chain; a new chain_id is not an escape from
    # previous-hash and sequence verification.
    chain_prior_hash: Dict[str, str] = {}
    chain_prior_sequence: Dict[str, int] = {}
    prior_hash: Optional[str] = None
    current_key = ""  # the key that signed the record before

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line, object_pairs_hook=_object_without_duplicates)
            except _DuplicateJSONKey:
                summary["chain_valid"] = False
                summary["chain_breaks"].append({"line": line_no, "reason": "duplicate_json_key"})
                continue
            except json.JSONDecodeError:
                summary["chain_valid"] = False
                summary["chain_breaks"].append({"line": line_no, "reason": "invalid_json"})
                continue
            if not isinstance(record, dict):
                # A JSON scalar or array is well-formed JSON but not a record. It
                # used to reach record.get() and raise AttributeError out of the
                # verifier, so a corrupt log crashed instead of reading as invalid.
                summary["chain_valid"] = False
                summary["chain_breaks"].append({"line": line_no, "reason": "non_object_record"})
                continue

            summary["total_events"] += 1
            event_name = record.get("event", "UNKNOWN")
            severity = record.get("severity", "INFO")
            summary["event_counts"][event_name] = summary["event_counts"].get(event_name, 0) + 1
            summary["severity_counts"][severity] = summary["severity_counts"].get(severity, 0) + 1

            timestamp = record.get("timestamp")
            if timestamp:
                if summary["first_timestamp"] is None:
                    summary["first_timestamp"] = timestamp
                summary["last_timestamp"] = timestamp

            record_hash = record.get("hash")
            if record_hash:
                expected_hash = hashlib.sha256(
                    _reconstruct_canonical_bytes(record, exclude=("hash", "signature", "public_key_fingerprint"))
                ).hexdigest()
                if expected_hash != record_hash:
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append({"line": line_no, "reason": "hash_mismatch", "event": event_name})
            else:
                summary["chain_valid"] = False
                summary["chain_breaks"].append({"line": line_no, "reason": "missing_hash", "event": event_name})

            chain_id = record.get("chain_id")
            if chain_id is None:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "missing_chain_id", "event": event_name}
                )
                chain_key = f"__invalid_chain_at_line_{line_no}"
            elif not isinstance(chain_id, str) or not chain_id:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "invalid_chain_id", "event": event_name}
                )
                chain_key = f"__invalid_chain_at_line_{line_no}"
            else:
                if start is not None and not chain_ids_seen:
                    chain_prior_hash[chain_id] = start.record_hash
                    chain_prior_sequence[chain_id] = start.sequence
                    current_key = start.fingerprint
                chain_ids_seen.add(chain_id)
                chain_key = chain_id
            chain_hash = chain_prior_hash.get(chain_key)
            prior_sequence = chain_prior_sequence.get(chain_key)
            if chain_hash is not None and record.get("previous_hash") != chain_hash:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "chain_discontinuity", "event": event_name}
                )
            elif chain_hash is None and not _is_chain_anchor(record):
                # The first record of a chain must be a genuine anchor: the startup
                # record declares initial_hash and points previous_hash at it (a fresh
                # chain seeds a random initial_hash, not a zero genesis). Without this
                # a forger bypasses continuity entirely by giving every record its own
                # chain_id, so no record ever has a predecessor to be checked against.
                # A rotated file on its own also reports unanchored: what it continues has
                # to come from the file before it or from a checkpoint (`start`).
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "unanchored_chain_start", "event": event_name}
                )
                summary["unanchored_chains"] += 1
            sequence = record.get("sequence")
            if sequence is None:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "missing_sequence", "event": event_name}
                )
            elif not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "invalid_sequence", "event": event_name}
                )
            else:
                sequence_int = sequence
                found = {"event": event_name, "found": sequence_int}
                if summary["first_sequence"] is None:
                    summary["first_sequence"] = sequence_int
                summary["last_sequence"] = sequence_int
                if prior_sequence is not None and sequence_int != prior_sequence + 1:
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "sequence_discontinuity", "expected": prior_sequence + 1, **found}
                    )
                elif prior_sequence is None and sequence_int != 1:
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "non_initial_sequence_start", **found}
                    )
                if known_hashes and known_hashes.get(sequence_int, record_hash) != record_hash:
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "checkpoint_mismatch", **found}
                    )
                chain_prior_sequence[chain_key] = sequence_int
            if record_hash:
                chain_prior_hash[chain_key] = record_hash
            prior_hash = record_hash or prior_hash

            fingerprint = record.get("public_key_fingerprint")
            signature = record.get("signature")
            signature_present = signature is not None and signature != ""
            fingerprint_present = fingerprint is not None and fingerprint != ""
            if signature_present and not fingerprint_present:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "missing_public_key_fingerprint", "event": event_name}
                )
            if fingerprint_present and not signature_present:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "missing_signature", "event": event_name}
                )
            fingerprint_valid = bool(
                isinstance(fingerprint, str)
                and len(fingerprint) == 64
                and all(character in "0123456789abcdef" for character in fingerprint)
            )
            if fingerprint_present and not fingerprint_valid:
                summary["chain_valid"] = False
                summary["chain_breaks"].append(
                    {"line": line_no, "reason": "invalid_public_key_fingerprint", "event": event_name}
                )
            elif fingerprint_present:
                fingerprints_seen.add(fingerprint)
                if verifier_keys and fingerprint not in verifier_keys:
                    summary["chain_valid"] = False
                    signer = {"event": event_name, "fingerprint": fingerprint}
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "public_key_fingerprint_mismatch", **signer}
                    )
                # A process signs with one key from its start to its end. Its first record in a file
                # it continues is PROXY_RESUME, and that names the key before it when the key changed.
                named_key = record.get("previous_public_key_fingerprint")
                changed = fingerprint != current_key
                if current_key and (
                    (changed and (event_name != "PROXY_RESUME" or named_key != current_key))
                    or (not changed and named_key not in (None, current_key))
                ):
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "signing_key_change_not_declared", "event": event_name}
                    )
                current_key = fingerprint
                if not summary["signing_keys"] or summary["signing_keys"][-1]["fingerprint"] != fingerprint:
                    summary["signing_keys"].append({"fingerprint": fingerprint, "first_line": line_no})

            if signature_present:
                decoded_signature = None
                try:
                    if not isinstance(signature, str):
                        raise TypeError("signature must be a string")
                    decoded_signature = base64.b64decode(signature, validate=True)
                    if len(decoded_signature) != 64:
                        raise ValueError("Ed25519 signatures are 64 bytes")
                    if base64.b64encode(decoded_signature).decode("ascii") != signature:
                        raise ValueError("signature Base64 is not canonical")
                except (ValueError, TypeError, binascii.Error):
                    decoded_signature = None
                    summary["signatures_invalid"] += 1
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "invalid_signature_encoding", "event": event_name}
                    )
                verifier_key = verifier_keys.get(fingerprint) if isinstance(fingerprint, str) else None
                if verifier_keys and verifier_key is None and decoded_signature is not None:
                    summary["signatures_unverified"] += 1  # no given key can check it
                if verifier_key is not None and decoded_signature is not None:
                    from cryptography.exceptions import InvalidSignature

                    canonical = _reconstruct_canonical_bytes(record, exclude=("signature", "public_key_fingerprint"))
                    try:
                        verifier_key.verify(decoded_signature, canonical)
                        summary["signatures_valid"] += 1
                    except InvalidSignature:
                        summary["signatures_invalid"] += 1
                        summary["chain_valid"] = False
                        summary["chain_breaks"].append(
                            {"line": line_no, "reason": "invalid_signature", "event": event_name}
                        )
            else:
                summary["unsigned_events"] += 1
                if verifier_keys:
                    summary["chain_valid"] = False
                    summary["chain_breaks"].append(
                        {"line": line_no, "reason": "unsigned_record", "event": event_name}
                    )

    summary["fingerprints_seen"] = sorted(fingerprints_seen)
    summary["chain_ids_seen"] = sorted(chain_ids_seen)
    summary["terminal_hash"] = prior_hash

    if summary["total_events"] == 0:
        # An emptied log is the cleanest tamper there is. Reporting it as valid
        # handed an attacker who truncated the file to zero bytes a clean result.
        summary["chain_valid"] = False
        summary["chain_breaks"].append({"line": 0, "reason": "empty_log"})
    if len(chain_ids_seen) > 1:
        # One file is one worker's chain; audit-checkpoint takes a file per chain.
        # Many chains in one file is how a forger avoids ever having a predecessor:
        # every record anchors its own chain and nothing is checked against anything.
        summary["chain_valid"] = False
        summary["chain_breaks"].append(
            {"line": 0, "reason": "multiple_chains_in_one_file", "chains": len(chain_ids_seen)}
        )
    # Authenticity is a separate claim from continuity. Anyone can recompute an
    # unkeyed SHA-256 chain, so continuity alone never establishes who wrote it.
    summary["authenticity_verified"] = bool(
        summary["signature_checked"]
        and summary["chain_valid"] is True
        and summary["signatures_valid"] > 0
        and summary["signatures_invalid"] == 0
        and summary["unsigned_events"] == 0
    )
    return summary


def _chain_start(path: str) -> Tuple[str, int]:
    """(chain_id, sequence) of a file's first record, or ("", 0) when it has none to read."""
    try:
        with open(path, "r", encoding="utf-8") as stream:
            record = json.loads(next(line for line in stream if line.strip()))
        chain_id, sequence = record["chain_id"], record["sequence"]
    except (OSError, ValueError, StopIteration, KeyError, TypeError):
        return "", 0  # verify_worm_log says what is wrong with it
    return (chain_id, sequence) if isinstance(chain_id, str) and type(sequence) is int else ("", 0)


def verify_audit_logs(
    paths: Iterable[str],
    pubkey_pem: Union[None, str, Sequence[str]] = None,
    checkpoint_links: Optional[Mapping[str, Mapping[int, ChainLink]]] = None,
) -> List[Dict[str, Any]]:
    """`verify_worm_log` for the files of one or more chains, each chain's files in their order.

    `checkpoint_links` holds, by chain_id and sequence, the records signed checkpoints name. The
    first file of a chain may start after one of them. Each other file must continue the file
    before it, so a file missing in between is a gap even when a checkpoint names its end. The
    last file must reach the last record a checkpoint names."""
    chains: Dict[Tuple[str, str], List[Tuple[int, str]]] = {}
    for path in paths:
        chain_id, sequence = _chain_start(path)
        chains.setdefault((chain_id, "" if chain_id else path), []).append((sequence, path))
    summaries: List[Dict[str, Any]] = []
    for (chain_id, _), files in chains.items():
        links = (checkpoint_links or {}).get(chain_id, {})
        known_hashes = {sequence: link.record_hash for sequence, link in links.items()}
        files.sort()
        start = links.get(files[0][0] - 1)
        for _, path in files:
            summary = verify_worm_log(path, pubkey_pem, start, known_hashes)
            summaries.append(summary)
            last_key = summary["signing_keys"][-1]["fingerprint"] if summary["signing_keys"] else ""
            start = ChainLink(summary["last_sequence"] or 0, summary["terminal_hash"] or "", last_key)
        if links and start is not None and start.sequence < max(links):
            summary = summaries[-1]
            summary["chain_valid"] = summary["authenticity_verified"] = False
            summary["chain_breaks"].append(
                {"line": 0, "reason": "ends_before_checkpoint", "expected": max(links), "found": start.sequence}
            )
    return summaries


# What a break means, in words. The numbers come from the log's own sequence and from line counts;
# no other content of a record is printed.
_BREAK_TEXTS = {
    "unanchored_chain_start": "the file does not start its chain, and what it continues was not given",
    "non_initial_sequence_start": "the first record is number {found} of its chain; the records before it were not given",
    "sequence_discontinuity": "record {expected} expected, record {found} found",
    "chain_discontinuity": "the record does not follow the record before it",
    "checkpoint_mismatch": "record {found} is not the record the checkpoint names",
    "ends_before_checkpoint": "the checkpoint names record {expected} of this chain, but the logs end at record {found}",
    "public_key_fingerprint_mismatch": (
        "signed by key {fingerprint}, and no public key with that fingerprint was given. "
        "If it is not one of your own keys, treat the records as changed"
    ),
    "signing_key_change_not_declared": "no PROXY_RESUME record here that names the key of the record before it",
}


def printable(value: Any) -> str:
    """A value read from a file, for a terminal: control and other unprintable characters are escaped."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(value))


def describe_chain_breaks(audit_summary: Dict[str, Any], limit: int = 10) -> List[str]:
    """One line per kind of break: where it is first seen and how often."""
    seen: Dict[str, List[int]] = {}
    for item in audit_summary["chain_breaks"]:
        text = _BREAK_TEXTS.get(item["reason"], item["reason"].replace("_", " ")).format(**item)
        seen.setdefault(text, []).append(item["line"])
    lines = []
    for text, places in list(seen.items())[:limit]:
        more = f" (and {len(places) - 1} more)" if len(places) > 1 else ""
        lines.append(f"{f'line {places[0]}: ' if places[0] else ''}{text}{more}")
    return lines


def summarize_oscal(oscal_file_path: Optional[str]) -> Dict[str, Any]:
    """Loads a persisted OSCAL assessment-results artifact (JSON or JSONL), or generates a
    fresh, empty one when no persisted artifact is available."""
    summary: Dict[str, Any] = {
        "source_path": oscal_file_path,
        "result_count": 0,
        "observation_count": 0,
        "raw_artifact": None,
    }

    if not oscal_file_path:
        from llm_shield_proxy.compliance.trace_exporter import DecisionTraceExporter

        artifact_bytes = DecisionTraceExporter().generate_oscal_artifact()
        summary["raw_artifact"] = artifact_bytes
        payload = json.loads(artifact_bytes)
        results = payload.get("assessment-results", {}).get("results", [])
        summary["result_count"] = len(results)
        summary["observation_count"] = sum(len(r.get("observations", [])) for r in results)
        return summary

    path = Path(oscal_file_path)
    if not path.exists():
        summary["error"] = f"OSCAL artifact not found: {oscal_file_path}"
        summary["raw_artifact"] = b"{}"
        return summary

    text = path.read_text(encoding="utf-8").strip()
    records: List[Dict[str, Any]] = []
    try:
        records = [json.loads(text)]
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))

    for rec in records:
        results = rec.get("assessment-results", {}).get("results", [])
        summary["result_count"] += len(results)
        summary["observation_count"] += sum(len(r.get("observations", [])) for r in results)

    summary["raw_artifact"] = text.encode("utf-8") if text else b"{}"
    return summary


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def summarize_redaction_coverage() -> Dict[str, Any]:
    """Snapshot which detector tiers are actually in force at report time.

    An auditor reading a compliance pack has no way to tell a configured control from an
    active one. Tier 3 name redaction is the case that matters: it requires a loaded ONNX
    model and there is no heuristic fallback, so a deployment can declare PERSON in its
    policy and redact no names at all. The pack states that rather than leaving it to be
    inferred from the absence of PERSON events.
    """
    try:
        from llm_shield_proxy.engines.pii_engine import pii_engine

        return pii_engine.describe_ner_coverage()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not read PII engine NER coverage for the report: %s", type(exc).__name__)
        return {"name_redaction_active": None, "error": type(exc).__name__}


# What was established about an audit chain, worst case last. Continuity (every hash follows
# from the record before it) says nothing about who wrote the records: the hash has no key.
CHAIN_VERIFIED = "verified"
CHAIN_CONTINUITY_ONLY = "continuity_only"
CHAIN_BROKEN = "broken"
CHAIN_NOT_CHECKED = "not_checked"
# Breaks that say something was not supplied, not that something was changed.
_NOT_GIVEN = {"unanchored_chain_start", "non_initial_sequence_start", "public_key_fingerprint_mismatch"}


def audit_chain_status(audit_summary: Dict[str, Any]) -> str:
    """One of the CHAIN_ values for a `verify_worm_log` summary."""
    if audit_summary["chain_valid"] is None:
        return CHAIN_NOT_CHECKED
    if audit_summary["authenticity_verified"]:
        return CHAIN_VERIFIED
    if audit_summary["chain_valid"]:
        return CHAIN_CONTINUITY_ONLY
    # A key was given and no record at all is signed: there is nothing to check it against.
    nothing_signed = audit_summary["unsigned_events"] == audit_summary["total_events"] > 0
    if nothing_signed and all(item["reason"] == "unsigned_record" for item in audit_summary["chain_breaks"]):
        return CHAIN_CONTINUITY_ONLY
    return CHAIN_BROKEN


def set_audit_chain_status(audit_summary: Dict[str, Any]) -> None:
    """Add `chain_status` to a summary a command writes out, where `chain_valid: true` means
    that the signatures were checked too."""
    audit_summary["chain_status"] = audit_chain_status(audit_summary)
    if audit_summary["chain_valid"] and audit_summary["chain_status"] != CHAIN_VERIFIED:
        audit_summary["chain_valid"] = None


def describe_audit_chain(audit_summary: Dict[str, Any]) -> str:
    """The chain's status in words, for the command's output and SUMMARY.md."""
    status = audit_summary["chain_status"]
    if status == CHAIN_VERIFIED:
        return "VALID (hash chain and Ed25519 signatures verified with the supplied public key)"
    reasons = {item["reason"] for item in audit_summary["chain_breaks"]}
    # A chain that starts with no link at record 1 is not a rotated file.
    rotated = "non_initial_sequence_start" in reasons or "unanchored_chain_start" not in reasons
    # A log somebody else wrote from the first record to the last looks like this, not like a rotation.
    if status == CHAIN_BROKEN and audit_summary["signatures_unverified"] and not audit_summary["signatures_valid"]:
        return "TAMPER / DISCONTINUITY DETECTED: not one record of this file is signed by a key that was given"
    if status == CHAIN_BROKEN and reasons <= _NOT_GIVEN and rotated:
        return "NOT VERIFIED: the log continues records, or is signed with a key, that were not given"
    if status == CHAIN_BROKEN:
        return "TAMPER / DISCONTINUITY DETECTED"
    if status == CHAIN_NOT_CHECKED:
        return "NOT VERIFIED (audit log not found)" if audit_summary.get("error") else "N/A (no audit log provided)"
    why = (
        "the records are not signed"
        if audit_summary["unsigned_events"] == audit_summary["total_events"]
        else "no public key was supplied to check the signatures"
    )
    return f"NOT VERIFIED: continuity only ({why}, so this does not show who wrote the records)"


def _render_markdown_summary(
    framework: str,
    audit_summary: Dict[str, Any],
    oscal_summary: Dict[str, Any],
    checksums: Dict[str, str],
    generated_at: str,
    redaction_coverage: Optional[Dict[str, Any]] = None,
) -> str:
    meta = _FRAMEWORK_NARRATIVES[framework]
    lines = [
        f"# {meta['title']}",
        "",
        f"**Generated:** {generated_at}  ",
        f"**Framework reference:** {meta['reference']}  ",
        "**Generator:** `llm-shield-proxy compliance-report`",
        "",
        "## Summary",
        "",
        meta["narrative"],
        "",
        *(
            ["**The signatures of the audit log in this pack were not verified.** See the status below.", ""]
            if audit_summary["chain_status"] == CHAIN_CONTINUITY_ONLY
            else []
        ),
        "## Hash-Chained Audit Evidence",
        "",
        f"- Source: `{audit_summary.get('source_path') or 'not provided'}`",
        f"- Total events: {audit_summary['total_events']}",
        f"- Audit chain: **{describe_audit_chain(audit_summary)}**",
        (
            f"- Ed25519 signature verification: "
            f"{'performed' if audit_summary['signature_checked'] else 'not performed (no --pubkey-file supplied)'}"
        ),
    ]
    if audit_summary["signature_checked"]:
        lines.append(f"  - Valid signatures: {audit_summary['signatures_valid']}")
        lines.append(f"  - Invalid signatures: {audit_summary['signatures_invalid']}")
    lines.append(f"- Unsigned events: {audit_summary['unsigned_events']}")
    if audit_summary["chain_breaks"]:
        lines.append(
            f"- ⚠ {len(audit_summary['chain_breaks'])} integrity issue(s) detected "
            "— see `audit_chain_breaks.json`"
        )
    if audit_summary.get("first_timestamp"):
        lines.append(f"- Window: {audit_summary['first_timestamp']} → {audit_summary['last_timestamp']}")

    if audit_summary["event_counts"]:
        lines.append("")
        lines.append("| Event Type | Count |")
        lines.append("| :--- | ---: |")
        for event, count in sorted(audit_summary["event_counts"].items()):
            lines.append(f"| {event} | {count} |")

    coverage = redaction_coverage or {}
    if coverage:
        lines += ["", "## Redaction Coverage In Force", ""]
        if coverage.get("name_redaction_active") is None:
            lines.append(
                "- Name (PERSON) redaction: **UNKNOWN** "
                f"(engine state unavailable: `{coverage.get('error', 'unspecified')}`)"
            )
        elif coverage["name_redaction_active"]:
            sources = []
            if coverage.get("model_loaded", True):
                sources.append(f"Tier 3 ONNX NER model loaded from `{coverage.get('model_path')}`")
            if coverage.get("plugin"):
                sources.append(f"name-detection service at `{coverage['plugin'].get('url')}`")
            lines.append(f"- Name (PERSON) redaction: **ACTIVE** ({'; '.join(sources)})")
        else:
            lines.append("- Name (PERSON) redaction: **NOT ACTIVE**")
            lines.append(
                "  - No Tier 3 ONNX NER model is loaded and no name-detection service "
                "(NER_PLUGIN_URL) is set, and this build has no heuristic name fallback. "
                "No PERSON span is produced for any request."
            )
            if coverage.get("profiles_expecting_ner"):
                lines.append(
                    "  - Policy profile(s) declaring Tier 3 entities and receiving none: "
                    + ", ".join(f"`{name}`" for name in coverage["profiles_expecting_ner"])
                )
            lines.append(
                "  - Structured identifiers (Tier 1) and high-entropy secrets (Tier 2) are "
                "unaffected. Personal names in free text are not redacted."
            )

    oscal_source_label = oscal_summary.get("source_path") or "generated fresh (no persisted OSCAL artifact provided)"
    if oscal_summary.get("error"):
        oscal_source_label = f"{oscal_source_label} (NOT FOUND: no results were read)"
    lines += [
        "",
        "## NIST OSCAL Assessment Results",
        "",
        f"- Source: `{oscal_source_label}`",
        f"- Assessment result sets: {oscal_summary['result_count']}",
        f"- Observations: {oscal_summary['observation_count']}",
        "",
        "## File Integrity Manifest (SHA-256)",
        "",
        "| File | SHA-256 |",
        "| :--- | :--- |",
    ]
    for fname, digest in sorted(checksums.items()):
        lines.append(f"| {fname} | `{digest}` |")

    lines += [
        "",
        "---",
        "*This pack was generated automatically from proxy-side artifacts. Chain of custody is*",
        "*anchored by the SHA-256 hash chain and, where signed, the Ed25519 receipts documented above.*",
    ]
    return "\n".join(lines) + "\n"


def generate_compliance_pack(
    framework: str,
    out_path: str,
    audit_log_path: Optional[str] = None,
    oscal_file_path: Optional[str] = None,
    pubkey_file_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds an auditor-deliverable .zip compliance pack for the given framework."""
    if framework not in _FRAMEWORK_NARRATIVES:
        raise ValueError(f"Unsupported framework '{framework}'. Choose one of {SUPPORTED_FRAMEWORKS}.")

    pubkey_pem = Path(pubkey_file_path).read_text(encoding="utf-8") if pubkey_file_path else None

    audit_summary = verify_worm_log(audit_log_path, pubkey_pem)
    set_audit_chain_status(audit_summary)
    oscal_summary = summarize_oscal(oscal_file_path)
    redaction_coverage = summarize_redaction_coverage()

    generated_at = datetime.now(timezone.utc).isoformat()
    oscal_bytes = oscal_summary.pop("raw_artifact", None) or b"{}"

    audit_chain_breaks_bytes = json.dumps(audit_summary["chain_breaks"], indent=2, sort_keys=True).encode("utf-8")
    audit_summary_bytes = json.dumps(audit_summary, indent=2, sort_keys=True, default=str).encode("utf-8")

    checksums: Dict[str, str] = {
        "oscal_assessment_results.json": hashlib.sha256(oscal_bytes).hexdigest(),
        "audit_summary.json": hashlib.sha256(audit_summary_bytes).hexdigest(),
        "audit_chain_breaks.json": hashlib.sha256(audit_chain_breaks_bytes).hexdigest(),
    }
    audit_log_file = Path(audit_log_path) if audit_log_path else None
    if audit_log_file and audit_log_file.exists():
        checksums["source_audit_log.jsonl"] = _sha256_file(audit_log_file)

    markdown = _render_markdown_summary(
        framework, audit_summary, oscal_summary, checksums, generated_at, redaction_coverage
    )

    out = Path(out_path)
    if out.parent != Path(""):
        out.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SUMMARY.md", markdown)
        zf.writestr("oscal_assessment_results.json", oscal_bytes)
        zf.writestr("audit_summary.json", audit_summary_bytes)
        zf.writestr("audit_chain_breaks.json", audit_chain_breaks_bytes)
        zf.writestr(
            "redaction_coverage.json", json.dumps(redaction_coverage, indent=2, sort_keys=True, default=str)
        )
        zf.writestr("checksums.sha256.json", json.dumps(checksums, indent=2, sort_keys=True))
        if audit_log_file and audit_log_file.exists():
            zf.write(audit_log_file, arcname="source_audit_log.jsonl")

    return {
        "out_path": str(out),
        "audit_summary": audit_summary,
        "oscal_summary": oscal_summary,
        "redaction_coverage": redaction_coverage,
        "checksums": checksums,
    }
