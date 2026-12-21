"""Canonical recovery lifecycle evidence snapshots (local prototype).

Snapshots combine the registered recovery-plan bundle, lifecycle state,
verified local event history, and a caller-supplied external-pin observation.
The digest is unkeyed and provides corruption detection, not authenticity.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from jarvis_core.monotonic_reference import MonotonicReference, ReferenceRejected
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_plan_bundle import import_recovery_plan_bundle
from jarvis_core.recovery_plan_lifecycle_audit import (
    LifecyclePinAuditDisposition,
    LifecyclePinAuditReport,
    audit_recovery_plan_lifecycle_pin,
)
from jarvis_core.sqlite_recovery_plan_lifecycle import (
    RecoveryPlanLifecycleError,
    SQLiteRecoveryPlanLifecycleStore,
)

SNAPSHOT_FORMAT = "jarvis-recovery-plan-lifecycle-evidence"
SNAPSHOT_SCHEMA_VERSION = "0.1"
MAX_SNAPSHOT_BYTES = 2_097_152


@dataclass(frozen=True)
class ImportedRecoveryLifecycleSnapshot:
    snapshot: dict
    snapshot_digest: str


def _reference_payload(reference: MonotonicReference | None) -> dict | None:
    if reference is None:
        return None
    if not isinstance(reference, MonotonicReference):
        raise ReferenceRejected("external reference has an unsupported type")
    return {
        "repository_instance_id": reference.repository_instance_id,
        "generation": reference.generation,
        "head_sequence": reference.head_sequence,
        "head_digest": reference.head_digest,
        "key_id": reference.key_id,
        "key_fingerprint": reference.key_fingerprint,
        "record_version": reference.record_version,
    }


def _report_payload(report: LifecyclePinAuditReport) -> dict:
    return {
        "disposition": report.disposition.value,
        "plan_digest": report.plan_digest,
        "local_sequence": report.local_sequence,
        "pinned_sequence": report.pinned_sequence,
        "local_head_digest": report.local_head_digest,
        "pinned_head_digest": report.pinned_head_digest,
        "requires_pin_advance": report.requires_pin_advance,
        "detail": report.detail,
    }


def _audit_from_payload(reference_payload, export, absence_authenticated):
    reference = None
    if reference_payload is not None:
        if not isinstance(reference_payload, dict) or set(reference_payload) != {
            "repository_instance_id", "generation", "head_sequence", "head_digest",
            "key_id", "key_fingerprint", "record_version",
        }:
            raise ReferenceRejected("snapshot external reference fields are invalid")
        try:
            reference = MonotonicReference(**reference_payload)
        except (TypeError, ValueError) as exc:
            raise ReferenceRejected("snapshot external reference is invalid") from exc
    if type(absence_authenticated) is not bool:
        raise ReferenceRejected("absence_authenticated must be boolean")
    return audit_recovery_plan_lifecycle_pin(
        reference, export, absence_authenticated=absence_authenticated,
    )


def _snapshot_body(store, plan_digest, reference, absence_authenticated):
    if not isinstance(store, SQLiteRecoveryPlanLifecycleStore):
        raise ReferenceRejected("unsupported lifecycle store")
    if type(absence_authenticated) is not bool:
        raise ReferenceRejected("absence_authenticated must be boolean")
    record = store.get(plan_digest)
    if record is None:
        raise ReferenceRejected("unknown recovery-plan lifecycle")
    if not store.verify_event_history(plan_digest):
        raise ReferenceRejected("lifecycle event history failed verification")
    try:
        imported_bundle = import_recovery_plan_bundle(record.bundle)
        export = store.export_event_history_chain(plan_digest)
    except (RecoveryPlanLifecycleError, ReferenceRejected) as exc:
        raise ReferenceRejected("lifecycle evidence could not be assembled") from exc
    if imported_bundle.plan_digest != record.plan_digest or export["plan_digest"] != record.plan_digest:
        raise ReferenceRejected("recovery plan and lifecycle identity mismatch")
    ref_payload = _reference_payload(reference)
    report = audit_recovery_plan_lifecycle_pin(
        reference, export, absence_authenticated=absence_authenticated,
    )
    if report.disposition is LifecyclePinAuditDisposition.INVALID_LOCAL_EXPORT:
        raise ReferenceRejected("lifecycle pin audit rejected local evidence")
    return {
        "format": SNAPSHOT_FORMAT,
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "recovery_plan_bundle_b64": base64.b64encode(record.bundle).decode("ascii"),
        "plan_digest": record.plan_digest,
        "lifecycle": {
            "lifecycle_id": record.lifecycle_id,
            "state": record.state.value,
            "state_version": record.state_version,
            "registered_at": record.registered_at,
            "updated_at": record.updated_at,
        },
        "lifecycle_history": export,
        "external_reference": ref_payload,
        "absence_authenticated": absence_authenticated,
        "pin_audit": _report_payload(report),
    }


def build_recovery_lifecycle_evidence_snapshot(
    store: SQLiteRecoveryPlanLifecycleStore,
    plan_digest: str,
    *,
    reference: MonotonicReference | None = None,
    absence_authenticated: bool = False,
) -> bytes:
    """Build a deterministic, read-only evidence snapshot from current local state."""
    body = _snapshot_body(store, plan_digest, reference, absence_authenticated)
    envelope = {
        **body,
        "snapshot_digest": sha256_digest(canonical_json(body).encode("utf-8")),
    }
    payload = canonical_json(envelope).encode("utf-8")
    if len(payload) > MAX_SNAPSHOT_BYTES:
        raise ReferenceRejected("recovery lifecycle evidence snapshot exceeds size limit")
    return payload


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def import_recovery_lifecycle_evidence_snapshot(payload: bytes) -> ImportedRecoveryLifecycleSnapshot:
    """Validate canonical structure, bundle linkage, event chain, and audit projection."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_SNAPSHOT_BYTES:
        raise ReferenceRejected("recovery lifecycle snapshot payload is invalid")
    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        if canonical_json(decoded).encode("utf-8") != payload:
            raise ValueError("snapshot is not canonical JSON")
        required = {
            "format", "schema_version", "recovery_plan_bundle_b64", "plan_digest",
            "lifecycle", "lifecycle_history", "external_reference",
            "absence_authenticated", "pin_audit", "snapshot_digest",
        }
        if not isinstance(decoded, dict) or set(decoded) != required:
            raise ValueError("snapshot fields are invalid")
        if decoded["format"] != SNAPSHOT_FORMAT or decoded["schema_version"] != SNAPSHOT_SCHEMA_VERSION:
            raise ValueError("unsupported snapshot format or schema")
        digest = decoded["snapshot_digest"]
        body = {key: value for key, value in decoded.items() if key != "snapshot_digest"}
        if not isinstance(digest, str) or digest != sha256_digest(canonical_json(body).encode("utf-8")):
            raise ValueError("snapshot digest mismatch")

        encoded_bundle = decoded["recovery_plan_bundle_b64"]
        if not isinstance(encoded_bundle, str):
            raise ValueError("recovery plan bundle must be base64 text")
        bundle = base64.b64decode(encoded_bundle, validate=True)
        imported_bundle = import_recovery_plan_bundle(bundle)
        if imported_bundle.plan_digest != decoded["plan_digest"]:
            raise ValueError("recovery plan bundle digest mismatch")

        lifecycle = decoded["lifecycle"]
        if not isinstance(lifecycle, dict) or set(lifecycle) != {
            "lifecycle_id", "state", "state_version", "registered_at", "updated_at",
        }:
            raise ValueError("lifecycle snapshot fields are invalid")
        export = decoded["lifecycle_history"]
        if not isinstance(export, dict) or (
            export.get("plan_digest") != decoded["plan_digest"]
            or export.get("lifecycle_id") != lifecycle["lifecycle_id"]
            or export.get("state") != lifecycle["state"]
            or export.get("state_version") != lifecycle["state_version"]
            or export.get("registered_at") != lifecycle["registered_at"]
            or export.get("updated_at") != lifecycle["updated_at"]
        ):
            raise ValueError("lifecycle snapshot and history disagree")
        report = _audit_from_payload(
            decoded["external_reference"], export, decoded["absence_authenticated"],
        )
        if _report_payload(report) != decoded["pin_audit"]:
            raise ValueError("pin audit projection does not match snapshot evidence")
        if report.disposition is LifecyclePinAuditDisposition.INVALID_LOCAL_EXPORT:
            raise ValueError("lifecycle history is invalid")
        return ImportedRecoveryLifecycleSnapshot(snapshot=decoded, snapshot_digest=digest)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, KeyError) as exc:
        raise ReferenceRejected("recovery lifecycle evidence snapshot is malformed") from exc


def verify_recovery_lifecycle_snapshot_against_current(
    payload: bytes,
    store: SQLiteRecoveryPlanLifecycleStore,
    plan_digest: str,
    *,
    reference: MonotonicReference | None = None,
    absence_authenticated: bool = False,
) -> bool:
    """Require byte-for-byte equality with a freshly rebuilt local evidence snapshot."""
    import_recovery_lifecycle_evidence_snapshot(payload)
    current = build_recovery_lifecycle_evidence_snapshot(
        store, plan_digest, reference=reference,
        absence_authenticated=absence_authenticated,
    )
    return payload == current
