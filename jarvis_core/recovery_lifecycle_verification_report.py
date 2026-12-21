"""Canonical, repeatable audit reports for recovery lifecycle verification."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_lifecycle_verifier import (
    RecoveryLifecycleVerificationDisposition,
    verify_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.monotonic_reference import ReferenceRejected

REPORT_FORMAT = "jarvis-recovery-lifecycle-verification-report"
REPORT_SCHEMA_VERSION = "0.1"
MAX_REPORT_BYTES = 3_000_000
_CHECK_IDS = (
    "snapshot_structure_and_digest",
    "recovery_plan_bundle",
    "lifecycle_state_binding",
    "lifecycle_event_history",
    "external_pin_consistency",
    "external_pin_authentication",
    "execution_authorization",
)


def _verification_projection(result):
    return {
        "disposition": result.disposition.value,
        "evidence_valid": result.evidence_valid,
        "snapshot_digest": result.snapshot_digest,
        "plan_digest": result.plan_digest,
        "lifecycle_id": result.lifecycle_id,
        "lifecycle_state": result.lifecycle_state,
        "lifecycle_state_version": result.lifecycle_state_version,
        "pin_disposition": result.pin_disposition,
        "pin_authenticated_by_engine": result.pin_authenticated_by_engine,
        "detail": result.detail,
    }


def _checks(result):
    if result.evidence_valid:
        return [
            {"check_id": "snapshot_structure_and_digest", "status": "passed", "detail": "canonical snapshot validated"},
            {"check_id": "recovery_plan_bundle", "status": "passed", "detail": "embedded recovery-plan bundle validated"},
            {"check_id": "lifecycle_state_binding", "status": "passed", "detail": "lifecycle identity and state match exported history"},
            {"check_id": "lifecycle_event_history", "status": "passed", "detail": "retained lifecycle event chain validated"},
            {"check_id": "external_pin_consistency", "status": "passed", "detail": "pin classification is internally consistent"},
            {"check_id": "external_pin_authentication", "status": "not_performed", "detail": "provider authentication and freshness are outside this verifier"},
            {"check_id": "execution_authorization", "status": "not_performed", "detail": "verification does not grant execution permission"},
        ]
    return [
        {"check_id": "snapshot_structure_and_digest", "status": "failed", "detail": result.detail},
        {"check_id": "recovery_plan_bundle", "status": "not_performed", "detail": "snapshot validation failed before bundle acceptance"},
        {"check_id": "lifecycle_state_binding", "status": "not_performed", "detail": "snapshot validation failed"},
        {"check_id": "lifecycle_event_history", "status": "not_performed", "detail": "snapshot validation failed"},
        {"check_id": "external_pin_consistency", "status": "not_performed", "detail": "snapshot validation failed"},
        {"check_id": "external_pin_authentication", "status": "not_performed", "detail": "not implemented by this verifier"},
        {"check_id": "execution_authorization", "status": "not_performed", "detail": "not implemented by this verifier"},
    ]


def build_recovery_lifecycle_verification_report(snapshot_payload: bytes) -> bytes:
    """Build a deterministic report embedding the exact snapshot for replay."""
    if not isinstance(snapshot_payload, bytes) or not snapshot_payload:
        raise ReferenceRejected("snapshot payload must be non-empty bytes")
    result = verify_recovery_lifecycle_evidence_snapshot(snapshot_payload)
    body = {
        "format": REPORT_FORMAT,
        "schema_version": REPORT_SCHEMA_VERSION,
        "evidence_snapshot_b64": base64.b64encode(snapshot_payload).decode("ascii"),
        "evidence_input_digest": sha256_digest(snapshot_payload),
        "verification": _verification_projection(result),
        "checks": _checks(result),
        "limitations": [
            "report digest is unkeyed and is not a signature or trusted timestamp",
            "external pin authentication, transport identity, nonce single-use, and freshness are not verified",
            "a valid report is not execution authorization",
            "local SQLite history is not independently rollback-resistant",
        ],
    }
    envelope = {
        **body,
        "report_digest": sha256_digest(canonical_json(body).encode("utf-8")),
    }
    encoded = canonical_json(envelope).encode("utf-8")
    if len(encoded) > MAX_REPORT_BYTES:
        raise ReferenceRejected("verification report exceeds size limit")
    return encoded


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def verify_recovery_lifecycle_verification_report(payload: bytes) -> bool:
    """Recompute report digest and rerun verification against its embedded snapshot."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_REPORT_BYTES:
        raise ReferenceRejected("verification report payload is invalid")
    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        if canonical_json(decoded).encode("utf-8") != payload:
            raise ValueError("report is not canonical JSON")
        required = {
            "format", "schema_version", "evidence_snapshot_b64",
            "evidence_input_digest", "verification", "checks", "limitations",
            "report_digest",
        }
        if not isinstance(decoded, dict) or set(decoded) != required:
            raise ValueError("report fields are invalid")
        if decoded["format"] != REPORT_FORMAT or decoded["schema_version"] != REPORT_SCHEMA_VERSION:
            raise ValueError("unsupported report format or schema")
        body = {key: value for key, value in decoded.items() if key != "report_digest"}
        expected_digest = sha256_digest(canonical_json(body).encode("utf-8"))
        if decoded["report_digest"] != expected_digest:
            raise ValueError("report digest mismatch")
        snapshot_text = decoded["evidence_snapshot_b64"]
        if not isinstance(snapshot_text, str):
            raise ValueError("embedded snapshot must be base64 text")
        snapshot = base64.b64decode(snapshot_text, validate=True)
        if sha256_digest(snapshot) != decoded["evidence_input_digest"]:
            raise ValueError("evidence input digest mismatch")
        result = verify_recovery_lifecycle_evidence_snapshot(snapshot)
        if decoded["verification"] != _verification_projection(result):
            raise ValueError("verification result does not match embedded evidence")
        if decoded["checks"] != _checks(result):
            raise ValueError("check results do not match verification result")
        if decoded["limitations"] != [
            "report digest is unkeyed and is not a signature or trusted timestamp",
            "external pin authentication, transport identity, nonce single-use, and freshness are not verified",
            "a valid report is not execution authorization",
            "local SQLite history is not independently rollback-resistant",
        ]:
            raise ValueError("report limitations are invalid")
        return True
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, KeyError) as exc:
        raise ReferenceRejected("verification report is malformed or inconsistent") from exc
