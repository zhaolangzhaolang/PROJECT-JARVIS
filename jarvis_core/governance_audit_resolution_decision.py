"""Portable, offline-verifiable human decision records for governance audits."""
from __future__ import annotations

import base64
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_resolution_lifecycle_audit import (
    verify_governance_audit_resolution_lifecycle_audit,
)

DECISION_FORMAT = "jarvis-governance-audit-resolution-decision"
DECISION_SCHEMA_VERSION = "0.1"
MAX_DECISION_BYTES = 64 * 1024 * 1024
DECISIONS = {
    "ACKNOWLEDGE_FINDINGS",
    "REQUEST_MORE_EVIDENCE",
    "RETAIN_BOTH_AND_ESCALATE",
    "KEEP_HISTORIES_SEPARATE",
    "CLOSE_REVIEW_WITHOUT_RESOLUTION",
}


class GovernanceAuditResolutionDecisionError(ValueError):
    """Portable governance decision record is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _validate_decision_fields(decision, reviewer_label, decided_at, rationale):
    if not isinstance(decision, str) or decision not in DECISIONS:
        raise GovernanceAuditResolutionDecisionError("unsupported decision")
    if not isinstance(reviewer_label, str) or not reviewer_label.strip() or len(reviewer_label) > 160:
        raise GovernanceAuditResolutionDecisionError("reviewer label must be non-empty and bounded")
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 8000:
        raise GovernanceAuditResolutionDecisionError("rationale must be non-empty and bounded")
    if not isinstance(decided_at, str) or not decided_at:
        raise GovernanceAuditResolutionDecisionError("decided_at must be timezone-aware ISO-8601")
    try:
        parsed = datetime.fromisoformat(decided_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceAuditResolutionDecisionError("invalid decision timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceAuditResolutionDecisionError("decision timestamp must include timezone")
    return {
        "decision": decision,
        "reviewer_label": reviewer_label.strip(),
        "decided_at": decided_at,
        "rationale": rationale.strip(),
    }


def build_governance_audit_resolution_decision(
    audit_payload: bytes,
    *,
    decision: str,
    reviewer_label: str,
    decided_at: str,
    rationale: str,
) -> bytes:
    """Create a portable record of a supplied human decision, not an authorization."""
    if not isinstance(audit_payload, bytes) or not audit_payload:
        raise GovernanceAuditResolutionDecisionError("audit payload must be non-empty bytes")
    if len(audit_payload) > MAX_DECISION_BYTES:
        raise GovernanceAuditResolutionDecisionError("audit payload exceeds size limit")
    try:
        audit = verify_governance_audit_resolution_lifecycle_audit(audit_payload)
        fields = _validate_decision_fields(decision, reviewer_label, decided_at, rationale)
    except ValueError as exc:
        if isinstance(exc, GovernanceAuditResolutionDecisionError):
            raise
        raise GovernanceAuditResolutionDecisionError("audit evidence failed verification") from exc
    body = {
        "format": DECISION_FORMAT,
        "schema_version": DECISION_SCHEMA_VERSION,
        "audit_payload_b64": base64.b64encode(audit_payload).decode("ascii"),
        "audit_digest": audit["audit_digest"],
        "audit_disposition": audit["disposition"],
        "bundle_count": audit["bundle_count"],
        "comparison_count": audit["comparison_count"],
        **fields,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_device_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "this record captures supplied human decision text only",
            "reviewer identity and decision authority are not authenticated",
            "the timestamp is timezone-aware syntax, not trusted time",
            "the embedded audit covers only its exact supplied evidence inventory",
            "this decision does not select an authoritative device, merge histories, or authorize or execute recovery",
        ],
    }
    record = {**body, "decision_record_digest": _digest(body)}
    payload = canonical_json(record).encode("utf-8")
    if len(payload) > MAX_DECISION_BYTES:
        raise GovernanceAuditResolutionDecisionError("decision record exceeds size limit")
    return payload


def verify_governance_audit_resolution_decision(payload: bytes) -> dict:
    """Replay embedded audit and decision binding without external services or mutation."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_DECISION_BYTES:
        raise GovernanceAuditResolutionDecisionError("decision payload size/type invalid")
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "audit_payload_b64", "audit_digest",
            "audit_disposition", "bundle_count", "comparison_count", "decision",
            "reviewer_label", "decided_at", "rationale",
            "reviewer_identity_authenticated", "decision_authority_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_device_selected", "histories_merged", "recovery_authorized",
            "recovery_executed", "limitations", "decision_record_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceAuditResolutionDecisionError("decision record schema mismatch")
        if value["format"] != DECISION_FORMAT or value["schema_version"] != DECISION_SCHEMA_VERSION:
            raise GovernanceAuditResolutionDecisionError("unsupported decision record format")
        audit_payload = base64.b64decode(value["audit_payload_b64"], validate=True)
        audit = verify_governance_audit_resolution_lifecycle_audit(audit_payload)
        fields = _validate_decision_fields(
            value["decision"], value["reviewer_label"], value["decided_at"], value["rationale"]
        )
        body = {
            key: item for key, item in value.items()
            if key != "decision_record_digest"
        }
        expected = {
            "format": DECISION_FORMAT,
            "schema_version": DECISION_SCHEMA_VERSION,
            "audit_payload_b64": base64.b64encode(audit_payload).decode("ascii"),
            "audit_digest": audit["audit_digest"],
            "audit_disposition": audit["disposition"],
            "bundle_count": audit["bundle_count"],
            "comparison_count": audit["comparison_count"],
            **fields,
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "trusted_time_established": False,
            "external_custody_authenticated": False,
            "authoritative_device_selected": False,
            "histories_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [
                "this record captures supplied human decision text only",
                "reviewer identity and decision authority are not authenticated",
                "the timestamp is timezone-aware syntax, not trusted time",
                "the embedded audit covers only its exact supplied evidence inventory",
                "this decision does not select an authoritative device, merge histories, or authorize or execute recovery",
            ],
        }
        if body != expected or _digest(body) != value["decision_record_digest"]:
            raise GovernanceAuditResolutionDecisionError("decision binding or digest mismatch")
        if canonical_json(value).encode("utf-8") != payload:
            raise GovernanceAuditResolutionDecisionError("decision record is not canonical JSON")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceAuditResolutionDecisionError):
            raise
        raise GovernanceAuditResolutionDecisionError("invalid decision record evidence") from exc
    return {
        "verified": True,
        "decision_record_digest": value["decision_record_digest"],
        "audit_digest": value["audit_digest"],
        "audit_disposition": value["audit_disposition"],
        "decision": value["decision"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "authoritative_device_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
