"""Portable human review record bound to a decision-history governance audit."""
from __future__ import annotations

import base64
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit,
)

DECISION_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-decision-governance-audit-decision"
DECISION_SCHEMA_VERSION = "0.1"
MAX_DECISION_BYTES = 96 * 1024 * 1024
DECISIONS = {
    "ACKNOWLEDGE_FINDINGS",
    "REQUEST_MORE_EVIDENCE",
    "RETAIN_DIVERGENT_HISTORIES",
    "KEEP_HISTORIES_SEPARATE",
    "CLOSE_REVIEW_WITHOUT_RESOLUTION",
}


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(ValueError):
    """Decision-history governance audit decision evidence is invalid."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
        f"non-finite JSON value: {value}"
    )


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _validate_fields(decision, reviewer_label, decided_at, rationale):
    if not isinstance(decision, str) or decision not in DECISIONS:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "unsupported review decision"
        )
    if (not isinstance(reviewer_label, str) or not reviewer_label.strip()
            or len(reviewer_label) > 160):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "reviewer label must be non-empty and bounded"
        )
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 8000:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "rationale must be non-empty and bounded"
        )
    if not isinstance(decided_at, str) or not decided_at or len(decided_at) > 64:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "decision timestamp must be timezone-aware ISO-8601"
        )
    try:
        parsed = datetime.fromisoformat(decided_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "invalid decision timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "decision timestamp must include timezone"
        )
    return {
        "decision": decision,
        "reviewer_label": reviewer_label.strip(),
        "decided_at": decided_at,
        "rationale": rationale.strip(),
    }


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
    audit_payload: bytes,
    *,
    decision: str,
    reviewer_label: str,
    decided_at: str,
    rationale: str,
) -> bytes:
    """Capture a review disposition; it is neither identity proof nor recovery authority."""
    if not isinstance(audit_payload, bytes) or not audit_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "audit payload must be non-empty bytes"
        )
    if len(audit_payload) > MAX_DECISION_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "audit payload exceeds size limit"
        )
    try:
        # Reject malformed caller metadata before replaying the embedded audit.
        fields = _validate_fields(decision, reviewer_label, decided_at, rationale)
        audit = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            audit_payload
        )
    except ValueError as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "governance audit evidence failed verification"
        ) from exc
    body = {
        "format": DECISION_FORMAT,
        "schema_version": DECISION_SCHEMA_VERSION,
        "audit_payload_b64": base64.b64encode(audit_payload).decode("ascii"),
        "audit_digest": audit["audit_digest"],
        "audit_disposition": audit["disposition"],
        "history_count": audit["history_count"],
        "comparison_count": audit["comparison_count"],
        "missing_pair_count": audit["missing_pair_count"],
        "human_review_required": audit["human_review_required"],
        **fields,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "this record captures caller-supplied reviewer label, timestamp, and decision text only",
            "reviewer identity and decision authority are not authenticated",
            "the timestamp is timezone-aware syntax, not trusted time",
            "the embedded audit covers only the exact histories and comparisons supplied",
            "this decision does not select an authoritative history, merge or modify histories, or authorize or execute recovery",
        ],
    }
    record = {**body, "decision_record_digest": _digest(body)}
    payload = canonical_json(record).encode("utf-8")
    if len(payload) > MAX_DECISION_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "decision record exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
    payload: bytes,
) -> dict:
    """Replay the embedded audit and verify all decision bindings."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_DECISION_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "decision payload size/type invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "audit_payload_b64", "audit_digest",
            "audit_disposition", "history_count", "comparison_count", "missing_pair_count",
            "human_review_required", "decision", "reviewer_label", "decided_at",
            "rationale", "reviewer_identity_authenticated", "decision_authority_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_history_selected", "histories_merged", "source_history_modified",
            "recovery_authorized", "recovery_executed", "limitations",
            "decision_record_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
                "decision record schema mismatch"
            )
        if value["format"] != DECISION_FORMAT or value["schema_version"] != DECISION_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
                "unsupported decision record format"
            )
        # Validate caller-controlled decision metadata before decoding or replaying
        # the potentially large nested audit evidence.
        fields = _validate_fields(
            value["decision"], value["reviewer_label"], value["decided_at"], value["rationale"]
        )
        if not isinstance(value["audit_payload_b64"], str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
                "embedded audit payload must be Base64 text"
            )
        audit_payload = base64.b64decode(value["audit_payload_b64"], validate=True)
        audit = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            audit_payload
        )
        body = {
            "format": DECISION_FORMAT,
            "schema_version": DECISION_SCHEMA_VERSION,
            "audit_payload_b64": value["audit_payload_b64"],
            "audit_digest": audit["audit_digest"],
            "audit_disposition": audit["disposition"],
            "history_count": audit["history_count"],
            "comparison_count": audit["comparison_count"],
            "missing_pair_count": audit["missing_pair_count"],
            "human_review_required": audit["human_review_required"],
            **fields,
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "trusted_time_established": False,
            "external_custody_authenticated": False,
            "authoritative_history_selected": False,
            "histories_merged": False,
            "source_history_modified": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [
                "this record captures caller-supplied reviewer label, timestamp, and decision text only",
                "reviewer identity and decision authority are not authenticated",
                "the timestamp is timezone-aware syntax, not trusted time",
                "the embedded audit covers only the exact histories and comparisons supplied",
                "this decision does not select an authoritative history, merge or modify histories, or authorize or execute recovery",
            ],
        }
        rebuilt = {**body, "decision_record_digest": _digest(body)}
        if rebuilt != value or canonical_json(value).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
                "decision record binding, digest, or canonical form mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError(
            "invalid decision-history governance audit decision evidence"
        ) from exc
    return {
        "verified": True,
        "decision": value["decision"],
        "reviewer_label": value["reviewer_label"],
        "audit_disposition": value["audit_disposition"],
        "history_count": value["history_count"],
        "comparison_count": value["comparison_count"],
        "missing_pair_count": value["missing_pair_count"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "decision_record_digest": value["decision_record_digest"],
    }
