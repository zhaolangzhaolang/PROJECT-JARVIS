"""Human review record bound to a cross-device decision-history comparison."""
from __future__ import annotations

import base64
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison,
)

DECISION_RECORD_FORMAT = "jarvis-governance-decision-history-comparison-decision"
DECISION_RECORD_SCHEMA_VERSION = "0.1"
MAX_DECISION_RECORD_BYTES = 96 * 1024 * 1024
DECISIONS = {
    "ACKNOWLEDGE_DIVERGENCE",
    "REQUEST_MORE_EVIDENCE",
    "RETAIN_BOTH_HISTORIES",
    "KEEP_HISTORIES_SEPARATE",
    "CLOSE_REVIEW_WITHOUT_RESOLUTION",
}


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(ValueError):
    """Decision-history comparison decision record is invalid."""


def _digest(value) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
        f"non-finite JSON value: {value}"
    )


def _validate_fields(decision, reviewer_label, decided_at, rationale):
    if not isinstance(decision, str) or decision not in DECISIONS:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "unsupported history comparison decision"
        )
    if not isinstance(reviewer_label, str) or not reviewer_label.strip() or len(reviewer_label) > 160:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "reviewer label must be non-empty and bounded"
        )
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 8000:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "rationale must be non-empty and bounded"
        )
    if not isinstance(decided_at, str) or not decided_at or len(decided_at) > 64:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "decision timestamp must be bounded timezone-aware ISO-8601"
        )
    try:
        parsed = datetime.fromisoformat(decided_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "invalid decision timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "decision timestamp must include timezone"
        )
    return {
        "decision": decision,
        "reviewer_label": reviewer_label.strip(),
        "decided_at": decided_at,
        "rationale": rationale.strip(),
    }


def _body(comparison_payload: bytes, comparison: dict, fields: dict):
    return {
        "format": DECISION_RECORD_FORMAT,
        "schema_version": DECISION_RECORD_SCHEMA_VERSION,
        "comparison_payload_b64": base64.b64encode(comparison_payload).decode("ascii"),
        "comparison_payload_digest": "sha256:" + sha256_digest(comparison_payload),
        "comparison_disposition": comparison["disposition"],
        "left_history_digest": comparison["left_history_digest"],
        "right_history_digest": comparison["right_history_digest"],
        "left_entry_count": comparison["left_entry_count"],
        "right_entry_count": comparison["right_entry_count"],
        "common_prefix_count": comparison["common_prefix_count"],
        "shared_bundle_count": comparison["shared_bundle_count"],
        "left_only_bundle_count": comparison["left_only_bundle_count"],
        "right_only_bundle_count": comparison["right_only_bundle_count"],
        "human_review_required": comparison["human_review_required"],
        **fields,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "history_content_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "reviewer label, timestamp, decision, and rationale are caller-supplied statements",
            "reviewer identity and decision authority are not authenticated",
            "timezone-aware timestamp syntax does not establish trusted time",
            "the embedded comparison covers only the two exact caller-supplied histories",
            "prefix and membership relationships do not establish chronology, freshness, completeness, or authority",
            "this decision record does not select an authoritative history, merge or modify evidence, or authorize or execute recovery",
        ],
    }


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
    comparison_payload: bytes,
    *,
    decision: str,
    reviewer_label: str,
    decided_at: str,
    rationale: str,
) -> bytes:
    """Create a caller-declared review record; it is neither authenticated nor executable."""
    if not isinstance(comparison_payload, bytes) or not comparison_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "comparison payload must be non-empty bytes"
        )
    if len(comparison_payload) > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "comparison payload exceeds decision record size limit"
        )
    encoded_size = 4 * ((len(comparison_payload) + 2) // 3)
    if encoded_size + 4096 > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "embedded comparison and metadata exceed decision record size limit"
        )
    try:
        fields = _validate_fields(decision, reviewer_label, decided_at, rationale)
        comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(
            comparison_payload
        )
    except ValueError as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "decision-history comparison evidence failed verification"
        ) from exc
    body = _body(comparison_payload, comparison, fields)
    payload = canonical_json({**body, "decision_record_digest": _digest(body)}).encode("utf-8")
    if len(payload) > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "decision record exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
    payload: bytes,
) -> dict:
    """Replay the embedded comparison and verify all caller-declared decision bindings."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "decision record payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "comparison_payload_b64", "comparison_payload_digest",
            "comparison_disposition", "left_history_digest", "right_history_digest",
            "left_entry_count", "right_entry_count", "common_prefix_count",
            "shared_bundle_count", "left_only_bundle_count", "right_only_bundle_count",
            "human_review_required", "decision", "reviewer_label", "decided_at", "rationale",
            "reviewer_identity_authenticated", "decision_authority_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_history_selected", "histories_merged", "history_content_modified",
            "recovery_authorized", "recovery_executed", "limitations", "decision_record_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
                "decision record schema mismatch"
            )
        if value["format"] != DECISION_RECORD_FORMAT or value["schema_version"] != DECISION_RECORD_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
                "unsupported decision record format"
            )
        fields = _validate_fields(value["decision"], value["reviewer_label"], value["decided_at"], value["rationale"])
        encoded = value["comparison_payload_b64"]
        if not isinstance(encoded, str) or len(encoded) > MAX_DECISION_RECORD_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
                "embedded comparison Base64 type/size invalid"
            )
        comparison_payload = base64.b64decode(encoded, validate=True)
        if len(comparison_payload) > MAX_DECISION_RECORD_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
                "embedded comparison exceeds decision record size limit"
            )
        comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(
            comparison_payload
        )
        body = _body(comparison_payload, comparison, fields)
        rebuilt = canonical_json({**body, "decision_record_digest": _digest(body)}).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
                "decision record replay, binding, or canonical payload mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError(
            "invalid decision-history comparison decision record"
        ) from exc
    return {
        "verified": True,
        "decision": value["decision"],
        "reviewer_label": value["reviewer_label"],
        "comparison_disposition": value["comparison_disposition"],
        "left_history_digest": value["left_history_digest"],
        "right_history_digest": value["right_history_digest"],
        "human_review_required": value["human_review_required"],
        "decision_record_digest": value["decision_record_digest"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
