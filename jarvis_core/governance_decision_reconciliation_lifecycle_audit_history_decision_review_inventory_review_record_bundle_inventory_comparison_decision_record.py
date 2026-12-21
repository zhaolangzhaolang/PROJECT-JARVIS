"""Human decision record bound to a cross-device decision-review inventory comparison."""
from __future__ import annotations

import base64
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory_comparison import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison,
)

DECISION_RECORD_FORMAT = "jarvis-governance-decision-review-bundle-inventory-comparison-decision"
DECISION_RECORD_SCHEMA_VERSION = "0.1"
MAX_DECISION_RECORD_BYTES = 96 * 1024 * 1024
DECISIONS = {
    "ACKNOWLEDGE_FINDINGS",
    "REQUEST_MORE_EVIDENCE",
    "RETAIN_BOTH_INVENTORIES",
    "KEEP_INVENTORIES_SEPARATE",
    "CLOSE_REVIEW_WITHOUT_RESOLUTION",
}


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(ValueError):
    """Decision-review inventory comparison decision record is invalid."""


def _digest(value) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
        f"non-finite JSON value: {value}"
    )


def _validate_fields(decision, reviewer_label, decided_at, rationale):
    if not isinstance(decision, str) or decision not in DECISIONS:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "unsupported inventory comparison decision"
        )
    if not isinstance(reviewer_label, str) or not reviewer_label.strip() or len(reviewer_label) > 160:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "reviewer label must be non-empty and bounded"
        )
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 8000:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "rationale must be non-empty and bounded"
        )
    if not isinstance(decided_at, str) or not decided_at or len(decided_at) > 64:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "decision timestamp must be bounded timezone-aware ISO-8601"
        )
    try:
        parsed = datetime.fromisoformat(decided_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "invalid decision timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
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
        "left_inventory_digest": comparison["left_inventory_digest"],
        "right_inventory_digest": comparison["right_inventory_digest"],
        "left_bundle_count": comparison["left_bundle_count"],
        "right_bundle_count": comparison["right_bundle_count"],
        "shared_bundle_count": comparison["shared_bundle_count"],
        "left_only_bundle_count": comparison["left_only_bundle_count"],
        "right_only_bundle_count": comparison["right_only_bundle_count"],
        "human_review_required": comparison["human_review_required"],
        **fields,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "inventory_content_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "reviewer label, timestamp, decision, and rationale are caller-supplied statements",
            "reviewer identity and decision authority are not authenticated",
            "timezone-aware timestamp syntax does not establish trusted time",
            "the embedded comparison covers only the two exact caller-supplied inventories",
            "membership and subset relationships do not establish chronology, freshness, completeness, or authority",
            "this decision record does not select an authoritative inventory, merge or modify evidence, or authorize or execute recovery",
        ],
    }


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
    comparison_payload: bytes,
    *,
    decision: str,
    reviewer_label: str,
    decided_at: str,
    rationale: str,
) -> bytes:
    """Create a caller-declared review record; it is neither authenticated nor executable."""
    if not isinstance(comparison_payload, bytes) or not comparison_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "comparison payload must be non-empty bytes"
        )
    if len(comparison_payload) > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "comparison payload exceeds decision record size limit"
        )
    encoded_size = 4 * ((len(comparison_payload) + 2) // 3)
    if encoded_size + 4096 > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "embedded comparison and metadata exceed decision record size limit"
        )
    try:
        fields = _validate_fields(decision, reviewer_label, decided_at, rationale)
        comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison(
            comparison_payload
        )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError:
        raise
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "inventory comparison evidence failed verification"
        ) from exc
    body = _body(comparison_payload, comparison, fields)
    payload = canonical_json({**body, "decision_record_digest": _digest(body)}).encode("utf-8")
    if len(payload) > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "decision record exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
    payload: bytes,
) -> dict:
    """Replay the embedded comparison and verify every decision-record binding."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_DECISION_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "decision record payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "comparison_payload_b64", "comparison_payload_digest",
            "comparison_disposition", "left_inventory_digest", "right_inventory_digest",
            "left_bundle_count", "right_bundle_count", "shared_bundle_count",
            "left_only_bundle_count", "right_only_bundle_count", "human_review_required",
            "decision", "reviewer_label", "decided_at", "rationale",
            "reviewer_identity_authenticated", "decision_authority_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_inventory_selected", "inventories_merged",
            "inventory_content_modified", "recovery_authorized", "recovery_executed",
            "limitations", "decision_record_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
                "decision record schema mismatch"
            )
        if value["format"] != DECISION_RECORD_FORMAT or value["schema_version"] != DECISION_RECORD_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
                "unsupported decision record format or schema"
            )
        fields = _validate_fields(value["decision"], value["reviewer_label"], value["decided_at"], value["rationale"])
        encoded = value["comparison_payload_b64"]
        if not isinstance(encoded, str) or len(encoded) > MAX_DECISION_RECORD_BYTES or len(encoded) % 4:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
                "embedded comparison Base64 type/size invalid"
            )
        comparison_payload = base64.b64decode(encoded, validate=True)
        if len(comparison_payload) > MAX_DECISION_RECORD_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
                "embedded comparison exceeds decision record size limit"
            )
        comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison(
            comparison_payload
        )
        body = _body(comparison_payload, comparison, fields)
        rebuilt = canonical_json({**body, "decision_record_digest": _digest(body)}).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
                "decision record replay, binding, or canonical payload mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError(
            "invalid inventory comparison decision record"
        ) from exc
    return {
        "verified": True,
        "decision": value["decision"],
        "reviewer_label": value["reviewer_label"],
        "decided_at": value["decided_at"],
        "comparison_disposition": value["comparison_disposition"],
        "left_inventory_digest": value["left_inventory_digest"],
        "right_inventory_digest": value["right_inventory_digest"],
        "left_bundle_count": value["left_bundle_count"],
        "right_bundle_count": value["right_bundle_count"],
        "shared_bundle_count": value["shared_bundle_count"],
        "left_only_bundle_count": value["left_only_bundle_count"],
        "right_only_bundle_count": value["right_only_bundle_count"],
        "human_review_required": value["human_review_required"],
        "decision_record_digest": value["decision_record_digest"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
