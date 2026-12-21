"""Portable human review record bound to a cross-device inventory comparison."""
from __future__ import annotations

import base64
import json
from datetime import datetime

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison,
)

REVIEW_RECORD_FORMAT = "jarvis-governance-review-inventory-reconciliation-review-record"
REVIEW_RECORD_SCHEMA_VERSION = "0.1"
MAX_REVIEW_RECORD_BYTES = 96 * 1024 * 1024
REVIEW_DECISIONS = {
    "ACKNOWLEDGE_FINDINGS",
    "REQUEST_MORE_EVIDENCE",
    "RETAIN_BOTH_INVENTORIES",
    "KEEP_INVENTORIES_SEPARATE",
    "CLOSE_REVIEW_WITHOUT_RESOLUTION",
}


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(ValueError):
    """Inventory reconciliation review record is invalid."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
        f"non-finite JSON value: {value}"
    )


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _validate_fields(decision, reviewer_label, decided_at, rationale):
    if not isinstance(decision, str) or decision not in REVIEW_DECISIONS:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "unsupported inventory review decision"
        )
    if not isinstance(reviewer_label, str) or not reviewer_label.strip() or len(reviewer_label) > 160:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "reviewer label must be non-empty and bounded"
        )
    if not isinstance(rationale, str) or not rationale.strip() or len(rationale) > 8000:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "rationale must be non-empty and bounded"
        )
    if not isinstance(decided_at, str) or not decided_at or len(decided_at) > 64:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "decision timestamp must be bounded timezone-aware ISO-8601"
        )
    try:
        parsed = datetime.fromisoformat(decided_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "invalid decision timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "decision timestamp must include timezone"
        )
    return {
        "decision": decision,
        "reviewer_label": reviewer_label.strip(),
        "decided_at": decided_at,
        "rationale": rationale.strip(),
    }


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
    comparison_payload: bytes,
    *,
    decision: str,
    reviewer_label: str,
    decided_at: str,
    rationale: str,
) -> bytes:
    """Record a caller-declared review conclusion without authenticating or authorizing it."""
    if not isinstance(comparison_payload, bytes) or not comparison_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "comparison payload must be non-empty bytes"
        )
    if len(comparison_payload) > MAX_REVIEW_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "comparison payload exceeds review record size limit"
        )
    encoded_size = 4 * ((len(comparison_payload) + 2) // 3)
    if encoded_size + 4096 > MAX_REVIEW_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "embedded comparison and metadata exceed review record size limit"
        )
    try:
        fields = _validate_fields(decision, reviewer_label, decided_at, rationale)
        comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(
            comparison_payload
        )
    except ValueError as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "inventory comparison evidence failed verification"
        ) from exc
    body = {
        "format": REVIEW_RECORD_FORMAT,
        "schema_version": REVIEW_RECORD_SCHEMA_VERSION,
        "comparison_payload_b64": base64.b64encode(comparison_payload).decode("ascii"),
        "comparison_digest": _digest(comparison_payload),
        "comparison_disposition": comparison["disposition"],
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
        "bundle_content_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "reviewer label, timestamp, decision, and rationale are caller-supplied statements",
            "reviewer identity and decision authority are not authenticated",
            "the timestamp is timezone-aware syntax and does not establish trusted time",
            "the embedded comparison covers only the two exact inventories supplied",
            "inventory membership and superset relationships do not establish source authority or completeness",
            "this review record does not select an authoritative inventory, merge or modify evidence, or authorize or execute recovery",
        ],
    }
    record = {**body, "review_record_digest": _digest(body)}
    payload = canonical_json(record).encode("utf-8")
    if len(payload) > MAX_REVIEW_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "review record exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
    payload: bytes,
) -> dict:
    """Replay the embedded inventory comparison and verify every recorded binding."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_REVIEW_RECORD_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "review record payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "comparison_payload_b64", "comparison_digest",
            "comparison_disposition", "shared_bundle_count", "left_only_bundle_count",
            "right_only_bundle_count", "human_review_required", "decision", "reviewer_label",
            "decided_at", "rationale", "reviewer_identity_authenticated",
            "decision_authority_authenticated", "trusted_time_established",
            "external_custody_authenticated", "authoritative_inventory_selected",
            "inventories_merged", "bundle_content_modified", "recovery_authorized",
            "recovery_executed", "limitations", "review_record_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
                "review record schema mismatch"
            )
        if value["format"] != REVIEW_RECORD_FORMAT or value["schema_version"] != REVIEW_RECORD_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
                "unsupported review record format"
            )
        fields = _validate_fields(
            value["decision"], value["reviewer_label"], value["decided_at"], value["rationale"]
        )
        if not isinstance(value["comparison_payload_b64"], str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
                "embedded comparison must be Base64 text"
            )
        comparison_payload = base64.b64decode(value["comparison_payload_b64"], validate=True)
        comparison = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(
            comparison_payload
        )
        body = {
            "format": REVIEW_RECORD_FORMAT,
            "schema_version": REVIEW_RECORD_SCHEMA_VERSION,
            "comparison_payload_b64": value["comparison_payload_b64"],
            "comparison_digest": _digest(comparison_payload),
            "comparison_disposition": comparison["disposition"],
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
            "bundle_content_modified": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [
                "reviewer label, timestamp, decision, and rationale are caller-supplied statements",
                "reviewer identity and decision authority are not authenticated",
                "the timestamp is timezone-aware syntax and does not establish trusted time",
                "the embedded comparison covers only the two exact inventories supplied",
                "inventory membership and superset relationships do not establish source authority or completeness",
                "this review record does not select an authoritative inventory, merge or modify evidence, or authorize or execute recovery",
            ],
        }
        rebuilt = canonical_json({**body, "review_record_digest": _digest(body)}).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
                "review record replay, binding, or canonical payload mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError(
            "invalid inventory reconciliation review record"
        ) from exc
    return {
        "verified": True,
        "decision": value["decision"],
        "reviewer_label": value["reviewer_label"],
        "comparison_disposition": value["comparison_disposition"],
        "shared_bundle_count": value["shared_bundle_count"],
        "left_only_bundle_count": value["left_only_bundle_count"],
        "right_only_bundle_count": value["right_only_bundle_count"],
        "human_review_required": value["human_review_required"],
        "review_record_digest": value["review_record_digest"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
