"""Portable transport bundle for cross-device inventory comparison decision records."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision,
)

BUNDLE_FORMAT = "jarvis-governance-review-record-bundle-inventory-comparison-decision-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(ValueError):
    """Portable comparison decision record bundle is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "duplicate JSON key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
        f"non-finite JSON value is not permitted: {value}"
    )


def export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(
    decision_record_payload: bytes,
) -> bytes:
    """Verify and package exact decision-record bytes in canonical JSON."""
    if not isinstance(decision_record_payload, bytes) or not decision_record_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "decision record payload must be non-empty bytes"
        )
    if len(decision_record_payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "decision record exceeds bundle size limit"
        )
    encoded_size = 4 * ((len(decision_record_payload) + 2) // 3)
    if encoded_size + 2048 > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "embedded decision record and metadata exceed bundle size limit"
        )
    try:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(
            decision_record_payload
        )
        bundle = {
            "format": BUNDLE_FORMAT,
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "decision_record_payload_b64": base64.b64encode(decision_record_payload).decode("ascii"),
            "decision_record_digest": _digest(decision_record_payload),
            "decision": verified["decision"],
            "comparison_disposition": verified["comparison_disposition"],
            "human_review_required": verified["human_review_required"],
            "decision_record_content_digest": verified["decision_record_digest"],
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "authoritative_inventory_selected": False,
            "inventories_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
        }
        payload = canonical_json(bundle).encode("utf-8")
    except (ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "decision record failed offline verification"
        ) from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "bundle exceeds maximum size"
        )
    return payload


def import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(
    payload: bytes,
) -> bytes:
    """Validate transport framing; nested decision evidence needs full verification."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "bundle payload type/size invalid"
        )
    try:
        bundle = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "decision_record_payload_b64", "decision_record_digest",
            "decision", "comparison_disposition", "human_review_required",
            "decision_record_content_digest", "reviewer_identity_authenticated",
            "decision_authority_authenticated", "authoritative_inventory_selected",
            "inventories_merged", "recovery_authorized", "recovery_executed",
        }
        if not isinstance(bundle, dict) or set(bundle) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "bundle schema mismatch"
            )
        if bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "unsupported bundle format or schema"
            )
        encoded = bundle["decision_record_payload_b64"]
        if not isinstance(encoded, str) or len(encoded) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "embedded decision record Base64 type/size invalid"
            )
        decision_record_payload = base64.b64decode(encoded, validate=True)
        if not decision_record_payload or len(decision_record_payload) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "embedded decision record size invalid"
            )
        if bundle["decision_record_digest"] != _digest(decision_record_payload):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "decision record payload digest mismatch"
            )
        if (
            not isinstance(bundle["decision"], str)
            or not isinstance(bundle["comparison_disposition"], str)
            or type(bundle["human_review_required"]) is not bool
            or not isinstance(bundle["decision_record_content_digest"], str)
            or bundle["reviewer_identity_authenticated"] is not False
            or bundle["decision_authority_authenticated"] is not False
            or bundle["authoritative_inventory_selected"] is not False
            or bundle["inventories_merged"] is not False
            or bundle["recovery_authorized"] is not False
            or bundle["recovery_executed"] is not False
        ):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "bundle metadata is invalid"
            )
        if canonical_json(bundle).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "bundle JSON is not canonical"
            )
        return decision_record_payload
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "invalid comparison decision record bundle"
        ) from exc


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(
    payload: bytes,
) -> dict:
    """Replay the nested decision record and bind every outer bundle summary."""
    decision_record_payload = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(
        payload
    )
    try:
        bundle = json.loads(payload.decode("utf-8", errors="strict"))
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(
            decision_record_payload
        )
        expected = {
            "decision": verified["decision"],
            "comparison_disposition": verified["comparison_disposition"],
            "human_review_required": verified["human_review_required"],
            "decision_record_content_digest": verified["decision_record_digest"],
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "authoritative_inventory_selected": False,
            "inventories_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
        }
        if any(bundle[key] != value for key, value in expected.items()):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
                "bundle summary does not match verified decision record"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError(
            "embedded decision record failed verification"
        ) from exc
    return {
        "verified": True,
        "decision": verified["decision"],
        "comparison_disposition": verified["comparison_disposition"],
        "human_review_required": verified["human_review_required"],
        "decision_record_digest": verified["decision_record_digest"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
