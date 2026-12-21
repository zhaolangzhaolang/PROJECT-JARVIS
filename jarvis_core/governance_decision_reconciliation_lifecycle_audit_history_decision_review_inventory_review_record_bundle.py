"""Portable transport bundle for inventory reconciliation review records."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record,
)

BUNDLE_FORMAT = "jarvis-governance-inventory-reconciliation-review-record-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(ValueError):
    """Portable inventory reconciliation review record bundle is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "duplicate JSON key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
        f"non-finite JSON value is not permitted: {value}"
    )


def export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(
    review_record_payload: bytes,
) -> bytes:
    """Verify and package the exact review-record bytes in canonical JSON."""
    if not isinstance(review_record_payload, bytes) or not review_record_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "review record payload must be non-empty bytes"
        )
    if len(review_record_payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "review record exceeds bundle size limit"
        )
    encoded_size = 4 * ((len(review_record_payload) + 2) // 3)
    if encoded_size + 2048 > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "embedded review record and metadata exceed bundle size limit"
        )
    try:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
            review_record_payload
        )
        bundle = {
            "format": BUNDLE_FORMAT,
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "review_record_payload_b64": base64.b64encode(review_record_payload).decode("ascii"),
            "review_record_digest": _digest(review_record_payload),
            "decision": verified["decision"],
            "comparison_disposition": verified["comparison_disposition"],
            "human_review_required": verified["human_review_required"],
            "review_record_content_digest": verified["review_record_digest"],
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "authoritative_inventory_selected": False,
            "recovery_authorized": False,
            "recovery_executed": False,
        }
        payload = canonical_json(bundle).encode("utf-8")
    except (ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "review record failed offline verification"
        ) from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "bundle exceeds maximum size"
        )
    return payload


def import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(
    payload: bytes,
) -> bytes:
    """Validate transport framing and return exact review-record bytes.

    Import alone does not validate the nested review evidence. Run the bundle
    verifier before relying on any embedded decision or comparison result.
    """
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "bundle payload type/size invalid"
        )
    try:
        bundle = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "review_record_payload_b64", "review_record_digest",
            "decision", "comparison_disposition", "human_review_required",
            "review_record_content_digest", "reviewer_identity_authenticated",
            "decision_authority_authenticated", "authoritative_inventory_selected",
            "recovery_authorized", "recovery_executed",
        }
        if not isinstance(bundle, dict) or set(bundle) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "bundle schema mismatch"
            )
        if bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "unsupported bundle format or schema"
            )
        if not isinstance(bundle["review_record_payload_b64"], str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "embedded review record must be Base64 text"
            )
        review_record_payload = base64.b64decode(bundle["review_record_payload_b64"], validate=True)
        if not review_record_payload or len(review_record_payload) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "embedded review record type/size invalid"
            )
        if bundle["review_record_digest"] != _digest(review_record_payload):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "embedded review record digest mismatch"
            )
        if (
            not isinstance(bundle["decision"], str)
            or not isinstance(bundle["comparison_disposition"], str)
            or type(bundle["human_review_required"]) is not bool
            or not isinstance(bundle["review_record_content_digest"], str)
            or bundle["reviewer_identity_authenticated"] is not False
            or bundle["decision_authority_authenticated"] is not False
            or bundle["authoritative_inventory_selected"] is not False
            or bundle["recovery_authorized"] is not False
            or bundle["recovery_executed"] is not False
        ):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "bundle metadata is invalid"
            )
        if canonical_json(bundle).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "bundle JSON is not canonical"
            )
        return review_record_payload
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "invalid review record bundle"
        ) from exc


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(
    payload: bytes,
) -> dict:
    """Replay the embedded review record and bind every bundle summary field."""
    review_record_payload = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(
        payload
    )
    try:
        bundle = json.loads(payload.decode("utf-8", errors="strict"))
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
            review_record_payload
        )
        expected = {
            "decision": verified["decision"],
            "comparison_disposition": verified["comparison_disposition"],
            "human_review_required": verified["human_review_required"],
            "review_record_content_digest": verified["review_record_digest"],
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "authoritative_inventory_selected": False,
            "recovery_authorized": False,
            "recovery_executed": False,
        }
        if any(bundle[key] != value for key, value in expected.items()):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
                "bundle summary does not match verified review record"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError(
            "embedded review record failed verification"
        ) from exc
    return {
        "verified": True,
        "decision": verified["decision"],
        "comparison_disposition": verified["comparison_disposition"],
        "human_review_required": verified["human_review_required"],
        "review_record_digest": verified["review_record_digest"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "authoritative_inventory_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
