"""Portable transport bundle for a cross-device inventory comparison decision record."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record,
)

BUNDLE_FORMAT = "jarvis-governance-decision-review-inventory-comparison-decision-record-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(ValueError):
    """Portable inventory comparison decision-record bundle is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
        f"non-finite JSON value: {value}"
    )


def _verified_body(record_payload: bytes) -> dict:
    if not isinstance(record_payload, bytes) or not record_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "decision record must be non-empty bytes"
        )
    if len(record_payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "decision record exceeds bundle size limit"
        )
    encoded_budget = 4 * ((len(record_payload) + 2) // 3)
    if encoded_budget + 4096 > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "encoded decision record and metadata exceed bundle size limit"
        )
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
        record_payload
    )
    return {
        "format": BUNDLE_FORMAT,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "decision_record_b64": base64.b64encode(record_payload).decode("ascii"),
        "decision_record_digest": _digest(record_payload),
        "decision_record_internal_digest": verified["decision_record_digest"],
        "decision": verified["decision"],
        "reviewer_label": verified["reviewer_label"],
        "decided_at": verified["decided_at"],
        "comparison_disposition": verified["comparison_disposition"],
        "left_inventory_digest": verified["left_inventory_digest"],
        "right_inventory_digest": verified["right_inventory_digest"],
        "left_bundle_count": verified["left_bundle_count"],
        "right_bundle_count": verified["right_bundle_count"],
        "shared_bundle_count": verified["shared_bundle_count"],
        "left_only_bundle_count": verified["left_only_bundle_count"],
        "right_only_bundle_count": verified["right_only_bundle_count"],
        "human_review_required": verified["human_review_required"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "bundle metadata is transport metadata and does not authenticate the reviewer or decision authority",
            "unkeyed SHA-256 digests do not authenticate authorship, trusted time, custody, completeness, or anti-rollback",
            "transport import does not validate the embedded decision record; use the full bundle verifier to replay all nested evidence",
            "the bundle does not select an authoritative inventory, merge evidence, or authorize or execute recovery",
        ],
    }


def export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(
    decision_record_payload: bytes,
) -> bytes:
    """Fully verify a decision record before exporting its exact bytes."""
    try:
        body = _verified_body(decision_record_payload)
        payload = canonical_json({
            **body,
            "bundle_digest": _digest(canonical_json(body).encode("utf-8")),
        }).encode("utf-8")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError:
        raise
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "decision record failed offline verification"
        ) from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "serialized decision bundle exceeds maximum size"
        )
    return payload


def import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(
    payload: bytes,
) -> dict:
    """Validate only the canonical transport envelope, not the nested review record."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "bundle payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "decision_record_b64", "decision_record_digest",
            "decision_record_internal_digest", "decision", "reviewer_label", "decided_at",
            "comparison_disposition", "left_inventory_digest", "right_inventory_digest",
            "left_bundle_count", "right_bundle_count", "shared_bundle_count",
            "left_only_bundle_count", "right_only_bundle_count", "human_review_required",
            "reviewer_identity_authenticated", "decision_authority_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_inventory_selected", "inventories_merged", "recovery_authorized",
            "recovery_executed", "limitations", "bundle_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "bundle schema mismatch"
            )
        if value["format"] != BUNDLE_FORMAT or value["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "unsupported bundle format or schema"
            )
        encoded = value["decision_record_b64"]
        if not isinstance(encoded, str) or len(encoded) % 4 or len(encoded) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "embedded decision record Base64 type/size invalid"
            )
        if value["bundle_digest"] != _digest(canonical_json({k: v for k, v in value.items() if k != "bundle_digest"}).encode("utf-8")):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "bundle digest mismatch"
            )
        record_payload = base64.b64decode(encoded, validate=True)
        if base64.b64encode(record_payload).decode("ascii") != encoded:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "embedded decision record Base64 is not canonical"
            )
        if len(record_payload) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "embedded decision record exceeds size limit"
            )
        if value["decision_record_digest"] != _digest(record_payload):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "embedded decision record digest mismatch"
            )
        if canonical_json(value).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
                "bundle is not canonical JSON"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "invalid portable decision record bundle"
        ) from exc
    return {
        "imported": True,
        "decision_record_payload": record_payload,
        "decision_record_digest": value["decision_record_digest"],
        "decision": value["decision"],
        "reviewer_label": value["reviewer_label"],
        "comparison_disposition": value["comparison_disposition"],
        "human_review_required": value["human_review_required"],
        "nested_decision_record_verified": False,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(
    payload: bytes,
) -> dict:
    """Import, replay the nested decision record and all comparison evidence, then rebuild."""
    imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(
        payload
    )
    try:
        rebuilt = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(
            imported["decision_record_payload"]
        )
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "embedded decision record failed complete offline verification"
        ) from exc
    if rebuilt != payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError(
            "bundle metadata or nested evidence does not match rebuilt canonical bundle"
        )
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
        imported["decision_record_payload"]
    )
    return {
        "verified": True,
        "bundle_digest": _digest(canonical_json({k: v for k, v in json.loads(payload.decode("utf-8")).items() if k != "bundle_digest"}).encode("utf-8")),
        "decision_record_digest": imported["decision_record_digest"],
        "decision_record_internal_digest": verified["decision_record_digest"],
        "decision": verified["decision"],
        "reviewer_label": verified["reviewer_label"],
        "decided_at": verified["decided_at"],
        "comparison_disposition": verified["comparison_disposition"],
        "left_inventory_digest": verified["left_inventory_digest"],
        "right_inventory_digest": verified["right_inventory_digest"],
        "left_bundle_count": verified["left_bundle_count"],
        "right_bundle_count": verified["right_bundle_count"],
        "shared_bundle_count": verified["shared_bundle_count"],
        "left_only_bundle_count": verified["left_only_bundle_count"],
        "right_only_bundle_count": verified["right_only_bundle_count"],
        "human_review_required": verified["human_review_required"],
        "nested_decision_record_verified": True,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
