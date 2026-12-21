"""Portable transport bundle for an offline decision-history review record."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision,
)

BUNDLE_FORMAT = "jarvis-governance-decision-history-comparison-decision-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(ValueError):
    """Portable decision-history review record bundle is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
        f"non-finite JSON value: {value}"
    )


def _verified_body(record_payload: bytes) -> dict:
    if not isinstance(record_payload, bytes) or not record_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "decision record must be non-empty bytes"
        )
    if len(record_payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "decision record exceeds bundle size limit"
        )
    encoded_budget = 4 * ((len(record_payload) + 2) // 3)
    if encoded_budget + 4096 > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "encoded decision record and metadata exceed bundle size limit"
        )
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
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
        "comparison_disposition": verified["comparison_disposition"],
        "left_history_digest": verified["left_history_digest"],
        "right_history_digest": verified["right_history_digest"],
        "human_review_required": verified["human_review_required"],
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "bundle metadata is transport metadata and does not authenticate the reviewer or decision authority",
            "unkeyed SHA-256 digests do not authenticate authorship, trusted time, custody, completeness, or anti-rollback",
            "import validates the transport envelope only; use the bundle verifier to replay the embedded decision record and nested comparison evidence",
            "the bundle does not select an authoritative history, merge evidence, or authorize or execute recovery",
        ],
    }


def export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(
    decision_record_payload: bytes,
) -> bytes:
    """Verify a review record and export its exact bytes in a canonical bundle."""
    try:
        body = _verified_body(decision_record_payload)
        payload = canonical_json({**body, "bundle_digest": _digest(canonical_json(body).encode("utf-8"))}).encode("utf-8")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError:
        raise
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "decision record failed offline verification"
        ) from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "serialized decision bundle exceeds maximum size"
        )
    return payload


def import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(
    payload: bytes,
) -> dict:
    """Validate only the canonical transport envelope; nested evidence is verified separately."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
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
            "decision_record_internal_digest", "decision", "reviewer_label",
            "comparison_disposition", "left_history_digest", "right_history_digest",
            "human_review_required", "reviewer_identity_authenticated",
            "decision_authority_authenticated", "trusted_time_established",
            "external_custody_authenticated", "authoritative_history_selected",
            "histories_merged", "recovery_authorized", "recovery_executed",
            "limitations", "bundle_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "bundle schema mismatch"
            )
        if value["format"] != BUNDLE_FORMAT or value["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "unsupported bundle format or schema"
            )
        encoded = value["decision_record_b64"]
        if not isinstance(encoded, str) or len(encoded) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "embedded record Base64 type/size invalid"
            )
        record_payload = base64.b64decode(encoded, validate=True)
        if len(record_payload) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "embedded record exceeds maximum size"
            )
        body = {key: item for key, item in value.items() if key != "bundle_digest"}
        expected_digest = _digest(canonical_json(body).encode("utf-8"))
        if value["bundle_digest"] != expected_digest:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "bundle digest mismatch"
            )
        if payload != canonical_json(value).encode("utf-8"):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "bundle is not canonically serialized"
            )
        if value["decision_record_digest"] != _digest(record_payload):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "embedded decision record digest mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "invalid portable decision bundle"
        ) from exc
    return {
        "imported": True,
        "decision_record_payload": record_payload,
        "decision_record_digest": value["decision_record_digest"],
        "decision": value["decision"],
        "comparison_disposition": value["comparison_disposition"],
        "reviewer_label": value["reviewer_label"],
        "human_review_required": value["human_review_required"],
        "nested_decision_record_verified": False,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "authoritative_history_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(
    payload: bytes,
) -> dict:
    """Import the envelope, replay the full nested decision record, and bind metadata."""
    imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(
        payload
    )
    record_payload = imported["decision_record_payload"]
    try:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
            record_payload
        )
        rebuilt = _verified_body(record_payload)
        value = json.loads(payload.decode("utf-8"))
        if value != {**rebuilt, "bundle_digest": _digest(canonical_json(rebuilt).encode("utf-8"))}:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
                "bundle metadata does not match verified nested decision record"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError:
        raise
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError(
            "nested decision record verification failed"
        ) from exc
    return {
        "verified": True,
        "decision": verified["decision"],
        "reviewer_label": verified["reviewer_label"],
        "comparison_disposition": verified["comparison_disposition"],
        "decision_record_digest": imported["decision_record_digest"],
        "human_review_required": verified["human_review_required"],
        "nested_decision_record_verified": True,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
