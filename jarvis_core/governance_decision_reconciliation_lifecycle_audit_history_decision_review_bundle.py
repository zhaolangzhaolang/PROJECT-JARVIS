"""Portable transport bundle for unified governance decision review evidence.

Import validates the transport envelope only. The offline verifier separately
replays the embedded review and all nested source evidence.
"""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review,
)

BUNDLE_FORMAT = "jarvis-governance-decision-evidence-review-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError(ValueError):
    """Portable governance decision review bundle is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError(
        f"non-finite JSON value is not permitted: {value}"
    )


def export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(review_payload: bytes) -> bytes:
    """Verify and package one exact review report as canonical bounded JSON."""
    if not isinstance(review_payload, bytes) or not review_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("review payload must be non-empty bytes")
    if len(review_payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("review payload exceeds bundle size limit")
    encoded_size = 4 * ((len(review_payload) + 2) // 3)
    if encoded_size + 2048 > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("embedded review and bundle metadata exceed size limit")
    try:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review(review_payload)
        bundle = {
            "format": BUNDLE_FORMAT,
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "review_payload_b64": base64.b64encode(review_payload).decode("ascii"),
            "review_digest": _digest(review_payload),
            "comparison_disposition": verified["comparison_disposition"],
            "human_review_required": verified["human_review_required"],
            "authoritative_history_selected": False,
            "recovery_authorized": False,
            "recovery_executed": False,
        }
        payload = canonical_json(bundle).encode("utf-8")
    except (ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("review report failed offline verification") from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("bundle exceeds maximum size")
    return payload


def import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(payload: bytes) -> bytes:
    """Decode a canonical transport envelope and return its exact review bytes.

    This checks the transport digest and metadata shape only. Call the offline
    verifier before relying on any review conclusion.
    """
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("bundle payload type/size invalid")
    try:
        bundle = json.loads(payload.decode("utf-8", errors="strict"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
        required = {"format", "schema_version", "review_payload_b64", "review_digest", "comparison_disposition", "human_review_required", "authoritative_history_selected", "recovery_authorized", "recovery_executed"}
        if not isinstance(bundle, dict) or set(bundle) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("bundle schema mismatch")
        if bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("unsupported bundle format or schema")
        if not isinstance(bundle["review_payload_b64"], str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("embedded review must be Base64 text")
        review_payload = base64.b64decode(bundle["review_payload_b64"], validate=True)
        if not review_payload or len(review_payload) > MAX_BUNDLE_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("embedded review payload type/size invalid")
        if bundle["review_digest"] != _digest(review_payload):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("embedded review digest mismatch")
        if (not isinstance(bundle["comparison_disposition"], str) or type(bundle["human_review_required"]) is not bool or bundle["authoritative_history_selected"] is not False or bundle["recovery_authorized"] is not False or bundle["recovery_executed"] is not False):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("bundle metadata is invalid")
        if canonical_json(bundle).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("bundle is not canonical JSON")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("invalid review bundle") from exc
    return review_payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(payload: bytes) -> dict:
    """Import a bundle and replay the complete embedded review evidence."""
    review_payload = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(payload)
    try:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review(review_payload)
    except ValueError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError("embedded review failed offline verification") from exc
    try:
        bundle = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError(
            "bundle metadata could not be re-read after import"
        ) from exc
    if (
        bundle["comparison_disposition"] != verified["comparison_disposition"]
        or bundle["human_review_required"] is not verified["human_review_required"]
        or bundle["review_digest"] != _digest(review_payload)
    ):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError(
            "bundle summary metadata does not match verified review evidence"
        )
    return {
        "verified": True,
        "review_digest": _digest(review_payload),
        "comparison_disposition": verified["comparison_disposition"],
        "human_review_required": verified["human_review_required"],
        "authoritative_history_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
