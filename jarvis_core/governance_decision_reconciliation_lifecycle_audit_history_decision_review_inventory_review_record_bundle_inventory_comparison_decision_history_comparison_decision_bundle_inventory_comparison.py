"""Offline comparison of two portable governance decision-review bundle inventories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory,
)

COMPARISON_FORMAT = "jarvis-governance-decision-history-review-bundle-inventory-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(ValueError):
    """Cross-device portable decision-review inventory comparison is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
        f"non-finite JSON value is not permitted: {value}"
    )


def _verified_entries(payload: bytes):
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(
        payload
    )
    value = json.loads(payload.decode("utf-8", errors="strict"))
    return value["bundle_inventory"]


def _build(left_payload: bytes, right_payload: bytes) -> bytes:
    if (
        not isinstance(left_payload, bytes) or not left_payload
        or not isinstance(right_payload, bytes) or not right_payload
    ):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
            "both inventory payloads must be non-empty bytes"
        )
    aggregate = len(left_payload) + len(right_payload)
    encoded_budget = 4 * ((len(left_payload) + 2) // 3) + 4 * ((len(right_payload) + 2) // 3)
    if aggregate > MAX_COMPARISON_BYTES or encoded_budget + 4096 > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
            "inventory payloads and metadata exceed comparison size limit"
        )

    left_entries = _verified_entries(left_payload)
    right_entries = _verified_entries(right_payload)
    left_digests = [entry["bundle_digest"] for entry in left_entries]
    right_digests = [entry["bundle_digest"] for entry in right_entries]
    left_set, right_set = set(left_digests), set(right_digests)
    shared = sorted(left_set & right_set)
    left_only = sorted(left_set - right_set)
    right_only = sorted(right_set - left_set)

    if left_payload == right_payload:
        disposition = "IDENTICAL_INVENTORY"
    elif left_set == right_set:
        disposition = "SAME_MEMBERSHIP_DIFFERENT_MANIFEST"
    elif left_set < right_set:
        disposition = "LEFT_STRICT_SUBSET_OF_RIGHT"
    elif right_set < left_set:
        disposition = "RIGHT_STRICT_SUBSET_OF_LEFT"
    elif shared:
        disposition = "SHARED_DIVERGENT_MEMBERSHIP"
    else:
        disposition = "DISJOINT_INVENTORIES"

    body = {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "left_inventory_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_inventory_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_inventory_digest": _digest(left_payload),
        "right_inventory_digest": _digest(right_payload),
        "left_bundle_count": len(left_digests),
        "right_bundle_count": len(right_digests),
        "shared_bundle_digests": shared,
        "left_only_bundle_digests": left_only,
        "right_only_bundle_digests": right_only,
        "shared_bundle_count": len(shared),
        "left_only_bundle_count": len(left_only),
        "right_only_bundle_count": len(right_only),
        "disposition": disposition,
        "human_review_required": disposition != "IDENTICAL_INVENTORY",
        "inventory_completeness_established": False,
        "anti_rollback_protected": False,
        "reviewer_identities_authenticated": False,
        "decision_authorities_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only the two caller-supplied, offline-verified inventory payloads",
            "subset and membership relations do not establish chronology, freshness, completeness, or authority",
            "shared bundle digests establish byte equality only, not shared trusted provenance or custody",
            "unkeyed digests do not prevent whole-inventory replacement, truncation, or rollback",
            "the comparison does not select an authoritative device or inventory, merge inventories, or authorize or execute recovery",
        ],
    }
    result = canonical_json(body).encode("utf-8")
    if len(result) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
            "serialized comparison exceeds maximum size"
        )
    return result


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison(
    left_inventory_payload: bytes, right_inventory_payload: bytes
) -> bytes:
    """Compare two complete inventory manifests without selecting authority."""
    try:
        return _build(left_inventory_payload, right_inventory_payload)
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
            "one or both inventories failed offline verification"
        ) from exc


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison(
    payload: bytes,
) -> dict:
    """Replay both nested inventories and reconstruct the exact canonical comparison."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
            "comparison payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "left_inventory_b64", "right_inventory_b64",
            "left_inventory_digest", "right_inventory_digest", "left_bundle_count",
            "right_bundle_count", "shared_bundle_digests", "left_only_bundle_digests",
            "right_only_bundle_digests", "shared_bundle_count", "left_only_bundle_count",
            "right_only_bundle_count", "disposition", "human_review_required",
            "inventory_completeness_established", "anti_rollback_protected",
            "reviewer_identities_authenticated", "decision_authorities_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_inventory_selected", "inventories_merged",
            "recovery_authorized", "recovery_executed", "limitations",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "comparison schema mismatch"
            )
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "unsupported comparison format or schema"
            )
        left_encoded, right_encoded = value["left_inventory_b64"], value["right_inventory_b64"]
        if not isinstance(left_encoded, str) or not isinstance(right_encoded, str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "embedded inventory payloads must be Base64 strings"
            )
        if len(left_encoded) + len(right_encoded) > MAX_COMPARISON_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "encoded inventory payloads exceed size limit"
            )
        if len(left_encoded) % 4 or len(right_encoded) % 4:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "embedded Base64 length is invalid"
            )
        left_payload = base64.b64decode(left_encoded, validate=True)
        right_payload = base64.b64decode(right_encoded, validate=True)
        rebuilt = _build(left_payload, right_payload)
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
                "comparison does not match verified inventories or canonical representation"
            )
        rebuilt_value = json.loads(rebuilt.decode("utf-8"))
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError(
            "invalid decision-review inventory comparison"
        ) from exc
    return {
        "verified": True,
        "left_inventory_digest": rebuilt_value["left_inventory_digest"],
        "right_inventory_digest": rebuilt_value["right_inventory_digest"],
        "left_bundle_count": rebuilt_value["left_bundle_count"],
        "right_bundle_count": rebuilt_value["right_bundle_count"],
        "shared_bundle_count": rebuilt_value["shared_bundle_count"],
        "left_only_bundle_count": rebuilt_value["left_only_bundle_count"],
        "right_only_bundle_count": rebuilt_value["right_only_bundle_count"],
        "disposition": rebuilt_value["disposition"],
        "human_review_required": rebuilt_value["human_review_required"],
        "inventory_completeness_established": False,
        "anti_rollback_protected": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
