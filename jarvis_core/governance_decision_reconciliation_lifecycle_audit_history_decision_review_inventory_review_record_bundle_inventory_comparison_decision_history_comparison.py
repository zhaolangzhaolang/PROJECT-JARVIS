"""Offline comparison of two hash-linked governance decision histories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history,
)

COMPARISON_FORMAT = "jarvis-governance-review-record-bundle-inventory-comparison-decision-history-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(ValueError):
    """Cross-device decision history comparison is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
        f"non-finite JSON value is not permitted: {value}"
    )


def _history_entries(payload: bytes):
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history(payload)
    value = json.loads(payload.decode("utf-8", errors="strict"))
    entries = value["history_entries"]
    return verified, entries


def _build(left_payload: bytes, right_payload: bytes) -> bytes:
    if not isinstance(left_payload, bytes) or not left_payload or not isinstance(right_payload, bytes) or not right_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
            "both histories must be non-empty bytes"
        )
    aggregate = len(left_payload) + len(right_payload)
    encoded_budget = 4 * ((len(left_payload) + 2) // 3) + 4 * ((len(right_payload) + 2) // 3)
    if aggregate > MAX_COMPARISON_BYTES or encoded_budget + 4096 > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
            "history payloads and metadata exceed comparison size limit"
        )

    left_verified, left_entries = _history_entries(left_payload)
    right_verified, right_entries = _history_entries(right_payload)
    left_digests = [entry["decision_bundle_digest"] for entry in left_entries]
    right_digests = [entry["decision_bundle_digest"] for entry in right_entries]
    left_set, right_set = set(left_digests), set(right_digests)
    shared = sorted(left_set & right_set)
    left_only = sorted(left_set - right_set)
    right_only = sorted(right_set - left_set)
    common_prefix_count = 0
    for left_digest, right_digest in zip(left_digests, right_digests):
        if left_digest != right_digest:
            break
        common_prefix_count += 1

    if left_payload == right_payload:
        disposition = "IDENTICAL_HISTORY"
    elif left_digests == right_digests:
        disposition = "SAME_MEMBERSHIP_DIFFERENT_ORDER"
    elif common_prefix_count == min(len(left_digests), len(right_digests)):
        disposition = "LEFT_PREFIX_OF_RIGHT" if len(left_digests) < len(right_digests) else "RIGHT_PREFIX_OF_LEFT"
    elif shared:
        disposition = "SHARED_DIVERGENT_BRANCH"
    else:
        disposition = "DISJOINT_HISTORIES"

    body = {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "left_history_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_history_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_history_digest": _digest(left_payload),
        "right_history_digest": _digest(right_payload),
        "left_history_head_digest": left_verified["head_entry_digest"],
        "right_history_head_digest": right_verified["head_entry_digest"],
        "left_entry_count": len(left_digests),
        "right_entry_count": len(right_digests),
        "common_prefix_count": common_prefix_count,
        "shared_bundle_digests": shared,
        "left_only_bundle_digests": left_only,
        "right_only_bundle_digests": right_only,
        "shared_bundle_count": len(shared),
        "left_only_bundle_count": len(left_only),
        "right_only_bundle_count": len(right_only),
        "disposition": disposition,
        "human_review_required": disposition != "IDENTICAL_HISTORY",
        "history_completeness_established": False,
        "anti_rollback_protected": False,
        "reviewer_identities_authenticated": False,
        "decision_authorities_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only the two caller-supplied history payloads",
            "a prefix relation does not prove chronology, freshness, completeness, or authority",
            "shared membership does not prove shared trusted provenance or custody",
            "unkeyed digests do not prevent whole-history replacement, truncation, or rollback",
            "the comparison does not select an authoritative device/history, merge histories, or authorize or execute recovery",
        ],
    }
    payload = canonical_json(body).encode("utf-8")
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
            "serialized comparison exceeds maximum size"
        )
    return payload


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(
    left_history_payload: bytes, right_history_payload: bytes
) -> bytes:
    """Compare exact history membership, order, and common prefix without choosing authority."""
    try:
        return _build(left_history_payload, right_history_payload)
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
            "one or both histories failed offline verification"
        ) from exc


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(
    payload: bytes,
) -> dict:
    """Verify both nested histories and reconstruct the exact canonical comparison."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
            "comparison payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "left_history_b64", "right_history_b64",
            "left_history_digest", "right_history_digest", "left_history_head_digest",
            "right_history_head_digest", "left_entry_count", "right_entry_count",
            "common_prefix_count", "shared_bundle_digests", "left_only_bundle_digests",
            "right_only_bundle_digests", "shared_bundle_count", "left_only_bundle_count",
            "right_only_bundle_count", "disposition", "human_review_required",
            "history_completeness_established", "anti_rollback_protected",
            "reviewer_identities_authenticated", "decision_authorities_authenticated",
            "trusted_time_established", "external_custody_authenticated",
            "authoritative_history_selected", "histories_merged", "recovery_authorized",
            "recovery_executed", "limitations",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
                "comparison schema mismatch"
            )
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
                "unsupported comparison format or schema"
            )
        left_encoded, right_encoded = value["left_history_b64"], value["right_history_b64"]
        if not isinstance(left_encoded, str) or not isinstance(right_encoded, str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
                "embedded history payloads must be Base64 strings"
            )
        if len(left_encoded) + len(right_encoded) > MAX_COMPARISON_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
                "encoded history payloads exceed size limit"
            )
        left_payload = base64.b64decode(left_encoded, validate=True)
        right_payload = base64.b64decode(right_encoded, validate=True)
        rebuilt = _build(left_payload, right_payload)
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
                "comparison does not match verified histories or canonical representation"
            )
        rebuilt_value = json.loads(rebuilt.decode("utf-8"))
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError(
            "invalid decision history comparison"
        ) from exc
    return {
        "verified": True,
        "left_history_digest": rebuilt_value["left_history_digest"],
        "right_history_digest": rebuilt_value["right_history_digest"],
        "left_history_head_digest": rebuilt_value["left_history_head_digest"],
        "right_history_head_digest": rebuilt_value["right_history_head_digest"],
        "disposition": rebuilt_value["disposition"],
        "left_entry_count": rebuilt_value["left_entry_count"],
        "right_entry_count": rebuilt_value["right_entry_count"],
        "common_prefix_count": rebuilt_value["common_prefix_count"],
        "shared_bundle_count": rebuilt_value["shared_bundle_count"],
        "left_only_bundle_count": rebuilt_value["left_only_bundle_count"],
        "right_only_bundle_count": rebuilt_value["right_only_bundle_count"],
        "human_review_required": rebuilt_value["human_review_required"],
        "history_completeness_established": False,
        "anti_rollback_protected": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
