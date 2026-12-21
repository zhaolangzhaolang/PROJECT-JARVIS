"""Offline cross-device comparison for portable decision-record bundle inventories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory,
)

COMPARISON_FORMAT = "jarvis-governance-decision-record-bundle-inventory-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 96 * 1024 * 1024
DISPOSITIONS = {
    "IDENTICAL_INVENTORY",
    "LEFT_STRICT_SUBSET_OF_RIGHT",
    "RIGHT_STRICT_SUBSET_OF_LEFT",
    "SHARED_DIVERGENT_MEMBERSHIP",
    "DISJOINT_INVENTORIES",
}


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError(ValueError):
    """Cross-device decision-record bundle inventory comparison is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError(f"non-finite JSON value is not permitted: {value}")


def _verified_inventory(payload: bytes) -> dict:
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(payload)
    value = json.loads(payload.decode("utf-8"))
    return value


def _build(left_payload: bytes, right_payload: bytes) -> dict:
    if not isinstance(left_payload, bytes) or not left_payload or not isinstance(right_payload, bytes) or not right_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("both inventory payloads must be non-empty bytes")
    encoded_size = 4 * ((len(left_payload) + 2) // 3) + 4 * ((len(right_payload) + 2) // 3)
    if len(left_payload) + len(right_payload) > MAX_COMPARISON_BYTES or encoded_size + 8192 > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("comparison inputs exceed size limit")
    left = _verified_inventory(left_payload)
    right = _verified_inventory(right_payload)
    left_entries = left["bundle_inventory"]
    right_entries = right["bundle_inventory"]
    left_digests = {entry["bundle_digest"] for entry in left_entries}
    right_digests = {entry["bundle_digest"] for entry in right_entries}
    shared = sorted(left_digests & right_digests)
    left_only = sorted(left_digests - right_digests)
    right_only = sorted(right_digests - left_digests)
    if left_payload == right_payload:
        disposition = "IDENTICAL_INVENTORY"
    elif not left_only and not right_only:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError(
            "identical verified bundle membership produced non-identical canonical inventories"
        )
    elif not left_only and shared:
        disposition = "LEFT_STRICT_SUBSET_OF_RIGHT"
    elif not right_only and shared:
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
        "both_inventories_offline_verified": True,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only the exact inventories supplied by the caller",
            "subset or membership relationships do not establish chronology, freshness, completeness, or authority",
            "shared digests establish byte equality only and do not authenticate source, reviewer, trusted time, or external custody",
            "unkeyed SHA-256 does not prevent whole-inventory replacement, truncation, rollback, or old-backup restoration",
            "comparison does not select an authoritative inventory, merge evidence, authorize recovery, or execute actions",
        ],
    }
    return {**body, "comparison_digest": _digest(canonical_json(body).encode("utf-8"))}


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left_inventory_payload: bytes, right_inventory_payload: bytes) -> bytes:
    """Build a deterministic read-only comparison after full verification of both inventories."""
    try:
        payload = canonical_json(_build(left_inventory_payload, right_inventory_payload)).encode("utf-8")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError:
        raise
    except (TypeError, ValueError, KeyError, UnicodeDecodeError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("invalid decision-record bundle inventory comparison inputs") from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("comparison report exceeds size limit")
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(payload: bytes) -> dict:
    """Replay both embedded inventories and require exact canonical report reconstruction."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("comparison payload type/size invalid")
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
        required = {
            "format", "schema_version", "left_inventory_b64", "right_inventory_b64",
            "left_inventory_digest", "right_inventory_digest", "left_bundle_count",
            "right_bundle_count", "shared_bundle_digests", "left_only_bundle_digests",
            "right_only_bundle_digests", "shared_bundle_count", "left_only_bundle_count",
            "right_only_bundle_count", "disposition", "both_inventories_offline_verified",
            "authoritative_inventory_selected", "inventories_merged", "recovery_authorized",
            "recovery_executed", "limitations", "comparison_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("comparison schema mismatch")
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("unsupported comparison format or schema")
        encoded = (value["left_inventory_b64"], value["right_inventory_b64"])
        if not all(isinstance(item, str) and item for item in encoded):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("embedded inventory encoding invalid")
        if sum(len(item) for item in encoded) > MAX_COMPARISON_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("embedded inventory encoding exceeds size limit")
        decoded = []
        for item in encoded:
            raw = base64.b64decode(item, validate=True)
            if base64.b64encode(raw).decode("ascii") != item:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("non-canonical Base64 inventory")
            decoded.append(raw)
        rebuilt = canonical_json(_build(decoded[0], decoded[1])).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("comparison replay, manifest, or digest mismatch")
        if value["disposition"] not in DISPOSITIONS:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("invalid comparison disposition")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError("invalid decision-record bundle inventory comparison evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "left_inventory_digest": value["left_inventory_digest"],
        "right_inventory_digest": value["right_inventory_digest"],
        "left_bundle_count": value["left_bundle_count"],
        "right_bundle_count": value["right_bundle_count"],
        "shared_bundle_count": value["shared_bundle_count"],
        "left_only_bundle_count": value["left_only_bundle_count"],
        "right_only_bundle_count": value["right_only_bundle_count"],
        "comparison_digest": value["comparison_digest"],
        "both_inventories_offline_verified": True,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
