"""Read-only cross-device comparison for portable governance review inventories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory,
)

COMPARISON_FORMAT = "jarvis-governance-decision-evidence-review-inventory-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError(ValueError):
    """Cross-device review inventory comparison is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError(f"non-finite JSON value is not permitted: {value}")


def _entries(payload: bytes):
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory(payload)
    value = json.loads(payload.decode("utf-8", errors="strict"))
    entries = value["bundle_inventory"]
    if not isinstance(entries, list):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("inventory entry list is invalid")
    return verified, entries


def _build(left_payload: bytes, right_payload: bytes):
    left_verified, left_entries = _entries(left_payload)
    right_verified, right_entries = _entries(right_payload)
    left_map = {item["bundle_digest"]: item for item in left_entries}
    right_map = {item["bundle_digest"]: item for item in right_entries}
    if len(left_map) != len(left_entries) or len(right_map) != len(right_entries):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("duplicate inventory member digest")
    left_ids, right_ids = set(left_map), set(right_map)
    shared = sorted(left_ids & right_ids)
    left_only = sorted(left_ids - right_ids)
    right_only = sorted(right_ids - left_ids)
    if not left_only and not right_only:
        disposition = "SAME_MEMBERSHIP"
    elif not right_only:
        disposition = "LEFT_SUPERSET"
    elif not left_only:
        disposition = "RIGHT_SUPERSET"
    elif shared:
        disposition = "OVERLAPPING_DIVERGENT"
    else:
        disposition = "DISJOINT"
    return {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "left_inventory_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_inventory_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_inventory_digest": _digest(left_payload),
        "right_inventory_digest": _digest(right_payload),
        "left_inventory_manifest_digest": left_verified["inventory_digest"],
        "right_inventory_manifest_digest": right_verified["inventory_digest"],
        "disposition": disposition,
        "shared_bundle_digests": shared,
        "left_only_bundle_digests": left_only,
        "right_only_bundle_digests": right_only,
        "shared_bundle_count": len(shared),
        "left_only_bundle_count": len(left_only),
        "right_only_bundle_count": len(right_only),
        "left_any_human_review_required": left_verified["any_human_review_required"],
        "right_any_human_review_required": right_verified["any_human_review_required"],
        "human_review_required": disposition != "SAME_MEMBERSHIP" or left_verified["any_human_review_required"] or right_verified["any_human_review_required"],
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "bundle_content_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only the two exact inventories supplied by the caller",
            "membership is based on exact bundle byte digests and does not prove inventory completeness or source authenticity",
            "a superset is not necessarily newer, more complete, or more authoritative",
            "unkeyed digests do not establish trusted time, external custody, authorship, or anti-rollback",
            "comparison does not merge inventories, select an authoritative device, authorize recovery, or execute actions",
        ],
    }


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(left_payload: bytes, right_payload: bytes) -> bytes:
    """Compare two verified inventories by exact portable bundle membership."""
    if not isinstance(left_payload, bytes) or not left_payload or not isinstance(right_payload, bytes) or not right_payload:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("both inventory payloads must be non-empty bytes")
    if len(left_payload) + len(right_payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("aggregate inventory inputs exceed comparison size limit")
    encoded_size = 4 * ((len(left_payload) + 2) // 3) + 4 * ((len(right_payload) + 2) // 3)
    if encoded_size + 4096 > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("embedded inventories and metadata exceed comparison size limit")
    try:
        payload = canonical_json(_build(left_payload, right_payload)).encode("utf-8")
    except (ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("one or both inventories failed verification") from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("comparison report exceeds size limit")
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(payload: bytes) -> dict:
    """Replay both inventories and require exact canonical comparison reconstruction."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("comparison payload type/size invalid")
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
        required = {"format", "schema_version", "left_inventory_b64", "right_inventory_b64", "left_inventory_digest", "right_inventory_digest", "left_inventory_manifest_digest", "right_inventory_manifest_digest", "disposition", "shared_bundle_digests", "left_only_bundle_digests", "right_only_bundle_digests", "shared_bundle_count", "left_only_bundle_count", "right_only_bundle_count", "left_any_human_review_required", "right_any_human_review_required", "human_review_required", "authoritative_inventory_selected", "inventories_merged", "bundle_content_modified", "recovery_authorized", "recovery_executed", "limitations"}
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("comparison schema mismatch")
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("unsupported comparison format or schema")
        if not isinstance(value["left_inventory_b64"], str) or not isinstance(value["right_inventory_b64"], str):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("embedded inventories must be Base64 text")
        left_payload = base64.b64decode(value["left_inventory_b64"], validate=True)
        right_payload = base64.b64decode(value["right_inventory_b64"], validate=True)
        rebuilt = canonical_json(_build(left_payload, right_payload)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("comparison replay or canonical report mismatch")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError("invalid inventory comparison evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "shared_bundle_count": value["shared_bundle_count"],
        "left_only_bundle_count": value["left_only_bundle_count"],
        "right_only_bundle_count": value["right_only_bundle_count"],
        "human_review_required": value["human_review_required"],
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
