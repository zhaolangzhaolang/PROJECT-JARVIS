"""Offline inventory for portable cross-device inventory decision-record bundles."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle,
)

INVENTORY_FORMAT = "jarvis-governance-decision-review-inventory-comparison-decision-record-bundle-inventory"
INVENTORY_SCHEMA_VERSION = "0.1"
MAX_INVENTORY_BYTES = 96 * 1024 * 1024
MAX_BUNDLES = 32


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(ValueError):
    """Portable inventory-comparison decision-record bundle inventory is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
        f"non-finite JSON value: {value}"
    )


def _build(bundle_payloads):
    if (
        not isinstance(bundle_payloads, list)
        or not 1 <= len(bundle_payloads) <= MAX_BUNDLES
        or not all(isinstance(item, bytes) and item for item in bundle_payloads)
    ):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "bundle inventory count or payload types invalid"
        )
    aggregate_size = sum(len(item) for item in bundle_payloads)
    if aggregate_size > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "aggregate bundle inputs exceed inventory size limit"
        )
    encoded_size = sum(4 * ((len(item) + 2) // 3) for item in bundle_payloads)
    metadata_budget = 4096 + 1536 * len(bundle_payloads)
    if encoded_size + metadata_budget > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "encoded inventory would exceed size limit"
        )

    entries = []
    seen = set()
    for bundle_payload in bundle_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(
            bundle_payload
        )
        bundle_digest = _digest(bundle_payload)
        if bundle_digest in seen:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "duplicate exact inventory-comparison decision-record bundle"
            )
        seen.add(bundle_digest)
        entries.append({
            "bundle_digest": bundle_digest,
            "decision_record_digest": verified["decision_record_digest"],
            "decision_record_internal_digest": verified["decision_record_internal_digest"],
            "decision": verified["decision"],
            "reviewer_label": verified["reviewer_label"],
            "decided_at": verified["decided_at"],
            "comparison_disposition": verified["comparison_disposition"],
            "left_inventory_digest": verified["left_inventory_digest"],
            "right_inventory_digest": verified["right_inventory_digest"],
            "human_review_required": verified["human_review_required"],
            "bundle_payload_b64": base64.b64encode(bundle_payload).decode("ascii"),
        })
    entries.sort(key=lambda item: item["bundle_digest"])
    body = {
        "format": INVENTORY_FORMAT,
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "bundle_count": len(entries),
        "bundle_inventory": [
            {key: value for key, value in entry.items() if key != "bundle_payload_b64"}
            for entry in entries
        ],
        "bundle_payloads_b64": [entry["bundle_payload_b64"] for entry in entries],
        "all_bundles_offline_verified": True,
        "any_human_review_required": any(entry["human_review_required"] for entry in entries),
        "authoritative_inventory_selected": False,
        "bundles_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "inventory covers only the exact decision-record bundles supplied by the caller",
            "unkeyed SHA-256 digests bind bytes but do not authenticate authorship, reviewer identity, decision authority, trusted time, external custody, completeness, or anti-rollback",
            "reviewer labels and decision timestamps are caller-supplied statements and are not independently authenticated",
            "inventory membership does not make any review decision, device, or source authoritative",
            "the manifest does not merge bundles, select an authoritative inventory, authorize recovery, or execute actions",
        ],
    }
    return {**body, "inventory_digest": _digest(canonical_json(body).encode("utf-8"))}


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory(
    bundle_payloads: list[bytes],
) -> bytes:
    """Build a deterministic inventory after fully verifying every supplied bundle."""
    try:
        payload = canonical_json(_build(bundle_payloads)).encode("utf-8")
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        if isinstance(
            exc,
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError,
        ):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "invalid inventory-comparison decision-record bundle collection"
        ) from exc
    if len(payload) > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "inventory manifest exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory(
    payload: bytes,
) -> dict:
    """Replay all embedded bundles and require exact canonical inventory reconstruction."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "inventory payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "bundle_count", "bundle_inventory",
            "bundle_payloads_b64", "all_bundles_offline_verified",
            "any_human_review_required", "authoritative_inventory_selected",
            "bundles_merged", "recovery_authorized", "recovery_executed",
            "limitations", "inventory_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "inventory schema mismatch"
            )
        if value["format"] != INVENTORY_FORMAT or value["schema_version"] != INVENTORY_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "unsupported inventory format or schema"
            )
        encoded_bundles = value["bundle_payloads_b64"]
        if (
            not isinstance(encoded_bundles, list)
            or not 1 <= len(encoded_bundles) <= MAX_BUNDLES
            or not all(isinstance(item, str) for item in encoded_bundles)
        ):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "embedded bundle count or payload types invalid"
            )
        encoded_size = sum(len(item) for item in encoded_bundles)
        if encoded_size > MAX_INVENTORY_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "embedded Base64 inventory exceeds size limit"
            )
        # Bound aggregate decoded size from encoded lengths before allocating decoded payloads.
        if sum((len(item) // 4) * 3 for item in encoded_bundles) > MAX_INVENTORY_BYTES + 2 * len(encoded_bundles):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "decoded inventory would exceed size limit"
            )
        if any(len(item) % 4 != 0 for item in encoded_bundles):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "embedded Base64 length is invalid"
            )
        bundle_payloads = [base64.b64decode(item, validate=True) for item in encoded_bundles]
        if any(base64.b64encode(item).decode("ascii") != encoded for item, encoded in zip(bundle_payloads, encoded_bundles)):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "embedded bundle Base64 is not canonical"
            )
        if sum(len(item) for item in bundle_payloads) > MAX_INVENTORY_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "decoded bundle inventory exceeds size limit"
            )
        rebuilt = canonical_json(_build(bundle_payloads)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
                "inventory replay, manifest, or digest mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryError(
            "invalid inventory-comparison decision-record bundle inventory evidence"
        ) from exc
    return {
        "verified": True,
        "bundle_count": value["bundle_count"],
        "any_human_review_required": value["any_human_review_required"],
        "inventory_digest": value["inventory_digest"],
        "all_bundles_offline_verified": True,
        "authoritative_inventory_selected": False,
        "bundles_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
