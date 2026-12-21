"""Offline inventory manifest for portable decision-history comparison decision bundles."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle,
)

INVENTORY_FORMAT = "jarvis-governance-decision-history-comparison-decision-bundle-inventory"
INVENTORY_SCHEMA_VERSION = "0.1"
MAX_INVENTORY_BYTES = 96 * 1024 * 1024
MAX_BUNDLES = 32


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(ValueError):
    """Decision-history comparison decision bundle inventory is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
        f"non-finite JSON value: {value}"
    )


def _build(bundle_payloads):
    if (
        not isinstance(bundle_payloads, list)
        or not 1 <= len(bundle_payloads) <= MAX_BUNDLES
        or not all(isinstance(item, bytes) and item for item in bundle_payloads)
    ):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
            "bundle inventory count or payload types invalid"
        )
    aggregate_size = sum(len(item) for item in bundle_payloads)
    if aggregate_size > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
            "aggregate bundle inputs exceed inventory size limit"
        )
    encoded_size = sum(4 * ((len(item) + 2) // 3) for item in bundle_payloads)
    metadata_budget = 4096 + 1024 * len(bundle_payloads)
    if encoded_size + metadata_budget > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
            "encoded inventory would exceed size limit"
        )

    entries = []
    seen = set()
    for bundle_payload in bundle_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(
            bundle_payload
        )
        bundle_digest = _digest(bundle_payload)
        if bundle_digest in seen:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "duplicate exact decision-history review bundle"
            )
        seen.add(bundle_digest)
        entries.append({
            "bundle_digest": bundle_digest,
            "decision_record_digest": verified["decision_record_digest"],
            "decision": verified["decision"],
            "reviewer_label": verified["reviewer_label"],
            "comparison_disposition": verified["comparison_disposition"],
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
            "inventory covers only the exact decision-history review bundles supplied by the caller",
            "unkeyed digests bind bytes but do not authenticate authorship, reviewer identity, decision authority, trusted time, external custody, completeness, or anti-rollback",
            "inventory membership does not make any review decision or source authoritative",
            "the manifest does not merge bundles, select an authoritative inventory, authorize recovery, or execute actions",
        ],
    }
    return {**body, "inventory_digest": _digest(canonical_json(body).encode("utf-8"))}


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(
    bundle_payloads: list[bytes],
) -> bytes:
    """Build a deterministic manifest after verifying every supplied portable bundle."""
    try:
        payload = canonical_json(_build(bundle_payloads)).encode("utf-8")
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        if isinstance(
            exc,
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError,
        ):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
            "invalid decision-history review bundle collection"
        ) from exc
    if len(payload) > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
            "inventory manifest exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(
    payload: bytes,
) -> dict:
    """Replay every embedded portable bundle and require exact canonical manifest reconstruction."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_INVENTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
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
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "inventory schema mismatch"
            )
        if value["format"] != INVENTORY_FORMAT or value["schema_version"] != INVENTORY_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "unsupported inventory format or schema"
            )
        encoded_bundles = value["bundle_payloads_b64"]
        if (
            not isinstance(encoded_bundles, list)
            or not 1 <= len(encoded_bundles) <= MAX_BUNDLES
            or not all(isinstance(item, str) for item in encoded_bundles)
        ):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "embedded bundle count or payload types invalid"
            )
        encoded_size = sum(len(item) for item in encoded_bundles)
        if encoded_size > MAX_INVENTORY_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "embedded Base64 inventory exceeds size limit"
            )
        # Preflight all Base64 lengths before decoding or invoking nested verifiers.
        if any(len(item) % 4 != 0 for item in encoded_bundles):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "embedded Base64 length is invalid"
            )
        bundle_payloads = [base64.b64decode(item, validate=True) for item in encoded_bundles]
        if sum(len(item) for item in bundle_payloads) > MAX_INVENTORY_BYTES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "decoded bundle inventory exceeds size limit"
            )
        rebuilt = canonical_json(_build(bundle_payloads)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
                "inventory replay, manifest, or digest mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError(
            "invalid decision-history review bundle inventory evidence"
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
