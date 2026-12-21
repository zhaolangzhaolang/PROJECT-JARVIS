"""Offline hash-linked history of portable cross-device comparison decision bundles."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle,
)

HISTORY_FORMAT = "jarvis-governance-review-record-bundle-inventory-comparison-decision-history"
HISTORY_SCHEMA_VERSION = "0.1"
MAX_HISTORY_BYTES = 96 * 1024 * 1024
MAX_HISTORY_ENTRIES = 64


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(ValueError):
    """Portable comparison decision history is invalid."""


def _digest(payload: bytes) -> str:
    return "sha256:" + sha256_digest(payload)


def _canonical_digest(value: dict) -> str:
    return _digest(canonical_json(value).encode("utf-8"))


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "duplicate JSON object key"
            )
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
        f"non-finite JSON value is not permitted: {value}"
    )


def _build_entries(decision_bundle_payloads):
    if not isinstance(decision_bundle_payloads, (list, tuple)) or not decision_bundle_payloads:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "history requires a non-empty ordered sequence of decision bundles"
        )
    if len(decision_bundle_payloads) > MAX_HISTORY_ENTRIES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "history entry count exceeds limit"
        )
    if any(not isinstance(item, bytes) or not item for item in decision_bundle_payloads):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "each decision bundle must be non-empty bytes"
        )
    aggregate = sum(len(item) for item in decision_bundle_payloads)
    encoded_budget = sum(4 * ((len(item) + 2) // 3) for item in decision_bundle_payloads)
    metadata_budget = 4096 + 1024 * len(decision_bundle_payloads)
    if aggregate > MAX_HISTORY_BYTES or encoded_budget + metadata_budget > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "history members and metadata exceed size limit"
        )

    entries = []
    seen = set()
    previous_entry_digest = None
    for sequence, bundle_payload in enumerate(decision_bundle_payloads, start=1):
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(
            bundle_payload
        )
        bundle_digest = _digest(bundle_payload)
        if bundle_digest in seen:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "duplicate decision bundle in history"
            )
        seen.add(bundle_digest)
        entry_body = {
            "sequence": sequence,
            "previous_entry_digest": previous_entry_digest,
            "decision_bundle_b64": base64.b64encode(bundle_payload).decode("ascii"),
            "decision_bundle_digest": bundle_digest,
            "decision": verified["decision"],
            "comparison_disposition": verified["comparison_disposition"],
            "human_review_required": verified["human_review_required"],
            "reviewer_identity_authenticated": False,
            "decision_authority_authenticated": False,
            "authoritative_inventory_selected": False,
            "inventories_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
        }
        entry_digest = _canonical_digest(entry_body)
        entries.append({**entry_body, "entry_digest": entry_digest})
        previous_entry_digest = entry_digest
    return entries


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history(
    decision_bundle_payloads,
) -> bytes:
    """Build an ordered, hash-linked history from verified exact decision bundles."""
    entries = _build_entries(decision_bundle_payloads)
    body = {
        "format": HISTORY_FORMAT,
        "schema_version": HISTORY_SCHEMA_VERSION,
        "entry_count": len(entries),
        "history_entries": entries,
        "head_entry_digest": entries[-1]["entry_digest"],
        "all_reviewer_identities_authenticated": False,
        "all_decision_authorities_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "history_completeness_established": False,
        "anti_rollback_protected": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "history order is supplied by the caller and is not authenticated chronology",
            "hash links detect local edits but do not prevent whole-history replacement, truncation, or rollback",
            "unkeyed digests do not authenticate authors, reviewers, decision authority, trusted time, or external custody",
            "a longer history is not evidence of greater authority, completeness, or recency",
            "the history does not select an authoritative device or inventory, merge evidence, or authorize or execute recovery",
        ],
    }
    payload = canonical_json({**body, "history_digest": _canonical_digest(body)}).encode("utf-8")
    if len(payload) > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "serialized history exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history(
    payload: bytes,
) -> dict:
    """Replay every nested decision bundle and verify sequence, links, and digest."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_HISTORY_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "history payload type/size invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "entry_count", "history_entries",
            "head_entry_digest", "all_reviewer_identities_authenticated",
            "all_decision_authorities_authenticated", "trusted_time_established",
            "external_custody_authenticated", "history_completeness_established",
            "anti_rollback_protected", "authoritative_inventory_selected",
            "inventories_merged", "recovery_authorized", "recovery_executed",
            "limitations", "history_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "history schema mismatch"
            )
        if value["format"] != HISTORY_FORMAT or value["schema_version"] != HISTORY_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "unsupported history format or schema"
            )
        entries = value["history_entries"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_HISTORY_ENTRIES:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "history entry count invalid"
            )
        if type(value["entry_count"]) is not int or value["entry_count"] != len(entries):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "history entry count mismatch"
            )
        encoded_total = 0
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("decision_bundle_b64"), str):
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                    "history entry shape invalid"
                )
            encoded_total += len(entry["decision_bundle_b64"])
            if encoded_total > MAX_HISTORY_BYTES:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                    "encoded history members exceed size limit"
                )
        # All cheap outer checks are complete before any nested bundle verifier runs.
        rebuilt_entries = []
        seen = set()
        previous_entry_digest = None
        for sequence, entry in enumerate(entries, start=1):
            expected_keys = {
                "sequence", "previous_entry_digest", "decision_bundle_b64",
                "decision_bundle_digest", "decision", "comparison_disposition",
                "human_review_required", "reviewer_identity_authenticated",
                "decision_authority_authenticated", "authoritative_inventory_selected",
                "inventories_merged", "recovery_authorized", "recovery_executed",
                "entry_digest",
            }
            if set(entry) != expected_keys or type(entry["sequence"]) is not int or entry["sequence"] != sequence:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                    "history sequence or entry schema mismatch"
                )
            if entry["previous_entry_digest"] != previous_entry_digest:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                    "history previous-entry link mismatch"
                )
            bundle_payload = base64.b64decode(entry["decision_bundle_b64"], validate=True)
            if not bundle_payload:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                    "empty decision bundle in history"
                )
            bundle_digest = _digest(bundle_payload)
            if bundle_digest != entry["decision_bundle_digest"] or bundle_digest in seen:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                    "decision bundle digest mismatch or duplicate"
                )
            seen.add(bundle_digest)
            verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(
                bundle_payload
            )
            entry_body = {
                "sequence": sequence,
                "previous_entry_digest": previous_entry_digest,
                "decision_bundle_b64": entry["decision_bundle_b64"],
                "decision_bundle_digest": bundle_digest,
                "decision": verified["decision"],
                "comparison_disposition": verified["comparison_disposition"],
                "human_review_required": verified["human_review_required"],
                "reviewer_identity_authenticated": False,
                "decision_authority_authenticated": False,
                "authoritative_inventory_selected": False,
                "inventories_merged": False,
                "recovery_authorized": False,
                "recovery_executed": False,
            }
            entry_digest = _canonical_digest(entry_body)
            rebuilt_entries.append({**entry_body, "entry_digest": entry_digest})
            previous_entry_digest = entry_digest
        body = {
            "format": HISTORY_FORMAT,
            "schema_version": HISTORY_SCHEMA_VERSION,
            "entry_count": len(rebuilt_entries),
            "history_entries": rebuilt_entries,
            "head_entry_digest": rebuilt_entries[-1]["entry_digest"],
            "all_reviewer_identities_authenticated": False,
            "all_decision_authorities_authenticated": False,
            "trusted_time_established": False,
            "external_custody_authenticated": False,
            "history_completeness_established": False,
            "anti_rollback_protected": False,
            "authoritative_inventory_selected": False,
            "inventories_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [
                "history order is supplied by the caller and is not authenticated chronology",
                "hash links detect local edits but do not prevent whole-history replacement, truncation, or rollback",
                "unkeyed digests do not authenticate authors, reviewers, decision authority, trusted time, or external custody",
                "a longer history is not evidence of greater authority, completeness, or recency",
                "the history does not select an authoritative device or inventory, merge evidence, or authorize or execute recovery",
            ],
        }
        expected = canonical_json({**body, "history_digest": _canonical_digest(body)}).encode("utf-8")
        if expected != payload or value["head_entry_digest"] != rebuilt_entries[-1]["entry_digest"]:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
                "history chain, summary, digest, or canonical payload mismatch"
            )
    except GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError(
            "invalid comparison decision history"
        ) from exc
    return {
        "verified": True,
        "entry_count": len(rebuilt_entries),
        "head_entry_digest": rebuilt_entries[-1]["entry_digest"],
        "history_digest": value["history_digest"],
        "history_completeness_established": False,
        "anti_rollback_protected": False,
        "reviewer_identities_authenticated": False,
        "decision_authorities_authenticated": False,
        "authoritative_inventory_selected": False,
        "inventories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
