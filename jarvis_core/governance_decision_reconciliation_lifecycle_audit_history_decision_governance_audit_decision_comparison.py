"""Read-only semantic comparison of portable governance-audit decision histories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history,
)

COMPARISON_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-decision-governance-audit-decision-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(ValueError):
    """Cross-device governance audit decision-history comparison is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"non-finite JSON constant is not permitted: {value}")


def _semantic_entries(history):
    result = []
    for entry in history["entries"]:
        raw = base64.b64decode(entry["decision_payload_b64"], validate=True)
        record = json.loads(raw.decode("utf-8"))
        result.append({
            "decision": record["decision"],
            "audit_disposition": record["audit_disposition"],
            "history_count": record["history_count"],
            "comparison_count": record["comparison_count"],
            "missing_pair_count": record["missing_pair_count"],
            "human_review_required": record["human_review_required"],
            "rationale": record["rationale"],
        })
    return result


def _build(left_payload, right_payload):
    left_verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
        left_payload
    )
    right_verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
        right_payload
    )
    if left_verified["stream_id"] == right_verified["stream_id"]:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "cross-device histories must have distinct stream identifiers"
        )
    left = json.loads(left_payload.decode("utf-8"))
    right = json.loads(right_payload.decode("utf-8"))
    left_entries = _semantic_entries(left)
    right_entries = _semantic_entries(right)
    common = 0
    for left_item, right_item in zip(left_entries, right_entries):
        if left_item != right_item:
            break
        common += 1
    if left_entries == right_entries:
        disposition = "IDENTICAL"
    elif common == min(len(left_entries), len(right_entries)):
        disposition = "LEFT_AHEAD" if len(left_entries) > len(right_entries) else "RIGHT_AHEAD"
    else:
        disposition = "DIVERGENT"
    body = {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "left_history_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_history_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_history_digest": left_verified["history_digest"],
        "right_history_digest": right_verified["history_digest"],
        "left_stream_id": left_verified["stream_id"],
        "right_stream_id": right_verified["stream_id"],
        "left_generation_count": left_verified["entry_count"],
        "right_generation_count": right_verified["entry_count"],
        "common_semantic_prefix": common,
        "disposition": disposition,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison covers only the exact supplied decision histories",
            "semantic equality ignores device-local stream identifiers, timestamps, reviewer labels, and exact payload bytes",
            "semantic equality does not authenticate reviewer identity or decision authority",
            "a longer history is not necessarily authoritative or complete",
            "unkeyed digests do not establish external custody, trusted time, or anti-rollback",
            "comparison does not select, merge, modify, restore, authorize, or execute recovery",
        ],
    }
    return {**body, "comparison_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
    left_history_payload: bytes, right_history_payload: bytes
) -> bytes:
    """Compare review-decision sequences without selecting an authoritative history."""
    if (not isinstance(left_history_payload, bytes) or not left_history_payload
            or not isinstance(right_history_payload, bytes) or not right_history_payload):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "history inputs must be non-empty bytes"
        )
    # Bound the combined source payloads before replaying either nested history.
    if len(left_history_payload) + len(right_history_payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "aggregate history inputs exceed comparison size limit"
        )
    # The report embeds both inputs as Base64. Reject when that mandatory
    # portion alone cannot fit, before invoking either nested history verifier.
    encoded_source_size = (
        4 * ((len(left_history_payload) + 2) // 3)
        + 4 * ((len(right_history_payload) + 2) // 3)
    )
    # Reserve bounded space for fixed report metadata and identifiers too.
    if encoded_source_size + 4096 > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "encoded history inputs and report metadata exceed comparison size limit"
        )
    try:
        payload = canonical_json(_build(left_history_payload, right_history_payload)).encode("utf-8")
    except ValueError as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "one or both decision histories failed verification"
        ) from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "comparison exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
    payload: bytes,
) -> dict:
    """Replay both source histories and exact-compare the canonical report."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "comparison payload size/type invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "left_history_b64", "right_history_b64",
            "left_history_digest", "right_history_digest", "left_stream_id",
            "right_stream_id", "left_generation_count", "right_generation_count",
            "common_semantic_prefix", "disposition", "authoritative_history_selected",
            "histories_merged", "recovery_authorized", "recovery_executed",
            "limitations", "comparison_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
                "comparison schema mismatch"
            )
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
                "unsupported comparison format"
            )
        left = base64.b64decode(value["left_history_b64"], validate=True)
        right = base64.b64decode(value["right_history_b64"], validate=True)
        rebuilt = canonical_json(_build(left, right)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
                "comparison replay or digest mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError(
            "invalid governance audit decision-history comparison evidence"
        ) from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "common_semantic_prefix": value["common_semantic_prefix"],
        "left_generation_count": value["left_generation_count"],
        "right_generation_count": value["right_generation_count"],
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "comparison_digest": value["comparison_digest"],
    }
