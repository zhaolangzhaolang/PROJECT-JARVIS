"""Read-only governance audit over portable cross-device decision-history comparisons."""
from __future__ import annotations

import base64
import json
from itertools import combinations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history,
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_comparison import (
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison,
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionComparisonError,
)

AUDIT_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-decision-governance-audit"
AUDIT_SCHEMA_VERSION = "0.1"
MAX_AUDIT_BYTES = 96 * 1024 * 1024
MAX_INVENTORY = 32


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(ValueError):
    """Portable decision-history governance audit evidence is invalid."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "duplicate JSON key"
            )
        result[key] = value
    return result


def _reject_constant(_value):
    raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
        "non-finite JSON value"
    )


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _build(history_payloads, comparison_payloads):
    if (not isinstance(history_payloads, list) or not 2 <= len(history_payloads) <= MAX_INVENTORY
            or not all(isinstance(item, bytes) and item for item in history_payloads)
            or not isinstance(comparison_payloads, list)
            or not all(isinstance(item, bytes) and item for item in comparison_payloads)
            or len(comparison_payloads) > MAX_INVENTORY * (MAX_INVENTORY - 1) // 2):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "inventory size or payload types invalid"
        )
    # Bound aggregate input before decoding/replaying nested portable histories.
    # The final report embeds these payloads as Base64 and is checked separately.
    aggregate_input_bytes = (
        sum(map(len, history_payloads)) + sum(map(len, comparison_payloads))
    )
    if aggregate_input_bytes > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "aggregate decision-history audit inputs exceed size limit"
        )
    # The report embeds every source payload as Base64. Preflight the encoded
    # representation and bounded inventory metadata before expensive replay.
    encoded_payload_bytes = sum(
        4 * ((len(item) + 2) // 3)
        for item in (*history_payloads, *comparison_payloads)
    )
    metadata_budget = 4096 + 1024 * (len(history_payloads) + len(comparison_payloads))
    if encoded_payload_bytes + metadata_budget > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "encoded decision-history audit would exceed size limit"
        )
    inventory = {}
    history_records = []
    for payload in history_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
            payload
        )
        digest = verified["history_digest"]
        if digest in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "duplicate decision history in inventory"
            )
        inventory[digest] = payload
        history_records.append({
            "history_digest": digest,
            "stream_id": verified["stream_id"],
            "generation_count": verified["entry_count"],
            "history_head": verified["head_digest"],
        })
    expected_pairs = {
        tuple(sorted((left, right))) for left, right in combinations(inventory, 2)
    }
    seen_pairs = set()
    comparison_records = []
    dispositions = []
    for payload in comparison_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            payload
        )
        raw = json.loads(payload.decode("utf-8"))
        left_digest = raw["left_history_digest"]
        right_digest = raw["right_history_digest"]
        if left_digest not in inventory or right_digest not in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "comparison references a history outside the supplied inventory"
            )
        try:
            left_bytes = base64.b64decode(raw["left_history_b64"], validate=True)
            right_bytes = base64.b64decode(raw["right_history_b64"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "comparison history payload references are invalid"
            ) from exc
        if left_bytes != inventory[left_digest] or right_bytes != inventory[right_digest]:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "comparison does not embed the exact inventory history bytes"
            )
        pair = tuple(sorted((left_digest, right_digest)))
        if pair not in expected_pairs:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "comparison is self-referential or does not match an expected history pair"
            )
        if pair in seen_pairs:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "duplicate pairwise decision-history comparison"
            )
        seen_pairs.add(pair)
        comparison_records.append({
            "comparison_digest": verified["comparison_digest"],
            "left_history_digest": left_digest,
            "right_history_digest": right_digest,
            "disposition": verified["disposition"],
            "common_semantic_prefix": verified["common_semantic_prefix"],
        })
        dispositions.append(verified["disposition"])
    comparison_records.sort(key=lambda item: (
        min(item["left_history_digest"], item["right_history_digest"]),
        max(item["left_history_digest"], item["right_history_digest"]),
    ))
    missing_pairs = sorted(expected_pairs - seen_pairs)
    if missing_pairs:
        disposition = "INSUFFICIENT_COMPARISON_EVIDENCE"
    elif "DIVERGENT" in dispositions:
        disposition = "DIVERGENCE_REQUIRES_HUMAN_REVIEW"
    elif "LEFT_AHEAD" in dispositions or "RIGHT_AHEAD" in dispositions:
        disposition = "PROGRESSION_REQUIRES_HUMAN_REVIEW"
    else:
        disposition = "CONSISTENT_WITH_SUPPLIED_EVIDENCE"
    body = {
        "format": AUDIT_FORMAT,
        "schema_version": AUDIT_SCHEMA_VERSION,
        "history_payloads_b64": [
            base64.b64encode(item).decode("ascii") for item in history_payloads
        ],
        "comparison_payloads_b64": [
            base64.b64encode(item).decode("ascii") for item in comparison_payloads
        ],
        "history_inventory": history_records,
        "comparison_inventory": comparison_records,
        "missing_pair_count": len(missing_pairs),
        "disposition": disposition,
        "human_review_required": disposition != "CONSISTENT_WITH_SUPPLIED_EVIDENCE",
        "authoritative_history_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "audit covers only the exact decision histories and comparisons supplied",
            "every distinct history pair must be compared before consistency is reported",
            "semantic equality does not authenticate reviewer identity or decision authority",
            "a longer decision history is not presumed authoritative or complete",
            "caller-supplied stream identifiers and timestamps are not trusted identity or time",
            "unkeyed digests do not establish external custody or anti-rollback protection",
            "the audit does not select, merge, modify, restore, authorize, or execute recovery",
        ],
    }
    return {**body, "audit_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
    history_payloads: list[bytes], comparison_payloads: list[bytes] | None = None
) -> bytes:
    """Audit a bounded decision-history inventory; consistency requires every pair."""
    if comparison_payloads is None:
        comparison_payloads = []
    try:
        payload = canonical_json(_build(history_payloads, comparison_payloads)).encode("utf-8")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "invalid decision-history governance audit inputs"
        ) from exc
    if len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "decision-history governance audit exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
    payload: bytes,
) -> dict:
    """Replay all decision histories and pairwise comparisons, then exact-compare."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "governance audit payload size or type invalid"
        )
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        required = {
            "format", "schema_version", "history_payloads_b64", "comparison_payloads_b64",
            "history_inventory", "comparison_inventory", "missing_pair_count", "disposition",
            "human_review_required", "authoritative_history_selected", "histories_merged",
            "source_history_modified", "reviewer_identity_authenticated",
            "decision_authority_authenticated", "external_custody_authenticated",
            "trusted_time_established", "history_completeness_established",
            "recovery_authorized", "recovery_executed", "limitations", "audit_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "decision-history governance audit schema mismatch"
            )
        if value["format"] != AUDIT_FORMAT or value["schema_version"] != AUDIT_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "unsupported decision-history governance audit format"
            )
        if not isinstance(value["history_payloads_b64"], list) or not isinstance(
            value["comparison_payloads_b64"], list
        ):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "embedded payload inventories must be lists"
            )
        histories = [
            base64.b64decode(item, validate=True) for item in value["history_payloads_b64"]
        ]
        comparisons = [
            base64.b64decode(item, validate=True) for item in value["comparison_payloads_b64"]
        ]
        rebuilt = canonical_json(_build(histories, comparisons)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
                "decision-history governance audit replay mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError(
            "invalid decision-history governance audit evidence"
        ) from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "history_count": len(value["history_inventory"]),
        "comparison_count": len(value["comparison_inventory"]),
        "missing_pair_count": value["missing_pair_count"],
        "human_review_required": value["human_review_required"],
        "authoritative_history_selected": False,
        "histories_merged": False,
        "reviewer_identity_authenticated": False,
        "decision_authority_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "audit_digest": value["audit_digest"],
    }
