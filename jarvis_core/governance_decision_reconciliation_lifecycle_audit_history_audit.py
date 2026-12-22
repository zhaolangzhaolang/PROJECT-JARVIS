"""Read-only aggregate governance audit for portable decision reconciliation audit histories."""
from __future__ import annotations

import base64
import json
from itertools import combinations
from collections.abc import Iterable

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history,
    GovernanceDecisionReconciliationLifecycleAuditHistoryError,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_comparison import (
    build_governance_decision_reconciliation_lifecycle_audit_history_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_comparison,
    GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError,
)

AUDIT_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-governance-audit"
LEGACY_AUDIT_SCHEMA_VERSION = "0.1"
AUDIT_SCHEMA_VERSION = "0.2"
MAX_AUDIT_BYTES = 96 * 1024 * 1024
MAX_INVENTORY = 32
MAX_COMPARISONS = MAX_INVENTORY * (MAX_INVENTORY - 1) // 2


class GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(ValueError):
    """Portable audit-history governance evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _build(history_payloads, comparison_payloads, *, schema_version=AUDIT_SCHEMA_VERSION):
    if (not isinstance(history_payloads, list) or not 2 <= len(history_payloads) <= MAX_INVENTORY
            or not isinstance(comparison_payloads, Iterable)
            or isinstance(comparison_payloads, (str, bytes, dict))):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "inventory size/type invalid"
        )
    if schema_version == LEGACY_AUDIT_SCHEMA_VERSION and not isinstance(comparison_payloads, list):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "legacy comparisons must be a list"
        )
    inventory = {}
    records = []
    for payload in history_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history(payload)
        digest = verified["history_digest"]
        if digest in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "duplicate history in inventory"
            )
        inventory[digest] = payload
        records.append({
            "history_digest": digest,
            "stream_id": verified["stream_id"],
            "generation_count": verified["entry_count"],
            "history_head": verified["history_head"],
        })
    expected_pairs = {
        tuple(sorted((left, right))) for left, right in combinations(inventory, 2)
    }
    seen_pairs = set()
    comparisons = []
    legacy_comparisons_b64 = []
    dispositions = []
    comparison_count = 0
    for payload in comparison_payloads:
        comparison_count += 1
        if comparison_count > MAX_COMPARISONS or not isinstance(payload, bytes) or not payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison inventory size/type invalid"
            )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_comparison(payload)
        raw = json.loads(payload.decode("utf-8"))
        left_digest = raw["left_history_digest"]
        right_digest = raw["right_history_digest"]
        if left_digest not in inventory or right_digest not in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison references history outside supplied inventory"
            )
        try:
            embedded_left = base64.b64decode(raw["left_history_b64"], validate=True)
            embedded_right = base64.b64decode(raw["right_history_b64"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison embedded history references are invalid"
            ) from exc
        if embedded_left != inventory[left_digest] or embedded_right != inventory[right_digest]:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison does not embed the exact inventory payload bytes"
            )
        pair = tuple(sorted((left_digest, right_digest)))
        if pair not in expected_pairs:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison is self-referential or does not match an expected history pair"
            )
        if pair in seen_pairs:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "duplicate pairwise comparison"
            )
        seen_pairs.add(pair)
        comparisons.append({
            "comparison_digest": verified["comparison_digest"],
            "left_history_digest": left_digest,
            "right_history_digest": right_digest,
            "disposition": verified["disposition"],
            "common_prefix_generations": verified["common_prefix_generations"],
        })
        if schema_version == LEGACY_AUDIT_SCHEMA_VERSION:
            legacy_comparisons_b64.append(base64.b64encode(payload).decode("ascii"))
        dispositions.append(verified["disposition"])
    comparisons.sort(key=lambda item: (
        min(item["left_history_digest"], item["right_history_digest"]),
        max(item["left_history_digest"], item["right_history_digest"]),
    ))
    missing_pairs = sorted(expected_pairs - seen_pairs)
    if missing_pairs:
        disposition = "INSUFFICIENT_COMPARISON_EVIDENCE"
    elif "DIVERGENT" in dispositions:
        disposition = "DIVERGENCE_REQUIRES_HUMAN_REVIEW"
    elif "INCOMPARABLE_SCOPE" in dispositions:
        disposition = "INCOMPARABLE_COMPARISON_EVIDENCE"
    elif "LEFT_AHEAD" in dispositions or "RIGHT_AHEAD" in dispositions:
        disposition = "PROGRESSION_REQUIRES_HUMAN_REVIEW"
    else:
        disposition = "CONSISTENT_WITH_SUPPLIED_EVIDENCE"
    body = {
        "format": AUDIT_FORMAT,
        "schema_version": schema_version,
        "history_payloads_b64": [base64.b64encode(item).decode("ascii") for item in history_payloads],
        "history_inventory": records,
        "comparison_inventory": comparisons,
        "missing_pair_count": len(missing_pairs),
        "disposition": disposition,
        "human_review_required": disposition != "CONSISTENT_WITH_SUPPLIED_EVIDENCE",
        "authoritative_history_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "audit covers only the exact portable histories and pairwise comparisons supplied",
            "every pair must be represented before a consistent result is reported",
            "a longer history is not presumed authoritative or complete",
            "stream identifiers and timestamps are caller supplied, not authenticated identity or trusted time",
            "unkeyed digests do not establish external custody or anti-rollback protection",
            "the audit does not select, merge, modify, restore, authorize, or execute recovery",
        ],
    }
    if schema_version == LEGACY_AUDIT_SCHEMA_VERSION:
        body["comparison_payloads_b64"] = legacy_comparisons_b64
    return {**body, "audit_digest": _digest(body)}


def _reconstruct_comparisons(history_payloads, comparison_inventory):
    """Rebuild pairwise reports from the exact history bytes retained by schema 0.2."""
    if not isinstance(comparison_inventory, list) or len(comparison_inventory) > MAX_COMPARISONS:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "comparison inventory size/type invalid"
        )
    histories = {}
    for payload in history_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history(payload)
        digest = verified["history_digest"]
        if digest in histories:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "duplicate history in inventory"
            )
        histories[digest] = payload
    required = {
        "comparison_digest", "left_history_digest", "right_history_digest",
        "disposition", "common_prefix_generations",
    }
    for item in comparison_inventory:
        if not isinstance(item, dict) or set(item) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison inventory entry schema mismatch"
            )
        left_digest = item["left_history_digest"]
        right_digest = item["right_history_digest"]
        if (not isinstance(left_digest, str) or not isinstance(right_digest, str)
                or left_digest not in histories or right_digest not in histories
                or left_digest == right_digest):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "comparison inventory history reference invalid"
            )
        yield build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            histories[left_digest], histories[right_digest]
        )


def build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
    history_payloads: list[bytes], comparison_payloads: list[bytes] | None = None
) -> bytes:
    """Build a bounded audit; schema 0.2 stores each history only once."""
    if comparison_payloads is None:
        comparison_payloads = []
    if not isinstance(history_payloads, list) or not all(isinstance(item, bytes) and item for item in history_payloads):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "history payloads must be a list of nonempty bytes"
        )
    if not isinstance(comparison_payloads, list) or not all(isinstance(item, bytes) and item for item in comparison_payloads):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "comparison payloads must be a list of nonempty bytes"
        )
    if len(history_payloads) > MAX_INVENTORY or len(comparison_payloads) > MAX_COMPARISONS:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "inventory size limit exceeded"
        )
    try:
        payload = canonical_json(_build(history_payloads, comparison_payloads)).encode("utf-8")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "invalid governance audit inputs"
        ) from exc
    if len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "governance audit exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
    payload: bytes,
) -> dict:
    """Replay source histories and pairwise evidence, including legacy schema 0.1."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "governance audit payload size/type invalid"
        )
    try:
        value = json.loads(payload.decode("utf-8"))
        common_required = {
            "format", "schema_version", "history_payloads_b64", "history_inventory",
            "comparison_inventory", "missing_pair_count", "disposition",
            "human_review_required", "authoritative_history_selected", "histories_merged",
            "source_history_modified", "external_custody_authenticated", "trusted_time_established",
            "history_completeness_established", "recovery_authorized", "recovery_executed",
            "limitations", "audit_digest",
        }
        if not isinstance(value, dict) or value.get("format") != AUDIT_FORMAT:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "governance audit schema mismatch"
            )
        histories = [base64.b64decode(item, validate=True) for item in value["history_payloads_b64"]]
        if value["schema_version"] == LEGACY_AUDIT_SCHEMA_VERSION:
            required = common_required | {"comparison_payloads_b64"}
            if set(value) != required:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                    "legacy governance audit schema mismatch"
                )
            comparisons = [base64.b64decode(item, validate=True) for item in value["comparison_payloads_b64"]]
            rebuilt = canonical_json(_build(
                histories, comparisons, schema_version=LEGACY_AUDIT_SCHEMA_VERSION
            )).encode("utf-8")
        elif value["schema_version"] == AUDIT_SCHEMA_VERSION:
            if set(value) != common_required:
                raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                    "governance audit schema mismatch"
                )
            comparisons = _reconstruct_comparisons(histories, value["comparison_inventory"])
            rebuilt = canonical_json(_build(histories, comparisons)).encode("utf-8")
        else:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "unsupported governance audit format"
            )
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
                "governance audit replay mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError(
            "invalid governance audit evidence"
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
        "recovery_authorized": False,
        "recovery_executed": False,
        "audit_digest": value["audit_digest"],
    }
