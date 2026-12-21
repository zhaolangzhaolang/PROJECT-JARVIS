"""Read-only multi-device reconciliation for governance decision histories."""
from __future__ import annotations

import base64
import json
from itertools import combinations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_resolution_decision_history import (
    verify_governance_audit_resolution_decision_history,
)
from jarvis_core.governance_audit_resolution_decision_comparison import (
    build_governance_audit_resolution_decision_comparison,
    verify_governance_audit_resolution_decision_comparison,
)

RECONCILIATION_FORMAT = "jarvis-governance-audit-resolution-decision-reconciliation"
RECONCILIATION_SCHEMA_VERSION = "0.1"
MAX_RECONCILIATION_BYTES = 256 * 1024 * 1024
MAX_HISTORIES = 32


class GovernanceAuditResolutionDecisionReconciliationError(ValueError):
    """Invalid portable decision-history reconciliation."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def build_governance_audit_resolution_decision_reconciliation(
    history_payloads: list[bytes],
) -> bytes:
    """Verify each history and produce all pairwise comparisons without merging."""
    try:
        if not isinstance(history_payloads, list) or not 2 <= len(history_payloads) <= MAX_HISTORIES:
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "reconciliation requires 2 to 32 histories"
            )
        verified = [
            verify_governance_audit_resolution_decision_history(payload)
            for payload in history_payloads
        ]
        stream_ids = [item["stream_id"] for item in verified]
        if len(set(stream_ids)) != len(stream_ids):
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "stream identifiers must be unique"
            )
        comparisons = []
        for left_index, right_index in combinations(range(len(history_payloads)), 2):
            report = build_governance_audit_resolution_decision_comparison(
                history_payloads[left_index], history_payloads[right_index]
            )
            result = verify_governance_audit_resolution_decision_comparison(report)
            comparisons.append({
                "left_index": left_index,
                "right_index": right_index,
                "comparison_b64": base64.b64encode(report).decode("ascii"),
                "disposition": result["disposition"],
                "common_semantic_prefix": result["common_semantic_prefix"],
            })
        dispositions = [item["disposition"] for item in comparisons]
        if "DIVERGENT" in dispositions:
            overall = "DIVERGENCE_REQUIRES_HUMAN_REVIEW"
        elif "LEFT_AHEAD" in dispositions or "RIGHT_AHEAD" in dispositions:
            overall = "PROGRESSION_REQUIRES_HUMAN_REVIEW"
        else:
            overall = "CONSISTENT_WITH_SUPPLIED_HISTORIES"
        body = {
            "format": RECONCILIATION_FORMAT,
            "schema_version": RECONCILIATION_SCHEMA_VERSION,
            "history_payloads_b64": [
                base64.b64encode(payload).decode("ascii")
                for payload in history_payloads
            ],
            "stream_ids": stream_ids,
            "generation_counts": [item["generation_count"] for item in verified],
            "history_digests": [item["history_digest"] for item in verified],
            "pairwise_comparisons": comparisons,
            "overall_disposition": overall,
            "authoritative_history_selected": False,
            "histories_merged": False,
            "decision_records_rewritten": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [
                "only the exact supplied histories and pairwise comparisons are assessed",
                "pairwise semantic consistency does not authenticate reviewer identity or authority",
                "a longer history is not necessarily authoritative or complete",
                "external custody, trusted time, and anti-rollback are not established",
                "no authoritative device is selected and no histories are merged",
            ],
        }
        result = {**body, "reconciliation_digest": _digest(body)}
        payload = canonical_json(result).encode("utf-8")
        if len(payload) > MAX_RECONCILIATION_BYTES:
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "reconciliation exceeds size limit"
            )
        return payload
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceAuditResolutionDecisionReconciliationError):
            raise
        raise GovernanceAuditResolutionDecisionReconciliationError(
            "invalid decision history inventory"
        ) from exc


def verify_governance_audit_resolution_decision_reconciliation(payload: bytes) -> dict:
    """Replay all source histories and pairwise reports from the portable bundle."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_RECONCILIATION_BYTES:
        raise GovernanceAuditResolutionDecisionReconciliationError(
            "reconciliation payload size/type invalid"
        )
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "history_payloads_b64", "stream_ids",
            "generation_counts", "history_digests", "pairwise_comparisons",
            "overall_disposition", "authoritative_history_selected", "histories_merged",
            "decision_records_rewritten", "recovery_authorized", "recovery_executed",
            "limitations", "reconciliation_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "reconciliation schema mismatch"
            )
        if value["format"] != RECONCILIATION_FORMAT or value["schema_version"] != RECONCILIATION_SCHEMA_VERSION:
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "unsupported reconciliation format"
            )
        if not isinstance(value["history_payloads_b64"], list):
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "invalid embedded history inventory"
            )
        histories = [
            base64.b64decode(item, validate=True)
            for item in value["history_payloads_b64"]
        ]
        expected = json.loads(
            build_governance_audit_resolution_decision_reconciliation(histories).decode("utf-8")
        )
        if value != expected or canonical_json(value).encode("utf-8") != payload:
            raise GovernanceAuditResolutionDecisionReconciliationError(
                "reconciliation replay or digest mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceAuditResolutionDecisionReconciliationError):
            raise
        raise GovernanceAuditResolutionDecisionReconciliationError(
            "invalid reconciliation evidence"
        ) from exc
    return {
        "verified": True,
        "overall_disposition": value["overall_disposition"],
        "stream_ids": value["stream_ids"],
        "generation_counts": value["generation_counts"],
        "pairwise_comparison_count": len(value["pairwise_comparisons"]),
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "reconciliation_digest": value["reconciliation_digest"],
    }
