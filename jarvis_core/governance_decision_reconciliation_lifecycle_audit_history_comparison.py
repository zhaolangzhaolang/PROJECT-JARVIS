"""Read-only semantic comparison of portable decision reconciliation audit histories."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history,
    GovernanceDecisionReconciliationLifecycleAuditHistoryError,
)

COMPARISON_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 96 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(ValueError):
    """Cross-device audit history comparison is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _semantic_audit(raw_audit):
    scopes = sorted({
        item["reconciliation_digest"]
        for item in raw_audit["bundle_inventory"]
    })
    bundles = sorted(
        (
            item["reconciliation_digest"],
            item["state"],
            item["state_version"],
            item["event_count"],
        )
        for item in raw_audit["bundle_inventory"]
    )
    comparisons = sorted(
        (
            item["disposition"],
            item["common_prefix_events"],
        )
        for item in raw_audit["comparison_inventory"]
    )
    return {
        "scopes": scopes,
        "disposition": raw_audit["disposition"],
        "human_review_required": raw_audit["human_review_required"],
        "bundles": bundles,
        "comparisons": comparisons,
        "missing_pair_count": raw_audit["missing_pair_count"],
    }


def _load_history(payload):
    verified = verify_governance_decision_reconciliation_lifecycle_audit_history(
        payload
    )
    raw = json.loads(payload.decode("utf-8"))
    projections = []
    for entry in raw["entries"]:
        audit_payload = base64.b64decode(entry["audit_payload_b64"], validate=True)
        audit = json.loads(audit_payload.decode("utf-8"))
        projections.append(_semantic_audit(audit))
    return raw, verified, projections


def _build(left_payload, right_payload):
    left, left_verified, left_projections = _load_history(left_payload)
    right, right_verified, right_projections = _load_history(right_payload)
    common = 0
    for left_projection, right_projection in zip(left_projections, right_projections):
        if left_projection != right_projection:
            break
        common += 1
    left_scopes = {
        scope for projection in left_projections for scope in projection["scopes"]
    }
    right_scopes = {
        scope for projection in right_projections for scope in projection["scopes"]
    }
    if left_scopes != right_scopes:
        disposition = "INCOMPARABLE_SCOPE"
        common = 0
    elif left_projections == right_projections:
        disposition = "IDENTICAL"
    elif common == min(len(left_projections), len(right_projections)):
        disposition = (
            "LEFT_AHEAD" if len(left_projections) > len(right_projections)
            else "RIGHT_AHEAD"
        )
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
        "common_prefix_generations": common,
        "same_reconciliation_scope": left_scopes == right_scopes,
        "disposition": disposition,
        "authoritative_history_selected": False,
        "history_merged": False,
        "source_history_modified": False,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "semantic comparison ignores device-local stream identifiers, timestamps, and local bundle digests",
            "comparison scope is the set of reconciliation digests represented in the supplied histories",
            "a longer history is not presumed authoritative or complete",
            "unkeyed digests do not establish external custody, trusted time, or anti-rollback",
            "comparison does not merge or modify histories, select a source, or authorize recovery",
        ],
    }
    return {**body, "comparison_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
    left_history: bytes, right_history: bytes
) -> bytes:
    """Compare two verified audit histories by generation-level semantic projections."""
    if not isinstance(left_history, bytes) or not isinstance(right_history, bytes):
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
            "history inputs must be bytes"
        )
    try:
        result = _build(left_history, right_history)
        payload = canonical_json(result).encode("utf-8")
    except GovernanceDecisionReconciliationLifecycleAuditHistoryError as exc:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
            "one or both histories failed verification"
        ) from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
            "comparison exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit_history_comparison(
    payload: bytes,
) -> dict:
    """Replay both histories and exact-compare the canonical comparison report."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
            "comparison payload size/type invalid"
        )
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "left_history_b64", "right_history_b64",
            "left_history_digest", "right_history_digest", "left_stream_id",
            "right_stream_id", "left_generation_count", "right_generation_count",
            "common_prefix_generations", "same_reconciliation_scope", "disposition",
            "authoritative_history_selected", "history_merged", "source_history_modified",
            "external_custody_authenticated", "trusted_time_established",
            "history_completeness_established", "recovery_authorized", "recovery_executed",
            "limitations", "comparison_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
                "comparison schema mismatch"
            )
        if (value["format"] != COMPARISON_FORMAT
                or value["schema_version"] != COMPARISON_SCHEMA_VERSION):
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
                "unsupported comparison format"
            )
        left = base64.b64decode(value["left_history_b64"], validate=True)
        right = base64.b64decode(value["right_history_b64"], validate=True)
        rebuilt = canonical_json(_build(left, right)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
                "comparison replay mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError(
            "invalid audit history comparison evidence"
        ) from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "same_reconciliation_scope": value["same_reconciliation_scope"],
        "left_generation_count": value["left_generation_count"],
        "right_generation_count": value["right_generation_count"],
        "common_prefix_generations": value["common_prefix_generations"],
        "authoritative_history_selected": False,
        "history_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "comparison_digest": value["comparison_digest"],
    }
