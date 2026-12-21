"""Read-only aggregate governance audit for decision reconciliation review lifecycles."""
from __future__ import annotations

import base64
import json
from itertools import combinations

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_bundle import (
    verify_governance_decision_reconciliation_lifecycle_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_comparison import (
    verify_governance_decision_reconciliation_lifecycle_comparison,
)

AUDIT_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit"
AUDIT_SCHEMA_VERSION = "0.1"
MAX_AUDIT_BYTES = 96 * 1024 * 1024
MAX_INVENTORY = 32


class GovernanceDecisionReconciliationLifecycleAuditError(ValueError):
    """Decision reconciliation lifecycle audit evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _build(bundle_payloads, comparison_payloads):
    if (not isinstance(bundle_payloads, list) or not 2 <= len(bundle_payloads) <= MAX_INVENTORY
            or not isinstance(comparison_payloads, list)
            or len(comparison_payloads) > MAX_INVENTORY * (MAX_INVENTORY - 1) // 2):
        raise GovernanceDecisionReconciliationLifecycleAuditError("inventory size/type invalid")
    inventory = {}
    records = []
    for payload in bundle_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_bundle(payload)
        digest = verified["bundle_digest"]
        if digest in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "duplicate lifecycle bundle in inventory"
            )
        inventory[digest] = payload
        records.append({
            "bundle_digest": digest,
            "reconciliation_digest": verified["reconciliation_digest"],
            "lifecycle_id": verified["lifecycle_id"],
            "state": verified["state"],
            "state_version": verified["state_version"],
            "event_count": verified["event_count"],
        })
    expected_pairs = {
        tuple(sorted((left, right)))
        for left, right in combinations(inventory, 2)
    }
    seen_pairs = set()
    comparisons = []
    dispositions = []
    for payload in comparison_payloads:
        verified = verify_governance_decision_reconciliation_lifecycle_comparison(payload)
        raw = json.loads(payload.decode("utf-8"))
        left_digest, right_digest = raw["left_bundle_digest"], raw["right_bundle_digest"]
        if left_digest not in inventory or right_digest not in inventory:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison references bundle outside supplied inventory"
            )
        try:
            embedded_left = base64.b64decode(raw["left_bundle_b64"], validate=True)
            embedded_right = base64.b64decode(raw["right_bundle_b64"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison embedded bundle references are invalid"
            ) from exc
        if embedded_left != inventory[left_digest] or embedded_right != inventory[right_digest]:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "comparison does not embed the exact inventory payload bytes"
            )
        pair = tuple(sorted((left_digest, right_digest)))
        if pair in seen_pairs:
            raise GovernanceDecisionReconciliationLifecycleAuditError(
                "duplicate pairwise comparison"
            )
        seen_pairs.add(pair)
        comparisons.append({
            "comparison_digest": verified["comparison_digest"],
            "left_bundle_digest": left_digest,
            "right_bundle_digest": right_digest,
            "disposition": verified["disposition"],
            "common_prefix_events": verified["common_prefix_events"],
        })
        dispositions.append(verified["disposition"])
    comparisons.sort(key=lambda item: (
        min(item["left_bundle_digest"], item["right_bundle_digest"]),
        max(item["left_bundle_digest"], item["right_bundle_digest"]),
    ))
    scopes = {item["reconciliation_digest"] for item in records}
    missing_pairs = sorted(expected_pairs - seen_pairs)
    if len(scopes) > 1:
        disposition = "INCOMPARABLE_SCOPE"
    elif missing_pairs:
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
        "schema_version": AUDIT_SCHEMA_VERSION,
        "bundle_payloads_b64": [
            base64.b64encode(item).decode("ascii") for item in bundle_payloads
        ],
        "comparison_payloads_b64": [
            base64.b64encode(item).decode("ascii") for item in comparison_payloads
        ],
        "bundle_inventory": records,
        "comparison_inventory": comparisons,
        "missing_pair_count": len(missing_pairs),
        "disposition": disposition,
        "human_review_required": disposition != "CONSISTENT_WITH_SUPPLIED_EVIDENCE",
        "authoritative_device_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "audit covers only the exact portable lifecycle bundles and pairwise comparisons supplied",
            "all pairs must be represented before a consistent result is reported",
            "a longer lifecycle is not presumed authoritative or complete",
            "reviewer labels and timestamps are not authenticated identity or trusted time",
            "unkeyed digests do not establish external custody or anti-rollback protection",
            "the audit does not merge histories, select a source, or authorize or execute recovery",
        ],
    }
    return {**body, "audit_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_audit(
    bundle_payloads: list[bytes], comparison_payloads: list[bytes] | None = None
) -> bytes:
    """Audit a bounded inventory, requiring every pairwise comparison for consistency."""
    try:
        report = _build(bundle_payloads, comparison_payloads or [])
        payload = canonical_json(report).encode("utf-8")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditError("invalid audit inputs") from exc
    if len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditError("audit exceeds size limit")
    return payload


def verify_governance_decision_reconciliation_lifecycle_audit(payload: bytes) -> dict:
    """Replay every embedded bundle and comparison, then exact-compare the report."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceDecisionReconciliationLifecycleAuditError("audit payload size/type invalid")
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "bundle_payloads_b64",
            "comparison_payloads_b64", "bundle_inventory", "comparison_inventory",
            "missing_pair_count", "disposition", "human_review_required",
            "authoritative_device_selected", "histories_merged", "source_history_modified",
            "reviewer_identity_authenticated", "trusted_time_established",
            "external_custody_authenticated", "recovery_authorized", "recovery_executed",
            "limitations", "audit_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleAuditError("audit schema mismatch")
        if value["format"] != AUDIT_FORMAT or value["schema_version"] != AUDIT_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleAuditError("unsupported audit format")
        bundles = [base64.b64decode(item, validate=True) for item in value["bundle_payloads_b64"]]
        comparisons = [base64.b64decode(item, validate=True) for item in value["comparison_payloads_b64"]]
        rebuilt = canonical_json(_build(bundles, comparisons)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceDecisionReconciliationLifecycleAuditError("audit replay mismatch")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleAuditError):
            raise
        raise GovernanceDecisionReconciliationLifecycleAuditError("invalid audit evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "bundle_count": len(value["bundle_inventory"]),
        "comparison_count": len(value["comparison_inventory"]),
        "missing_pair_count": value["missing_pair_count"],
        "human_review_required": value["human_review_required"],
        "authoritative_device_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "audit_digest": value["audit_digest"],
    }
