"""Read-only cross-device comparison for decision reconciliation review lifecycles."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_bundle import (
    verify_governance_decision_reconciliation_lifecycle_bundle,
    GovernanceDecisionReconciliationLifecycleBundleError,
)

COMPARISON_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 64 * 1024 * 1024


class GovernanceDecisionReconciliationLifecycleComparisonError(ValueError):
    """Cross-device reconciliation review lifecycle comparison is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _load(payload):
    verified = verify_governance_decision_reconciliation_lifecycle_bundle(payload)
    return json.loads(payload.decode("utf-8")), verified


def _semantic_events(bundle):
    fields = (
        "sequence", "event_type", "state", "state_version",
        "occurred_at", "reviewer_label", "decision", "note",
    )
    return [{key: item["event"][key] for key in fields} for item in bundle["events"]]


def _build(left_payload, right_payload):
    left, left_verified = _load(left_payload)
    right, right_verified = _load(right_payload)
    same_scope = (
        left_verified["reconciliation_digest"] == right_verified["reconciliation_digest"]
    )
    left_events, right_events = _semantic_events(left), _semantic_events(right)
    common = 0
    if same_scope:
        for a, b in zip(left_events, right_events):
            if a != b:
                break
            common += 1
    if not same_scope:
        disposition = "INCOMPARABLE_SCOPE"
    elif left_events == right_events:
        disposition = "IDENTICAL"
    elif common == min(len(left_events), len(right_events)):
        disposition = "LEFT_AHEAD" if len(left_events) > len(right_events) else "RIGHT_AHEAD"
    else:
        disposition = "DIVERGENT"
    body = {
        "format": COMPARISON_FORMAT,
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "left_bundle_b64": base64.b64encode(left_payload).decode("ascii"),
        "right_bundle_b64": base64.b64encode(right_payload).decode("ascii"),
        "left_bundle_digest": left_verified["bundle_digest"],
        "right_bundle_digest": right_verified["bundle_digest"],
        "left_lifecycle_id": left_verified["lifecycle_id"],
        "right_lifecycle_id": right_verified["lifecycle_id"],
        "same_reconciliation_scope": same_scope,
        "left_event_count": len(left_events),
        "right_event_count": len(right_events),
        "common_prefix_events": common,
        "disposition": disposition,
        "authoritative_device_selected": False,
        "automatic_merge_performed": False,
        "source_history_modified": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "limitations": [
            "comparison is scoped to the exact shared reconciliation digest",
            "device-local lifecycle IDs are excluded from semantic event equality",
            "reviewer labels and timestamps are supplied data, not authenticated identity or trusted time",
            "unkeyed digests do not establish external custody, history completeness, or anti-rollback",
            "comparison does not select a source, merge histories, mutate stores, or authorize recovery",
        ],
    }
    return {**body, "comparison_digest": _digest(body)}


def build_governance_decision_reconciliation_lifecycle_comparison(
    left_bundle: bytes, right_bundle: bytes
) -> bytes:
    """Compare two verified lifecycle bundles in the same reconciliation scope."""
    if not isinstance(left_bundle, bytes) or not isinstance(right_bundle, bytes):
        raise GovernanceDecisionReconciliationLifecycleComparisonError(
            "bundle inputs must be bytes"
        )
    try:
        result = _build(left_bundle, right_bundle)
        payload = canonical_json(result).encode("utf-8")
    except GovernanceDecisionReconciliationLifecycleBundleError as exc:
        raise GovernanceDecisionReconciliationLifecycleComparisonError(
            "one or both lifecycle bundles failed verification"
        ) from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleComparisonError(
            "comparison exceeds size limit"
        )
    return payload


def verify_governance_decision_reconciliation_lifecycle_comparison(payload: bytes) -> dict:
    """Replay both lifecycle bundles and semantic comparison offline."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceDecisionReconciliationLifecycleComparisonError(
            "comparison payload size/type invalid"
        )
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "left_bundle_b64", "right_bundle_b64",
            "left_bundle_digest", "right_bundle_digest", "left_lifecycle_id",
            "right_lifecycle_id", "same_reconciliation_scope", "left_event_count",
            "right_event_count", "common_prefix_events", "disposition",
            "authoritative_device_selected", "automatic_merge_performed",
            "source_history_modified", "recovery_authorized", "recovery_executed",
            "reviewer_identity_authenticated", "trusted_time_established",
            "external_custody_authenticated", "limitations", "comparison_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceDecisionReconciliationLifecycleComparisonError(
                "comparison schema mismatch"
            )
        if value["format"] != COMPARISON_FORMAT or value["schema_version"] != COMPARISON_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleComparisonError(
                "unsupported comparison format"
            )
        left = base64.b64decode(value["left_bundle_b64"], validate=True)
        right = base64.b64decode(value["right_bundle_b64"], validate=True)
        expected = canonical_json(_build(left, right)).encode("utf-8")
        if expected != payload:
            raise GovernanceDecisionReconciliationLifecycleComparisonError(
                "comparison replay mismatch"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleComparisonError):
            raise
        raise GovernanceDecisionReconciliationLifecycleComparisonError(
            "invalid comparison evidence"
        ) from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "same_reconciliation_scope": value["same_reconciliation_scope"],
        "common_prefix_events": value["common_prefix_events"],
        "left_event_count": value["left_event_count"],
        "right_event_count": value["right_event_count"],
        "authoritative_device_selected": False,
        "automatic_merge_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "comparison_digest": value["comparison_digest"],
    }
