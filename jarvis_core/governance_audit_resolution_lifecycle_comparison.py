"""Read-only comparison of portable governance audit resolution lifecycle bundles."""
from __future__ import annotations

import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_resolution_lifecycle_bundle import (
    verify_governance_audit_resolution_lifecycle_bundle,
    GovernanceAuditResolutionLifecycleBundleError,
)

COMPARISON_FORMAT = "jarvis-governance-audit-resolution-lifecycle-comparison"
COMPARISON_SCHEMA_VERSION = "0.1"
MAX_COMPARISON_BYTES = 40 * 1024 * 1024


class GovernanceAuditResolutionLifecycleComparisonError(ValueError):
    """Cross-device review lifecycle comparison evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _load_bundle(payload):
    result = verify_governance_audit_resolution_lifecycle_bundle(payload)
    value = json.loads(payload.decode("utf-8"))
    return value, result


def _semantics(bundle):
    return [{
        key: event[key]
        for key in ("sequence", "event_type", "state", "state_version",
                    "occurred_at", "reviewer_label", "decision", "note")
    } for item in bundle["events"] for event in [item["event"]]]


def _build(left_payload, right_payload):
    left, left_result = _load_bundle(left_payload)
    right, right_result = _load_bundle(right_payload)
    same_scope = left_result["workflow_digest"] == right_result["workflow_digest"]
    left_events, right_events = _semantics(left), _semantics(right)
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
        "left_bundle_b64": __import__("base64").b64encode(left_payload).decode("ascii"),
        "right_bundle_b64": __import__("base64").b64encode(right_payload).decode("ascii"),
        "left_bundle_digest": left_result["bundle_digest"],
        "right_bundle_digest": right_result["bundle_digest"],
        "left_lifecycle_id": left_result["lifecycle_id"],
        "right_lifecycle_id": right_result["lifecycle_id"],
        "same_workflow_scope": same_scope,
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
            "comparison is scoped to exact shared workflow digest; different workflow digests are incomparable",
            "device-local lifecycle IDs are excluded from semantic event equality",
            "reviewer labels and timestamps are supplied data, not authenticated identity or trusted time",
            "unkeyed digests do not establish external custody, history completeness, or anti-rollback protection",
            "comparison does not select a source, merge histories, mutate stores, or authorize or execute recovery",
        ],
    }
    return {**body, "comparison_digest": _digest(body)}


def build_governance_audit_resolution_lifecycle_comparison(
    left_bundle: bytes, right_bundle: bytes
) -> bytes:
    """Compare two verified bundles sharing the exact same workflow scope."""
    if not isinstance(left_bundle, bytes) or not isinstance(right_bundle, bytes):
        raise GovernanceAuditResolutionLifecycleComparisonError("bundle inputs must be bytes")
    try:
        comparison = _build(left_bundle, right_bundle)
        payload = canonical_json(comparison).encode("utf-8")
    except GovernanceAuditResolutionLifecycleBundleError as exc:
        raise GovernanceAuditResolutionLifecycleComparisonError(
            "one or both lifecycle bundles failed verification"
        ) from exc
    if len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceAuditResolutionLifecycleComparisonError("comparison exceeds size limit")
    return payload


def verify_governance_audit_resolution_lifecycle_comparison(payload: bytes) -> dict:
    """Replay both bundles and deterministic semantic comparison offline."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_COMPARISON_BYTES:
        raise GovernanceAuditResolutionLifecycleComparisonError("comparison payload size/type invalid")
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "left_bundle_b64", "right_bundle_b64",
            "left_bundle_digest", "right_bundle_digest", "left_lifecycle_id",
            "right_lifecycle_id", "same_workflow_scope", "left_event_count",
            "right_event_count", "common_prefix_events", "disposition",
            "authoritative_device_selected", "automatic_merge_performed",
            "source_history_modified", "recovery_authorized", "recovery_executed",
            "reviewer_identity_authenticated", "trusted_time_established",
            "external_custody_authenticated", "limitations", "comparison_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceAuditResolutionLifecycleComparisonError("comparison schema mismatch")
        import base64
        left = base64.b64decode(value["left_bundle_b64"], validate=True)
        right = base64.b64decode(value["right_bundle_b64"], validate=True)
        expected = canonical_json(_build(left, right)).encode("utf-8")
        if expected != payload:
            raise GovernanceAuditResolutionLifecycleComparisonError("comparison replay mismatch")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceAuditResolutionLifecycleComparisonError):
            raise
        raise GovernanceAuditResolutionLifecycleComparisonError("invalid comparison evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "same_workflow_scope": value["same_workflow_scope"],
        "common_prefix_events": value["common_prefix_events"],
        "left_event_count": value["left_event_count"],
        "right_event_count": value["right_event_count"],
        "authoritative_device_selected": False,
        "automatic_merge_performed": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "comparison_digest": value["comparison_digest"],
    }
