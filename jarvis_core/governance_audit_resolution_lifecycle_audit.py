"""Read-only aggregate governance audit for resolution-review lifecycle evidence."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_resolution_lifecycle_bundle import (
    verify_governance_audit_resolution_lifecycle_bundle,
)
from jarvis_core.governance_audit_resolution_lifecycle_comparison import (
    verify_governance_audit_resolution_lifecycle_comparison,
)

AUDIT_FORMAT = "jarvis-governance-audit-resolution-lifecycle-governance-audit"
AUDIT_SCHEMA_VERSION = "0.1"
MAX_AUDIT_BYTES = 64 * 1024 * 1024
MAX_INVENTORY = 128


class GovernanceAuditResolutionLifecycleAuditError(ValueError):
    """Aggregate resolution lifecycle audit evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _build(bundle_payloads, comparison_payloads):
    if (not isinstance(bundle_payloads, list) or not bundle_payloads
            or len(bundle_payloads) > MAX_INVENTORY
            or not isinstance(comparison_payloads, list)
            or len(comparison_payloads) > MAX_INVENTORY * (MAX_INVENTORY - 1) // 2):
        raise GovernanceAuditResolutionLifecycleAuditError("inventory size/type invalid")
    inventory = {}
    records = []
    for payload in bundle_payloads:
        verified = verify_governance_audit_resolution_lifecycle_bundle(payload)
        digest = verified["bundle_digest"]
        if digest in inventory:
            if inventory[digest] != payload:
                raise GovernanceAuditResolutionLifecycleAuditError("bundle digest collision")
            continue
        inventory[digest] = payload
        records.append({
            "bundle_digest": digest,
            "workflow_digest": verified["workflow_digest"],
            "lifecycle_id": verified["lifecycle_id"],
            "state": verified["state"],
            "state_version": verified["state_version"],
            "event_count": verified["event_count"],
        })
    comparisons = []
    dispositions = []
    for payload in comparison_payloads:
        verified = verify_governance_audit_resolution_lifecycle_comparison(payload)
        raw = json.loads(payload.decode("utf-8"))
        left_digest, right_digest = raw["left_bundle_digest"], raw["right_bundle_digest"]
        if left_digest not in inventory or right_digest not in inventory:
            raise GovernanceAuditResolutionLifecycleAuditError(
                "comparison references bundle outside supplied inventory"
            )
        comparisons.append({
            "comparison_digest": verified["comparison_digest"],
            "left_bundle_digest": left_digest,
            "right_bundle_digest": right_digest,
            "disposition": verified["disposition"],
            "common_prefix_events": verified["common_prefix_events"],
        })
        dispositions.append(verified["disposition"])
    scopes = {item["workflow_digest"] for item in records}
    if len(scopes) > 1:
        disposition = "INCOMPARABLE_SCOPE"
    elif "DIVERGENT" in dispositions:
        disposition = "DIVERGENCE_REQUIRES_HUMAN_REVIEW"
    elif "LEFT_AHEAD" in dispositions or "RIGHT_AHEAD" in dispositions:
        disposition = "PROGRESSION_REQUIRES_HUMAN_REVIEW"
    elif "INCOMPARABLE_SCOPE" in dispositions:
        disposition = "INCOMPARABLE_COMPARISON_EVIDENCE"
    elif comparisons:
        disposition = "CONSISTENT_WITH_SUPPLIED_EVIDENCE"
    else:
        disposition = "INSUFFICIENT_COMPARISON_EVIDENCE"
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
        "disposition": disposition,
        "human_review_required": disposition in {
            "DIVERGENCE_REQUIRES_HUMAN_REVIEW",
            "PROGRESSION_REQUIRES_HUMAN_REVIEW",
            "INCOMPARABLE_SCOPE",
            "INCOMPARABLE_COMPARISON_EVIDENCE",
            "INSUFFICIENT_COMPARISON_EVIDENCE",
        },
        "authoritative_device_selected": False,
        "histories_merged": False,
        "source_history_modified": False,
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "audit covers only the exact portable bundles and comparisons supplied",
            "a longer lifecycle is not presumed authoritative or complete",
            "reviewer labels and timestamps are not authenticated identity or trusted time",
            "unkeyed digests do not establish external custody or anti-rollback protection",
            "the audit does not merge histories, select a source, or authorize or execute recovery",
        ],
    }
    return {**body, "audit_digest": _digest(body)}


def build_governance_audit_resolution_lifecycle_audit(
    bundle_payloads: list[bytes], comparison_payloads: list[bytes] | None = None
) -> bytes:
    """Aggregate a bounded inventory of lifecycle bundles and pairwise comparisons."""
    try:
        report = _build(bundle_payloads, comparison_payloads or [])
        payload = canonical_json(report).encode("utf-8")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceAuditResolutionLifecycleAuditError):
            raise
        raise GovernanceAuditResolutionLifecycleAuditError("invalid audit inputs") from exc
    if len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceAuditResolutionLifecycleAuditError("audit exceeds size limit")
    return payload


def verify_governance_audit_resolution_lifecycle_audit(payload: bytes) -> dict:
    """Replay every embedded bundle and comparison, then exact-compare the report."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_AUDIT_BYTES:
        raise GovernanceAuditResolutionLifecycleAuditError("audit payload size/type invalid")
    try:
        value = json.loads(payload.decode("utf-8"))
        required = {
            "format", "schema_version", "bundle_payloads_b64",
            "comparison_payloads_b64", "bundle_inventory", "comparison_inventory",
            "disposition", "human_review_required", "authoritative_device_selected",
            "histories_merged", "source_history_modified",
            "reviewer_identity_authenticated", "trusted_time_established",
            "external_custody_authenticated", "recovery_authorized",
            "recovery_executed", "limitations", "audit_digest",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GovernanceAuditResolutionLifecycleAuditError("audit schema mismatch")
        bundles = [base64.b64decode(item, validate=True) for item in value["bundle_payloads_b64"]]
        comparisons = [base64.b64decode(item, validate=True) for item in value["comparison_payloads_b64"]]
        rebuilt = canonical_json(_build(bundles, comparisons)).encode("utf-8")
        if rebuilt != payload:
            raise GovernanceAuditResolutionLifecycleAuditError("audit replay mismatch")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, GovernanceAuditResolutionLifecycleAuditError):
            raise
        raise GovernanceAuditResolutionLifecycleAuditError("invalid audit evidence") from exc
    return {
        "verified": True,
        "disposition": value["disposition"],
        "bundle_count": len(value["bundle_inventory"]),
        "comparison_count": len(value["comparison_inventory"]),
        "human_review_required": value["human_review_required"],
        "authoritative_device_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "audit_digest": value["audit_digest"],
    }
