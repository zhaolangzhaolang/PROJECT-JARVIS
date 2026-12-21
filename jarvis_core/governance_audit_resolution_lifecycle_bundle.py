"""Portable export and offline verification for governance audit resolution lifecycles."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_history_resolution_workflow import (
    verify_governance_audit_history_resolution_workflow,
)

BUNDLE_FORMAT = "jarvis-governance-audit-resolution-lifecycle-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
EVENT_FORMAT = "jarvis-governance-audit-resolution-review-event"
DECISION_STATES = {
    "ACKNOWLEDGE": "acknowledged",
    "REQUEST_MORE_EVIDENCE": "needs_evidence",
    "KEEP_SEPARATE": "kept_separate",
    "ESCALATE": "escalated",
    "CLOSE_WITHOUT_RESOLUTION": "closed",
}
REVIEW_DECISIONS = set(DECISION_STATES)


class GovernanceAuditResolutionLifecycleBundleError(ValueError):
    """Portable review lifecycle evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceAuditResolutionLifecycleBundleError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceAuditResolutionLifecycleBundleError("non-finite JSON number")


def _validate_event_history(events, snapshot):
    if not isinstance(events, list) or not events:
        raise GovernanceAuditResolutionLifecycleBundleError("event history must be non-empty")
    previous = None
    final = None
    for index, item in enumerate(events, 1):
        if not isinstance(item, dict) or set(item) != {"event", "event_digest"}:
            raise GovernanceAuditResolutionLifecycleBundleError("event wrapper schema mismatch")
        event = item["event"]
        if not isinstance(event, dict) or set(event) != {
            "format", "schema_version", "lifecycle_id", "sequence",
            "previous_event_digest", "event_type", "workflow_digest", "state",
            "state_version", "occurred_at", "reviewer_label", "decision", "note",
        }:
            raise GovernanceAuditResolutionLifecycleBundleError("event schema mismatch")
        if (event["format"] != EVENT_FORMAT or event["schema_version"] != "0.1"
                or event["lifecycle_id"] != snapshot["lifecycle_id"]
                or type(event["sequence"]) is not int or event["sequence"] != index
                or event["previous_event_digest"] != previous
                or event["workflow_digest"] != snapshot["workflow_digest"]
                or not isinstance(event["occurred_at"], str)
                or not event["occurred_at"]
                or _digest(event) != item["event_digest"]):
            raise GovernanceAuditResolutionLifecycleBundleError("event chain or binding invalid")
        if index == 1:
            if (event["event_type"] != "registered" or event["state"] != "pending_review"
                    or event["state_version"] != 1 or event["decision"] is not None
                    or event["reviewer_label"] is not None or event["note"] is not None):
                raise GovernanceAuditResolutionLifecycleBundleError("initial event invalid")
        else:
            if (event["event_type"] != "review_recorded"
                    or event["decision"] not in REVIEW_DECISIONS
                    or event["state"] != DECISION_STATES[event["decision"]]
                    or event["state_version"] != index
                    or not isinstance(event["reviewer_label"], str) or not event["reviewer_label"]
                    or not isinstance(event["note"], str) or not event["note"]):
                raise GovernanceAuditResolutionLifecycleBundleError("review event invalid")
            if index > 2 and final["state"] == "closed":
                raise GovernanceAuditResolutionLifecycleBundleError("event follows terminal closure")
        previous = item["event_digest"]
        final = event
    if (len(events) != snapshot["state_version"]
            or final["state"] != snapshot["state"]
            or final["state_version"] != snapshot["state_version"]
            or final["occurred_at"] != snapshot["updated_at"]
            or final["reviewer_label"] != snapshot["reviewer_label"]
            or final["decision"] != snapshot["decision"]
            or final["note"] != snapshot["note"]):
        raise GovernanceAuditResolutionLifecycleBundleError("final event does not bind snapshot")


def build_governance_audit_resolution_lifecycle_bundle(store, workflow_digest: str) -> bytes:
    """Export one already-persisted lifecycle with its exact source workflow and event chain."""
    record = store.get(workflow_digest)
    if record is None:
        raise GovernanceAuditResolutionLifecycleBundleError("unknown lifecycle")
    events = store.read_history(workflow_digest)
    body = {
        "format": BUNDLE_FORMAT,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "workflow_payload_b64": base64.b64encode(record["workflow_payload"]).decode("ascii"),
        "snapshot": {
            "lifecycle_id": record["lifecycle_id"],
            "workflow_digest": record["workflow_digest"],
            "state": record["state"],
            "state_version": record["state_version"],
            "created_at": record["created_at"],
            "updated_at": record["updated_at"],
            "reviewer_label": record["reviewer_label"],
            "decision": record["decision"],
            "note": record["note"],
        },
        "events": events,
    }
    payload = canonical_json({**body, "bundle_digest": _digest(body)}).encode("utf-8")
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceAuditResolutionLifecycleBundleError("bundle exceeds size limit")
    verify_governance_audit_resolution_lifecycle_bundle(payload)
    return payload


def verify_governance_audit_resolution_lifecycle_bundle(payload: bytes) -> dict:
    """Replay source workflow and lifecycle event history without SQLite or mutation."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceAuditResolutionLifecycleBundleError("payload size/type invalid")
    try:
        bundle = json.loads(payload.decode("utf-8", errors="strict"),
                            object_pairs_hook=_reject_duplicates,
                            parse_constant=_reject_constant)
        required = {"format", "schema_version", "workflow_payload_b64",
                    "snapshot", "events", "bundle_digest"}
        if not isinstance(bundle, dict) or set(bundle) != required:
            raise GovernanceAuditResolutionLifecycleBundleError("bundle schema mismatch")
        if bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceAuditResolutionLifecycleBundleError("unsupported bundle format")
        snapshot = bundle["snapshot"]
        snapshot_fields = {"lifecycle_id", "workflow_digest", "state", "state_version",
                           "created_at", "updated_at", "reviewer_label", "decision", "note"}
        if not isinstance(snapshot, dict) or set(snapshot) != snapshot_fields:
            raise GovernanceAuditResolutionLifecycleBundleError("snapshot schema mismatch")
        workflow_payload = base64.b64decode(bundle["workflow_payload_b64"], validate=True)
        verified_workflow = verify_governance_audit_history_resolution_workflow(workflow_payload)
        if verified_workflow["workflow_digest"] != snapshot["workflow_digest"]:
            raise GovernanceAuditResolutionLifecycleBundleError("workflow digest binding mismatch")
        _validate_event_history(bundle["events"], snapshot)
        body = {k: v for k, v in bundle.items() if k != "bundle_digest"}
        if _digest(body) != bundle["bundle_digest"]:
            raise GovernanceAuditResolutionLifecycleBundleError("bundle digest mismatch")
        if canonical_json(bundle).encode("utf-8") != payload:
            raise GovernanceAuditResolutionLifecycleBundleError("bundle is not canonical JSON")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceAuditResolutionLifecycleBundleError):
            raise
        raise GovernanceAuditResolutionLifecycleBundleError("invalid embedded lifecycle evidence") from exc
    return {
        "verified": True,
        "bundle_digest": bundle["bundle_digest"],
        "workflow_digest": snapshot["workflow_digest"],
        "lifecycle_id": snapshot["lifecycle_id"],
        "state": snapshot["state"],
        "state_version": snapshot["state_version"],
        "event_count": len(bundle["events"]),
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
