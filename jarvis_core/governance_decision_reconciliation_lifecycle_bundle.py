"""Portable export and offline verification for decision reconciliation reviews."""
from __future__ import annotations

import base64
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_audit_resolution_decision_reconciliation import (
    verify_governance_audit_resolution_decision_reconciliation,
)

BUNDLE_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-bundle"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
EVENT_FORMAT = "jarvis-governance-decision-reconciliation-review-event"
DECISION_STATES = {
    "ACKNOWLEDGE_RECONCILIATION": "acknowledged",
    "REQUEST_MORE_EVIDENCE": "needs_evidence",
    "KEEP_HISTORIES_SEPARATE": "kept_separate",
    "ESCALATE": "escalated",
    "CLOSE_WITHOUT_RESOLUTION": "closed",
}
STATES = {"pending_review", *DECISION_STATES.values()}


class GovernanceDecisionReconciliationLifecycleBundleError(ValueError):
    """Portable reconciliation review lifecycle evidence is invalid."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDecisionReconciliationLifecycleBundleError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernanceDecisionReconciliationLifecycleBundleError("non-finite JSON number")


def _valid_time(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        from datetime import datetime
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


def _validate_event_history(events, snapshot):
    if not isinstance(events, list) or not events:
        raise GovernanceDecisionReconciliationLifecycleBundleError("event history must be non-empty")
    previous = None
    final = None
    for index, item in enumerate(events, 1):
        if not isinstance(item, dict) or set(item) != {"event", "event_digest"}:
            raise GovernanceDecisionReconciliationLifecycleBundleError("event wrapper schema mismatch")
        event = item["event"]
        if not isinstance(event, dict) or set(event) != {
            "format", "schema_version", "lifecycle_id", "sequence",
            "previous_event_digest", "event_type", "reconciliation_digest",
            "state", "state_version", "occurred_at", "reviewer_label", "decision", "note",
        }:
            raise GovernanceDecisionReconciliationLifecycleBundleError("event schema mismatch")
        if (event["format"] != EVENT_FORMAT or event["schema_version"] != "0.1"
                or event["lifecycle_id"] != snapshot["lifecycle_id"]
                or type(event["sequence"]) is not int or event["sequence"] != index
                or event["previous_event_digest"] != previous
                or event["reconciliation_digest"] != snapshot["reconciliation_digest"]
                or type(event["state_version"]) is not int or event["state_version"] != index
                or not _valid_time(event["occurred_at"])
                or not isinstance(item["event_digest"], str)
                or _digest(event) != item["event_digest"]):
            raise GovernanceDecisionReconciliationLifecycleBundleError("event chain or binding invalid")
        if index == 1:
            if (event["event_type"] != "registered" or event["state"] != "pending_review"
                    or event["occurred_at"] != snapshot["created_at"]
                    or event["decision"] is not None or event["reviewer_label"] is not None
                    or event["note"] is not None):
                raise GovernanceDecisionReconciliationLifecycleBundleError("initial event invalid")
        else:
            if (event["event_type"] != "review_recorded"
                    or event["decision"] not in DECISION_STATES
                    or event["state"] != DECISION_STATES[event["decision"]]
                    or not isinstance(event["reviewer_label"], str) or not event["reviewer_label"]
                    or not isinstance(event["note"], str) or not event["note"]):
                raise GovernanceDecisionReconciliationLifecycleBundleError("review event invalid")
            if index > 2 and final["state"] == "closed":
                raise GovernanceDecisionReconciliationLifecycleBundleError("event follows terminal closure")
        previous = item["event_digest"]
        final = event
    if (len(events) != snapshot["state_version"]
            or final["state"] != snapshot["state"]
            or final["state_version"] != snapshot["state_version"]
            or final["occurred_at"] != snapshot["updated_at"]
            or final["reviewer_label"] != snapshot["reviewer_label"]
            or final["decision"] != snapshot["decision"]
            or final["note"] != snapshot["note"]):
        raise GovernanceDecisionReconciliationLifecycleBundleError("final event does not bind snapshot")


def build_governance_decision_reconciliation_lifecycle_bundle(
    store, reconciliation_digest: str
) -> bytes:
    """Export one registered reconciliation and its complete local event history."""
    record = store.get(reconciliation_digest)
    if record is None:
        raise GovernanceDecisionReconciliationLifecycleBundleError("unknown lifecycle")
    events = store.read_history(reconciliation_digest)
    body = {
        "format": BUNDLE_FORMAT,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "reconciliation_payload_b64": base64.b64encode(
            record["reconciliation_payload"]
        ).decode("ascii"),
        "snapshot": {
            "lifecycle_id": record["lifecycle_id"],
            "reconciliation_digest": record["reconciliation_digest"],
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
        raise GovernanceDecisionReconciliationLifecycleBundleError("bundle exceeds size limit")
    verify_governance_decision_reconciliation_lifecycle_bundle(payload)
    return payload


def verify_governance_decision_reconciliation_lifecycle_bundle(payload: bytes) -> dict:
    """Replay source reconciliation and lifecycle event chain without SQLite or mutation."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernanceDecisionReconciliationLifecycleBundleError("payload size/type invalid")
    try:
        bundle = json.loads(payload.decode("utf-8", errors="strict"),
                            object_pairs_hook=_reject_duplicates,
                            parse_constant=_reject_constant)
        if not isinstance(bundle, dict) or set(bundle) != {
            "format", "schema_version", "reconciliation_payload_b64", "snapshot",
            "events", "bundle_digest",
        }:
            raise GovernanceDecisionReconciliationLifecycleBundleError("bundle schema mismatch")
        if bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION:
            raise GovernanceDecisionReconciliationLifecycleBundleError("unsupported bundle format")
        snapshot = bundle["snapshot"]
        snapshot_fields = {
            "lifecycle_id", "reconciliation_digest", "state", "state_version",
            "created_at", "updated_at", "reviewer_label", "decision", "note",
        }
        if not isinstance(snapshot, dict) or set(snapshot) != snapshot_fields:
            raise GovernanceDecisionReconciliationLifecycleBundleError("snapshot schema mismatch")
        if (not isinstance(snapshot["lifecycle_id"], str) or not snapshot["lifecycle_id"]
                or snapshot["state"] not in STATES
                or type(snapshot["state_version"]) is not int or snapshot["state_version"] < 1
                or not _valid_time(snapshot["created_at"])
                or not _valid_time(snapshot["updated_at"])):
            raise GovernanceDecisionReconciliationLifecycleBundleError("snapshot values invalid")
        if snapshot["state"] == "pending_review":
            if (snapshot["state_version"] != 1 or snapshot["decision"] is not None
                    or snapshot["reviewer_label"] is not None or snapshot["note"] is not None
                    or snapshot["updated_at"] != snapshot["created_at"]):
                raise GovernanceDecisionReconciliationLifecycleBundleError(
                    "pending snapshot fields are inconsistent"
                )
        else:
            if (snapshot["decision"] not in DECISION_STATES
                    or snapshot["state"] != DECISION_STATES[snapshot["decision"]]
                    or not isinstance(snapshot["reviewer_label"], str)
                    or not snapshot["reviewer_label"].strip()
                    or len(snapshot["reviewer_label"]) > 160
                    or not isinstance(snapshot["note"], str)
                    or not snapshot["note"].strip() or len(snapshot["note"]) > 4000):
                raise GovernanceDecisionReconciliationLifecycleBundleError(
                    "reviewed snapshot fields are inconsistent"
                )
        source = base64.b64decode(bundle["reconciliation_payload_b64"], validate=True)
        verified = verify_governance_audit_resolution_decision_reconciliation(source)
        if verified["reconciliation_digest"] != snapshot["reconciliation_digest"]:
            raise GovernanceDecisionReconciliationLifecycleBundleError("source digest binding mismatch")
        _validate_event_history(bundle["events"], snapshot)
        body = {key: value for key, value in bundle.items() if key != "bundle_digest"}
        if _digest(body) != bundle["bundle_digest"]:
            raise GovernanceDecisionReconciliationLifecycleBundleError("bundle digest mismatch")
        if canonical_json(bundle).encode("utf-8") != payload:
            raise GovernanceDecisionReconciliationLifecycleBundleError("bundle is not canonical JSON")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, GovernanceDecisionReconciliationLifecycleBundleError):
            raise
        raise GovernanceDecisionReconciliationLifecycleBundleError(
            "invalid embedded lifecycle evidence"
        ) from exc
    return {
        "verified": True,
        "bundle_digest": bundle["bundle_digest"],
        "reconciliation_digest": snapshot["reconciliation_digest"],
        "lifecycle_id": snapshot["lifecycle_id"],
        "state": snapshot["state"],
        "state_version": snapshot["state_version"],
        "event_count": len(bundle["events"]),
        "reviewer_identity_authenticated": False,
        "trusted_time_established": False,
        "external_custody_authenticated": False,
        "authoritative_history_selected": False,
        "histories_merged": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
