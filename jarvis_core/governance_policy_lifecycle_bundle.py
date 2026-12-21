"""Portable export and offline replay for governance policy lifecycle evidence.

The bundle preserves exact policy decision bytes, the current lifecycle snapshot,
and the complete locally observed event chain. It does not authenticate custody,
timestamps, actor labels, or history completeness.
"""
from __future__ import annotations

import base64
import binascii
import json

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_trust_policy import verify_governance_trust_policy_decision
from jarvis_core.sqlite_governance_policy_lifecycle import (
    EVENT_FORMAT, STORE_SCHEMA_VERSION, _digest, _valid_time,
)

BUNDLE_FORMAT = "jarvis-governance-policy-lifecycle-evidence"
BUNDLE_SCHEMA_VERSION = "0.1"
MAX_BUNDLE_BYTES = 12 * 1024 * 1024


class GovernancePolicyLifecycleBundleError(ValueError):
    """Portable governance policy lifecycle evidence is invalid."""


def _bundle_digest(body: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(body).encode("utf-8"))


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernancePolicyLifecycleBundleError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise GovernancePolicyLifecycleBundleError("non-finite JSON number")


def build_governance_policy_lifecycle_bundle(store, decision_digest: str) -> bytes:
    """Export one verified lifecycle record and its complete visible event history."""
    record = store.get(decision_digest)
    if record is None:
        raise GovernancePolicyLifecycleBundleError("unknown policy decision")
    history = store.read_history(decision_digest)
    audit = store.audit(decision_digest)
    if not audit.get("history_valid") or len(history) != record["state_version"]:
        raise GovernancePolicyLifecycleBundleError("lifecycle history is not valid")
    events = [{"event": item["event"], "event_digest": item["event_digest"]}
              for item in history]
    snapshot = {
        "lifecycle_id": record["lifecycle_id"],
        "decision_digest": record["decision_digest"],
        "disposition": record["disposition"],
        "state": record["state"],
        "state_version": record["state_version"],
        "created_at": record["created_at"],
        "updated_at": record["updated_at"],
        "actor": record["actor"],
        "note": record["note"],
    }
    body = {
        "format": BUNDLE_FORMAT,
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "decision_payload_b64": base64.b64encode(record["decision_payload"]).decode("ascii"),
        "snapshot": snapshot,
        "events": events,
        "event_head": events[-1]["event_digest"],
        "audit_projection": {
            "exists": True, "history_valid": True,
            "state": record["state"], "state_version": record["state_version"],
        },
        "limitations": [
            "bundle contains only the locally visible lifecycle history supplied at export time",
            "unkeyed digests do not authenticate authorship, trusted time, actor identity, or custody",
            "complete bundle replacement, deletion, or rollback is not prevented",
            "review metadata does not authorize recovery; no source is selected and no action is executed",
        ],
    }
    payload = canonical_json({**body, "bundle_digest": _bundle_digest(body)}).encode("utf-8")
    if len(payload) > MAX_BUNDLE_BYTES:
        raise GovernancePolicyLifecycleBundleError("bundle exceeds size limit")
    return payload


def verify_governance_policy_lifecycle_bundle(payload: bytes) -> dict:
    """Strictly import the portable evidence and replay policy and lifecycle state."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_BUNDLE_BYTES:
        raise GovernancePolicyLifecycleBundleError("payload must be non-empty bytes within size limit")
    try:
        bundle = json.loads(payload.decode("utf-8", errors="strict"),
                            object_pairs_hook=_pairs_no_duplicates,
                            parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, binascii.Error) as exc:
        raise GovernancePolicyLifecycleBundleError("invalid UTF-8 JSON bundle") from exc
    required = {"format", "schema_version", "decision_payload_b64", "snapshot",
                "events", "event_head", "audit_projection", "limitations", "bundle_digest"}
    if not isinstance(bundle, dict) or set(bundle) != required:
        raise GovernancePolicyLifecycleBundleError("bundle schema mismatch")
    body = {key: value for key, value in bundle.items() if key != "bundle_digest"}
    if (bundle["format"] != BUNDLE_FORMAT or bundle["schema_version"] != BUNDLE_SCHEMA_VERSION
            or bundle["bundle_digest"] != _bundle_digest(body)
            or canonical_json(bundle).encode("utf-8") != payload):
        raise GovernancePolicyLifecycleBundleError("bundle format, digest, or canonical encoding invalid")
    try:
        decision_payload = base64.b64decode(bundle["decision_payload_b64"], validate=True)
        policy = verify_governance_trust_policy_decision(decision_payload)
    except (TypeError, ValueError, binascii.Error) as exc:
        raise GovernancePolicyLifecycleBundleError("embedded policy decision failed replay") from exc
    snapshot = bundle["snapshot"]
    if not isinstance(snapshot, dict) or set(snapshot) != {
        "lifecycle_id", "decision_digest", "disposition", "state", "state_version",
        "created_at", "updated_at", "actor", "note",
    }:
        raise GovernancePolicyLifecycleBundleError("snapshot schema mismatch")
    events = bundle["events"]
    if not isinstance(events, list) or not events or len(events) > 2:
        raise GovernancePolicyLifecycleBundleError("invalid lifecycle event count")
    if (snapshot["decision_digest"] != policy["decision_digest"]
            or snapshot["disposition"] != policy["disposition"]
            or type(snapshot["state_version"]) is not int
            or snapshot["state_version"] != len(events)
            or not isinstance(snapshot["lifecycle_id"], str) or not snapshot["lifecycle_id"]
            or not _valid_time(snapshot["created_at"]) or not _valid_time(snapshot["updated_at"])):
        raise GovernancePolicyLifecycleBundleError("snapshot does not bind verified policy decision")
    previous = None
    final = None
    for sequence, item in enumerate(events, 1):
        if not isinstance(item, dict) or set(item) != {"event", "event_digest"}:
            raise GovernancePolicyLifecycleBundleError("event entry schema mismatch")
        event = item["event"]
        if not isinstance(event, dict) or set(event) != {
            "format", "schema_version", "lifecycle_id", "sequence", "previous_event_digest",
            "event_type", "decision_digest", "state", "state_version", "occurred_at", "actor", "note",
        }:
            raise GovernancePolicyLifecycleBundleError("event schema mismatch")
        if (event["format"] != EVENT_FORMAT or event["schema_version"] != STORE_SCHEMA_VERSION
                or event["lifecycle_id"] != snapshot["lifecycle_id"]
                or type(event["sequence"]) is not int or event["sequence"] != sequence
                or event["previous_event_digest"] != previous
                or event["decision_digest"] != snapshot["decision_digest"]
                or type(event["state_version"]) is not int or event["state_version"] != sequence
                or not _valid_time(event["occurred_at"])
                or item["event_digest"] != _digest(event)):
            raise GovernancePolicyLifecycleBundleError("event sequence, binding, or digest invalid")
        if sequence == 1:
            initial = "quarantined" if policy["disposition"] == "QUARANTINE_REQUIRED" else "pending_review"
            if event["event_type"] != "registered" or event["state"] != initial:
                raise GovernancePolicyLifecycleBundleError("initial lifecycle event invalid")
        elif (event["event_type"] not in {"reviewed", "quarantined", "dismissed"}
              or event["state"] != event["event_type"]
              or events[0]["event"]["state"] != "pending_review"):
            raise GovernancePolicyLifecycleBundleError("terminal lifecycle transition invalid")
        previous = item["event_digest"]
        final = event
    if (bundle["event_head"] != previous
            or final["state"] != snapshot["state"]
            or final["state_version"] != snapshot["state_version"]
            or final["occurred_at"] != snapshot["updated_at"]
            or final["actor"] != snapshot["actor"]
            or final["note"] != snapshot["note"]
            or events[0]["event"]["occurred_at"] != snapshot["created_at"]):
        raise GovernancePolicyLifecycleBundleError("event head or snapshot binding mismatch")
    expected_audit = {"exists": True, "history_valid": True,
                      "state": snapshot["state"], "state_version": snapshot["state_version"]}
    if bundle["audit_projection"] != expected_audit:
        raise GovernancePolicyLifecycleBundleError("audit projection mismatch")
    return {
        "format": "jarvis-governance-policy-lifecycle-evidence-verification",
        "schema_version": "0.1",
        "verified": True,
        "decision_digest": snapshot["decision_digest"],
        "lifecycle_id": snapshot["lifecycle_id"],
        "state": snapshot["state"],
        "state_version": snapshot["state_version"],
        "event_count": len(events),
        "event_head": previous,
        "policy_decision_replayed": True,
        "event_chain_verified": True,
        "snapshot_binding_verified": True,
        "external_custody_authenticated": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": bundle["limitations"],
    }
