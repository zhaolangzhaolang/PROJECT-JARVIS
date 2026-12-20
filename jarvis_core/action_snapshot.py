"""Immutable action snapshots for approval and pre-dispatch binding.

This module is pure: it does not grant permissions, persist approvals, or execute
skills. Callers must build snapshots only from Core-resolved registry and grant data.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from jarvis_core.canonical_action_input import CanonicalActionInput, sha256_digest
from jarvis_core.validation import CoreValidationError


@dataclass(frozen=True)
class ActionSnapshot:
    schema_version: str
    task_id: str
    step_id: str
    session_id: str
    skill_id: str
    skill_version: str
    manifest_digest: str
    operation: str
    target_ref: str
    parameters_digest: str
    data_scope_digest: str
    privacy: str
    risk_level: str
    reversibility: str
    policy_decision: str
    created_at: str
    snapshot_digest: str

    def payload(self) -> dict[str, str]:
        return {
            "schema_version": self.schema_version,
            "task_id": self.task_id,
            "step_id": self.step_id,
            "session_id": self.session_id,
            "skill_id": self.skill_id,
            "skill_version": self.skill_version,
            "manifest_digest": self.manifest_digest,
            "operation": self.operation,
            "target_ref": self.target_ref,
            "parameters_digest": self.parameters_digest,
            "data_scope_digest": self.data_scope_digest,
            "privacy": self.privacy,
            "risk_level": self.risk_level,
            "reversibility": self.reversibility,
            "policy_decision": self.policy_decision,
            "created_at": self.created_at,
        }


def create_action_snapshot(
    *,
    task_id: str,
    step_id: str,
    session_id: str,
    manifest: Mapping[str, Any],
    manifest_digest: str,
    operation: str,
    target_ref: str,
    canonical_input: CanonicalActionInput,
    privacy: str,
    risk_level: str,
    reversibility: str,
    policy_decision: str,
    created_at: str,
) -> ActionSnapshot:
    """Freeze the exact action identity after Core policy evaluation."""
    required = (task_id, step_id, session_id, manifest_digest, operation,
                target_ref, created_at)
    if any(not isinstance(value, str) or not value for value in required):
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Snapshot identity fields are required.")
    if not manifest_digest.startswith("sha256:") or len(manifest_digest) != 71:
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Manifest digest must be a SHA-256 digest.")
    if privacy not in {"standard", "private", "local_only"}:
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Unknown privacy mode.")
    if risk_level not in {"L1", "L2", "L3"}:
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Unknown risk level.")
    if reversibility not in {"reversible", "irreversible", "unknown"}:
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Unknown reversibility.")
    if policy_decision not in {"allowed", "approval_required"}:
        raise CoreValidationError("ACTION_SNAPSHOT_DENIED", "Denied actions cannot be snapshotted for execution.")
    try:
        timestamp = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "created_at must be an ISO-8601 timestamp.") from exc
    if timestamp.tzinfo is None:
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "created_at must include a timezone.")
    if not isinstance(manifest, Mapping) or not manifest.get("skill_id") or not manifest.get("skill_version"):
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "A resolved manifest identity is required.")
    if not isinstance(canonical_input, CanonicalActionInput):
        raise CoreValidationError(
            "ACTION_SNAPSHOT_INVALID",
            "A Core-built canonical action input is required.",
        )
    if (not canonical_input.parameters_digest.startswith("sha256:")
            or len(canonical_input.parameters_digest) != 71
            or not canonical_input.data_scope_digest.startswith("sha256:")
            or len(canonical_input.data_scope_digest) != 71):
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Canonical input digests are malformed.")

    payload = {
        "schema_version": "0.1",
        "task_id": task_id,
        "step_id": step_id,
        "session_id": session_id,
        "skill_id": manifest["skill_id"],
        "skill_version": manifest["skill_version"],
        "manifest_digest": manifest_digest,
        "operation": operation,
        "target_ref": target_ref,
        "parameters_digest": canonical_input.parameters_digest,
        "data_scope_digest": canonical_input.data_scope_digest,
        "privacy": privacy,
        "risk_level": risk_level,
        "reversibility": reversibility,
        "policy_decision": policy_decision,
        "created_at": created_at,
    }
    return ActionSnapshot(**payload, snapshot_digest=sha256_digest(payload))


def verify_action_snapshot(snapshot: ActionSnapshot) -> None:
    """Recompute the digest and reject tampering or malformed snapshots."""
    if not isinstance(snapshot, ActionSnapshot):
        raise CoreValidationError("ACTION_SNAPSHOT_INVALID", "Expected a Core ActionSnapshot.")
    if sha256_digest(snapshot.payload()) != snapshot.snapshot_digest:
        raise CoreValidationError("ACTION_SNAPSHOT_MISMATCH", "Action snapshot digest does not match its contents.")


def approval_binding(snapshot: ActionSnapshot) -> dict[str, str]:
    """Return the exact immutable fields an approval ticket must bind to."""
    verify_action_snapshot(snapshot)
    return {
        "task_id": snapshot.task_id,
        "step_id": snapshot.step_id,
        "skill_id": snapshot.skill_id,
        "skill_version": snapshot.skill_version,
        "manifest_digest": snapshot.manifest_digest,
        "operation": snapshot.operation,
        "target_ref": snapshot.target_ref,
        "parameters_digest": snapshot.parameters_digest,
        "data_scope_digest": snapshot.data_scope_digest,
        "privacy": snapshot.privacy,
        "risk_level": snapshot.risk_level,
        "reversibility": snapshot.reversibility,
        "snapshot_digest": snapshot.snapshot_digest,
    }


def verify_approval_binding(snapshot: ActionSnapshot, binding: Mapping[str, str]) -> None:
    """Require an approval to match every bound field, not a partial action label."""
    expected = approval_binding(snapshot)
    if not isinstance(binding, Mapping) or dict(binding) != expected:
        raise CoreValidationError("APPROVAL_SNAPSHOT_MISMATCH",
                                  "Approval does not bind to this exact action snapshot.")
