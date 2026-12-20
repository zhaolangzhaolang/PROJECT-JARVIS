"""Read-only, metadata-minimized approval inbox projection.

This module never decides approvals, issues capabilities, or mutates persisted state.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from jarvis_core.sqlite_store import StorageError


@dataclass(frozen=True)
class ApprovalInboxItem:
    approval_id: str
    task_id: str
    step_id: str | None
    skill_id: str
    skill_version: str | None
    operation: str
    target_ref: str
    status: str
    display_state: str
    created_at: str
    expires_at: str
    seconds_until_expiry: int | None
    manifest_digest: str | None
    snapshot_digest: str | None
    parameters_digest: str | None
    data_scope_digest: str | None
    privacy: str | None
    risk_level: str | None
    reversibility: str | None
    policy_decision: str | None
    snapshot_integrity: str
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class ApprovalInboxSnapshot:
    generated_at: str
    items: tuple[ApprovalInboxItem, ...]
    has_more: bool


def _parse_aware(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise StorageError("APPROVAL_INBOX_TIMESTAMP_INVALID", f"{field} is required.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise StorageError("APPROVAL_INBOX_TIMESTAMP_INVALID", f"{field} must be ISO-8601.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise StorageError("APPROVAL_INBOX_TIMESTAMP_INVALID", f"{field} must include a timezone.")
    return parsed


def build_approval_inbox_snapshot(
    repository: Any, *, now: str, limit: int = 50,
    statuses: tuple[str, ...] | None = None,
) -> ApprovalInboxSnapshot:
    """Build a bounded read-only view using the repository's authoritative verifier."""
    if type(limit) is not int or not 1 <= limit <= 256:
        raise StorageError("APPROVAL_INBOX_LIMIT_INVALID", "limit must be an integer from 1 through 256.")
    current = _parse_aware(now, "now")
    allowed = {"pending", "approved", "rejected", "expired", "consumed"}
    if statuses is not None:
        if (not isinstance(statuses, tuple) or not statuses
                or any(not isinstance(value, str) or value not in allowed for value in statuses)
                or len(set(statuses)) != len(statuses)):
            raise StorageError("APPROVAL_INBOX_STATUS_INVALID", "statuses must be a unique tuple of known states.")
        status_filter = tuple(statuses)
    else:
        status_filter = tuple(sorted(allowed))

    placeholders = ",".join("?" for _ in status_filter)
    rows = repository.conn.execute(
        f"""SELECT a.*, s.snapshot_json, s.task_id AS snapshot_task_id,
                   s.step_id AS snapshot_step_id, s.skill_id AS snapshot_skill_id,
                   s.skill_version AS snapshot_skill_version,
                   s.manifest_digest AS snapshot_manifest_digest
            FROM approvals a
            LEFT JOIN action_snapshots s ON s.snapshot_id=a.snapshot_id
            WHERE a.status IN ({placeholders})
            ORDER BY CASE WHEN a.status='pending' THEN 0 ELSE 1 END,
                     CASE json_extract(s.snapshot_json,'$.risk_level')
                       WHEN 'L3' THEN 0 WHEN 'L2' THEN 1 WHEN 'L1' THEN 2 ELSE 3 END,
                     a.created_at, a.approval_id
            LIMIT ?""",
        (*status_filter, limit + 1),
    ).fetchall()

    has_more = len(rows) > limit
    projected: list[ApprovalInboxItem] = []
    for row in rows[:limit]:
        if row["snapshot_id"] is not None:
            repository._verify_bound_approval_snapshot(row)
            if row["snapshot_json"] is None:
                raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Referenced action snapshot is missing.")
            import json
            try:
                payload = json.loads(row["snapshot_json"])
            except (TypeError, ValueError) as exc:
                raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Persisted action snapshot is invalid.") from exc
            if not isinstance(payload, dict):
                raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Persisted action snapshot is invalid.")
            row_bindings = {
                "task_id": row["snapshot_task_id"],
                "step_id": row["snapshot_step_id"],
                "skill_id": row["snapshot_skill_id"],
                "skill_version": row["snapshot_skill_version"],
                "manifest_digest": row["snapshot_manifest_digest"],
            }
            if any(payload.get(key) != value for key, value in row_bindings.items()):
                raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Snapshot identity differs from its persisted row.")
            if (payload.get("privacy") not in {"standard", "private", "local_only"}
                    or payload.get("risk_level") not in {"L1", "L2", "L3"}
                    or payload.get("reversibility") not in {"reversible", "irreversible", "unknown"}
                    or payload.get("policy_decision") != "approval_required"):
                raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Snapshot review metadata is invalid.")
            _parse_aware(payload.get("created_at"), "snapshot.created_at")
            # V0.1 checksum/binding is not production provenance verification. Keep the profile visible in the read-only projection.
            integrity = "v01_integrity_verified"
            skill_version = payload["skill_version"]
            privacy = payload["privacy"]
            risk = payload["risk_level"]
            reversibility = payload["reversibility"]
            policy = payload["policy_decision"]
            manifest_digest = payload["manifest_digest"]
            warnings = ["v01_integrity_only_not_provenance_verified"]
            if reversibility == "irreversible":
                warnings.append("irreversible_action")
            elif reversibility == "unknown":
                warnings.append("reversibility_unknown")
            if privacy == "local_only":
                warnings.append("local_only_data")
            if risk == "L3":
                warnings.append("high_risk_action")
        else:
            integrity = "legacy_unbound"
            skill_version = privacy = risk = reversibility = policy = manifest_digest = None
            warnings = ["legacy_ticket_without_action_snapshot"]

        expiry = _parse_aware(row["expires_at"], "expires_at")
        remaining = int((expiry - current).total_seconds())
        display_state = "expired" if row["status"] == "pending" and remaining <= 0 else row["status"]
        projected.append(ApprovalInboxItem(
            approval_id=row["approval_id"], task_id=row["task_id"],
            step_id=row["step_id"], skill_id=row["skill_id"],
            skill_version=skill_version, operation=row["operation"],
            target_ref=row["target_ref"], status=row["status"],
            display_state=display_state, created_at=row["created_at"],
            expires_at=row["expires_at"], seconds_until_expiry=max(0, remaining),
            manifest_digest=manifest_digest, snapshot_digest=row["snapshot_digest"],
            parameters_digest=row["parameters_digest"],
            data_scope_digest=row["data_scope_digest"], privacy=privacy,
            risk_level=risk, reversibility=reversibility,
            policy_decision=policy, snapshot_integrity=integrity,
            warnings=tuple(warnings),
        ))
    return ApprovalInboxSnapshot(generated_at=now, items=tuple(projected), has_more=has_more)
