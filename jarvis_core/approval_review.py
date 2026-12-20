"""Read-only, fixture-only human-readable approval review envelope.

The envelope is regenerated from Core-supplied canonical input and a persisted,
verified snapshot. It never writes, decides, issues capabilities, or executes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from jarvis_core.action_snapshot import ActionSnapshot, verify_action_snapshot
from jarvis_core.canonical_action_input import CanonicalActionInput, sha256_digest
from jarvis_core.safe_preview import (
    SafePreviewProjection, build_echo_safe_preview, verify_echo_safe_preview,
)
from jarvis_core.sqlite_store import StorageError
from jarvis_core.validation import CoreValidationError


@dataclass(frozen=True)
class ApprovalReviewEnvelope:
    schema_version: str
    approval_id: str
    approval_status: str
    task_id: str
    step_id: str
    snapshot_id: str
    snapshot_digest: str
    manifest_digest: str
    skill_id: str
    skill_version: str
    created_at: str
    expires_at: str
    generated_at: str
    privacy: str
    risk_level: str
    reversibility: str
    policy_decision: str
    preview: SafePreviewProjection
    review_digest: str

    def payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "approval_id": self.approval_id,
            "approval_status": self.approval_status,
            "task_id": self.task_id,
            "step_id": self.step_id,
            "snapshot_id": self.snapshot_id,
            "snapshot_digest": self.snapshot_digest,
            "manifest_digest": self.manifest_digest,
            "skill_id": self.skill_id,
            "skill_version": self.skill_version,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "generated_at": self.generated_at,
            "privacy": self.privacy,
            "risk_level": self.risk_level,
            "reversibility": self.reversibility,
            "policy_decision": self.policy_decision,
            "preview": self.preview.payload(),
        }


def _aware(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise StorageError("APPROVAL_REVIEW_TIMESTAMP_INVALID", f"{field} is required.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise StorageError("APPROVAL_REVIEW_TIMESTAMP_INVALID", f"{field} must be ISO-8601.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise StorageError("APPROVAL_REVIEW_TIMESTAMP_INVALID", f"{field} must include a timezone.")
    return parsed


def build_echo_approval_review_envelope(
    repository: Any, *, approval_id: str,
    canonical_input: CanonicalActionInput, now: str,
) -> ApprovalReviewEnvelope:
    """Build a read-only envelope from one SQLite-consistent read snapshot."""
    conn = repository.conn
    if conn.in_transaction:
        raise StorageError(
            "APPROVAL_REVIEW_TRANSACTION_ACTIVE",
            "Review construction requires an idle repository connection.",
        )
    try:
        # With isolation_level=None, an explicit deferred BEGIN pins one
        # SQLite read snapshot across the approval row and snapshot verifier.
        conn.execute("BEGIN")
        envelope = _build_echo_approval_review_envelope_in_snapshot(
            repository, approval_id=approval_id,
            canonical_input=canonical_input, now=now,
        )
        conn.commit()
        return envelope
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise


def _build_echo_approval_review_envelope_in_snapshot(
    repository: Any, *, approval_id: str,
    canonical_input: CanonicalActionInput, now: str,
) -> ApprovalReviewEnvelope:
    """Build the exact fixture envelope while the caller holds a read snapshot."""
    if not isinstance(approval_id, str) or not approval_id:
        raise StorageError("APPROVAL_REVIEW_ID_INVALID", "approval_id is required.")
    generated = _aware(now, "now")
    row = repository.conn.execute(
        """SELECT a.*, s.snapshot_json, s.snapshot_digest AS stored_snapshot_digest,
                  s.session_id AS snapshot_session_id,
                  s.task_id AS stored_task_id, s.step_id AS stored_step_id,
                  s.skill_id AS stored_skill_id,
                  s.manifest_digest AS stored_manifest_digest,
                  s.skill_version AS stored_skill_version
           FROM approvals a
           LEFT JOIN action_snapshots s ON s.snapshot_id=a.snapshot_id
           WHERE a.approval_id=?""",
        (approval_id,),
    ).fetchone()
    if row is None:
        raise StorageError("APPROVAL_REVIEW_NOT_FOUND", "Approval does not exist.")
    if row["status"] != "pending":
        raise StorageError("APPROVAL_REVIEW_NOT_PENDING", "Only a pending approval can be reviewed.")
    if row["snapshot_id"] is None or row["snapshot_json"] is None:
        raise StorageError("APPROVAL_REVIEW_UNBOUND", "Legacy or missing snapshots are not reviewable.")
    expiry = _aware(row["expires_at"], "expires_at")
    created = _aware(row["created_at"], "created_at")
    if generated < created:
        raise StorageError(
            "APPROVAL_REVIEW_NOT_YET_VALID",
            "Review generation time cannot precede approval creation.",
        )
    if expiry <= generated:
        raise StorageError("APPROVAL_REVIEW_EXPIRED", "Approval has expired.")
    if expiry <= created:
        raise StorageError("APPROVAL_REVIEW_INVALID", "Approval expiry must follow creation.")
    try:
        repository._verify_bound_approval_snapshot(row)
        stored = json.loads(row["snapshot_json"])
        if not isinstance(stored, dict):
            raise ValueError("snapshot payload is not an object")
        snapshot = ActionSnapshot(**stored)
        verify_action_snapshot(snapshot)
    except (KeyError, TypeError, ValueError, CoreValidationError) as exc:
        raise StorageError("APPROVAL_REVIEW_SNAPSHOT_INVALID", "Persisted snapshot failed Core verification.") from exc

    expected = {
        "task_id": snapshot.task_id,
        "step_id": snapshot.step_id,
        "skill_id": snapshot.skill_id,
        "operation": snapshot.operation,
        "target_ref": snapshot.target_ref,
        "target_digest": sha256_digest(snapshot.target_ref),
        "parameters_digest": snapshot.parameters_digest,
        "data_scope_digest": snapshot.data_scope_digest,
        "snapshot_digest": snapshot.snapshot_digest,
    }
    if any(row[key] != value for key, value in expected.items()):
        raise StorageError("APPROVAL_REVIEW_BINDING_MISMATCH", "Approval does not bind to this exact snapshot.")
    if (row["stored_snapshot_digest"] != snapshot.snapshot_digest
            or row["stored_task_id"] != snapshot.task_id
            or row["stored_step_id"] != snapshot.step_id
            or row["snapshot_session_id"] != snapshot.session_id
            or row["stored_skill_id"] != snapshot.skill_id
            or row["stored_manifest_digest"] != snapshot.manifest_digest
            or row["stored_skill_version"] != snapshot.skill_version
            or row["operation"] != "jarvis.test.echo"
            or row["skill_id"] != "jarvis.test.echo"
            or row["target_ref"] != "dry-run://echo"
            or snapshot.policy_decision != "approval_required"):
        raise StorageError("APPROVAL_REVIEW_UNSUPPORTED", "Approval is not the exact supported echo fixture.")

    try:
        preview = build_echo_safe_preview(canonical_input=canonical_input, snapshot=snapshot)
        verify_echo_safe_preview(preview)
    except CoreValidationError as exc:
        raise StorageError("APPROVAL_REVIEW_NOT_REVIEWABLE", "Exact safe preview could not be verified.") from exc

    payload = {
        "schema_version": "0.1",
        "approval_id": approval_id,
        "approval_status": "pending",
        "task_id": snapshot.task_id,
        "step_id": snapshot.step_id,
        "snapshot_id": row["snapshot_id"],
        "snapshot_digest": snapshot.snapshot_digest,
        "manifest_digest": snapshot.manifest_digest,
        "skill_id": snapshot.skill_id,
        "skill_version": snapshot.skill_version,
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "generated_at": now,
        "privacy": snapshot.privacy,
        "risk_level": snapshot.risk_level,
        "reversibility": snapshot.reversibility,
        "policy_decision": snapshot.policy_decision,
        "preview": preview,
    }
    envelope_payload = {**payload, "preview": preview.payload()}
    return ApprovalReviewEnvelope(**payload, review_digest=sha256_digest(envelope_payload))


def verify_echo_approval_review_envelope(envelope: ApprovalReviewEnvelope) -> None:
    """Verify immutable envelope digest, fixture preview and all duplicated bindings."""
    if not isinstance(envelope, ApprovalReviewEnvelope):
        raise CoreValidationError("APPROVAL_REVIEW_INVALID", "Expected a Core approval review envelope.")
    verify_echo_safe_preview(envelope.preview)
    if (envelope.schema_version != "0.1"
            or envelope.approval_status != "pending"
            or any(not isinstance(value, str) or not value for value in (
                envelope.approval_id, envelope.task_id, envelope.step_id,
                envelope.snapshot_id, envelope.skill_id, envelope.skill_version,
            ))
            or envelope.skill_id != "jarvis.test.echo"
            or envelope.policy_decision != "approval_required"
            or envelope.preview.policy_decision != envelope.policy_decision
            or envelope.preview.task_id != envelope.task_id
            or envelope.preview.step_id != envelope.step_id
            or envelope.preview.snapshot_digest != envelope.snapshot_digest
            or envelope.preview.manifest_digest != envelope.manifest_digest
            or envelope.preview.skill_id != envelope.skill_id
            or envelope.preview.skill_version != envelope.skill_version
            or envelope.preview.privacy != envelope.privacy
            or envelope.preview.risk_level != envelope.risk_level
            or envelope.preview.reversibility != envelope.reversibility):
        raise CoreValidationError("APPROVAL_REVIEW_BINDING_MISMATCH", "Envelope fields do not match its safe preview.")
    try:
        created = _aware(envelope.created_at, "created_at")
        expires = _aware(envelope.expires_at, "expires_at")
        generated = _aware(envelope.generated_at, "generated_at")
    except StorageError as exc:
        raise CoreValidationError(
            "APPROVAL_REVIEW_TIMESTAMP_INVALID",
            "Envelope timestamps must be valid timezone-aware ISO-8601 values.",
        ) from exc
    if generated < created:
        raise CoreValidationError(
            "APPROVAL_REVIEW_NOT_YET_VALID",
            "Envelope generation time cannot precede approval creation.",
        )
    if expires <= created or expires <= generated:
        raise CoreValidationError("APPROVAL_REVIEW_EXPIRED", "Envelope is not within its approval validity window.")
    if sha256_digest(envelope.payload()) != envelope.review_digest:
        raise CoreValidationError("APPROVAL_REVIEW_DIGEST_MISMATCH", "Review digest does not match the envelope.")


def verify_echo_approval_review_is_current(
    repository: Any, *, envelope: ApprovalReviewEnvelope,
    canonical_input: CanonicalActionInput, now: str,
) -> None:
    """Read-only freshness check; this is not an atomic decision authorization.

    Rebuilds the exact supported review from the current database snapshot and
    compares the complete immutable payload and digest. A successful result only
    says the envelope matched the database snapshot observed by this call.
    Any later mutation can make it stale immediately.
    """
    verify_echo_approval_review_envelope(envelope)
    try:
        current_time = _aware(now, "now")
        generated_time = _aware(envelope.generated_at, "generated_at")
        expiry_time = _aware(envelope.expires_at, "expires_at")
        if current_time < generated_time or expiry_time <= current_time:
            raise StorageError(
                "APPROVAL_REVIEW_STALE",
                "Review time is outside the current approval validity window.",
            )
        # Rebuild at the original generation instant so the digest comparison
        # is stable; independently check expiry against the current Core time.
        current = build_echo_approval_review_envelope(
            repository, approval_id=envelope.approval_id,
            canonical_input=canonical_input, now=envelope.generated_at,
        )
    except StorageError as exc:
        raise CoreValidationError(
            "APPROVAL_REVIEW_STALE",
            "Approval is no longer reviewable in its current database state.",
        ) from exc
    if (current.payload() != envelope.payload()
            or current.review_digest != envelope.review_digest):
        raise CoreValidationError(
            "APPROVAL_REVIEW_STALE",
            "Approval, snapshot or review content changed after this envelope was built.",
        )
