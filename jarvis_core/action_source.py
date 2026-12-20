"""Read-only provenance resolver for the inert echo fixture.

The persisted step input is an untrusted proposal. This module derives every
authority-bearing field from a fixed Core catalogue and never mutates storage.
"""
from __future__ import annotations

import json
from datetime import datetime
from dataclasses import dataclass
from typing import Any

from jarvis_core.action_snapshot import create_action_snapshot
from jarvis_core.canonical_action_input import (
    CanonicalActionInput,
    build_canonical_action_input,
    sha256_digest,
    verify_canonical_action_input,
)
from jarvis_core.safe_preview import (
    SafePreviewProjection,
    build_echo_safe_preview,
    validate_echo_message,
)
from jarvis_core.sqlite_store import SQLiteTaskRepository


_FIXTURE_SKILL_ID = "jarvis.test.echo"
_FIXTURE_SKILL_VERSION = "0.1"
_FIXTURE_OPERATION = "jarvis.test.echo"
_FIXTURE_TARGET = "dry-run://echo"
_MAX_INPUT_BYTES = 4096
_MAX_JSON_DEPTH = 8


class ActionSourceError(RuntimeError):
    """Stable fail-closed error for resolving an untrusted action proposal."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ResolvedEchoActionSource:
    """Core-derived, read-only identity and canonical input for the echo fixture."""

    task_id: str
    step_id: str
    session_id: str
    skill_id: str
    skill_version: str
    operation: str
    target_ref: str
    canonical_input: CanonicalActionInput


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ValueError("non-finite JSON number")


def _check_depth(value: Any, depth: int = 0) -> None:
    if depth > _MAX_JSON_DEPTH:
        raise ValueError("JSON nesting too deep")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object key invalid")
            _check_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_depth(item, depth + 1)


def _parse_fixture_proposal(raw: Any) -> dict[str, str]:
    if not isinstance(raw, str):
        raise ActionSourceError("ACTION_SOURCE_INPUT_INVALID")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise ActionSourceError("ACTION_SOURCE_INPUT_INVALID") from None
    if not 1 <= len(encoded) <= _MAX_INPUT_BYTES:
        raise ActionSourceError("ACTION_SOURCE_INPUT_INVALID")
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
        _check_depth(value)
    except (TypeError, ValueError, RecursionError):
        raise ActionSourceError("ACTION_SOURCE_INPUT_INVALID") from None
    if not isinstance(value, dict) or set(value) != {"message"}:
        raise ActionSourceError("ACTION_SOURCE_INPUT_INVALID")
    try:
        validate_echo_message(value["message"])
    except Exception:
        raise ActionSourceError("ACTION_SOURCE_MESSAGE_INVALID") from None
    return {"message": value["message"]}


_FIXTURE_CATALOGUE = {
    "catalogue_version": "0.1",
    "skill_id": _FIXTURE_SKILL_ID,
    "skill_version": _FIXTURE_SKILL_VERSION,
    "operation": _FIXTURE_OPERATION,
    "target_ref": _FIXTURE_TARGET,
    "permissions": [],
    "network_access": False,
    "sends_data_to_external_services": False,
    "external_services": [],
    "privacy": "local_only",
    "risk_level": "L1",
    "reversibility": "reversible",
    "dispatch_enabled": False,
}
_FIXTURE_MANIFEST = {
    "skill_id": _FIXTURE_SKILL_ID,
    "skill_version": _FIXTURE_SKILL_VERSION,
}
_FIXTURE_CATALOGUE_DIGEST = sha256_digest(_FIXTURE_CATALOGUE)


def build_echo_safe_preview_from_source(
    source: ResolvedEchoActionSource, *, created_at: str,
) -> SafePreviewProjection:
    """Build an ephemeral review-only preview from a resolved fixture source.

    The digest identifies this versioned Core fixture catalogue, not a signed
    publisher manifest or a production registry entry. The snapshot and
    preview remain in memory and cannot authorize execution.
    """
    if not isinstance(source, ResolvedEchoActionSource):
        raise ActionSourceError("ACTION_SOURCE_INVALID")
    if (source.skill_id != _FIXTURE_SKILL_ID
            or source.skill_version != _FIXTURE_SKILL_VERSION
            or source.operation != _FIXTURE_OPERATION
            or source.target_ref != _FIXTURE_TARGET
            or any(not isinstance(value, str) or not value for value in (
                source.task_id, source.step_id, source.session_id,
            ))):
        raise ActionSourceError("ACTION_SOURCE_FIXTURE_MISMATCH")
    try:
        verify_canonical_action_input(source.canonical_input)
        snapshot = create_action_snapshot(
            task_id=source.task_id,
            step_id=source.step_id,
            session_id=source.session_id,
            manifest=_FIXTURE_MANIFEST,
            manifest_digest=_FIXTURE_CATALOGUE_DIGEST,
            operation=_FIXTURE_OPERATION,
            target_ref=_FIXTURE_TARGET,
            canonical_input=source.canonical_input,
            privacy="local_only",
            risk_level="L1",
            reversibility="reversible",
            policy_decision="approval_required",
            created_at=created_at,
        )
        return build_echo_safe_preview(
            canonical_input=source.canonical_input, snapshot=snapshot,
        )
    except Exception:
        raise ActionSourceError("ACTION_SOURCE_PREVIEW_UNAVAILABLE") from None


def _resolve_echo_action_source_in_snapshot(
    repository: SQLiteTaskRepository, *, task_id: str, step_id: str,
    allow_awaiting_approval: bool = False,
) -> ResolvedEchoActionSource:
    """Resolve a proposal while the caller owns one active read snapshot."""
    if not isinstance(repository, SQLiteTaskRepository):
        raise ActionSourceError("ACTION_SOURCE_REPOSITORY_INVALID")
    if (not isinstance(task_id, str) or not task_id
            or not isinstance(step_id, str) or not step_id):
        raise ActionSourceError("ACTION_SOURCE_ID_INVALID")
    if not repository.conn.in_transaction:
        raise ActionSourceError("ACTION_SOURCE_SNAPSHOT_REQUIRED")
    row = repository.conn.execute(
        """SELECT t.task_id, t.status AS task_status, t.version,
                  t.cancel_requested, r.session_id, s.session_id AS live_session_id,
                  st.step_id, st.skill_id, st.skill_version,
                  st.status AS step_status, st.input_json
           FROM tasks t
           JOIN requests r ON r.request_id=t.request_id
           JOIN sessions s ON s.session_id=r.session_id
           JOIN task_steps st ON st.task_id=t.task_id
           WHERE t.task_id=? AND st.step_id=?""",
        (task_id, step_id),
    ).fetchone()
    if row is None:
        raise ActionSourceError("ACTION_SOURCE_NOT_FOUND")
    allowed_task_states = {"ready"}
    if allow_awaiting_approval:
        allowed_task_states.add("awaiting_approval")
    if (row["task_status"] not in allowed_task_states
            or row["step_status"] != "ready"
            or row["cancel_requested"] != 0
            or type(row["version"]) is not int or row["version"] < 1
            or row["session_id"] != row["live_session_id"]):
        raise ActionSourceError("ACTION_SOURCE_STATE_INVALID")
    if (row["skill_id"] != _FIXTURE_SKILL_ID
            or row["skill_version"] != _FIXTURE_SKILL_VERSION):
        raise ActionSourceError("ACTION_SOURCE_FIXTURE_MISMATCH")

    parameters = _parse_fixture_proposal(row["input_json"])
    canonical = build_canonical_action_input(
        parameters=parameters,
        permissions=(),
        network_access=False,
        sends_data_to_external_services=False,
        external_services=(),
        privacy="local_only",
    )
    return ResolvedEchoActionSource(
        task_id=row["task_id"],
        step_id=row["step_id"],
        session_id=row["live_session_id"],
        skill_id=_FIXTURE_SKILL_ID,
        skill_version=_FIXTURE_SKILL_VERSION,
        operation=_FIXTURE_OPERATION,
        target_ref=_FIXTURE_TARGET,
        canonical_input=canonical,
    )


def resolve_echo_action_source(
    repository: SQLiteTaskRepository, *, task_id: str, step_id: str,
) -> ResolvedEchoActionSource:
    """Resolve one ready task step in a dedicated SQLite read snapshot."""
    if not isinstance(repository, SQLiteTaskRepository):
        raise ActionSourceError("ACTION_SOURCE_REPOSITORY_INVALID")
    conn = repository.conn
    if conn.in_transaction:
        raise ActionSourceError("ACTION_SOURCE_TRANSACTION_ACTIVE")
    try:
        conn.execute("BEGIN")
        result = _resolve_echo_action_source_in_snapshot(
            repository, task_id=task_id, step_id=step_id,
        )
        conn.commit()
        return result
    except ActionSourceError:
        if conn.in_transaction:
            conn.rollback()
        raise
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise ActionSourceError("ACTION_SOURCE_STORAGE_UNAVAILABLE") from None


def build_echo_approval_review_from_step(
    repository: SQLiteTaskRepository, *, approval_id: str,
    task_id: str, step_id: str, now: str,
):
    """Build a source-bound approval review inside one shared SQLite read snapshot.

    The current task-step proposal, approval row and persisted Action Snapshot
    are read and verified under the same transaction. This is read-only and
    does not decide, mutate, authorize, or execute the action.
    """
    if not isinstance(repository, SQLiteTaskRepository):
        raise ActionSourceError("ACTION_SOURCE_REPOSITORY_INVALID")
    conn = repository.conn
    if conn.in_transaction:
        raise ActionSourceError("ACTION_SOURCE_TRANSACTION_ACTIVE")
    try:
        conn.execute("BEGIN")
        source = _resolve_echo_action_source_in_snapshot(
            repository, task_id=task_id, step_id=step_id,
            allow_awaiting_approval=True,
        )
        from jarvis_core.approval_review import (
            _build_echo_approval_review_envelope_in_snapshot,
        )
        envelope = _build_echo_approval_review_envelope_in_snapshot(
            repository, approval_id=approval_id,
            canonical_input=source.canonical_input, now=now,
        )
        if (envelope.task_id != source.task_id
                or envelope.step_id != source.step_id
                or envelope.preview.session_id != source.session_id
                or envelope.manifest_digest != _FIXTURE_CATALOGUE_DIGEST):
            raise ActionSourceError("ACTION_SOURCE_APPROVAL_BINDING_MISMATCH")
        conn.commit()
        return envelope
    except ActionSourceError:
        if conn.in_transaction:
            conn.rollback()
        raise
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise ActionSourceError("ACTION_SOURCE_APPROVAL_REVIEW_FAILED") from None


def verify_echo_approval_review_from_step_is_current(
    repository: SQLiteTaskRepository, *, envelope: Any,
    task_id: str, step_id: str, now: str,
) -> None:
    """Verify freshness against source, approval and snapshot in one read snapshot."""
    from jarvis_core.approval_review import (
        verify_echo_approval_review_envelope,
    )
    from jarvis_core.validation import CoreValidationError

    verify_echo_approval_review_envelope(envelope)
    try:
        try:
            current_time = datetime.fromisoformat(now.replace("Z", "+00:00"))
            generated_time = datetime.fromisoformat(envelope.generated_at.replace("Z", "+00:00"))
            expiry_time = datetime.fromisoformat(envelope.expires_at.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            raise ActionSourceError("ACTION_SOURCE_REVIEW_TIME_INVALID") from None
        if (current_time.tzinfo is None or generated_time.tzinfo is None
                or expiry_time.tzinfo is None
                or current_time < generated_time or expiry_time <= current_time):
            raise ActionSourceError("ACTION_SOURCE_REVIEW_EXPIRED")
        # Rebuild at the original generation instant for stable digest comparison;
        # current Core time is still checked against the persisted expiry above.
        current = build_echo_approval_review_from_step(
            repository, approval_id=envelope.approval_id,
            task_id=task_id, step_id=step_id, now=envelope.generated_at,
        )
    except ActionSourceError as exc:
        raise CoreValidationError(
            "APPROVAL_REVIEW_STALE",
            "The source step or approval is no longer reviewable.",
        ) from exc
    if (current.payload() != envelope.payload()
            or current.review_digest != envelope.review_digest):
        raise CoreValidationError(
            "APPROVAL_REVIEW_STALE",
            "The current source, approval or snapshot differs from the reviewed envelope.",
        )
