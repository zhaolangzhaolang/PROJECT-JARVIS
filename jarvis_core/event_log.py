"""Validation helpers for append-only task events and security audit records.

Persistence and transaction ownership remain with the repository layer.
This module never writes storage and cannot claim an audit was committed.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from jarvis_core.validation import CoreValidationError, _parse_timestamp, validate_object


AUDIT_DECISIONS = frozenset({
    "allowed", "denied", "approval_required", "not_applicable",
})
AUDIT_ACTORS = frozenset({"user", "core", "model", "skill", "system"})
AUDIT_FIELDS = frozenset({
    "audit_id", "task_id", "step_id", "actor_type", "actor_id", "action",
    "target_ref", "policy_decision", "approval_ref", "result", "error_code",
    "timestamp", "correlation_id",
})


def validate_task_event(
    event: Mapping[str, Any],
    *,
    task_id: str,
    expected_sequence: int,
    step_ids: Sequence[str],
    existing_event_ids: Sequence[str] = (),
) -> None:
    """Validate a TaskEvent against its owning task and next expected sequence."""
    validate_object("TaskEvent", event)
    if event["task_id"] != task_id:
        raise CoreValidationError("EVENT_TASK_MISMATCH", "Event belongs to another task.")
    if isinstance(expected_sequence, bool) or not isinstance(expected_sequence, int) or expected_sequence < 1:
        raise CoreValidationError("EVENT_SEQUENCE_INVALID", "Expected sequence must be a positive integer.")
    if event["sequence"] != expected_sequence:
        raise CoreValidationError("EVENT_SEQUENCE_INVALID", "Task event sequence is not the next expected value.")
    if event["event_id"] in set(existing_event_ids):
        raise CoreValidationError("EVENT_ID_DUPLICATE", "Task event ID already exists.")
    if event["step_id"] is not None and event["step_id"] not in set(step_ids):
        raise CoreValidationError("EVENT_STEP_MISMATCH", "Event step does not belong to this task.")
    _parse_timestamp(event["timestamp"], "EVENT_TIMESTAMP_INVALID")


def validate_audit_record(
    record: Mapping[str, Any],
    *,
    step_ids_by_task: Mapping[str, Sequence[str]] | None = None,
) -> None:
    """Validate the security audit row shape and task/step relationship."""
    if set(record) != AUDIT_FIELDS:
        raise CoreValidationError("AUDIT_RECORD_INVALID", "Audit record fields do not match the contract.")
    if not isinstance(record["audit_id"], str) or not record["audit_id"]:
        raise CoreValidationError("AUDIT_RECORD_INVALID", "audit_id is required.")
    if record["task_id"] is not None and (
        not isinstance(record["task_id"], str) or not record["task_id"]
    ):
        raise CoreValidationError("AUDIT_RECORD_INVALID", "task_id must be a non-empty string or null.")
    if record["step_id"] is not None:
        if record["task_id"] is None:
            raise CoreValidationError("AUDIT_STEP_MISMATCH", "An audit step must belong to a task.")
        if step_ids_by_task is not None and record["step_id"] not in set(
            step_ids_by_task.get(record["task_id"], ())
        ):
            raise CoreValidationError("AUDIT_STEP_MISMATCH", "Audit step does not belong to the task.")
    if not isinstance(record["actor_type"], str) or record["actor_type"] not in AUDIT_ACTORS:
        raise CoreValidationError("AUDIT_RECORD_INVALID", "Unknown audit actor type.")
    for field in ("actor_id", "action", "result", "correlation_id"):
        if not isinstance(record[field], str) or not record[field]:
            raise CoreValidationError("AUDIT_RECORD_INVALID", f"{field} is required.")
    if (not isinstance(record["policy_decision"], str)
            or record["policy_decision"] not in AUDIT_DECISIONS):
        raise CoreValidationError("AUDIT_RECORD_INVALID", "Unknown policy decision.")
    for field in ("target_ref", "approval_ref", "error_code"):
        value = record[field]
        if value is not None and (not isinstance(value, str) or not value):
            raise CoreValidationError("AUDIT_RECORD_INVALID", f"{field} must be a non-empty string or null.")
    _parse_timestamp(record["timestamp"], "AUDIT_TIMESTAMP_INVALID")


def require_audit_commit(*, audit_required: bool, audit_committed: bool) -> None:
    """Fail closed if an operation requiring audit has no confirmed commit."""
    if audit_required and not audit_committed:
        raise CoreValidationError(
            "AUDIT_WRITE_FAILED",
            "Required audit record was not confirmed committed; protected action must not proceed.",
        )
