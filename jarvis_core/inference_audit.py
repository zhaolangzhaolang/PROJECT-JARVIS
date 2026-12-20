"""Bounded, in-memory metadata-only audit for Core inference attempts.

No prompts, model content, credentials, exception text, capabilities, or tool
proposals are accepted by this ledger. The ledger is append-only and refuses
new attempts at capacity rather than silently discarding prior audit events.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
import threading

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_OUTCOME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_MAX_BYTES = 1_048_576


class InferenceAuditError(RuntimeError):
    """Stable audit contract failure."""


@dataclass(frozen=True, slots=True)
class InferenceAuditEvent:
    sequence: int
    request_id: str | None
    provider_id: str | None
    model_id: str | None
    schema_id: str | None
    registry_revision: int | None
    data_classification: str | None
    event_timestamp: str
    input_bytes: int | None
    output_bytes: int | None
    outcome_code: str

    def __post_init__(self) -> None:
        if type(self.sequence) is not int or self.sequence < 1:
            raise ValueError("INVALID_AUDIT_SEQUENCE")
        for name in ("request_id", "provider_id", "model_id", "schema_id"):
            value = getattr(self, name)
            if value is not None and (
                not isinstance(value, str)
                or not _SAFE_ID.fullmatch(value)
                or value.startswith(("sk-", "ghp_", "github_pat_", "AKIA"))
            ):
                raise ValueError("INVALID_AUDIT_IDENTIFIER")
        if self.registry_revision is not None and (
            type(self.registry_revision) is not int or self.registry_revision < 0
        ):
            raise ValueError("INVALID_REGISTRY_REVISION")
        if self.data_classification is not None and self.data_classification not in {
            "public", "internal", "private", "local_only"
        }:
            raise ValueError("INVALID_DATA_CLASSIFICATION")
        if not isinstance(self.event_timestamp, str) or len(self.event_timestamp) > 64:
            raise ValueError("INVALID_AUDIT_TIMESTAMP")
        try:
            parsed = datetime.fromisoformat(self.event_timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("INVALID_AUDIT_TIMESTAMP") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("AUDIT_TIMESTAMP_MUST_BE_TIMEZONE_AWARE")
        for value in (self.input_bytes, self.output_bytes):
            if value is not None and (
                type(value) is not int or not 0 <= value <= _MAX_BYTES
            ):
                raise ValueError("INVALID_AUDIT_BYTE_COUNT")
        if not isinstance(self.outcome_code, str) or not _OUTCOME.fullmatch(self.outcome_code):
            raise ValueError("INVALID_AUDIT_OUTCOME")


class InferenceAuditLedger:
    """Thread-safe append-only ledger with a hard capacity and immutable snapshots."""

    def __init__(self, *, capacity: int = 4096) -> None:
        if type(capacity) is not int or not 1 <= capacity <= 65_536:
            raise ValueError("INVALID_AUDIT_CAPACITY")
        self._capacity = capacity
        self._events: list[InferenceAuditEvent] = []
        self._lock = threading.RLock()

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def remaining_capacity(self) -> int:
        with self._lock:
            return self._capacity - len(self._events)

    @property
    def snapshot(self) -> tuple[InferenceAuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def ensure_capacity(self) -> None:
        with self._lock:
            if len(self._events) >= self._capacity:
                raise InferenceAuditError("INFERENCE_AUDIT_CAPACITY_EXHAUSTED")

    def append(self, **fields) -> InferenceAuditEvent:
        with self._lock:
            if len(self._events) >= self._capacity:
                raise InferenceAuditError("INFERENCE_AUDIT_CAPACITY_EXHAUSTED")
            event = InferenceAuditEvent(sequence=len(self._events) + 1, **fields)
            self._events.append(event)
            return event
