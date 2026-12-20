"""Metadata-only, bounded audit ledger for Core credential access attempts.

Never accepts credential references, secret bytes, prompts, exception text or
provider response content. The caller supplies only allowlisted outcome codes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import re
from threading import RLock


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_MAX_EVENTS = 65_536
_ALLOWED_OUTCOMES = frozenset({
    "AUTHORIZED_READ", "BINDING_UNAVAILABLE", "SCOPE_MISMATCH",
    "PERMIT_REJECTED", "STORE_NOT_FOUND", "STORE_FAILURE",
    "BINDING_CHANGED", "LEASE_CLOSED",
})


class CredentialAuditError(RuntimeError):
    """Stable, non-sensitive credential audit failure."""


class CredentialAuditOperation(StrEnum):
    READ = "read"


@dataclass(frozen=True, slots=True)
class CredentialAuditEvent:
    sequence: int
    request_id: str
    provider_id: str
    provider_config_revision: int
    binding_revision: int
    operation: CredentialAuditOperation
    event_timestamp: str
    outcome_code: str

    def __post_init__(self) -> None:
        for name in ("request_id", "provider_id"):
            value = getattr(self, name)
            if (not isinstance(value, str) or not _ID.fullmatch(value)
                or value.startswith(("sk-", "ghp_", "github_pat_", "AKIA"))):
                raise ValueError("CREDENTIAL_AUDIT_IDENTIFIER_INVALID")
        if type(self.sequence) is not int or self.sequence < 1:
            raise ValueError("CREDENTIAL_AUDIT_SEQUENCE_INVALID")
        for value in (self.provider_config_revision, self.binding_revision):
            if type(value) is not int or value < 0:
                raise ValueError("CREDENTIAL_AUDIT_REVISION_INVALID")
        if self.operation is not CredentialAuditOperation.READ:
            raise ValueError("CREDENTIAL_AUDIT_OPERATION_INVALID")
        if self.outcome_code not in _ALLOWED_OUTCOMES:
            raise ValueError("CREDENTIAL_AUDIT_OUTCOME_INVALID")
        if not isinstance(self.event_timestamp, str) or len(self.event_timestamp) > 64:
            raise ValueError("CREDENTIAL_AUDIT_TIMESTAMP_INVALID")
        try:
            parsed = datetime.fromisoformat(self.event_timestamp.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("CREDENTIAL_AUDIT_TIMESTAMP_INVALID") from None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("CREDENTIAL_AUDIT_TIMESTAMP_TIMEZONE_REQUIRED")


class CredentialAuditLedger:
    """Append-only bounded ledger; refuses capacity exhaustion without eviction."""

    def __init__(self, *, capacity: int = 4096) -> None:
        if type(capacity) is not int or not 1 <= capacity <= _MAX_EVENTS:
            raise ValueError("CREDENTIAL_AUDIT_CAPACITY_INVALID")
        self._capacity = capacity
        self._events: list[CredentialAuditEvent] = []
        self._lock = RLock()

    @property
    def snapshot(self) -> tuple[CredentialAuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def ensure_capacity(self) -> None:
        with self._lock:
            if len(self._events) >= self._capacity:
                raise CredentialAuditError("CREDENTIAL_AUDIT_CAPACITY_EXHAUSTED")

    def append(
        self, *, request_id: str, provider_id: str,
        provider_config_revision: int, binding_revision: int,
        operation: CredentialAuditOperation, event_timestamp: str,
        outcome_code: str,
    ) -> CredentialAuditEvent:
        with self._lock:
            if len(self._events) >= self._capacity:
                raise CredentialAuditError("CREDENTIAL_AUDIT_CAPACITY_EXHAUSTED")
            event = CredentialAuditEvent(
                sequence=len(self._events) + 1,
                request_id=request_id,
                provider_id=provider_id,
                provider_config_revision=provider_config_revision,
                binding_revision=binding_revision,
                operation=operation,
                event_timestamp=event_timestamp,
                outcome_code=outcome_code,
            )
            self._events.append(event)
            return event
