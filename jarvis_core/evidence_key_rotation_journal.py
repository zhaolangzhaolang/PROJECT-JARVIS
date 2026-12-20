"""Test-only pending evidence-key rotation journal contract.

Records contain identifiers and digests only: never private keys, bearer secrets,
or exported key bytes. The in-memory adapter is volatile and is not production
crash recovery or a durable transaction coordinator.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from threading import RLock
from typing import Protocol, runtime_checkable


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class RotationJournalError(RuntimeError):
    """Raised when a pending rotation journal transition is invalid."""


class RotationJournalState(str, Enum):
    PREPARED = "prepared"
    FINALIZED = "finalized"
    ABORTED = "aborted"


@dataclass(frozen=True)
class PendingRotation:
    transition_id: str
    old_key_id: str
    old_key_fingerprint: str
    new_key_id: str
    new_key_fingerprint: str
    prior_anchor_generation: int
    prior_checkpoint_digest: str | None
    transition_checkpoint_digest: str
    state: RotationJournalState = RotationJournalState.PREPARED

    def __post_init__(self) -> None:
        for name in ("transition_id", "old_key_id", "new_key_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise RotationJournalError(f"{name} must be non-empty")
        if self.old_key_id == self.new_key_id:
            raise RotationJournalError("rotation requires distinct key IDs")
        for name in ("old_key_fingerprint", "new_key_fingerprint", "transition_checkpoint_digest"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _DIGEST.fullmatch(value):
                raise RotationJournalError(f"{name} must be a SHA-256 digest")
        if self.old_key_fingerprint == self.new_key_fingerprint:
            raise RotationJournalError("rotation requires distinct key fingerprints")
        if type(self.prior_anchor_generation) is not int or self.prior_anchor_generation < 1:
            raise RotationJournalError("prior anchor generation must be a positive integer")
        if self.prior_checkpoint_digest is not None and (
            not isinstance(self.prior_checkpoint_digest, str)
            or not _DIGEST.fullmatch(self.prior_checkpoint_digest)
        ):
            raise RotationJournalError("prior checkpoint digest must be null or a SHA-256 digest")
        if not isinstance(self.state, RotationJournalState):
            raise RotationJournalError("journal state is invalid")


@runtime_checkable
class EvidenceKeyRotationJournal(Protocol):
    def read(self, transition_id: str) -> PendingRotation | None: ...
    def prepare(self, record: PendingRotation) -> PendingRotation: ...
    def finalize(self, transition_id: str) -> PendingRotation: ...
    def abort(self, transition_id: str) -> PendingRotation: ...


class InMemoryEvidenceKeyRotationJournal:
    """TEST ONLY volatile journal; no durability across process restarts."""

    __test__ = False

    def __init__(self) -> None:
        self._records: dict[str, PendingRotation] = {}
        self._lock = RLock()

    def read(self, transition_id: str) -> PendingRotation | None:
        with self._lock:
            return self._records.get(transition_id)

    def prepare(self, record: PendingRotation) -> PendingRotation:
        if not isinstance(record, PendingRotation) or record.state is not RotationJournalState.PREPARED:
            raise RotationJournalError("prepare requires a PREPARED rotation record")
        with self._lock:
            current = self._records.get(record.transition_id)
            if current is None:
                self._records[record.transition_id] = record
                return record
            if current == record:
                return current
            raise RotationJournalError("transition ID already exists with conflicting journal state")

    def finalize(self, transition_id: str) -> PendingRotation:
        with self._lock:
            current = self._records.get(transition_id)
            if current is None:
                raise RotationJournalError("pending transition does not exist")
            if current.state is RotationJournalState.FINALIZED:
                return current
            if current.state is not RotationJournalState.PREPARED:
                raise RotationJournalError("only PREPARED transition can be finalized")
            updated = PendingRotation(**{**current.__dict__, "state": RotationJournalState.FINALIZED})
            self._records[transition_id] = updated
            return updated

    def abort(self, transition_id: str) -> PendingRotation:
        with self._lock:
            current = self._records.get(transition_id)
            if current is None:
                raise RotationJournalError("pending transition does not exist")
            if current.state is RotationJournalState.ABORTED:
                return current
            if current.state is not RotationJournalState.PREPARED:
                raise RotationJournalError("only PREPARED transition can be aborted")
            updated = PendingRotation(**{**current.__dict__, "state": RotationJournalState.ABORTED})
            self._records[transition_id] = updated
            return updated
