"""Test-only pending evidence-key rotation journal contract.

Records contain identifiers and digests only: never private keys, bearer secrets,
or exported key bytes. The in-memory adapter is volatile and is not production
crash recovery or a durable transaction coordinator.
"""
from __future__ import annotations

import re
import hashlib
import json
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



@dataclass(frozen=True)
class RotationJournalHead:
    sequence: int
    digest: str | None


@dataclass(frozen=True)
class RotationJournalEvent:
    sequence: int
    transition_id: str
    state: RotationJournalState
    record: PendingRotation
    previous_digest: str | None
    event_digest: str


def _event_digest(sequence: int, transition_id: str, state: RotationJournalState,
                  record: PendingRotation, previous_digest: str | None) -> str:
    payload = {
        "sequence": sequence,
        "transition_id": transition_id,
        "state": state.value,
        "record": {
            "transition_id": record.transition_id,
            "old_key_id": record.old_key_id,
            "old_key_fingerprint": record.old_key_fingerprint,
            "new_key_id": record.new_key_id,
            "new_key_fingerprint": record.new_key_fingerprint,
            "prior_anchor_generation": record.prior_anchor_generation,
            "prior_checkpoint_digest": record.prior_checkpoint_digest,
            "transition_checkpoint_digest": record.transition_checkpoint_digest,
            "state": record.state.value,
        },
        "previous_digest": previous_digest,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


class InMemoryEvidenceKeyRotationJournal:
    """TEST ONLY volatile journal; no durability across process restarts."""

    __test__ = False

    def __init__(self) -> None:
        self._records: dict[str, PendingRotation] = {}
        self._events: list[RotationJournalEvent] = []
        self._lock = RLock()

    def _append_event(self, record: PendingRotation) -> None:
        sequence = len(self._events) + 1
        previous = self._events[-1].event_digest if self._events else None
        digest = _event_digest(sequence, record.transition_id, record.state, record, previous)
        self._events.append(RotationJournalEvent(
            sequence, record.transition_id, record.state, record, previous, digest,
        ))

    def _verify_integrity(self) -> None:
        previous = None
        latest: dict[str, PendingRotation] = {}
        for index, event in enumerate(self._events, start=1):
            if event.sequence != index or event.previous_digest != previous:
                raise RotationJournalError("journal event sequence or hash-chain linkage is invalid")
            expected = _event_digest(
                event.sequence, event.transition_id, event.state, event.record, event.previous_digest,
            )
            if event.event_digest != expected:
                raise RotationJournalError("journal event digest mismatch")
            if event.record.transition_id != event.transition_id or event.record.state is not event.state:
                raise RotationJournalError("journal event payload mismatch")
            latest[event.transition_id] = event.record
            previous = event.event_digest
        if latest != self._records:
            raise RotationJournalError("journal materialized state differs from append-only event history")

    def events(self) -> tuple[RotationJournalEvent, ...]:
        with self._lock:
            self._verify_integrity()
            return tuple(self._events)

    def head(self) -> RotationJournalHead:
        """Return the verified local head; callers must pin it independently."""
        with self._lock:
            self._verify_integrity()
            if not self._events:
                return RotationJournalHead(sequence=0, digest=None)
            return RotationJournalHead(
                sequence=self._events[-1].sequence,
                digest=self._events[-1].event_digest,
            )

    def verify_head(self, *, expected_sequence: int, expected_digest: str | None) -> RotationJournalHead:
        """Compare against an externally retained head; this method stores no trust pin."""
        if type(expected_sequence) is not int or expected_sequence < 0:
            raise RotationJournalError("expected journal sequence must be a non-negative integer")
        if expected_digest is not None and (
            not isinstance(expected_digest, str) or not _DIGEST.fullmatch(expected_digest)
        ):
            raise RotationJournalError("expected journal digest must be null or a SHA-256 digest")
        current = self.head()
        if current.sequence != expected_sequence or current.digest != expected_digest:
            raise RotationJournalError("journal head does not match independently retained head")
        return current

    def read(self, transition_id: str) -> PendingRotation | None:
        with self._lock:
            self._verify_integrity()
            return self._records.get(transition_id)

    def prepare(self, record: PendingRotation) -> PendingRotation:
        if not isinstance(record, PendingRotation) or record.state is not RotationJournalState.PREPARED:
            raise RotationJournalError("prepare requires a PREPARED rotation record")
        with self._lock:
            self._verify_integrity()
            current = self._records.get(record.transition_id)
            if current is None:
                self._records[record.transition_id] = record
                self._append_event(record)
                return record
            if current == record:
                return current
            raise RotationJournalError("transition ID already exists with conflicting journal state")

    def finalize(self, transition_id: str) -> PendingRotation:
        with self._lock:
            self._verify_integrity()
            current = self._records.get(transition_id)
            if current is None:
                raise RotationJournalError("pending transition does not exist")
            if current.state is RotationJournalState.FINALIZED:
                return current
            if current.state is not RotationJournalState.PREPARED:
                raise RotationJournalError("only PREPARED transition can be finalized")
            updated = PendingRotation(**{**current.__dict__, "state": RotationJournalState.FINALIZED})
            self._records[transition_id] = updated
            self._append_event(updated)
            return updated

    def abort(self, transition_id: str) -> PendingRotation:
        with self._lock:
            self._verify_integrity()
            current = self._records.get(transition_id)
            if current is None:
                raise RotationJournalError("pending transition does not exist")
            if current.state is RotationJournalState.ABORTED:
                return current
            if current.state is not RotationJournalState.PREPARED:
                raise RotationJournalError("only PREPARED transition can be aborted")
            updated = PendingRotation(**{**current.__dict__, "state": RotationJournalState.ABORTED})
            self._records[transition_id] = updated
            self._append_event(updated)
            return updated
