"""Test-only independent pin for evidence-key rotation journal heads.

A production implementation must place this pin in a separately administered,
durable monotonic trust boundary. This in-memory adapter is volatile and is
provided only to specify compare-and-swap semantics.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from threading import RLock
from typing import Protocol, runtime_checkable

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class JournalPinError(RuntimeError):
    """Raised when a journal-head pin is invalid or a CAS conflicts."""


@dataclass(frozen=True)
class RotationJournalPin:
    sequence: int
    digest: str | None

    def __post_init__(self) -> None:
        if type(self.sequence) is not int or self.sequence < 0:
            raise JournalPinError("pin sequence must be a non-negative integer")
        if self.sequence == 0 and self.digest is not None:
            raise JournalPinError("empty pin must have a null digest")
        if self.sequence > 0 and (
            not isinstance(self.digest, str) or not _DIGEST.fullmatch(self.digest)
        ):
            raise JournalPinError("non-empty pin requires a SHA-256 digest")


@runtime_checkable
class RotationJournalPinStore(Protocol):
    def read(self) -> RotationJournalPin | None: ...
    def enroll(self, pin: RotationJournalPin) -> RotationJournalPin: ...
    def advance(
        self, *, expected: RotationJournalPin, new: RotationJournalPin
    ) -> RotationJournalPin: ...


class InMemoryRotationJournalPinStore:
    """TEST ONLY volatile monotonic pin; no restart or backup rollback defense."""

    __test__ = False

    def __init__(self) -> None:
        self._pin: RotationJournalPin | None = None
        self._lock = RLock()

    def read(self) -> RotationJournalPin | None:
        with self._lock:
            return self._pin

    def enroll(self, pin: RotationJournalPin) -> RotationJournalPin:
        if not isinstance(pin, RotationJournalPin):
            raise JournalPinError("pin must be a RotationJournalPin")
        with self._lock:
            if self._pin is not None:
                raise JournalPinError("journal pin is already enrolled")
            self._pin = pin
            return pin

    def advance(
        self, *, expected: RotationJournalPin, new: RotationJournalPin
    ) -> RotationJournalPin:
        if not isinstance(expected, RotationJournalPin) or not isinstance(new, RotationJournalPin):
            raise JournalPinError("expected and new values must be valid journal pins")
        with self._lock:
            if self._pin is None:
                raise JournalPinError("journal pin is not enrolled")
            if self._pin != expected:
                raise JournalPinError("journal pin compare-and-swap conflict")
            if new.sequence <= expected.sequence:
                raise JournalPinError("journal pin sequence must advance monotonically")
            self._pin = new
            return new


def verify_rotation_journal_pin(journal, pin_store: RotationJournalPinStore) -> RotationJournalPin:
    """Compare the journal's verified head with a separately supplied pin store."""
    if not isinstance(pin_store, RotationJournalPinStore):
        raise JournalPinError("pin store does not implement the required protocol")
    try:
        head = journal.head()
    except Exception as exc:
        raise JournalPinError("journal head verification failed") from exc
    expected = pin_store.read()
    if expected is None:
        raise JournalPinError("journal pin is not enrolled")
    actual = RotationJournalPin(head.sequence, head.digest)
    if actual != expected:
        raise JournalPinError("journal head differs from independently retained pin")
    return actual



def reconcile_rotation_journal_pin(journal, pin_store: RotationJournalPinStore) -> RotationJournalPin:
    """Idempotently repair the journal-first append / pin-second protocol.

    The journal append must be durable before this function is called in a
    production adapter. Exactly one unpinned event may be adopted, and its
    previous digest must equal the retained pin. A pin ahead of the journal,
    multiple unpinned events, or any other divergence fails closed.
    """
    if not isinstance(pin_store, RotationJournalPinStore):
        raise JournalPinError("pin store does not implement the required protocol")
    # The protocol exposes events() and head() as separate reads. A
    # concurrent append can occur between them, so only reconcile a pair
    # whose sequence and digest describe the same verified journal snapshot.
    snapshot = None
    try:
        for _ in range(3):
            events = journal.events()
            head = journal.head()
            if head.sequence == 0:
                if not events and head.digest is None:
                    snapshot = (events, head)
                    break
            elif (
                events
                and events[-1].sequence == head.sequence
                and events[-1].event_digest == head.digest
            ):
                snapshot = (events, head)
                break
    except Exception as exc:
        raise JournalPinError("journal history verification failed") from exc
    if snapshot is None:
        raise JournalPinError(
            "journal changed during pin reconciliation; retry recovery")
    events, head = snapshot
    current = pin_store.read()
    if current is None:
        raise JournalPinError("journal pin is not enrolled")
    actual = RotationJournalPin(head.sequence, head.digest)
    if actual == current:
        return current
    if head.sequence < current.sequence:
        raise JournalPinError("independent pin is ahead of journal; possible journal rollback")
    if head.sequence != current.sequence + 1:
        raise JournalPinError("more than one unpinned journal event; recovery is ambiguous")
    event = events[-1]
    if event.sequence != head.sequence or event.previous_digest != current.digest:
        raise JournalPinError("new journal event does not extend independently pinned head")
    try:
        return pin_store.advance(expected=current, new=actual)
    except JournalPinError:
        # A concurrent recovery may have advanced the same pin. Re-read and
        # accept only the exact target; all other races remain failures.
        observed = pin_store.read()
        if observed == actual:
            return observed
        raise
