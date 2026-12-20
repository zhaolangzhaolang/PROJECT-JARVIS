"""Test-only orchestration joining the pending journal and anchor rotation.

The in-memory journal is volatile. This module models ordering and recovery
semantics; it is not a production cross-store transaction coordinator.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from .checkpoint_anchor import CheckpointAnchorStore
from .evidence_key_lifecycle import EvidenceKeyRecord, EvidenceKeyRotation
from .evidence_key_rotation import (
    AnchoredEvidenceKeyRotation,
    EvidenceKeyRotationCoordinatorError,
    EvidenceKeyRotationRecovery,
    coordinate_evidence_key_rotation,
    recover_evidence_key_rotation,
)
from .rotation_journal_pin import (
    JournalPinError, RotationJournalPinStore, reconcile_rotation_journal_pin,
)
from .evidence_key_rotation_journal import (
    EvidenceKeyRotationJournal,
    PendingRotation,
    RotationJournalError,
    RotationJournalState,
)


class EvidenceKeyRotationWorkflowError(RuntimeError):
    """Raised when journal and anchor workflow cannot safely proceed."""


@dataclass(frozen=True)
class PreparedEvidenceKeyRotation:
    pending: PendingRotation
    result: AnchoredEvidenceKeyRotation


@dataclass(frozen=True)
class RecoveredEvidenceKeyRotation:
    pending: PendingRotation
    recovery: EvidenceKeyRotationRecovery


def _pending_record(
    transition_id: str,
    proposal: EvidenceKeyRotation,
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    expected_generation: int,
    expected_anchor_digest: str | None,
) -> PendingRotation:
    return PendingRotation(
        transition_id=transition_id,
        old_key_id=old_record.key_id,
        old_key_fingerprint=old_record.key_fingerprint,
        new_key_id=new_record.key_id,
        new_key_fingerprint=new_record.key_fingerprint,
        prior_anchor_generation=expected_generation,
        prior_checkpoint_digest=expected_anchor_digest,
        transition_checkpoint_digest=proposal.transition_checkpoint_digest,
    )


def execute_journaled_evidence_key_rotation(
    journal: EvidenceKeyRotationJournal,
    anchor_store: CheckpointAnchorStore,
    transition_id: str,
    proposal: EvidenceKeyRotation,
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    *,
    journal_pin_store: RotationJournalPinStore | None = None,
    **verification_and_anchor_inputs,
) -> PreparedEvidenceKeyRotation:
    """Persist PREPARED, perform anchor CAS, then mark FINALIZED.

    If coordination raises, PREPARED is intentionally retained: the failure may
    have occurred after the anchor CAS. Caller must reconcile before retry/abort.
    """
    if not isinstance(journal, EvidenceKeyRotationJournal):
        raise EvidenceKeyRotationWorkflowError("journal does not implement the required protocol")
    expected_generation = verification_and_anchor_inputs.get("expected_generation")
    expected_digest = verification_and_anchor_inputs.get("expected_anchor_digest")
    try:
        pending = _pending_record(
            transition_id, proposal, old_record, new_record,
            expected_generation, expected_digest,
        )
        journal.prepare(pending)
        if journal_pin_store is not None:
            reconcile_rotation_journal_pin(journal, journal_pin_store)
        result = coordinate_evidence_key_rotation(
            anchor_store, proposal, old_record, new_record,
            **verification_and_anchor_inputs,
        )
        finalized = journal.finalize(transition_id)
        if journal_pin_store is not None:
            reconcile_rotation_journal_pin(journal, journal_pin_store)
    except (
        RotationJournalError, JournalPinError,
        EvidenceKeyRotationCoordinatorError, TypeError, ValueError,
    ) as exc:
        raise EvidenceKeyRotationWorkflowError(
            "rotation workflow stopped; inspect PREPARED journal and reconcile anchor before retry"
        ) from exc
    if finalized.state is not RotationJournalState.FINALIZED:
        raise EvidenceKeyRotationWorkflowError("journal did not reach FINALIZED")
    return PreparedEvidenceKeyRotation(pending=finalized, result=result)


def recover_journaled_evidence_key_rotation(
    journal: EvidenceKeyRotationJournal,
    anchor_store: CheckpointAnchorStore,
    transition_id: str,
    proposal: EvidenceKeyRotation,
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    *,
    journal_pin_store: RotationJournalPinStore | None = None,
    **verification_and_anchor_inputs,
) -> RecoveredEvidenceKeyRotation:
    """Reconcile a PREPARED journal against the exact independent anchor tuple."""
    if not isinstance(journal, EvidenceKeyRotationJournal):
        raise EvidenceKeyRotationWorkflowError("journal does not implement the required protocol")
    if journal_pin_store is not None:
        try:
            reconcile_rotation_journal_pin(journal, journal_pin_store)
        except Exception as exc:
            raise EvidenceKeyRotationWorkflowError("journal head pin reconciliation failed closed") from exc
    pending = journal.read(transition_id)
    if pending is None or pending.state not in (
        RotationJournalState.PREPARED, RotationJournalState.FINALIZED,
    ):
        raise EvidenceKeyRotationWorkflowError(
            "recover requires an existing PREPARED or FINALIZED journal record"
        )
    expected_generation = verification_and_anchor_inputs.get("expected_generation")
    expected_digest = verification_and_anchor_inputs.get("expected_anchor_digest")
    expected_record = _pending_record(
        transition_id, proposal, old_record, new_record,
        expected_generation, expected_digest,
    )
    # FINALIZED is a legitimate recovery input after the journal commit
    # succeeded but the independent pin update was interrupted. Compare all
    # immutable transition fields while preserving the persisted state.
    if pending != replace(expected_record, state=pending.state):
        raise EvidenceKeyRotationWorkflowError("journal contents do not match supplied transition and anchor inputs")
    try:
        recovery = recover_evidence_key_rotation(
            anchor_store, proposal, old_record, new_record,
            **verification_and_anchor_inputs,
        )
        if recovery.status.value == "committed":
            finalized = journal.finalize(transition_id)
            if journal_pin_store is not None:
                reconcile_rotation_journal_pin(journal, journal_pin_store)
            return RecoveredEvidenceKeyRotation(finalized, recovery)
        if pending.state is RotationJournalState.FINALIZED:
            raise EvidenceKeyRotationWorkflowError(
                "FINALIZED journal record conflicts with an uncommitted anchor"
            )
        return RecoveredEvidenceKeyRotation(pending, recovery)
    except (
        RotationJournalError, JournalPinError,
        EvidenceKeyRotationCoordinatorError, TypeError, ValueError,
    ) as exc:
        raise EvidenceKeyRotationWorkflowError(
            "recovery failed closed; journal remains pending for investigation"
        ) from exc


@dataclass(frozen=True)
class RotationConsistencyEvidence:
    transition_id: str
    journal_sequence: int
    journal_head_digest: str | None
    anchor_generation: int
    anchor_key_id: str
    anchor_checkpoint_digest: str | None
    journal_state: RotationJournalState


def verify_rotation_consistency(
    journal: EvidenceKeyRotationJournal,
    anchor_store: CheckpointAnchorStore,
    transition_id: str,
) -> RotationConsistencyEvidence:
    """Verify the journal's latest transition event agrees with the anchor tuple.

    This is a consistency check over the currently observed stores, not an
    atomic cross-store transaction or rollback-resistant external attestation.
    """
    if not isinstance(journal, EvidenceKeyRotationJournal):
        raise EvidenceKeyRotationWorkflowError("journal does not implement the required protocol")
    try:
        record = journal.read(transition_id)
        anchor = anchor_store.read()
        events = journal.events()
        head = journal.head()
    except (RotationJournalError, TypeError, ValueError) as exc:
        raise EvidenceKeyRotationWorkflowError("journal integrity verification failed") from exc
    if record is None or anchor is None:
        raise EvidenceKeyRotationWorkflowError("journal transition or anchor is missing")
    matching = [event for event in events if event.transition_id == transition_id]
    if not matching or matching[-1].record != record or matching[-1].state is not record.state:
        raise EvidenceKeyRotationWorkflowError("latest journal event does not match transition record")
    if head.sequence != (events[-1].sequence if events else 0):
        raise EvidenceKeyRotationWorkflowError("journal head sequence is inconsistent")
    if record.state is RotationJournalState.PREPARED:
        expected = (
            anchor.generation == record.prior_anchor_generation
            and anchor.key_id == record.old_key_id
            and anchor.checkpoint_digest == record.prior_checkpoint_digest
        )
    elif record.state is RotationJournalState.FINALIZED:
        expected = (
            anchor.generation == record.prior_anchor_generation + 1
            and anchor.key_id == record.new_key_id
            and anchor.checkpoint_digest == record.transition_checkpoint_digest
        )
    else:
        expected = (
            anchor.generation == record.prior_anchor_generation
            and anchor.key_id == record.old_key_id
            and anchor.checkpoint_digest == record.prior_checkpoint_digest
        )
    if not expected:
        raise EvidenceKeyRotationWorkflowError(
            "journal state and anchor generation/key/digest are inconsistent"
        )
    return RotationConsistencyEvidence(
        transition_id=transition_id,
        journal_sequence=head.sequence,
        journal_head_digest=head.digest,
        anchor_generation=anchor.generation,
        anchor_key_id=anchor.key_id,
        anchor_checkpoint_digest=anchor.checkpoint_digest,
        journal_state=record.state,
    )
