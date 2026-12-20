"""Test-only orchestration joining the pending journal and anchor rotation.

The in-memory journal is volatile. This module models ordering and recovery
semantics; it is not a production cross-store transaction coordinator.
"""
from __future__ import annotations

from dataclasses import dataclass

from .checkpoint_anchor import CheckpointAnchorStore
from .evidence_key_lifecycle import EvidenceKeyRecord, EvidenceKeyRotation
from .evidence_key_rotation import (
    AnchoredEvidenceKeyRotation,
    EvidenceKeyRotationCoordinatorError,
    EvidenceKeyRotationRecovery,
    coordinate_evidence_key_rotation,
    recover_evidence_key_rotation,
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
        result = coordinate_evidence_key_rotation(
            anchor_store, proposal, old_record, new_record,
            **verification_and_anchor_inputs,
        )
        finalized = journal.finalize(transition_id)
    except (RotationJournalError, EvidenceKeyRotationCoordinatorError, TypeError, ValueError) as exc:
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
    **verification_and_anchor_inputs,
) -> RecoveredEvidenceKeyRotation:
    """Reconcile a PREPARED journal against the exact independent anchor tuple."""
    if not isinstance(journal, EvidenceKeyRotationJournal):
        raise EvidenceKeyRotationWorkflowError("journal does not implement the required protocol")
    pending = journal.read(transition_id)
    if pending is None or pending.state is not RotationJournalState.PREPARED:
        raise EvidenceKeyRotationWorkflowError("recover requires an existing PREPARED journal record")
    expected_generation = verification_and_anchor_inputs.get("expected_generation")
    expected_digest = verification_and_anchor_inputs.get("expected_anchor_digest")
    expected_record = _pending_record(
        transition_id, proposal, old_record, new_record,
        expected_generation, expected_digest,
    )
    if pending != expected_record:
        raise EvidenceKeyRotationWorkflowError("journal contents do not match supplied transition and anchor inputs")
    try:
        recovery = recover_evidence_key_rotation(
            anchor_store, proposal, old_record, new_record,
            **verification_and_anchor_inputs,
        )
        if recovery.status.value == "committed":
            finalized = journal.finalize(transition_id)
            return RecoveredEvidenceKeyRotation(finalized, recovery)
        return RecoveredEvidenceKeyRotation(pending, recovery)
    except (RotationJournalError, EvidenceKeyRotationCoordinatorError, TypeError, ValueError) as exc:
        raise EvidenceKeyRotationWorkflowError(
            "recovery failed closed; journal remains pending for investigation"
        ) from exc
