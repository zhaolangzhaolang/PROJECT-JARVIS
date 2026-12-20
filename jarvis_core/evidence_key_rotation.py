"""Fail-closed orchestration for evidence-key rotation and anchor handoff.

This coordinator accepts verification results as caller assertions. It does not
verify signatures, persist lifecycle records, or make the in-memory test anchor
production-safe. The anchor CAS is the commit point; lifecycle results are
returned only after the resulting anchor tuple is checked.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from enum import Enum

from .checkpoint_anchor import CheckpointAnchor, CheckpointAnchorStore
from .evidence_key_lifecycle import (
    EvidenceKeyRecord,
    EvidenceKeyRotation,
    EvidenceKeyRotationResult,
    KeyLifecycleError,
    commit_evidence_key_rotation,
)


class EvidenceKeyRotationCoordinatorError(RuntimeError):
    """Raised when rotation cannot be safely coordinated with the anchor."""


@dataclass(frozen=True)
class AnchoredEvidenceKeyRotation:
    lifecycle: EvidenceKeyRotationResult
    anchor: CheckpointAnchor


def _public_key_fingerprint(public_key_b64: str) -> str:
    if not isinstance(public_key_b64, str) or not public_key_b64:
        raise EvidenceKeyRotationCoordinatorError("public key pin is invalid")
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceKeyRotationCoordinatorError("public key pin is not valid Base64") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != public_key_b64:
        raise EvidenceKeyRotationCoordinatorError("public key pin must be canonical Ed25519")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def coordinate_evidence_key_rotation(
    anchor_store: CheckpointAnchorStore,
    proposal: EvidenceKeyRotation,
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    *,
    expected_generation: int,
    expected_anchor_digest: str | None,
    old_public_key_b64: str,
    new_public_key_b64: str,
    old_key_authorization_verified: bool,
    new_key_possession_verified: bool,
    transition_checkpoint_verified: bool,
    rotation_authorization_verified: bool,
    verified_transition_checkpoint_digest: str,
) -> AnchoredEvidenceKeyRotation:
    """Verify caller assertions, CAS the anchor, then return paired lifecycle state.

    The booleans are trusted-orchestrator assertions, not cryptographic proofs.
    The caller must verify all signatures, checkpoint linkage, and policy before
    invoking this function. The anchor adapter must provide atomic generation CAS.
    """
    if not isinstance(anchor_store, CheckpointAnchorStore):
        raise EvidenceKeyRotationCoordinatorError("anchor store does not implement the required protocol")
    if not isinstance(proposal, EvidenceKeyRotation):
        raise EvidenceKeyRotationCoordinatorError("rotation proposal is invalid")
    if not isinstance(old_record, EvidenceKeyRecord) or not isinstance(new_record, EvidenceKeyRecord):
        raise EvidenceKeyRotationCoordinatorError("lifecycle records are invalid")
    if type(expected_generation) is not int or expected_generation < 1:
        raise EvidenceKeyRotationCoordinatorError("expected generation must be a positive integer")
    if old_key_authorization_verified is not True or new_key_possession_verified is not True:
        raise EvidenceKeyRotationCoordinatorError("both rotation proofs must be independently verified")

    old_fingerprint = _public_key_fingerprint(old_public_key_b64)
    new_fingerprint = _public_key_fingerprint(new_public_key_b64)
    if old_fingerprint != old_record.key_fingerprint or old_fingerprint != proposal.old_key_fingerprint:
        raise EvidenceKeyRotationCoordinatorError("old anchor public key does not match lifecycle identity")
    if new_fingerprint != new_record.key_fingerprint or new_fingerprint != proposal.new_key_fingerprint:
        raise EvidenceKeyRotationCoordinatorError("successor public key does not match lifecycle identity")
    if proposal.old_key_id != old_record.key_id or proposal.new_key_id != new_record.key_id:
        raise EvidenceKeyRotationCoordinatorError("rotation proposal key IDs do not match lifecycle records")
    if proposal.transition_checkpoint_digest != verified_transition_checkpoint_digest:
        raise EvidenceKeyRotationCoordinatorError("verified transition digest does not match proposal")

    current = anchor_store.read()
    if current is None:
        raise EvidenceKeyRotationCoordinatorError("independent anchor is not enrolled")
    if (
        current.generation != expected_generation
        or current.key_id != old_record.key_id
        or current.public_key_b64 != old_public_key_b64
        or current.checkpoint_digest != expected_anchor_digest
    ):
        raise EvidenceKeyRotationCoordinatorError("current anchor does not match expected old-key state")

    try:
        lifecycle = commit_evidence_key_rotation(
            proposal,
            old_record,
            new_record,
            transition_checkpoint_verified=transition_checkpoint_verified,
            rotation_authorization_verified=rotation_authorization_verified,
            verified_transition_checkpoint_digest=verified_transition_checkpoint_digest,
        )
    except KeyLifecycleError as exc:
        raise EvidenceKeyRotationCoordinatorError(str(exc)) from exc

    try:
        updated = anchor_store.rotate_key(
            expected_generation=expected_generation,
            expected_key_id=old_record.key_id,
            expected_public_key_b64=old_public_key_b64,
            expected_digest=expected_anchor_digest,
            new_key_id=new_record.key_id,
            new_public_key_b64=new_public_key_b64,
            transition_checkpoint_digest=proposal.transition_checkpoint_digest,
        )
    except Exception as exc:
        raise EvidenceKeyRotationCoordinatorError("anchor handoff CAS failed; lifecycle result was not committed") from exc

    if (
        updated.generation != expected_generation + 1
        or updated.key_id != new_record.key_id
        or updated.public_key_b64 != new_public_key_b64
        or updated.checkpoint_digest != proposal.transition_checkpoint_digest
    ):
        raise EvidenceKeyRotationCoordinatorError("anchor adapter returned an unexpected post-handoff state")

    return AnchoredEvidenceKeyRotation(lifecycle=lifecycle, anchor=updated)


class RotationRecoveryStatus(str, Enum):
    NOT_COMMITTED = "not_committed"
    COMMITTED = "committed"


@dataclass(frozen=True)
class EvidenceKeyRotationRecovery:
    status: RotationRecoveryStatus
    lifecycle: EvidenceKeyRotationResult | None
    anchor: CheckpointAnchor


def recover_evidence_key_rotation(
    anchor_store: CheckpointAnchorStore,
    proposal: EvidenceKeyRotation,
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    *,
    expected_generation: int,
    expected_anchor_digest: str | None,
    old_public_key_b64: str,
    new_public_key_b64: str,
    old_key_authorization_verified: bool,
    new_key_possession_verified: bool,
    transition_checkpoint_verified: bool,
    rotation_authorization_verified: bool,
    verified_transition_checkpoint_digest: str,
) -> EvidenceKeyRotationRecovery:
    """Reconcile a possibly interrupted handoff using the independent anchor.

    An exact old tuple means the CAS did not commit and the caller may retry the
    normal coordinator. An exact successor tuple means the CAS committed; the
    lifecycle result can be deterministically reconstructed. Any other tuple
    is ambiguous and fails closed. Verification booleans remain caller assertions.
    """
    if not isinstance(anchor_store, CheckpointAnchorStore):
        raise EvidenceKeyRotationCoordinatorError("anchor store does not implement the required protocol")
    if not isinstance(proposal, EvidenceKeyRotation):
        raise EvidenceKeyRotationCoordinatorError("rotation proposal is invalid")
    if not isinstance(old_record, EvidenceKeyRecord) or not isinstance(new_record, EvidenceKeyRecord):
        raise EvidenceKeyRotationCoordinatorError("lifecycle records are invalid")
    if type(expected_generation) is not int or expected_generation < 1:
        raise EvidenceKeyRotationCoordinatorError("expected generation must be a positive integer")
    if (
        old_key_authorization_verified is not True
        or new_key_possession_verified is not True
        or transition_checkpoint_verified is not True
        or rotation_authorization_verified is not True
    ):
        raise EvidenceKeyRotationCoordinatorError("recovery requires all independent verification assertions")
    if (
        proposal.old_key_id != old_record.key_id
        or proposal.old_key_fingerprint != old_record.key_fingerprint
        or proposal.new_key_id != new_record.key_id
        or proposal.new_key_fingerprint != new_record.key_fingerprint
        or proposal.transition_checkpoint_digest != verified_transition_checkpoint_digest
    ):
        raise EvidenceKeyRotationCoordinatorError("recovery proposal does not match verified lifecycle inputs")
    if _public_key_fingerprint(old_public_key_b64) != old_record.key_fingerprint:
        raise EvidenceKeyRotationCoordinatorError("old public key does not match lifecycle identity")
    if _public_key_fingerprint(new_public_key_b64) != new_record.key_fingerprint:
        raise EvidenceKeyRotationCoordinatorError("successor public key does not match lifecycle identity")

    current = anchor_store.read()
    if current is None:
        raise EvidenceKeyRotationCoordinatorError("independent anchor is not enrolled")

    old_tuple = (
        expected_generation, old_record.key_id, old_public_key_b64, expected_anchor_digest,
    )
    new_tuple = (
        expected_generation + 1, new_record.key_id, new_public_key_b64,
        proposal.transition_checkpoint_digest,
    )
    current_tuple = (
        current.generation, current.key_id, current.public_key_b64, current.checkpoint_digest,
    )
    if current_tuple == old_tuple:
        return EvidenceKeyRotationRecovery(
            status=RotationRecoveryStatus.NOT_COMMITTED,
            lifecycle=None,
            anchor=current,
        )
    if current_tuple != new_tuple:
        raise EvidenceKeyRotationCoordinatorError("anchor state is neither the exact prior nor successor rotation state")

    try:
        lifecycle = commit_evidence_key_rotation(
            proposal,
            old_record,
            new_record,
            transition_checkpoint_verified=True,
            rotation_authorization_verified=True,
            verified_transition_checkpoint_digest=verified_transition_checkpoint_digest,
        )
    except KeyLifecycleError as exc:
        raise EvidenceKeyRotationCoordinatorError(str(exc)) from exc
    return EvidenceKeyRotationRecovery(
        status=RotationRecoveryStatus.COMMITTED,
        lifecycle=lifecycle,
        anchor=current,
    )
