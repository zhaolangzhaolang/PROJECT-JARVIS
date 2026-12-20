"""Pure evidence-signing key lifecycle state transitions.

This module models policy guards only. It does not authenticate authorization
proofs, store keys, persist lifecycle records, or make production trust decisions.
The caller must verify authorization through an independently trusted mechanism.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class KeyLifecycleError(ValueError):
    """Raised when a key lifecycle transition violates the state contract."""


class KeyLifecycleState(str, Enum):
    PENDING_ENROLLMENT = "pending_enrollment"
    TRUSTED = "trusted"
    RETIRED = "retired"
    REVOKED = "revoked"
    COMPROMISED = "compromised"


@dataclass(frozen=True)
class EvidenceKeyRecord:
    key_id: str
    key_fingerprint: str
    state: KeyLifecycleState
    effective_checkpoint_digest: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise KeyLifecycleError("key_id must be non-empty")
        if not _valid_checkpoint_digest(self.key_fingerprint):
            raise KeyLifecycleError("key_fingerprint must be a SHA-256 digest")
        if not isinstance(self.state, KeyLifecycleState):
            raise KeyLifecycleError("key lifecycle state is invalid")
        if self.effective_checkpoint_digest is not None and not _valid_checkpoint_digest(
            self.effective_checkpoint_digest
        ):
            raise KeyLifecycleError("effective checkpoint digest is invalid")
        if self.state in {
            KeyLifecycleState.RETIRED,
            KeyLifecycleState.REVOKED,
            KeyLifecycleState.COMPROMISED,
        } and self.effective_checkpoint_digest is None:
            raise KeyLifecycleError("terminal lifecycle state requires an effective checkpoint digest")


_ALLOWED_AUTHORIZATION = {
    (KeyLifecycleState.PENDING_ENROLLMENT, KeyLifecycleState.TRUSTED): "enrollment",
    (KeyLifecycleState.TRUSTED, KeyLifecycleState.RETIRED): "rotation",
    (KeyLifecycleState.TRUSTED, KeyLifecycleState.REVOKED): "revocation",
    (KeyLifecycleState.RETIRED, KeyLifecycleState.REVOKED): "revocation",
    (KeyLifecycleState.TRUSTED, KeyLifecycleState.COMPROMISED): "compromise",
    (KeyLifecycleState.RETIRED, KeyLifecycleState.COMPROMISED): "compromise",
}
_DIGEST_PREFIX = "sha256:"
_HEX = frozenset("0123456789abcdef")


def _valid_checkpoint_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(_DIGEST_PREFIX)
        and len(value) == len(_DIGEST_PREFIX) + 64
        and all(char in _HEX for char in value[len(_DIGEST_PREFIX):])
    )


def transition_evidence_key(
    record: EvidenceKeyRecord,
    target_state: KeyLifecycleState,
    *,
    authorization_kind: str,
    authorization_verified: bool,
    effective_checkpoint_digest: str | None = None,
) -> EvidenceKeyRecord:
    """Return a new immutable record if a caller-verified transition is allowed.

    authorization_verified is an assertion by the trusted orchestration layer,
    not cryptographic evidence. This pure helper must never verify or infer it.
    """
    if not isinstance(record, EvidenceKeyRecord):
        raise KeyLifecycleError("key record is invalid")
    if not isinstance(target_state, KeyLifecycleState):
        raise KeyLifecycleError("target lifecycle state is invalid")
    expected_authorization = _ALLOWED_AUTHORIZATION.get((record.state, target_state))
    if expected_authorization is None:
        raise KeyLifecycleError("lifecycle state transition is not allowed")
    if authorization_kind != expected_authorization or authorization_verified is not True:
        raise KeyLifecycleError("required independent authorization is not verified")
    if target_state is KeyLifecycleState.TRUSTED:
        if effective_checkpoint_digest is not None:
            raise KeyLifecycleError("initial enrollment cannot set a checkpoint boundary")
    elif not _valid_checkpoint_digest(effective_checkpoint_digest):
        raise KeyLifecycleError("transition requires a valid effective checkpoint digest")
    return EvidenceKeyRecord(
        key_id=record.key_id,
        key_fingerprint=record.key_fingerprint,
        state=target_state,
        effective_checkpoint_digest=effective_checkpoint_digest,
    )

class HistoricalSignatureStatus(str, Enum):
    ACCEPTED_HISTORICAL = "accepted_historical"
    REJECTED_AFTER_REVOCATION = "rejected_after_revocation"
    DISPUTED_COMPROMISE = "disputed_compromise"
    NOT_CURRENTLY_AUTHORIZED = "not_currently_authorized"


def assess_historical_signature(
    record: EvidenceKeyRecord,
    *,
    signed_checkpoint_sequence: int,
    revocation_effective_sequence: int | None = None,
    compromise_from_sequence: int | None = None,
    retirement_effective_sequence: int | None = None,
    revocation_effective_checkpoint_digest: str | None = None,
    compromise_effective_checkpoint_digest: str | None = None,
    retirement_effective_checkpoint_digest: str | None = None,
) -> HistoricalSignatureStatus:
    """Assess a historical signature using externally established sequence boundaries.

    Sequence values must come from a separately verified checkpoint history; this
    helper does not infer ordering from timestamps or opaque checkpoint digests.
    Unknown compromise timing is represented by COMPROMISED with no boundary and
    makes historical signatures disputed rather than silently accepted.
    """
    if not isinstance(record, EvidenceKeyRecord):
        raise KeyLifecycleError("key record is invalid")
    if type(signed_checkpoint_sequence) is not int or signed_checkpoint_sequence < 1:
        raise KeyLifecycleError("signed checkpoint sequence must be a positive integer")
    for name, value in (
        ("revocation", revocation_effective_sequence),
        ("compromise", compromise_from_sequence),
        ("retirement", retirement_effective_sequence),
    ):
        if value is not None and (type(value) is not int or value < 1):
            raise KeyLifecycleError(f"{name} sequence must be a positive integer")
    if record.state is KeyLifecycleState.COMPROMISED:
        if compromise_effective_checkpoint_digest != record.effective_checkpoint_digest:
            raise KeyLifecycleError("compromise boundary digest must match the lifecycle record")
        if compromise_from_sequence is None:
            return HistoricalSignatureStatus.DISPUTED_COMPROMISE
        if signed_checkpoint_sequence >= compromise_from_sequence:
            return HistoricalSignatureStatus.DISPUTED_COMPROMISE
        return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
    if record.state is KeyLifecycleState.REVOKED:
        if revocation_effective_checkpoint_digest != record.effective_checkpoint_digest:
            raise KeyLifecycleError("revocation boundary digest must match the lifecycle record")
        if revocation_effective_sequence is None:
            raise KeyLifecycleError("revocation effective sequence is required")
        if signed_checkpoint_sequence >= revocation_effective_sequence:
            return HistoricalSignatureStatus.REJECTED_AFTER_REVOCATION
        return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
    if record.state is KeyLifecycleState.RETIRED:
        if retirement_effective_checkpoint_digest != record.effective_checkpoint_digest:
            raise KeyLifecycleError("retirement boundary digest must match the lifecycle record")
        if retirement_effective_sequence is None:
            raise KeyLifecycleError("retirement effective sequence is required")
        if signed_checkpoint_sequence < retirement_effective_sequence:
            return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
        return HistoricalSignatureStatus.NOT_CURRENTLY_AUTHORIZED
    if record.state is KeyLifecycleState.TRUSTED:
        return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
    return HistoricalSignatureStatus.NOT_CURRENTLY_AUTHORIZED

@dataclass(frozen=True)
class EvidenceKeyRotation:
    """Validated rotation proposal; persistence and anchor advancement are external."""

    old_key_id: str
    old_key_fingerprint: str
    new_key_id: str
    new_key_fingerprint: str
    transition_checkpoint_digest: str


def validate_evidence_key_rotation(
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    *,
    old_key_authorization_verified: bool,
    new_key_possession_verified: bool,
    transition_checkpoint_digest: str,
) -> EvidenceKeyRotation:
    """Validate a bilateral rotation proposal without changing either key record.

    Both proof-verification flags are trusted orchestration assertions, not
    cryptographic proofs. Callers must verify signatures/possession independently.
    This helper does not commit an anchor, persist a transition, or establish
    which checkpoint is the first one signed by the successor.
    """
    if not isinstance(old_record, EvidenceKeyRecord) or not isinstance(new_record, EvidenceKeyRecord):
        raise KeyLifecycleError("rotation key records are invalid")
    for record in (old_record, new_record):
        if not isinstance(record.key_id, str) or not record.key_id.strip():
            raise KeyLifecycleError("rotation key ID is invalid")
        if not isinstance(record.key_fingerprint, str) or not record.key_fingerprint.strip():
            raise KeyLifecycleError("rotation key fingerprint is invalid")
    if old_record.state is not KeyLifecycleState.TRUSTED:
        raise KeyLifecycleError("old rotation key must be trusted")
    if new_record.state is not KeyLifecycleState.PENDING_ENROLLMENT:
        raise KeyLifecycleError("successor key must be pending enrollment")
    if old_record.key_id == new_record.key_id:
        raise KeyLifecycleError("rotation must use a distinct key ID")
    if old_record.key_fingerprint == new_record.key_fingerprint:
        raise KeyLifecycleError("rotation must use a distinct key fingerprint")
    if old_key_authorization_verified is not True:
        raise KeyLifecycleError("old key rotation authorization is not verified")
    if new_key_possession_verified is not True:
        raise KeyLifecycleError("successor key possession is not verified")
    if not _valid_checkpoint_digest(transition_checkpoint_digest):
        raise KeyLifecycleError("rotation requires a valid transition checkpoint digest")
    return EvidenceKeyRotation(
        old_key_id=old_record.key_id,
        old_key_fingerprint=old_record.key_fingerprint,
        new_key_id=new_record.key_id,
        new_key_fingerprint=new_record.key_fingerprint,
        transition_checkpoint_digest=transition_checkpoint_digest,
    )

@dataclass(frozen=True)
class EvidenceKeyRotationResult:
    """Atomic in-memory result of a verified rotation transition."""

    retired_key: EvidenceKeyRecord
    trusted_key: EvidenceKeyRecord
    transition_checkpoint_digest: str


def commit_evidence_key_rotation(
    proposal: EvidenceKeyRotation,
    old_record: EvidenceKeyRecord,
    new_record: EvidenceKeyRecord,
    *,
    transition_checkpoint_verified: bool,
    rotation_authorization_verified: bool,
    verified_transition_checkpoint_digest: str,
) -> EvidenceKeyRotationResult:
    """Return both successor states together; never mutate either input record.

    The caller must independently verify the transition checkpoint, the
    authorization proof, and the proposal's provenance before calling this.
    This pure operation is not durable/transactional storage and does not
    advance a CheckpointAnchorStore.
    """
    if not isinstance(proposal, EvidenceKeyRotation):
        raise KeyLifecycleError("rotation proposal is invalid")
    if not isinstance(old_record, EvidenceKeyRecord) or not isinstance(new_record, EvidenceKeyRecord):
        raise KeyLifecycleError("rotation key records are invalid")
    if old_record.state is not KeyLifecycleState.TRUSTED:
        raise KeyLifecycleError("old rotation key must still be trusted")
    if new_record.state is not KeyLifecycleState.PENDING_ENROLLMENT:
        raise KeyLifecycleError("successor key must still be pending enrollment")
    if (
        proposal.old_key_id != old_record.key_id
        or proposal.old_key_fingerprint != old_record.key_fingerprint
        or proposal.new_key_id != new_record.key_id
        or proposal.new_key_fingerprint != new_record.key_fingerprint
    ):
        raise KeyLifecycleError("rotation proposal does not match current key records")
    if not _valid_checkpoint_digest(proposal.transition_checkpoint_digest):
        raise KeyLifecycleError("rotation proposal checkpoint digest is invalid")
    if transition_checkpoint_verified is not True:
        raise KeyLifecycleError("transition checkpoint is not independently verified")
    if (
        not _valid_checkpoint_digest(verified_transition_checkpoint_digest)
        or verified_transition_checkpoint_digest != proposal.transition_checkpoint_digest
    ):
        raise KeyLifecycleError("proposal does not match the independently verified checkpoint digest")
    if rotation_authorization_verified is not True:
        raise KeyLifecycleError("rotation authorization is not independently verified")
    retired = EvidenceKeyRecord(
        key_id=old_record.key_id,
        key_fingerprint=old_record.key_fingerprint,
        state=KeyLifecycleState.RETIRED,
        effective_checkpoint_digest=proposal.transition_checkpoint_digest,
    )
    trusted = EvidenceKeyRecord(
        key_id=new_record.key_id,
        key_fingerprint=new_record.key_fingerprint,
        state=KeyLifecycleState.TRUSTED,
        effective_checkpoint_digest=proposal.transition_checkpoint_digest,
    )
    return EvidenceKeyRotationResult(
        retired_key=retired,
        trusted_key=trusted,
        transition_checkpoint_digest=proposal.transition_checkpoint_digest,
    )

