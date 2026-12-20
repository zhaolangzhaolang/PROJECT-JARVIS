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
    ):
        if value is not None and (type(value) is not int or value < 1):
            raise KeyLifecycleError(f"{name} sequence must be a positive integer")
    if record.state is KeyLifecycleState.COMPROMISED:
        if compromise_from_sequence is None:
            return HistoricalSignatureStatus.DISPUTED_COMPROMISE
        if signed_checkpoint_sequence >= compromise_from_sequence:
            return HistoricalSignatureStatus.DISPUTED_COMPROMISE
        return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
    if record.state is KeyLifecycleState.REVOKED:
        if revocation_effective_sequence is None:
            raise KeyLifecycleError("revocation effective sequence is required")
        if signed_checkpoint_sequence >= revocation_effective_sequence:
            return HistoricalSignatureStatus.REJECTED_AFTER_REVOCATION
        return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
    if record.state is KeyLifecycleState.RETIRED:
        return HistoricalSignatureStatus.NOT_CURRENTLY_AUTHORIZED
    if record.state is KeyLifecycleState.TRUSTED:
        return HistoricalSignatureStatus.ACCEPTED_HISTORICAL
    return HistoricalSignatureStatus.NOT_CURRENTLY_AUTHORIZED

