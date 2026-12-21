"""Unified, read-only verification of recovery lifecycle evidence snapshots.

This engine verifies local package consistency and classifies a supplied pin
observation. It does not authenticate a provider, prove freshness, or authorize
recovery execution.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.recovery_lifecycle_evidence_snapshot import (
    ImportedRecoveryLifecycleSnapshot,
    import_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.recovery_plan_lifecycle_audit import LifecyclePinAuditDisposition


class RecoveryLifecycleVerificationDisposition(str, Enum):
    INVALID_EVIDENCE = "invalid_evidence"
    LOCAL_EVIDENCE_VALID_PIN_MATCHED = "local_evidence_valid_pin_matched"
    LOCAL_EVIDENCE_VALID_PIN_ADVANCE_CANDIDATE = "local_evidence_valid_pin_advance_candidate"
    LOCAL_EVIDENCE_VALID_ENROLLMENT_CANDIDATE = "local_evidence_valid_enrollment_candidate"
    LOCAL_EVIDENCE_VALID_PIN_UNVERIFIED = "local_evidence_valid_pin_unverified"
    LOCAL_EVIDENCE_VALID_PIN_CONFLICT = "local_evidence_valid_pin_conflict"


@dataclass(frozen=True)
class RecoveryLifecycleVerificationReport:
    disposition: RecoveryLifecycleVerificationDisposition
    evidence_valid: bool
    snapshot_digest: str | None
    plan_digest: str | None
    lifecycle_id: str | None
    lifecycle_state: str | None
    lifecycle_state_version: int | None
    pin_disposition: str | None
    pin_authenticated_by_engine: bool
    detail: str


def _report_from_snapshot(
    imported: ImportedRecoveryLifecycleSnapshot,
) -> RecoveryLifecycleVerificationReport:
    snapshot = imported.snapshot
    lifecycle = snapshot["lifecycle"]
    pin = snapshot["pin_audit"]["disposition"]
    mapping = {
        LifecyclePinAuditDisposition.PIN_MATCHES_LOCAL_HEAD.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_PIN_MATCHED,
        LifecyclePinAuditDisposition.LOCAL_HISTORY_AHEAD.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_PIN_ADVANCE_CANDIDATE,
        LifecyclePinAuditDisposition.UNPINNED_ABSENCE_CONFIRMED.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_ENROLLMENT_CANDIDATE,
        LifecyclePinAuditDisposition.ABSENCE_NOT_AUTHENTICATED.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_PIN_UNVERIFIED,
        LifecyclePinAuditDisposition.LOCAL_HISTORY_BEHIND_PIN.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_PIN_CONFLICT,
        LifecyclePinAuditDisposition.HISTORY_FORK_OR_REWRITE.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_PIN_CONFLICT,
        LifecyclePinAuditDisposition.SCOPE_MISMATCH.value:
            RecoveryLifecycleVerificationDisposition.LOCAL_EVIDENCE_VALID_PIN_CONFLICT,
    }
    disposition = mapping.get(pin)
    if disposition is None:
        raise ReferenceRejected("snapshot pin audit disposition is unsupported")
    return RecoveryLifecycleVerificationReport(
        disposition=disposition,
        evidence_valid=True,
        snapshot_digest=imported.snapshot_digest,
        plan_digest=snapshot["plan_digest"],
        lifecycle_id=lifecycle["lifecycle_id"],
        lifecycle_state=lifecycle["state"],
        lifecycle_state_version=lifecycle["state_version"],
        pin_disposition=pin,
        # This engine verifies the supplied structure and local consistency only.
        pin_authenticated_by_engine=False,
        detail=(
            "local evidence package is internally consistent; external pin "
            "authentication and freshness remain caller responsibilities"
        ),
    )


def verify_recovery_lifecycle_evidence_snapshot(
    payload: bytes,
) -> RecoveryLifecycleVerificationReport:
    """Verify snapshot structure, bundle, lifecycle chain, and pin classification."""
    try:
        imported = import_recovery_lifecycle_evidence_snapshot(payload)
        return _report_from_snapshot(imported)
    except (ReferenceRejected, ValueError, TypeError, KeyError) as exc:
        return RecoveryLifecycleVerificationReport(
            disposition=RecoveryLifecycleVerificationDisposition.INVALID_EVIDENCE,
            evidence_valid=False,
            snapshot_digest=None,
            plan_digest=None,
            lifecycle_id=None,
            lifecycle_state=None,
            lifecycle_state_version=None,
            pin_disposition=None,
            pin_authenticated_by_engine=False,
            detail=str(exc),
        )
