"""Pure coordinator for monotonic-reference startup recovery plans.

This module is read-only: it does not submit, query, retry, mutate either
SQLite store, consume nonces, or treat retained observations as fresh state.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.reference_operation_recovery import (
    ReferenceOperationRecoveryPlan,
    plan_reference_operation_recovery,
)
from jarvis_core.startup_operation_recovery import (
    StartupRecoveryDisposition,
    scan_startup_operation_recovery,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import SQLiteMonotonicReferenceOperationLedger
from jarvis_core.sqlite_reference_operation_intent_journal import SQLiteReferenceOperationIntentJournal


class CoordinatedRecoveryDisposition(str, Enum):
    READY_FOR_MARK_AND_SUBMIT = "ready_for_mark_and_submit"
    STATUS_LOOKUP_REQUIRED = "status_lookup_required"
    RETAINED_EVIDENCE_REVIEW = "retained_evidence_review"
    REJECTED_EVIDENCE_REVIEW = "rejected_evidence_review"
    UNVERIFIED_EVIDENCE_REVIEW = "unverified_evidence_review"


@dataclass(frozen=True)
class CoordinatedRecoveryItem:
    operation_id: str
    request_digest: str
    disposition: CoordinatedRecoveryDisposition
    recovery_plan: ReferenceOperationRecoveryPlan | None
    observation_count: int
    historically_verified_count: int | None
    historically_rejected_count: int | None


@dataclass(frozen=True)
class CoordinatedRecoveryPlan:
    items: tuple[CoordinatedRecoveryItem, ...]
    scanned_count: int
    actionable_count: int
    review_count: int


def coordinate_startup_recovery(
    journal: SQLiteReferenceOperationIntentJournal,
    ledger: SQLiteMonotonicReferenceOperationLedger,
    *,
    trusted_provider_keys: dict[str, str] | None = None,
) -> CoordinatedRecoveryPlan:
    """Turn the read-only inventory into request-bound plans for a caller.

    "Actionable" only means a plan can be handed to a separately authorized
    executor. Any operation with existing observations is always routed to
    review, even if every retained signature verifies historically.
    """
    scan = scan_startup_operation_recovery(
        journal, ledger, trusted_provider_keys=trusted_provider_keys,
    )
    coordinated = []
    for item in scan.items:
        intent = item.intent
        plan = None
        if item.disposition is StartupRecoveryDisposition.MARK_ATTEMPTED_BEFORE_SUBMISSION:
            plan = plan_reference_operation_recovery(intent)
            disposition = CoordinatedRecoveryDisposition.READY_FOR_MARK_AND_SUBMIT
        elif item.disposition is StartupRecoveryDisposition.QUERY_PROVIDER_STATUS_SAME_OPERATION:
            plan = plan_reference_operation_recovery(intent)
            disposition = CoordinatedRecoveryDisposition.STATUS_LOOKUP_REQUIRED
        elif item.historically_rejected_count is not None and item.historically_rejected_count > 0:
            disposition = CoordinatedRecoveryDisposition.REJECTED_EVIDENCE_REVIEW
        elif item.historically_verified_count is None:
            disposition = CoordinatedRecoveryDisposition.UNVERIFIED_EVIDENCE_REVIEW
        else:
            disposition = CoordinatedRecoveryDisposition.RETAINED_EVIDENCE_REVIEW
        if plan is not None and (
            plan.operation_id != intent.request.operation_id
            or plan.request_digest != intent.request.request_digest
        ):
            raise ReferenceRejected("coordinator plan is not bound to stored intent")
        coordinated.append(CoordinatedRecoveryItem(
            operation_id=intent.request.operation_id,
            request_digest=intent.request.request_digest,
            disposition=disposition,
            recovery_plan=plan,
            observation_count=item.observation_count,
            historically_verified_count=item.historically_verified_count,
            historically_rejected_count=item.historically_rejected_count,
        ))
    actionable = sum(1 for item in coordinated if item.recovery_plan is not None)
    return CoordinatedRecoveryPlan(
        tuple(coordinated), len(coordinated), actionable, len(coordinated) - actionable,
    )
