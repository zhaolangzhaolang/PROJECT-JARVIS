"""Read-only startup scan of local operation intents and observations."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from jarvis_core.monotonic_reference import (
    ReferenceOperationStatus,
    ReferenceRejected,
    audit_retained_reference_operation_status_history,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import SQLiteMonotonicReferenceOperationLedger
from jarvis_core.sqlite_reference_operation_intent_journal import (
    ReferenceOperationIntent,
    ReferenceOperationIntentPhase,
    SQLiteReferenceOperationIntentJournal,
)


class StartupRecoveryDisposition(str, Enum):
    MARK_ATTEMPTED_BEFORE_SUBMISSION = "mark_attempted_before_submission"
    QUERY_PROVIDER_STATUS_SAME_OPERATION = "query_provider_status_same_operation"
    REVIEW_RETAINED_OBSERVATIONS = "review_retained_observations"


@dataclass(frozen=True)
class StartupRecoveryItem:
    intent: ReferenceOperationIntent
    disposition: StartupRecoveryDisposition
    observation_count: int
    latest_observed_status: str | None
    historically_verified_count: int | None
    historically_rejected_count: int | None


@dataclass(frozen=True)
class StartupRecoveryScan:
    items: tuple[StartupRecoveryItem, ...]
    scanned_intent_count: int
    intents_without_observations: int
    intents_with_observations: int


def scan_startup_operation_recovery(
    journal: SQLiteReferenceOperationIntentJournal,
    ledger: SQLiteMonotonicReferenceOperationLedger,
    *,
    trusted_provider_keys: dict[str, str] | None = None,
) -> StartupRecoveryScan:
    """Inspect pending intents without provider calls or database writes.

    An optional independently sourced key map enables historical signature
    auditing. Such verification is not freshness, nonce single-use, history
    completeness, or proof of current provider state.
    """
    if not isinstance(journal, SQLiteReferenceOperationIntentJournal):
        raise ReferenceRejected("unsupported intent journal")
    if not isinstance(ledger, SQLiteMonotonicReferenceOperationLedger):
        raise ReferenceRejected("unsupported operation ledger")
    if trusted_provider_keys is not None and (
        not isinstance(trusted_provider_keys, dict)
        or any(not isinstance(k, str) or not k or not isinstance(v, str) or not v
               for k, v in trusted_provider_keys.items())
    ):
        raise ReferenceRejected("invalid trusted provider key map")

    items = []
    without = 0
    with_observations = 0
    for intent in journal.list_pending():
        history = ledger.get_verification_history(intent.request)
        count = len(history)
        latest_status = None
        verified = None
        rejected = None
        if history:
            with_observations += 1
            latest = history[-1].get("response")
            if not isinstance(latest, dict):
                raise ReferenceRejected("invalid retained observation response")
            try:
                latest_status = ReferenceOperationStatus(latest.get("status")).value
            except (TypeError, ValueError) as exc:
                raise ReferenceRejected("invalid retained observation status") from exc
            if trusted_provider_keys is not None:
                audit = audit_retained_reference_operation_status_history(
                    intent.request, history,
                    trusted_provider_keys=trusted_provider_keys,
                )
                verified, rejected = audit.verified, audit.rejected
            disposition = StartupRecoveryDisposition.REVIEW_RETAINED_OBSERVATIONS
        else:
            without += 1
            disposition = (
                StartupRecoveryDisposition.MARK_ATTEMPTED_BEFORE_SUBMISSION
                if intent.phase is ReferenceOperationIntentPhase.PREPARED
                else StartupRecoveryDisposition.QUERY_PROVIDER_STATUS_SAME_OPERATION
            )
        items.append(StartupRecoveryItem(
            intent, disposition, count, latest_status, verified, rejected,
        ))
    return StartupRecoveryScan(
        tuple(items), len(items), without, with_observations,
    )
