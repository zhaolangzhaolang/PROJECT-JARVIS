"""Local reconciliation of verified provider status into the observation ledger.

No provider calls are made here. The function verifies a fresh signed response
and writes it through the ledger's verified-only API. Replaying the identical
response/envelope is safe and idempotent.
"""
from __future__ import annotations

from datetime import datetime

from jarvis_core.monotonic_reference import (
    ReferenceOperationStatusResponse,
    ReferenceRejected,
)
from jarvis_core.reference_operation_recovery import (
    ReferenceOperationRecoveryAction,
    plan_reference_operation_recovery,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
    SQLiteMonotonicReferenceOperationLedger,
)
from jarvis_core.sqlite_reference_operation_intent_journal import (
    ReferenceOperationIntent,
    ReferenceOperationIntentPhase,
)


def persist_verified_operation_observation(
    intent: ReferenceOperationIntent,
    ledger: SQLiteMonotonicReferenceOperationLedger,
    response: ReferenceOperationStatusResponse,
    signature_envelope: dict[str, str],
    *,
    expected_nonce: str,
    trusted_provider_public_key_b64: str,
    expected_provider_key_id: str,
    now: datetime,
    max_validity_seconds: int = 60,
) -> ReferenceOperationStatusResponse:
    """Verify and durably retain one status for an attempted local intent.

    This operation is deliberately replayable: if the process crashes after
    the ledger commit but before acknowledging success, the caller may invoke
    it again with the same exact response and signed envelope. The SQLite
    ledger deduplicates that identical observation. A later fresh observation
    with the same status may be retained as a distinct signed observation.
    """
    if not isinstance(intent, ReferenceOperationIntent):
        raise ReferenceRejected("operation intent has an unsupported shape")
    if not isinstance(ledger, SQLiteMonotonicReferenceOperationLedger):
        raise ReferenceRejected("operation ledger has an unsupported implementation")
    if intent.phase is not ReferenceOperationIntentPhase.SUBMISSION_ATTEMPTED:
        raise ReferenceRejected(
            "provider status cannot be reconciled before submission-attempt marker"
        )
    plan = plan_reference_operation_recovery(
        intent,
        status_response=response,
        signature_envelope=signature_envelope,
        expected_nonce=expected_nonce,
        trusted_provider_public_key_b64=trusted_provider_public_key_b64,
        expected_provider_key_id=expected_provider_key_id,
        now=now,
        max_validity_seconds=max_validity_seconds,
    )
    if plan.action not in {
        ReferenceOperationRecoveryAction.QUERY_STATUS_FOR_SAME_OPERATION,
        ReferenceOperationRecoveryAction.RETRY_EXACT_REQUEST_WITH_SAME_OPERATION_ID,
        ReferenceOperationRecoveryAction.ACCEPT_VERIFIED_COMMIT,
        ReferenceOperationRecoveryAction.STOP_ON_VERIFIED_CONFLICT,
    }:
        raise ReferenceRejected("verified status produced an unsupported recovery action")
    return ledger.put_verified_response(
        intent.request,
        response,
        signature_envelope,
        expected_nonce=expected_nonce,
        trusted_provider_public_key_b64=trusted_provider_public_key_b64,
        expected_provider_key_id=expected_provider_key_id,
        now=now,
        max_validity_seconds=max_validity_seconds,
    )
