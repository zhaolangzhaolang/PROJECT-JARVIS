"""Pure recovery decisions for durable monotonic-reference operation intents.

This module never submits, queries, or retries a provider operation. When a
status response is supplied, it verifies the provider signature and freshness
against caller-supplied independent trust material before deriving a decision.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from jarvis_core.monotonic_reference import (
    ReferenceOperationStatus,
    ReferenceOperationStatusResponse,
    ReferenceRejected,
    verify_reference_operation_status_response,
)
from jarvis_core.sqlite_reference_operation_intent_journal import (
    ReferenceOperationIntent,
    ReferenceOperationIntentPhase,
)


class ReferenceOperationRecoveryAction(str, Enum):
    MARK_ATTEMPTED_THEN_SUBMIT_EXACT_REQUEST = "mark_attempted_then_submit_exact_request"
    QUERY_STATUS_FOR_SAME_OPERATION = "query_status_for_same_operation"
    RETRY_EXACT_REQUEST_WITH_SAME_OPERATION_ID = "retry_exact_request_with_same_operation_id"
    ACCEPT_VERIFIED_COMMIT = "accept_verified_commit"
    STOP_ON_VERIFIED_CONFLICT = "stop_on_verified_conflict"


@dataclass(frozen=True)
class ReferenceOperationRecoveryPlan:
    action: ReferenceOperationRecoveryAction
    operation_id: str
    request_digest: str
    verified_response: ReferenceOperationStatusResponse | None = None


def plan_reference_operation_recovery(
    intent: ReferenceOperationIntent,
    *,
    status_response: ReferenceOperationStatusResponse | None = None,
    signature_envelope: dict[str, str] | None = None,
    expected_nonce: str | None = None,
    trusted_provider_public_key_b64: str | None = None,
    expected_provider_key_id: str | None = None,
    now: datetime | None = None,
    max_validity_seconds: int = 60,
) -> ReferenceOperationRecoveryPlan:
    """Return a safe next action; caller remains responsible for executing it.

    PREPARED intents may only be submitted after the caller first durably marks
    SUBMISSION_ATTEMPTED. Once attempted, recovery queries status first. A
    signed NOT_SUBMITTED result permits retrying only the exact same request
    and operation ID. UNKNOWN permits only same-ID status lookup/retry policy.
    COMMITTED and CONFLICT decisions require a valid, fresh signed response.
    """
    if not isinstance(intent, ReferenceOperationIntent):
        raise ReferenceRejected("operation intent has an unsupported shape")
    request = intent.request
    base = {
        "operation_id": request.operation_id,
        "request_digest": request.request_digest,
    }
    if intent.phase is ReferenceOperationIntentPhase.PREPARED:
        if any(value is not None for value in (
            status_response, signature_envelope, expected_nonce,
            trusted_provider_public_key_b64, expected_provider_key_id, now,
        )):
            raise ReferenceRejected(
                "provider status evidence is not accepted for a prepared intent"
            )
        return ReferenceOperationRecoveryPlan(
            ReferenceOperationRecoveryAction.MARK_ATTEMPTED_THEN_SUBMIT_EXACT_REQUEST,
            **base,
        )
    if intent.phase is not ReferenceOperationIntentPhase.SUBMISSION_ATTEMPTED:
        raise ReferenceRejected("unknown local operation intent phase")
    if status_response is None:
        if any(value is not None for value in (
            signature_envelope, expected_nonce, trusted_provider_public_key_b64,
            expected_provider_key_id, now,
        )):
            raise ReferenceRejected("status verification inputs require a status response")
        return ReferenceOperationRecoveryPlan(
            ReferenceOperationRecoveryAction.QUERY_STATUS_FOR_SAME_OPERATION,
            **base,
        )
    if (
        signature_envelope is None
        or expected_nonce is None
        or trusted_provider_public_key_b64 is None
        or expected_provider_key_id is None
        or now is None
    ):
        raise ReferenceRejected(
            "status response requires signature, nonce, independent key, and verification time"
        )
    verified = verify_reference_operation_status_response(
        status_response,
        request,
        signature_envelope,
        expected_nonce=expected_nonce,
        trusted_provider_public_key_b64=trusted_provider_public_key_b64,
        expected_provider_key_id=expected_provider_key_id,
        now=now,
        max_validity_seconds=max_validity_seconds,
    )
    actions = {
        ReferenceOperationStatus.NOT_SUBMITTED:
            ReferenceOperationRecoveryAction.RETRY_EXACT_REQUEST_WITH_SAME_OPERATION_ID,
        ReferenceOperationStatus.UNKNOWN:
            ReferenceOperationRecoveryAction.QUERY_STATUS_FOR_SAME_OPERATION,
        ReferenceOperationStatus.COMMITTED:
            ReferenceOperationRecoveryAction.ACCEPT_VERIFIED_COMMIT,
        ReferenceOperationStatus.CONFLICT:
            ReferenceOperationRecoveryAction.STOP_ON_VERIFIED_CONFLICT,
    }
    return ReferenceOperationRecoveryPlan(
        actions[verified.status], **base, verified_response=verified,
    )
