from datetime import datetime, timezone

import pytest

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner
from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceOperationStatus,
    ReferenceOperationStatusResponse,
    ReferenceReceipt,
    reference_record_digest,
    REFERENCE_OPERATION_STATUS_DOMAIN,
    build_compare_and_swap_request,
    build_reference_operation_status_statement,
)
from jarvis_core.reference_operation_recovery import (
    ReferenceOperationRecoveryAction,
    plan_reference_operation_recovery,
)
from jarvis_core.sqlite_reference_operation_intent_journal import (
    SQLiteReferenceOperationIntentJournal,
)


def _intent(tmp_path, *, attempted):
    expected = MonotonicReference(
        repository_instance_id="jarvis-retained-history:recovery",
        generation=2,
        head_sequence=1,
        head_digest="sha256:" + "1" * 64,
        key_id="provider-key",
        key_fingerprint="fingerprint",
    )
    replacement = MonotonicReference(
        repository_instance_id=expected.repository_instance_id,
        generation=3,
        head_sequence=2,
        head_digest="sha256:" + "2" * 64,
        key_id=expected.key_id,
        key_fingerprint=expected.key_fingerprint,
    )
    request = build_compare_and_swap_request(
        expected, replacement, operation_id="recover-operation",
    )
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    intent = journal.prepare(
        request, expected_reference=expected,
        replacement_reference=replacement,
        created_at="2026-12-21T12:00:00+00:00",
    )
    if attempted:
        intent = journal.mark_submission_attempted(
            request.operation_id, request_digest=request.request_digest,
        )
    return intent


def _signed_status(intent, status):
    signer = EphemeralEd25519TestSigner(key_id="provider-status-key")
    if status is ReferenceOperationStatus.COMMITTED:
        resulting = intent.replacement_reference
        receipt = ReferenceReceipt(
            operation_id=intent.request.operation_id,
            repository_instance_id=intent.request.repository_instance_id,
            prior_generation=intent.request.prior_generation,
            resulting_generation=resulting.generation,
            resulting_record_digest=reference_record_digest(resulting),
        )
        response = ReferenceOperationStatusResponse(
            operation_id=intent.request.operation_id,
            request_digest=intent.request.request_digest,
            status=status,
            receipt=receipt,
            resulting_record=resulting,
        )
    else:
        response = ReferenceOperationStatusResponse(
            operation_id=intent.request.operation_id,
            request_digest=intent.request.request_digest,
            status=status,
        )
    nonce = "n" * 48
    now = datetime(2026, 12, 21, 12, 1, tzinfo=timezone.utc)
    statement = build_reference_operation_status_statement(
        intent.request, response, nonce=nonce,
        issued_at="2026-12-21T12:00:30+00:00",
        expires_at="2026-12-21T12:01:30+00:00",
    )
    envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
    return response, envelope, nonce, signer.public_key_b64, signer.key_id, now


def test_prepared_intent_requires_durable_attempt_marker_before_submission(tmp_path):
    intent = _intent(tmp_path, attempted=False)
    plan = plan_reference_operation_recovery(intent)
    assert plan.action is ReferenceOperationRecoveryAction.MARK_ATTEMPTED_THEN_SUBMIT_EXACT_REQUEST
    assert plan.operation_id == intent.request.operation_id
    assert plan.request_digest == intent.request.request_digest


def test_attempted_intent_without_status_must_query_same_operation(tmp_path):
    intent = _intent(tmp_path, attempted=True)
    plan = plan_reference_operation_recovery(intent)
    assert plan.action is ReferenceOperationRecoveryAction.QUERY_STATUS_FOR_SAME_OPERATION


@pytest.mark.parametrize(
    ("status", "expected_action"),
    [
        (ReferenceOperationStatus.NOT_SUBMITTED,
         ReferenceOperationRecoveryAction.RETRY_EXACT_REQUEST_WITH_SAME_OPERATION_ID),
        (ReferenceOperationStatus.UNKNOWN,
         ReferenceOperationRecoveryAction.QUERY_STATUS_FOR_SAME_OPERATION),
        (ReferenceOperationStatus.COMMITTED,
         ReferenceOperationRecoveryAction.ACCEPT_VERIFIED_COMMIT),
        (ReferenceOperationStatus.CONFLICT,
         ReferenceOperationRecoveryAction.STOP_ON_VERIFIED_CONFLICT),
    ],
)
def test_signed_status_drives_recovery_decision(tmp_path, status, expected_action):
    intent = _intent(tmp_path, attempted=True)
    response, envelope, nonce, public_key, key_id, now = _signed_status(intent, status)
    plan = plan_reference_operation_recovery(
        intent, status_response=response, signature_envelope=envelope,
        expected_nonce=nonce, trusted_provider_public_key_b64=public_key,
        expected_provider_key_id=key_id, now=now,
    )
    assert plan.action is expected_action
    assert plan.verified_response == response


def test_unsigned_or_tampered_status_is_never_accepted(tmp_path):
    intent = _intent(tmp_path, attempted=True)
    response, envelope, nonce, public_key, key_id, now = _signed_status(
        intent, ReferenceOperationStatus.COMMITTED,
    )
    envelope = dict(envelope)
    envelope["signature_b64"] = "A" * len(envelope["signature_b64"])
    with pytest.raises(Exception):
        plan_reference_operation_recovery(
            intent, status_response=response, signature_envelope=envelope,
            expected_nonce=nonce, trusted_provider_public_key_b64=public_key,
            expected_provider_key_id=key_id, now=now,
        )


def test_stale_nonce_and_incomplete_verification_context_are_rejected(tmp_path):
    intent = _intent(tmp_path, attempted=True)
    response, envelope, nonce, public_key, key_id, now = _signed_status(
        intent, ReferenceOperationStatus.NOT_SUBMITTED,
    )
    with pytest.raises(Exception):
        plan_reference_operation_recovery(
            intent, status_response=response, signature_envelope=envelope,
            expected_nonce="x" * 48, trusted_provider_public_key_b64=public_key,
            expected_provider_key_id=key_id, now=now,
        )
    with pytest.raises(Exception):
        plan_reference_operation_recovery(intent, status_response=response)
