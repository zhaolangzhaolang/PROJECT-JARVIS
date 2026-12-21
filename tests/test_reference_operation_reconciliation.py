from datetime import datetime, timedelta, timezone

import pytest

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner
from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceOperationStatus,
    ReferenceOperationStatusResponse,
    ReferenceReceipt,
    reference_record_digest,
    REFERENCE_OPERATION_STATUS_DOMAIN,
    build_enrollment_request,
    build_reference_operation_status_statement,
)
from jarvis_core.reference_operation_reconciliation import (
    persist_verified_operation_observation,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
    SQLiteMonotonicReferenceOperationLedger,
)
from jarvis_core.sqlite_reference_operation_intent_journal import (
    SQLiteReferenceOperationIntentJournal,
)


def _setup(tmp_path):
    record = MonotonicReference(
        repository_instance_id="jarvis-retained-history:reconcile",
        generation=1,
        head_sequence=0,
        head_digest=None,
        key_id="provider-key",
        key_fingerprint="provider-fingerprint",
    )
    request = build_enrollment_request(record, operation_id="reconcile-operation")
    intent_path = tmp_path / "intent.sqlite"
    journal = SQLiteReferenceOperationIntentJournal(intent_path)
    intent = journal.prepare(
        request, expected_reference=None, replacement_reference=record,
        created_at="2026-12-21T12:00:00+00:00",
    )
    intent = journal.mark_submission_attempted(
        request.operation_id, request_digest=request.request_digest,
    )
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    signer = EphemeralEd25519TestSigner(key_id="provider-status-key")
    now = datetime(2026, 12, 21, 12, 1, tzinfo=timezone.utc)
    response = ReferenceOperationStatusResponse(
        request.operation_id, request.request_digest, ReferenceOperationStatus.UNKNOWN,
    )
    nonce = "r" * 48
    statement = build_reference_operation_status_statement(
        request, response, nonce=nonce,
        issued_at=(now - timedelta(seconds=5)).isoformat(),
        expires_at=(now + timedelta(seconds=20)).isoformat(),
    )
    envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
    return intent, ledger, response, signer, nonce, now, envelope


def _persist(intent, ledger, response, signer, nonce, now, envelope):
    return persist_verified_operation_observation(
        intent, ledger, response, envelope,
        expected_nonce=nonce,
        trusted_provider_public_key_b64=signer.public_key_b64,
        expected_provider_key_id=signer.key_id,
        now=now,
    )


def test_verified_observation_persists_and_identical_replay_is_idempotent(tmp_path):
    intent, ledger, response, signer, nonce, now, envelope = _setup(tmp_path)
    assert _persist(intent, ledger, response, signer, nonce, now, envelope) == response
    assert _persist(intent, ledger, response, signer, nonce, now, envelope) == response

    reopened = SQLiteMonotonicReferenceOperationLedger(ledger.path)
    assert reopened.get(intent.request) == response
    history = reopened.get_verification_history(intent.request)
    assert len(history) == 1
    assert history[0]["response"]["status"] == ReferenceOperationStatus.UNKNOWN.value
    assert history[0]["signature_envelope"] == envelope


def test_invalid_signature_never_reaches_observation_ledger(tmp_path):
    intent, ledger, response, signer, nonce, now, envelope = _setup(tmp_path)
    bad_envelope = dict(envelope)
    bad_envelope["signature_b64"] = "A" * len(envelope["signature_b64"])
    with pytest.raises(Exception):
        _persist(intent, ledger, response, signer, nonce, now, bad_envelope)
    assert ledger.get(intent.request) is None
    assert ledger.get_verification_history(intent.request) == []


def test_reconciliation_rejects_intent_without_attempt_marker(tmp_path):
    record = MonotonicReference(
        repository_instance_id="jarvis-retained-history:prepared",
        generation=1, head_sequence=0, head_digest=None,
        key_id="provider-key", key_fingerprint="provider-fingerprint",
    )
    request = build_enrollment_request(record, operation_id="prepared-operation")
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    intent = journal.prepare(
        request, expected_reference=None, replacement_reference=record,
    )
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    response = ReferenceOperationStatusResponse(
        request.operation_id, request.request_digest, ReferenceOperationStatus.UNKNOWN,
    )
    signer = EphemeralEd25519TestSigner(key_id="provider-status-key")
    now = datetime(2026, 12, 21, 12, 1, tzinfo=timezone.utc)
    nonce = "p" * 48
    statement = build_reference_operation_status_statement(
        request, response, nonce=nonce,
        issued_at=(now - timedelta(seconds=5)).isoformat(),
        expires_at=(now + timedelta(seconds=20)).isoformat(),
    )
    envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
    with pytest.raises(Exception):
        _persist(intent, ledger, response, signer, nonce, now, envelope)
    assert ledger.get(request) is None



def test_committed_status_retains_exact_intended_reference_and_receipt(tmp_path):
    intent, ledger, _, signer, nonce, now, _ = _setup(tmp_path)
    intended = intent.replacement_reference
    receipt = ReferenceReceipt(
        operation_id=intent.request.operation_id,
        repository_instance_id=intent.request.repository_instance_id,
        prior_generation=None,
        resulting_generation=intended.generation,
        resulting_record_digest=reference_record_digest(intended),
    )
    response = ReferenceOperationStatusResponse(
        intent.request.operation_id,
        intent.request.request_digest,
        ReferenceOperationStatus.COMMITTED,
        receipt,
        intended,
    )
    statement = build_reference_operation_status_statement(
        intent.request, response, nonce=nonce,
        issued_at=(now - timedelta(seconds=5)).isoformat(),
        expires_at=(now + timedelta(seconds=20)).isoformat(),
    )
    envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
    assert _persist(intent, ledger, response, signer, nonce, now, envelope) == response
    reopened = SQLiteMonotonicReferenceOperationLedger(ledger.path)
    retained = reopened.get(intent.request)
    assert retained == response
    assert retained.resulting_record == intended
    assert retained.receipt == receipt
