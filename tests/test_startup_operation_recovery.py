from datetime import datetime, timedelta, timezone

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner
from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceOperationStatus,
    ReferenceOperationStatusResponse,
    REFERENCE_OPERATION_STATUS_DOMAIN,
    build_enrollment_request,
    build_reference_operation_status_statement,
)
from jarvis_core.startup_operation_recovery import (
    StartupRecoveryDisposition,
    scan_startup_operation_recovery,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
    SQLiteMonotonicReferenceOperationLedger,
)
from jarvis_core.sqlite_reference_operation_intent_journal import (
    SQLiteReferenceOperationIntentJournal,
    ReferenceOperationIntentPhase,
)


def _record(scope):
    return MonotonicReference(
        repository_instance_id=scope,
        generation=1,
        head_sequence=0,
        head_digest=None,
        key_id="provider-key",
        key_fingerprint="provider-fingerprint",
    )


def _prepare(journal, scope, operation_id, *, attempted):
    record = _record(scope)
    request = build_enrollment_request(record, operation_id=operation_id)
    intent = journal.prepare(
        request, expected_reference=None, replacement_reference=record,
        created_at="2026-12-21T12:00:00+00:00",
    )
    if attempted:
        intent = journal.mark_submission_attempted(
            operation_id, request_digest=request.request_digest,
        )
    return intent


def test_startup_scan_classifies_prepared_and_attempted_without_observations(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    prepared = _prepare(journal, "scope-prepared", "op-prepared", attempted=False)
    attempted = _prepare(journal, "scope-attempted", "op-attempted", attempted=True)

    scan = scan_startup_operation_recovery(journal, ledger)
    by_id = {item.intent.request.operation_id: item for item in scan.items}

    assert scan.scanned_intent_count == 2
    assert scan.intents_without_observations == 2
    assert scan.intents_with_observations == 0
    assert by_id["op-prepared"].disposition is StartupRecoveryDisposition.MARK_ATTEMPTED_BEFORE_SUBMISSION
    assert by_id["op-attempted"].disposition is StartupRecoveryDisposition.QUERY_PROVIDER_STATUS_SAME_OPERATION
    assert journal.get("op-prepared").phase is ReferenceOperationIntentPhase.PREPARED
    assert journal.get("op-attempted").phase is ReferenceOperationIntentPhase.SUBMISSION_ATTEMPTED


def test_startup_scan_audits_retained_history_but_marks_it_for_review(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    intent = _prepare(journal, "scope-observed", "op-observed", attempted=True)
    signer = EphemeralEd25519TestSigner(key_id="provider-status-key")
    now = datetime(2026, 12, 21, 12, 1, tzinfo=timezone.utc)
    nonce = "s" * 48
    response = ReferenceOperationStatusResponse(
        intent.request.operation_id,
        intent.request.request_digest,
        ReferenceOperationStatus.UNKNOWN,
    )
    statement = build_reference_operation_status_statement(
        intent.request, response, nonce=nonce,
        issued_at=(now - timedelta(seconds=5)).isoformat(),
        expires_at=(now + timedelta(seconds=20)).isoformat(),
    )
    envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
    ledger.put_verified_response(
        intent.request, response, envelope,
        expected_nonce=nonce,
        trusted_provider_public_key_b64=signer.public_key_b64,
        expected_provider_key_id=signer.key_id,
        now=now,
    )

    scan = scan_startup_operation_recovery(
        journal, ledger,
        trusted_provider_keys={signer.key_id: signer.public_key_b64},
    )
    item = scan.items[0]
    assert item.disposition is StartupRecoveryDisposition.REVIEW_RETAINED_OBSERVATIONS
    assert item.observation_count == 1
    assert item.latest_observed_status == ReferenceOperationStatus.UNKNOWN.value
    assert item.historically_verified_count == 1
    assert item.historically_rejected_count == 0
    assert journal.get(intent.request.operation_id).phase is ReferenceOperationIntentPhase.SUBMISSION_ATTEMPTED


def test_startup_scan_does_not_claim_signature_verification_without_trust_map(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    intent = _prepare(journal, "scope-unverified", "op-unverified", attempted=True)
    signer = EphemeralEd25519TestSigner(key_id="provider-status-key")
    now = datetime(2026, 12, 21, 12, 1, tzinfo=timezone.utc)
    nonce = "u" * 48
    response = ReferenceOperationStatusResponse(
        intent.request.operation_id,
        intent.request.request_digest,
        ReferenceOperationStatus.UNKNOWN,
    )
    statement = build_reference_operation_status_statement(
        intent.request, response, nonce=nonce,
        issued_at=(now - timedelta(seconds=5)).isoformat(),
        expires_at=(now + timedelta(seconds=20)).isoformat(),
    )
    envelope = signer.sign(REFERENCE_OPERATION_STATUS_DOMAIN, statement)
    ledger.put_verified_response(
        intent.request, response, envelope,
        expected_nonce=nonce,
        trusted_provider_public_key_b64=signer.public_key_b64,
        expected_provider_key_id=signer.key_id,
        now=now,
    )

    item = scan_startup_operation_recovery(journal, ledger).items[0]
    assert item.disposition is StartupRecoveryDisposition.REVIEW_RETAINED_OBSERVATIONS
    assert item.historically_verified_count is None
    assert item.historically_rejected_count is None
