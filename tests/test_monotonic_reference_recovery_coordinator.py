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
from jarvis_core.monotonic_reference_recovery_coordinator import (
    CoordinatedRecoveryDisposition,
    coordinate_startup_recovery,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import SQLiteMonotonicReferenceOperationLedger
from jarvis_core.sqlite_reference_operation_intent_journal import SQLiteReferenceOperationIntentJournal


def _intent(journal, scope, operation_id, attempted):
    record = MonotonicReference(
        repository_instance_id=scope,
        generation=1,
        head_sequence=0,
        head_digest=None,
        key_id="reference-key",
        key_fingerprint="reference-fingerprint",
    )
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


def _signed_unknown(intent, ledger):
    signer = EphemeralEd25519TestSigner(key_id="provider-status-key")
    now = datetime(2026, 12, 21, 12, 1, tzinfo=timezone.utc)
    nonce = "c" * 48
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
    return signer


def test_coordinator_generates_bound_plans_without_mutating_intents(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    prepared = _intent(journal, "coordinator-prepared", "coord-prepared", False)
    attempted = _intent(journal, "coordinator-attempted", "coord-attempted", True)

    result = coordinate_startup_recovery(journal, ledger)
    by_id = {item.operation_id: item for item in result.items}

    assert result.scanned_count == 2
    assert result.actionable_count == 2
    assert result.review_count == 0
    assert by_id["coord-prepared"].disposition is CoordinatedRecoveryDisposition.READY_FOR_MARK_AND_SUBMIT
    assert by_id["coord-prepared"].recovery_plan.operation_id == prepared.request.operation_id
    assert by_id["coord-prepared"].recovery_plan.request_digest == prepared.request.request_digest
    assert by_id["coord-attempted"].disposition is CoordinatedRecoveryDisposition.STATUS_LOOKUP_REQUIRED
    assert by_id["coord-attempted"].recovery_plan.operation_id == attempted.request.operation_id
    assert journal.get("coord-prepared").phase.value == "prepared"
    assert journal.get("coord-attempted").phase.value == "submission_attempted"


def test_coordinator_routes_historically_verified_observations_to_review(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    intent = _intent(journal, "coordinator-observed", "coord-observed", True)
    signer = _signed_unknown(intent, ledger)

    result = coordinate_startup_recovery(
        journal, ledger,
        trusted_provider_keys={signer.key_id: signer.public_key_b64},
    )
    item = result.items[0]
    assert item.disposition is CoordinatedRecoveryDisposition.RETAINED_EVIDENCE_REVIEW
    assert item.recovery_plan is None
    assert item.historically_verified_count == 1
    assert item.historically_rejected_count == 0
    assert result.actionable_count == 0
    assert result.review_count == 1


def test_coordinator_does_not_claim_history_verified_without_independent_keys(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    intent = _intent(journal, "coordinator-no-key", "coord-no-key", True)
    _signed_unknown(intent, ledger)

    result = coordinate_startup_recovery(journal, ledger)
    item = result.items[0]
    assert item.disposition is CoordinatedRecoveryDisposition.UNVERIFIED_EVIDENCE_REVIEW
    assert item.recovery_plan is None
    assert item.historically_verified_count is None
    assert result.review_count == 1
