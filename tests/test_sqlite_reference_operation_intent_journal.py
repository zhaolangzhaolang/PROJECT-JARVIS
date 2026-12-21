from concurrent.futures import ThreadPoolExecutor

import pytest

from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceConflict,
    build_compare_and_swap_request,
)
from jarvis_core.sqlite_reference_operation_intent_journal import (
    ReferenceOperationIntentPhase,
    SQLiteReferenceOperationIntentJournal,
)


def _records():
    expected = MonotonicReference(
        repository_instance_id="jarvis-retained-history:test",
        generation=3,
        head_sequence=2,
        head_digest="sha256:" + "1" * 64,
        key_id="provider-key-1",
        key_fingerprint="fingerprint-1",
    )
    replacement = MonotonicReference(
        repository_instance_id=expected.repository_instance_id,
        generation=4,
        head_sequence=3,
        head_digest="sha256:" + "2" * 64,
        key_id=expected.key_id,
        key_fingerprint=expected.key_fingerprint,
    )
    request = build_compare_and_swap_request(
        expected, replacement, operation_id="operation-123",
    )
    return expected, replacement, request


def test_intent_is_durable_across_reopen_and_attempt_is_irreversible(tmp_path):
    path = tmp_path / "intent.sqlite"
    expected, replacement, request = _records()
    journal = SQLiteReferenceOperationIntentJournal(path)
    prepared = journal.prepare(
        request,
        expected_reference=expected,
        replacement_reference=replacement,
        created_at="2026-12-21T12:00:00+00:00",
    )
    assert prepared.phase is ReferenceOperationIntentPhase.PREPARED

    attempted = journal.mark_submission_attempted(
        request.operation_id, request_digest=request.request_digest,
    )
    assert attempted.phase is ReferenceOperationIntentPhase.SUBMISSION_ATTEMPTED

    reopened = SQLiteReferenceOperationIntentJournal(path)
    recovered = reopened.get(request.operation_id)
    assert recovered == attempted
    assert reopened.list_pending() == [attempted]
    assert reopened.mark_submission_attempted(
        request.operation_id, request_digest=request.request_digest,
    ) == attempted


def test_same_operation_id_and_exact_intent_is_idempotent(tmp_path):
    expected, replacement, request = _records()
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    first = journal.prepare(
        request, expected_reference=expected,
        replacement_reference=replacement,
        created_at="2026-12-21T12:00:00+00:00",
    )
    second = journal.prepare(
        request, expected_reference=expected,
        replacement_reference=replacement,
        created_at="2026-12-21T12:05:00+00:00",
    )
    assert second == first


def test_same_operation_id_with_different_exact_request_is_rejected(tmp_path):
    expected, replacement, request = _records()
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    journal.prepare(
        request, expected_reference=expected,
        replacement_reference=replacement,
    )
    changed = MonotonicReference(
        repository_instance_id=replacement.repository_instance_id,
        generation=4,
        head_sequence=4,
        head_digest="sha256:" + "3" * 64,
        key_id=replacement.key_id,
        key_fingerprint=replacement.key_fingerprint,
    )
    changed_request = build_compare_and_swap_request(
        expected, changed, operation_id=request.operation_id,
    )
    with pytest.raises(ReferenceConflict):
        journal.prepare(
            changed_request, expected_reference=expected,
            replacement_reference=changed,
        )


def test_unknown_operation_cannot_be_marked_attempted(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    with pytest.raises(ReferenceConflict):
        journal.mark_submission_attempted(
            "missing-operation", request_digest="sha256:" + "a" * 64,
        )


def test_concurrent_identical_prepare_creates_one_recoverable_intent(tmp_path):
    expected, replacement, request = _records()
    path = tmp_path / "intent.sqlite"

    def prepare():
        return SQLiteReferenceOperationIntentJournal(path).prepare(
            request, expected_reference=expected,
            replacement_reference=replacement,
            created_at="2026-12-21T12:00:00+00:00",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: prepare(), range(4)))
    assert all(item == results[0] for item in results)
    assert results[0].phase is ReferenceOperationIntentPhase.PREPARED
    assert len(SQLiteReferenceOperationIntentJournal(path).list_pending()) == 1


def test_enrollment_intent_persists_explicit_absent_expected_record(tmp_path):
    from jarvis_core.monotonic_reference import build_enrollment_request

    replacement = MonotonicReference(
        repository_instance_id="jarvis-retained-history:enroll",
        generation=1,
        head_sequence=0,
        head_digest=None,
        key_id="provider-key-1",
        key_fingerprint="fingerprint-1",
    )
    request = build_enrollment_request(replacement, operation_id="enroll-1")
    path = tmp_path / "intent.sqlite"
    journal = SQLiteReferenceOperationIntentJournal(path)
    journal.prepare(
        request, expected_reference=None,
        replacement_reference=replacement,
    )
    recovered = SQLiteReferenceOperationIntentJournal(path).get("enroll-1")
    assert recovered is not None
    assert recovered.expected_reference is None
    assert recovered.replacement_reference == replacement
