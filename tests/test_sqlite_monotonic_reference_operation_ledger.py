import tempfile
import unittest
from pathlib import Path

from jarvis_core.monotonic_reference import (
    MonotonicReference, ReferenceConflict, ReferenceOperationRequest,
    ReferenceOperationStatus, ReferenceOperationStatusResponse,
    build_enrollment_request, reference_record_digest,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import (
    SQLiteMonotonicReferenceOperationLedger,
)


class SQLiteMonotonicReferenceOperationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "operations.sqlite3"
        self.ledger = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.record = MonotonicReference(
            repository_instance_id="repo-instance", generation=1,
            head_sequence=0, head_digest=None, key_id="key-1",
            key_fingerprint="fingerprint-1",
        )
        self.request = build_enrollment_request(self.record, operation_id="op-1")

    def tearDown(self):
        self.temp.cleanup()

    def response(self, status):
        return ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest, status)

    def test_unknown_round_trips_after_reopen(self):
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, response)
        reopened = SQLiteMonotonicReferenceOperationLedger(self.path)
        self.assertEqual(reopened.get(self.request), response)

    def test_same_operation_and_response_is_idempotent(self):
        response = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, response)
        self.assertEqual(self.ledger.put(self.request, response), response)

    def test_same_operation_id_different_request_conflicts(self):
        changed = MonotonicReference(
            repository_instance_id="repo-instance", generation=1,
            head_sequence=0, head_digest=None, key_id="key-2",
            key_fingerprint="fingerprint-2",
        )
        changed_request = build_enrollment_request(changed, operation_id="op-1")
        self.assertNotEqual(self.request.request_digest, changed_request.request_digest)
        self.ledger.put(self.request, self.response(ReferenceOperationStatus.UNKNOWN))
        self.assertIsNotNone(self.ledger.get(self.request))
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(changed_request, ReferenceOperationStatusResponse(
                "op-1", changed_request.request_digest, ReferenceOperationStatus.UNKNOWN))

    def test_unknown_can_be_resolved_to_committed_and_is_terminal(self):
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, unknown)
        from jarvis_core.monotonic_reference import ReferenceReceipt
        receipt = ReferenceReceipt(
            self.request.operation_id, self.record.repository_instance_id,
            None, 1, reference_record_digest(self.record))
        committed = ReferenceOperationStatusResponse(
            self.request.operation_id, self.request.request_digest,
            ReferenceOperationStatus.COMMITTED, receipt, self.record)
        self.ledger.put(self.request, committed)
        self.assertEqual(self.ledger.get(self.request), committed)
        with self.assertRaises(ReferenceConflict):
            self.ledger.put(self.request, unknown)

    def test_operation_ids_are_scoped_by_request_not_repository_guess(self):
        other = MonotonicReference(
            repository_instance_id="other-repo", generation=1,
            head_sequence=0, head_digest=None, key_id="key-1",
            key_fingerprint="fingerprint-1",
        )
        other_request = build_enrollment_request(other, operation_id="op-1")
        self.assertNotEqual(self.request.request_digest, other_request.request_digest)
        self.ledger.put(self.request, self.response(ReferenceOperationStatus.UNKNOWN))
        self.assertIsNotNone(self.ledger.get(self.request))
        with self.assertRaises(ReferenceConflict):
            self.ledger.get(other_request)

    def test_unknown_is_not_converted_to_not_submitted(self):
        unknown = self.response(ReferenceOperationStatus.UNKNOWN)
        self.ledger.put(self.request, unknown)
        self.assertEqual(self.ledger.get(self.request).status, ReferenceOperationStatus.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
