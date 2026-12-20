"""Tests for atomic metadata-only credential audit reservations."""
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError

from jarvis_core.credential_audit import (
    CredentialAuditError, CredentialAuditEvent, CredentialAuditLedger,
    CredentialAuditOperation,
)


class CredentialAuditTests(unittest.TestCase):
    def fields(self):
        return dict(
            request_id="request_1", provider_id="provider_a",
            provider_config_revision=3, binding_revision=7,
            operation=CredentialAuditOperation.READ,
            event_timestamp="2026-12-20T12:00:00Z",
            outcome_code="AUTHORIZED_READ",
        )

    def test_append_snapshot_is_immutable_and_metadata_only(self):
        ledger = CredentialAuditLedger(capacity=2)
        event = ledger.append(**self.fields())
        self.assertEqual(event.sequence, 1)
        self.assertEqual(ledger.snapshot, (event,))
        with self.assertRaises(FrozenInstanceError):
            event.outcome_code = "STORE_FAILURE"
        self.assertNotIn("secret", repr(event))
        self.assertNotIn("credential_ref", repr(event))

    def test_reservations_atomically_consume_capacity_before_read(self):
        ledger = CredentialAuditLedger(capacity=2)
        first = ledger.reserve()
        second = ledger.reserve()
        with self.assertRaisesRegex(CredentialAuditError, "CAPACITY_EXHAUSTED"):
            ledger.reserve()
        event = ledger.commit(first, **self.fields())
        self.assertEqual(event.sequence, 1)
        ledger.release(second)
        self.assertEqual(ledger.outstanding_reservations, 0)
        self.assertEqual(len(ledger.snapshot), 1)

    def test_concurrent_reservations_never_overbook_capacity(self):
        ledger = CredentialAuditLedger(capacity=8)
        def reserve_one(_):
            try:
                return ledger.reserve()
            except CredentialAuditError:
                return None
        with ThreadPoolExecutor(max_workers=16) as pool:
            reservations = list(pool.map(reserve_one, range(64)))
        accepted = [item for item in reservations if item is not None]
        self.assertEqual(len(accepted), 8)
        self.assertEqual(ledger.outstanding_reservations, 8)

    def test_reservation_is_single_use_and_ledger_scoped(self):
        first = CredentialAuditLedger(capacity=1)
        other = CredentialAuditLedger(capacity=1)
        reservation = first.reserve()
        with self.assertRaisesRegex(CredentialAuditError, "RESERVATION_INVALID"):
            other.commit(reservation, **self.fields())
        first.commit(reservation, **self.fields())
        with self.assertRaisesRegex(CredentialAuditError, "RESERVATION_INVALID"):
            first.release(reservation)

    def test_invalid_commit_consumes_reservation_without_record(self):
        ledger = CredentialAuditLedger(capacity=1)
        reservation = ledger.reserve()
        values = self.fields()
        values["outcome_code"] = "password=secret"
        with self.assertRaises(ValueError):
            ledger.commit(reservation, **values)
        self.assertTrue(reservation.completed)
        self.assertEqual(ledger.outstanding_reservations, 0)
        self.assertEqual(ledger.snapshot, ())

    def test_capacity_fails_closed_without_eviction(self):
        ledger = CredentialAuditLedger(capacity=1)
        first = ledger.append(**self.fields())
        with self.assertRaisesRegex(CredentialAuditError, "CAPACITY_EXHAUSTED"):
            ledger.append(**self.fields())
        self.assertEqual(ledger.snapshot, (first,))

    def test_rejects_secret_like_identifiers_and_unapproved_outcomes(self):
        for change in (
            {"provider_id": "sk-secret"},
            {"request_id": "x" * 129},
            {"outcome_code": "password=secret"},
            {"binding_revision": True},
        ):
            values = self.fields()
            values.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                CredentialAuditEvent(sequence=1, **values)

    def test_timestamp_must_be_timezone_aware(self):
        values = self.fields()
        values["event_timestamp"] = "2026-12-20T12:00:00"
        with self.assertRaisesRegex(ValueError, "TIMEZONE_REQUIRED"):
            CredentialAuditEvent(sequence=1, **values)


if __name__ == "__main__":
    unittest.main()
