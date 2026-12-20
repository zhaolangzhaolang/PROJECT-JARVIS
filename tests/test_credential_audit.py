"""Tests for metadata-only credential access audit."""
import unittest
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
