import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.inference_audit import (
    InferenceAuditError, InferenceAuditEvent, InferenceAuditLedger,
)


class InferenceAuditTests(unittest.TestCase):
    def fields(self):
        return dict(
            request_id="request-001", provider_id="local-provider",
            model_id="small-model", schema_id="jarvis.reply.v1",
            registry_revision=3, data_classification="private",
            event_timestamp="2026-12-20T12:00:00Z",
            input_bytes=128, output_bytes=64, outcome_code="SUCCESS",
        )

    def test_append_returns_immutable_metadata_event_and_snapshot(self):
        ledger = InferenceAuditLedger(capacity=2)
        event = ledger.append(**self.fields())
        self.assertEqual(event.sequence, 1)
        self.assertEqual(ledger.snapshot, (event,))
        with self.assertRaises(FrozenInstanceError):
            event.outcome_code = "CHANGED"
        self.assertEqual(ledger.remaining_capacity, 1)

    def test_capacity_exhaustion_refuses_without_evicting_history(self):
        ledger = InferenceAuditLedger(capacity=1)
        first = ledger.append(**self.fields())
        with self.assertRaisesRegex(InferenceAuditError, "CAPACITY_EXHAUSTED"):
            ledger.ensure_capacity()
        with self.assertRaisesRegex(InferenceAuditError, "CAPACITY_EXHAUSTED"):
            ledger.append(**self.fields())
        self.assertEqual(ledger.snapshot, (first,))

    def test_rejects_secret_like_or_unbounded_identifiers_and_counts(self):
        for updates in (
            {"provider_id": "sk-supersecret"},
            {"request_id": "x" * 129},
            {"input_bytes": 1_048_577},
            {"output_bytes": True},
            {"data_classification": "secret"},
            {"outcome_code": "provider said password=abc"},
        ):
            values = self.fields()
            values.update(updates)
            with self.subTest(updates=updates):
                with self.assertRaises(ValueError):
                    InferenceAuditEvent(sequence=1, **values)

    def test_timestamp_must_be_timezone_aware(self):
        values = self.fields()
        values["event_timestamp"] = "2026-12-20T12:00:00"
        with self.assertRaisesRegex(ValueError, "TIMEZONE_AWARE"):
            InferenceAuditEvent(sequence=1, **values)

    def test_capacity_is_bounded(self):
        with self.assertRaises(ValueError):
            InferenceAuditLedger(capacity=0)
        with self.assertRaises(ValueError):
            InferenceAuditLedger(capacity=65_537)


if __name__ == "__main__":
    unittest.main()
