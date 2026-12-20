import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_health import (
    ProviderHealthRecord, ProviderHealthRegistry, ProviderHealthStatus,
)


def record(status=ProviderHealthStatus.HEALTHY, *, observed="2026-12-20T10:00:00Z",
           expiry="2026-12-20T10:05:00Z", failures=0, outcome=None):
    return ProviderHealthRecord(
        provider_id="local-provider", status=status, observed_at=observed,
        valid_until=expiry, consecutive_failures=failures,
        last_outcome_code=outcome,
    )


class ProviderHealthTests(unittest.TestCase):
    def test_records_are_immutable_and_snapshot_is_deterministic(self):
        registry = ProviderHealthRegistry()
        snapshot = registry.record(record())
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(snapshot.records, (record(),))
        with self.assertRaises(FrozenInstanceError):
            snapshot.records[0].status = ProviderHealthStatus.UNAVAILABLE

    def test_freshness_is_explicit_and_does_not_mutate_status(self):
        item = record()
        self.assertTrue(item.is_fresh(at="2026-12-20T10:04:59Z"))
        self.assertFalse(item.is_fresh(at="2026-12-20T10:05:00Z"))
        self.assertEqual(item.status, ProviderHealthStatus.HEALTHY)

    def test_stale_observations_cannot_overwrite_newer_state(self):
        registry = ProviderHealthRegistry()
        registry.record(record())
        with self.assertRaisesRegex(ValueError, "STALE_PROVIDER_HEALTH"):
            registry.record(record(
                ProviderHealthStatus.UNAVAILABLE,
                observed="2026-12-20T09:59:59Z",
            ))
        self.assertEqual(registry.get("local-provider").status,
                         ProviderHealthStatus.HEALTHY)
        self.assertEqual(registry.snapshot().revision, 1)

    def test_newer_observation_advances_revision(self):
        registry = ProviderHealthRegistry()
        registry.record(record())
        updated = registry.record(record(
            ProviderHealthStatus.DEGRADED,
            observed="2026-12-20T10:01:00Z",
            expiry="2026-12-20T10:02:00Z",
            failures=2,
            outcome="ADAPTER_TIMEOUT",
        ))
        self.assertEqual(updated.revision, 2)
        self.assertEqual(updated.records[0].status, ProviderHealthStatus.DEGRADED)
        self.assertEqual(updated.records[0].consecutive_failures, 2)

    def test_invalid_expiry_counts_and_free_form_outcome_are_rejected(self):
        cases = (
            {"expiry": "2026-12-20T10:00:00Z"},
            {"failures": True},
            {"outcome": "adapter failed with secret=abc"},
        )
        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    record(**values)

    def test_timestamp_requires_timezone(self):
        with self.assertRaisesRegex(ValueError, "TIMEZONE_AWARE"):
            record(observed="2026-12-20T10:00:00")


if __name__ == "__main__":
    unittest.main()
