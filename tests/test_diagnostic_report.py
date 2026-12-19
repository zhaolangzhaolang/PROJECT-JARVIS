"""Tests for the versioned diagnostic report contract."""
import json
import unittest
from datetime import datetime, timezone

from jarvis_core.diagnostic_report import (
    DiagnosticReportError,
    build_diagnostic_report,
    serialize_diagnostic_report,
)
from jarvis_core.lifecycle import CoreLifecycle, CoreState
from jarvis_core.operational_log import build_operational_event


class DiagnosticReportTests(unittest.TestCase):
    def completed(self, passed=True):
        lifecycle = CoreLifecycle(required_checks=("database", "policy"))
        lifecycle.begin_start()
        lifecycle.record_check("database", passed)
        lifecycle.record_check("policy", True)
        if passed:
            lifecycle.mark_ready()
        return lifecycle.snapshot()

    def events(self, correlation_id="diagnostic_123"):
        return [
            build_operational_event(
                "core.readiness.completed",
                component="supervisor",
                correlation_id=correlation_id,
                details={"operation": "startup", "outcome": "ready", "state": "ready"},
            )
        ]

    def test_builds_versioned_deterministic_report(self):
        snapshot = self.completed()
        report = build_diagnostic_report(
            snapshot,
            self.events(),
            correlation_id="diagnostic_123",
            generated_at=datetime(2026, 12, 20, tzinfo=timezone.utc),
        )
        encoded = serialize_diagnostic_report(report)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["schema_version"], 1)
        self.assertEqual(decoded["status"], "ready")
        self.assertEqual(decoded["checks"], {"database": True, "policy": True})
        self.assertTrue(decoded["read_only"])
        self.assertFalse(decoded["services_started"])
        self.assertEqual(decoded["generated_at"], "2026-12-20T00:00:00.000Z")

    def test_degraded_report_uses_stable_reason_code(self):
        lifecycle = CoreLifecycle(required_checks=("database", "policy"))
        lifecycle.begin_start()
        lifecycle.record_check("database", False)
        lifecycle.record_check("policy", True)
        report = build_diagnostic_report(
            lifecycle.snapshot(), self.events(), correlation_id="diagnostic_123"
        )
        self.assertEqual(report["status"], CoreState.DEGRADED.value)
        self.assertEqual(report["reason_code"], "READINESS_FAILED")

    def test_rejects_nonterminal_snapshot_and_invalid_correlation(self):
        lifecycle = CoreLifecycle(required_checks=("database",))
        with self.assertRaises(DiagnosticReportError):
            build_diagnostic_report(
                lifecycle.snapshot(), [], correlation_id="diagnostic_123"
            )
        with self.assertRaises(DiagnosticReportError):
            build_diagnostic_report(
                self.completed(), [], correlation_id="invalid id"
            )

    def test_rejects_mutated_or_unsupported_report_fields(self):
        report = build_diagnostic_report(
            self.completed(), self.events(), correlation_id="diagnostic_123"
        )
        mutated = dict(report)
        mutated["schema_version"] = 2
        with self.assertRaises(DiagnosticReportError):
            serialize_diagnostic_report(mutated)
        mutated = dict(report)
        mutated["private_key"] = "never"
        with self.assertRaises(DiagnosticReportError):
            serialize_diagnostic_report(mutated)

    def test_rejects_untrusted_event_and_service_activation_claim(self):
        report = build_diagnostic_report(
            self.completed(), self.events(), correlation_id="diagnostic_123"
        )
        mutated = dict(report)
        mutated["services_started"] = True
        with self.assertRaises(DiagnosticReportError):
            serialize_diagnostic_report(mutated)
        mutated = dict(report)
        mutated["events"] = [{"message": "unbounded"}]
        with self.assertRaises(DiagnosticReportError):
            serialize_diagnostic_report(mutated)


    def test_rejects_mismatched_event_correlation_and_status(self):
        report = build_diagnostic_report(
            self.completed(), self.events(), correlation_id="diagnostic_123"
        )
        mismatched = dict(report)
        mismatched["events"] = self.events("different_trace")
        with self.assertRaises(DiagnosticReportError):
            serialize_diagnostic_report(mismatched)
        inconsistent = dict(report)
        inconsistent["checks"] = {"database": False, "policy": True}
        with self.assertRaises(DiagnosticReportError):
            serialize_diagnostic_report(inconsistent)

    def test_rejects_oversized_event_list(self):
        with self.assertRaises(DiagnosticReportError):
            build_diagnostic_report(
                self.completed(), self.events() * 65,
                correlation_id="diagnostic_123",
            )


if __name__ == "__main__":
    unittest.main()
