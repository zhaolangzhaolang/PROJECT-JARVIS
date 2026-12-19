"""Tests for bounded operational event serialization."""
import json
import unittest
from datetime import datetime

from jarvis_core.operational_log import (
    OperationalLogError, build_operational_event, serialize_operational_event,
)


class OperationalLogTests(unittest.TestCase):
    def build(self, **overrides):
        args = {
            "event": "core.readiness.checked",
            "component": "runtime",
            "level": "info",
            "correlation_id": "trace_001",
            "details": {"check_name": "database", "outcome": "passed", "duration_ms": 12},
            "timestamp": "2026-12-20T10:00:00+08:00",
        }
        args.update(overrides)
        return build_operational_event(**args)

    def test_builds_stable_json_safe_envelope(self):
        record = self.build()
        self.assertEqual(record["timestamp"], "2026-12-20T02:00:00.000Z")
        decoded = json.loads(serialize_operational_event(record))
        self.assertEqual(decoded["details"]["duration_ms"], 12)
        self.assertEqual(decoded["correlation_id"], "trace_001")

    def test_rejects_unknown_and_sensitive_fields(self):
        for field in ("message", "password", "access_token", "file_path"):
            with self.subTest(field=field):
                with self.assertRaises(OperationalLogError):
                    self.build(details={field: "do-not-log"})

    def test_rejects_freeform_and_oversized_values(self):
        with self.assertRaises(OperationalLogError):
            self.build(details={"outcome": "user typed private message"})
        with self.assertRaises(OperationalLogError):
            self.build(details={"operation": "x" * 65})

    def test_rejects_invalid_severity_and_identifiers(self):
        with self.assertRaises(OperationalLogError):
            self.build(level="notice")
        with self.assertRaises(OperationalLogError):
            self.build(correlation_id="bad id")
        with self.assertRaises(OperationalLogError):
            self.build(event="Core startup")

    def test_rejects_naive_or_invalid_timestamp(self):
        with self.assertRaises(OperationalLogError):
            self.build(timestamp=datetime(2026, 12, 20))
        with self.assertRaises(OperationalLogError):
            self.build(timestamp="not-a-date")

    def test_rejects_invalid_duration(self):
        for duration in (-1, True, 86_400_001):
            with self.subTest(duration=duration):
                with self.assertRaises(OperationalLogError):
                    self.build(details={"duration_ms": duration})

    def test_revalidates_mutated_envelope_before_serializing(self):
        record = self.build()
        record["details"]["password"] = "secret"
        with self.assertRaises(OperationalLogError):
            serialize_operational_event(record)

    def test_does_not_create_or_write_a_sink(self):
        # The module exposes pure serialization functions only.
        self.assertFalse(hasattr(__import__("jarvis_core.operational_log", fromlist=["x"]), "FileHandler"))


if __name__ == "__main__":
    unittest.main()
