"""Tests for the side-effect-controlled Core supervisor."""
import unittest

from jarvis_core.lifecycle import CoreState, LifecycleError
from jarvis_core.supervisor import CoreSupervisor


class CoreSupervisorTests(unittest.TestCase):
    def test_all_checks_pass_and_core_becomes_ready(self):
        calls = []
        supervisor = CoreSupervisor({
            "database": lambda: calls.append("database") or True,
            "policy": lambda: calls.append("policy") or True,
        })
        result = supervisor.start(correlation_id="startup_001")
        self.assertEqual(calls, ["database", "policy"])
        self.assertEqual(result.snapshot.state, CoreState.READY)
        self.assertEqual(len(result.events), 4)
        self.assertEqual(result.events[-1]["details"]["outcome"], "ready")

    def test_failed_check_degrades_readiness_and_other_checks_still_run(self):
        calls = []
        supervisor = CoreSupervisor({
            "database": lambda: calls.append("database") or False,
            "policy": lambda: calls.append("policy") or True,
        })
        result = supervisor.start(correlation_id="startup_002")
        self.assertEqual(calls, ["database", "policy"])
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
        self.assertEqual(result.events[0]["details"]["error_code"], "CHECK_FAILED")

    def test_exception_is_sanitized_and_fails_closed(self):
        def broken():
            raise RuntimeError("password=must-not-appear")
        result = CoreSupervisor({"database": broken}).start(correlation_id="startup_003")
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
        encoded = str(result.events)
        self.assertNotIn("must-not-appear", encoded)
        self.assertEqual(result.events[0]["details"]["error_code"], "CHECK_EXCEPTION")

    def test_non_boolean_check_result_fails_closed(self):
        result = CoreSupervisor({"database": lambda: 1}).start(correlation_id="startup_004")
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)

    def test_rejects_empty_or_non_callable_check_map(self):
        with self.assertRaises(ValueError):
            CoreSupervisor({})
        with self.assertRaises(ValueError):
            CoreSupervisor({"database": None})

    def test_cannot_start_twice_without_stop(self):
        supervisor = CoreSupervisor({"database": lambda: True})
        supervisor.start(correlation_id="startup_005")
        with self.assertRaises(LifecycleError):
            supervisor.start(correlation_id="startup_006")

    def test_can_restart_after_explicit_stop(self):
        supervisor = CoreSupervisor({"database": lambda: True})
        supervisor.start(correlation_id="startup_007")
        supervisor.stop()
        result = supervisor.start(correlation_id="startup_008")
        self.assertEqual(result.snapshot.state, CoreState.READY)

    def test_invalid_correlation_id_does_not_change_lifecycle(self):
        supervisor = CoreSupervisor({"database": lambda: True})
        with self.assertRaises(ValueError):
            supervisor.start(correlation_id="invalid id")
        self.assertEqual(supervisor.snapshot.state, CoreState.STOPPED)

    def test_invalid_check_name_is_rejected(self):
        with self.assertRaises(ValueError):
            CoreSupervisor({"invalid check": lambda: True})

    def test_snapshot_is_read_only_from_callers_perspective(self):
        supervisor = CoreSupervisor({"database": lambda: True})
        before = supervisor.snapshot
        before.checks["database"] = False
        self.assertEqual(supervisor.snapshot.checks, {})


if __name__ == "__main__":
    unittest.main()
