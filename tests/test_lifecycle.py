"""Tests for the side-effect-free Core lifecycle state model."""
import unittest

from jarvis_core.lifecycle import CoreLifecycle, CoreState, LifecycleError


class CoreLifecycleTests(unittest.TestCase):
    def test_initial_state_is_stopped_and_has_no_side_effects(self):
        lifecycle = CoreLifecycle(("database", "policy"))
        snapshot = lifecycle.snapshot()
        self.assertEqual(snapshot.state, CoreState.STOPPED)
        self.assertEqual(dict(snapshot.checks), {})
        self.assertIsNone(snapshot.reason)

    def test_ready_requires_every_required_check(self):
        lifecycle = CoreLifecycle(("database", "policy"))
        lifecycle.begin_start()
        lifecycle.record_check("database", True)
        with self.assertRaises(LifecycleError):
            lifecycle.mark_ready()
        lifecycle.record_check("policy", True)
        self.assertEqual(lifecycle.mark_ready().state, CoreState.READY)

    def test_failed_check_degrades_and_can_recover_before_ready(self):
        lifecycle = CoreLifecycle(("database",))
        lifecycle.begin_start()
        failed = lifecycle.record_check("database", False)
        self.assertEqual(failed.state, CoreState.DEGRADED)
        self.assertIsNotNone(failed.reason)
        lifecycle.record_check("database", True)
        self.assertEqual(lifecycle.snapshot().state, CoreState.STARTING)
        self.assertEqual(lifecycle.mark_ready().state, CoreState.READY)

    def test_unknown_check_is_rejected(self):
        lifecycle = CoreLifecycle(("database",))
        lifecycle.begin_start()
        with self.assertRaises(LifecycleError):
            lifecycle.record_check("network", True)

    def test_invalid_transition_is_rejected(self):
        lifecycle = CoreLifecycle()
        with self.assertRaises(LifecycleError):
            lifecycle.mark_ready()
        lifecycle.begin_start()
        with self.assertRaises(LifecycleError):
            lifecycle.begin_start()

    def test_stop_sequence_clears_readiness(self):
        lifecycle = CoreLifecycle(("database",))
        lifecycle.begin_start()
        lifecycle.record_check("database", True)
        lifecycle.mark_ready()
        lifecycle.begin_stop()
        stopped = lifecycle.mark_stopped()
        self.assertEqual(stopped.state, CoreState.STOPPED)
        self.assertEqual(dict(stopped.checks), {})

    def test_failed_core_can_restart(self):
        lifecycle = CoreLifecycle()
        lifecycle.begin_start()
        lifecycle.fail("startup fault")
        self.assertEqual(lifecycle.begin_start().state, CoreState.STARTING)

    def test_snapshot_does_not_expose_mutable_internal_checks(self):
        lifecycle = CoreLifecycle(("database",))
        lifecycle.begin_start()
        snapshot = lifecycle.snapshot()
        snapshot.checks["database"] = True
        self.assertEqual(dict(lifecycle.snapshot().checks), {})


if __name__ == "__main__":
    unittest.main()
