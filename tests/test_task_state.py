"""Tests for the pure JARVIS task state machine."""
import unittest

from jarvis_core.task_state import (
    TaskStateError, finalize_task_cancel, recover_after_restart,
    request_task_cancel, transition_task,
)


class TaskStateMachineTests(unittest.TestCase):
    def test_normal_lifecycle_reaches_completed(self):
        state, version = "queued", 1
        for target in ("understanding", "planning", "ready", "running", "verifying", "completed"):
            result = transition_task(state, target, expected_version=version, current_version=version)
            state, version = result.to_state, result.new_version
        self.assertEqual((state, version), ("completed", 7))

    def test_approval_gate_precedes_ready(self):
        result = transition_task("planning", "awaiting_approval",
                                 expected_version=2, current_version=2)
        self.assertEqual(result.to_state, "awaiting_approval")
        with self.assertRaisesRegex(TaskStateError, "TASK_TRANSITION_INVALID"):
            transition_task("planning", "running", expected_version=2, current_version=2)

    def test_invalid_transition_is_rejected(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_TRANSITION_INVALID"):
            transition_task("queued", "completed", expected_version=1, current_version=1)

    def test_terminal_state_is_immutable(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_TERMINAL_IMMUTABLE"):
            transition_task("completed", "running", expected_version=3, current_version=3)

    def test_optimistic_version_conflict_is_rejected(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_VERSION_CONFLICT"):
            transition_task("ready", "running", expected_version=2, current_version=3)

    def test_paused_task_cannot_resume_execution_without_reconciliation(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_RECOVERY_REQUIRED"):
            transition_task("paused", "running", expected_version=4, current_version=4)

    def test_paused_task_can_resume_after_reconciliation(self):
        result = transition_task("paused", "running", expected_version=4,
                                 current_version=4, recovery_verified=True)
        self.assertEqual(result.new_version, 5)

    def test_restart_quarantines_running_task(self):
        result = recover_after_restart("running", current_version=7)
        self.assertEqual((result.state, result.version), ("paused", 8))
        self.assertTrue(result.recovery_required)

    def test_restart_does_not_replay_ready_task(self):
        result = recover_after_restart("ready", current_version=2)
        self.assertEqual((result.state, result.version), ("ready", 2))
        self.assertFalse(result.recovery_required)

    def test_cancel_before_execution_is_immediate(self):
        result = request_task_cancel("ready")
        self.assertEqual(result.state, "cancelled")
        self.assertFalse(result.requires_executor_ack)

    def test_cancel_during_execution_waits_for_executor(self):
        result = request_task_cancel("running")
        self.assertEqual(result.state, "running")
        self.assertTrue(result.cancel_requested)
        self.assertTrue(result.requires_executor_ack)

    def test_cancel_cannot_finalize_before_executor_stops(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_CANCEL_NOT_CONFIRMED"):
            finalize_task_cancel("running", cancel_requested=True,
                                 executor_stopped=False, side_effects_reconciled=False)

    def test_cancel_requires_side_effect_reconciliation(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_RECOVERY_REQUIRED"):
            finalize_task_cancel("running", cancel_requested=True,
                                 executor_stopped=True, side_effects_reconciled=False)

    def test_cancel_finalizes_after_safe_stop(self):
        result = finalize_task_cancel("running", cancel_requested=True,
                                      executor_stopped=True, side_effects_reconciled=True)
        self.assertEqual(result, "cancelled")

    def test_cancel_recovered_paused_task_requires_reconciliation(self):
        result = request_task_cancel("paused", recovery_required=True)
        self.assertEqual(result.state, "paused")
        self.assertTrue(result.requires_reconciliation)
        self.assertFalse(result.requires_executor_ack)

    def test_recovered_paused_task_cannot_finalize_cancel_before_reconciliation(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_RECOVERY_REQUIRED"):
            finalize_task_cancel("paused", cancel_requested=True,
                                 executor_stopped=True, side_effects_reconciled=False,
                                 recovery_required=True)

    def test_recovered_paused_task_can_cancel_after_reconciliation(self):
        result = finalize_task_cancel("paused", cancel_requested=True,
                                      executor_stopped=True, side_effects_reconciled=True,
                                      recovery_required=True)
        self.assertEqual(result, "cancelled")

    def test_terminal_task_cannot_be_cancelled(self):
        with self.assertRaisesRegex(TaskStateError, "TASK_TERMINAL_IMMUTABLE"):
            request_task_cancel("failed")


if __name__ == "__main__":
    unittest.main()
