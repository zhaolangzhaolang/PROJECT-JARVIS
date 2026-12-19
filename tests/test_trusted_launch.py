"""Deterministic tests for the side-effect-free trusted launch coordinator."""
import unittest

from jarvis_core.trusted_launch import (
    LaunchCoordinatorError, LaunchEvent, LaunchState, TrustedLaunchCoordinator,
)


class TrustedLaunchCoordinatorTests(unittest.TestCase):
    def test_full_launch_and_process_exit_sequence(self):
        coordinator = TrustedLaunchCoordinator()
        expected = [
            (LaunchEvent.BEGIN, LaunchState.VERIFYING_INSTALLATION),
            (LaunchEvent.INSTALLATION_VERIFIED, LaunchState.INSTALLATION_VERIFIED),
            (LaunchEvent.EXECUTABLE_VERIFIED, LaunchState.EXECUTABLE_TRUSTED),
            (LaunchEvent.PROCESS_CREATED, LaunchState.PROCESS_CREATED),
            (LaunchEvent.PROCESS_HANDLE_RETAINED, LaunchState.PROCESS_HANDLE_RETAINED),
            (LaunchEvent.IPC_BOUND, LaunchState.IPC_BOUND),
            (LaunchEvent.SESSION_ESTABLISHED, LaunchState.SESSION_ACTIVE),
            (LaunchEvent.PROCESS_EXITED, LaunchState.STOPPING),
            (LaunchEvent.STOP_COMPLETED, LaunchState.STOPPED),
        ]
        for event, state in expected:
            snapshot = coordinator.advance(event)
            self.assertEqual(snapshot.state, state)
        self.assertEqual(snapshot.sequence, len(expected))
        self.assertEqual(snapshot.history, tuple(event for event, _ in expected))

    def test_rejects_out_of_order_and_string_events_without_mutation(self):
        coordinator = TrustedLaunchCoordinator()
        before = coordinator.snapshot
        for event in (LaunchEvent.IPC_BOUND, "installation_verified", None):
            with self.subTest(event=event):
                with self.assertRaises(LaunchCoordinatorError):
                    coordinator.advance(event)
                self.assertEqual(coordinator.snapshot, before)

    def test_rejects_duplicate_and_skipped_transitions(self):
        coordinator = TrustedLaunchCoordinator()
        coordinator.advance(LaunchEvent.BEGIN)
        with self.assertRaisesRegex(LaunchCoordinatorError, "LAUNCH_TRANSITION_INVALID"):
            coordinator.advance(LaunchEvent.BEGIN)
        with self.assertRaisesRegex(LaunchCoordinatorError, "LAUNCH_TRANSITION_INVALID"):
            coordinator.advance(LaunchEvent.EXECUTABLE_VERIFIED)
        self.assertEqual(coordinator.snapshot.state, LaunchState.VERIFYING_INSTALLATION)

    def test_failure_is_terminal_and_does_not_expose_details(self):
        coordinator = TrustedLaunchCoordinator()
        coordinator.advance(LaunchEvent.BEGIN)
        failed = coordinator.advance(LaunchEvent.FAILED, failure_code="INSTALL_TRUST_FAILED")
        self.assertEqual(failed.state, LaunchState.FAILED)
        self.assertEqual(failed.failure_code, "INSTALL_TRUST_FAILED")
        with self.assertRaises(LaunchCoordinatorError):
            coordinator.advance(LaunchEvent.BEGIN)
        with self.assertRaises(LaunchCoordinatorError):
            coordinator.advance(LaunchEvent.STOP_COMPLETED)

    def test_failure_code_is_strict_and_required(self):
        coordinator = TrustedLaunchCoordinator()
        coordinator.advance(LaunchEvent.BEGIN)
        for code in (None, "", "private path", "lowercase", "A" * 65):
            with self.subTest(code=code):
                with self.assertRaises(LaunchCoordinatorError):
                    coordinator.advance(LaunchEvent.FAILED, failure_code=code)
        self.assertEqual(coordinator.snapshot.sequence, 1)

    def test_failure_code_not_allowed_on_success_event(self):
        with self.assertRaisesRegex(LaunchCoordinatorError, "LAUNCH_FAILURE_CODE_UNEXPECTED"):
            TrustedLaunchCoordinator().advance(LaunchEvent.BEGIN, failure_code="NOPE")

    def test_begin_stop_is_available_before_or_after_session_activation(self):
        for last_event in (
            LaunchEvent.BEGIN,
            LaunchEvent.INSTALLATION_VERIFIED,
            LaunchEvent.EXECUTABLE_VERIFIED,
            LaunchEvent.PROCESS_HANDLE_RETAINED,
            LaunchEvent.IPC_BOUND,
            LaunchEvent.SESSION_ESTABLISHED,
        ):
            coordinator = TrustedLaunchCoordinator()
            coordinator.advance(LaunchEvent.BEGIN)
            if last_event is not LaunchEvent.BEGIN:
                sequence = [
                    LaunchEvent.INSTALLATION_VERIFIED,
                    LaunchEvent.EXECUTABLE_VERIFIED,
                    LaunchEvent.PROCESS_CREATED,
                    LaunchEvent.PROCESS_HANDLE_RETAINED,
                    LaunchEvent.IPC_BOUND,
                    LaunchEvent.SESSION_ESTABLISHED,
                ]
                for event in sequence[:sequence.index(last_event) + 1]:
                    coordinator.advance(event)
            snapshot = coordinator.advance(LaunchEvent.BEGIN_STOP)
            self.assertEqual(snapshot.state, LaunchState.STOPPING)
            self.assertEqual(
                coordinator.advance(LaunchEvent.STOP_COMPLETED).state,
                LaunchState.STOPPED,
            )

    def test_process_exit_only_allowed_after_session_is_active(self):
        coordinator = TrustedLaunchCoordinator()
        with self.assertRaises(LaunchCoordinatorError):
            coordinator.advance(LaunchEvent.PROCESS_EXITED)
        self.assertEqual(coordinator.snapshot.state, LaunchState.STOPPED)

    def test_snapshot_is_frozen_and_history_is_immutable(self):
        coordinator = TrustedLaunchCoordinator()
        snapshot = coordinator.advance(LaunchEvent.BEGIN)
        with self.assertRaises((AttributeError, TypeError)):
            snapshot.state = LaunchState.FAILED
        self.assertIsInstance(snapshot.history, tuple)
        coordinator.advance(LaunchEvent.INSTALLATION_VERIFIED)
        self.assertEqual(snapshot.sequence, 1)
        self.assertEqual(len(snapshot.history), 1)

    def test_failed_cleanup_during_stop_fails_closed(self):
        coordinator = TrustedLaunchCoordinator()
        coordinator.advance(LaunchEvent.BEGIN)
        coordinator.advance(LaunchEvent.BEGIN_STOP)
        snapshot = coordinator.advance(LaunchEvent.FAILED, failure_code="CLEANUP_FAILED")
        self.assertEqual(snapshot.state, LaunchState.FAILED)
        self.assertEqual(snapshot.failure_code, "CLEANUP_FAILED")

    def test_stop_completion_is_not_idempotently_replayed(self):
        coordinator = TrustedLaunchCoordinator()
        coordinator.advance(LaunchEvent.BEGIN)
        coordinator.advance(LaunchEvent.BEGIN_STOP)
        coordinator.advance(LaunchEvent.STOP_COMPLETED)
        with self.assertRaises(LaunchCoordinatorError):
            coordinator.advance(LaunchEvent.STOP_COMPLETED)


if __name__ == "__main__":
    unittest.main()
