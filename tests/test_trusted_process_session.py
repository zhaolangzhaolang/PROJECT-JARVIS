"""Tests for the side-effect-free trusted process-session ownership ledger."""
import unittest

from jarvis_core.trusted_process_session import (
    ProcessSessionError, ProcessSessionState, TrustedProcessSession,
)


class TrustedProcessSessionTests(unittest.TestCase):
    def _active(self):
        session = TrustedProcessSession()
        session.record_process_created(4242)
        session.record_process_handle_retained()
        session.record_pipe_bound(4242)
        session.record_client_connected(4242)
        return session

    def test_full_session_and_ordered_teardown(self):
        session = self._active()
        self.assertEqual(session.snapshot.state, ProcessSessionState.ACTIVE)
        session.begin_stop()
        with self.assertRaisesRegex(ProcessSessionError, "PROCESS_SESSION_RELEASE_ORDER_INVALID"):
            session.record_process_handle_released()
        session.record_pipe_closed()
        session.record_process_handle_released()
        result = session.complete_stop()
        self.assertEqual(result.state, ProcessSessionState.CLOSED)
        self.assertFalse(result.pipe_owned)
        self.assertFalse(result.pipe_connected)
        self.assertFalse(result.process_handle_owned)

    def test_creation_retains_launcher_handle_until_monitor_transfer(self):
        session = TrustedProcessSession()
        created = session.record_process_created(42)
        self.assertTrue(created.process_handle_owned)
        self.assertFalse(created.monitor_owns_process_handle)
        retained = session.record_process_handle_retained()
        self.assertTrue(retained.process_handle_owned)
        self.assertTrue(retained.monitor_owns_process_handle)

    def test_handle_transfer_failure_can_be_cleaned_up_by_creator(self):
        session = TrustedProcessSession()
        session.record_process_created(42)
        session.begin_stop()
        session.record_process_handle_released()
        closed = session.complete_stop()
        self.assertFalse(closed.process_handle_owned)
        self.assertFalse(closed.monitor_owns_process_handle)

    def test_pipe_cannot_bind_before_handle_retained(self):
        session = TrustedProcessSession()
        session.record_process_created(42)
        with self.assertRaisesRegex(ProcessSessionError, "PROCESS_SESSION_PIPE_IDENTITY_MISMATCH"):
            session.record_pipe_bound(42)
        self.assertTrue(session.snapshot.process_handle_owned)
        self.assertFalse(session.snapshot.monitor_owns_process_handle)
        self.assertFalse(session.snapshot.pipe_owned)

    def test_mismatched_pid_is_rejected_without_resource_claim(self):
        session = TrustedProcessSession()
        session.record_process_created(42)
        session.record_process_handle_retained()
        with self.assertRaisesRegex(ProcessSessionError, "PROCESS_SESSION_PIPE_IDENTITY_MISMATCH"):
            session.record_pipe_bound(43)
        self.assertFalse(session.snapshot.pipe_owned)

    def test_connected_client_pid_must_match_created_process(self):
        session = TrustedProcessSession()
        session.record_process_created(42)
        session.record_process_handle_retained()
        session.record_pipe_bound(42)
        with self.assertRaisesRegex(ProcessSessionError, "PROCESS_SESSION_PIPE_IDENTITY_MISMATCH"):
            session.record_client_connected(43)
        self.assertFalse(session.snapshot.pipe_connected)

    def test_stop_before_pipe_creation_releases_only_process_handle(self):
        session = TrustedProcessSession()
        session.record_process_created(42)
        session.record_process_handle_retained()
        session.begin_stop()
        session.record_process_handle_released()
        self.assertEqual(session.complete_stop().state, ProcessSessionState.CLOSED)

    def test_stop_is_idempotent_but_resource_release_is_not(self):
        session = self._active()
        first = session.begin_stop()
        second = session.begin_stop()
        self.assertEqual(first.sequence, second.sequence)
        session.record_pipe_closed()
        with self.assertRaises(ProcessSessionError):
            session.record_pipe_closed()

    def test_failure_preserves_outstanding_ownership_facts(self):
        session = self._active()
        failed = session.fail("PIPE_CLOSE_FAILED")
        self.assertEqual(failed.state, ProcessSessionState.FAILED)
        self.assertTrue(failed.process_handle_owned)
        self.assertTrue(failed.pipe_owned)
        self.assertTrue(failed.pipe_connected)
        session.begin_stop()
        session.record_pipe_closed()
        session.record_process_handle_released()
        self.assertEqual(session.complete_stop().state, ProcessSessionState.CLOSED)

    def test_confirmed_process_exit_enters_teardown_and_invalidates_session(self):
        session = self._active()
        exited = session.record_process_exited()
        self.assertEqual(exited.state, ProcessSessionState.STOPPING)
        self.assertTrue(exited.process_exited)
        self.assertTrue(exited.process_handle_owned)
        self.assertTrue(exited.pipe_owned)
        with self.assertRaises(ProcessSessionError):
            session.record_client_connected(4242)
        session.record_pipe_closed()
        session.record_process_handle_released()
        self.assertEqual(session.complete_stop().state, ProcessSessionState.CLOSED)

    def test_bool_client_pid_is_rejected(self):
        session = TrustedProcessSession()
        session.record_process_created(1)
        session.record_process_handle_retained()
        session.record_pipe_bound(1)
        with self.assertRaisesRegex(ProcessSessionError, "PROCESS_SESSION_PIPE_IDENTITY_MISMATCH"):
            session.record_client_connected(True)
        self.assertFalse(session.snapshot.pipe_connected)

    def test_invalid_pid_and_failure_code_rejected(self):
        for pid in (0, -1, True, 1.5, "42", 0x1_0000_0000):
            with self.subTest(pid=pid):
                with self.assertRaises(ProcessSessionError):
                    TrustedProcessSession().record_process_created(pid)
        session = TrustedProcessSession()
        session.record_process_created(42)
        for code in ("bad detail", "", "a" * 65):
            with self.subTest(code=code):
                with self.assertRaises(ProcessSessionError):
                    session.fail(code)
        self.assertEqual(session.snapshot.sequence, 1)

    def test_snapshot_is_frozen(self):
        session = self._active()
        snapshot = session.snapshot
        with self.assertRaises((AttributeError, TypeError)):
            snapshot.pipe_owned = False
        self.assertTrue(snapshot.pipe_owned)

    def test_cannot_complete_stop_while_any_resource_remains(self):
        session = self._active()
        session.begin_stop()
        with self.assertRaisesRegex(ProcessSessionError, "PROCESS_SESSION_RESOURCES_REMAIN"):
            session.complete_stop()


if __name__ == "__main__":
    unittest.main()
