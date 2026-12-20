"""Tests for CoreSessionSupervisor using deterministic fake adapters."""
import unittest

from jarvis_core.trusted_launch import LaunchEvent, LaunchState, TrustedLaunchCoordinator
from jarvis_core.trusted_process_session import ProcessSessionState, TrustedProcessSession
from jarvis_core.windows_process_monitor import (
    ProcessWaitStatus, WAIT_OBJECT_0, WAIT_TIMEOUT, WindowsProcessHandleMonitor,
)
from jarvis_core.supervisor_session import (
    CoreSessionSupervisor, CoreSessionSupervisorError,
)


class FakeProcessApi:
    def __init__(self, outcomes, code=0, close_failures=0):
        self.outcomes = list(outcomes)
        self.code = code
        self.close_failures = close_failures
        self.closed = []

    def wait(self, handle, timeout_ms):
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def exit_code(self, handle):
        if isinstance(self.code, Exception):
            raise self.code
        return self.code

    def close(self, handle):
        if self.close_failures:
            self.close_failures -= 1
            raise OSError("close failed")
        self.closed.append(handle)


class FakePipe:
    def __init__(self, close_failures=0):
        self.close_failures = close_failures
        self.close_calls = 0

    def close(self):
        self.close_calls += 1
        if self.close_failures:
            self.close_failures -= 1
            raise OSError("pipe close failed")


def trusted_coordinator():
    coordinator = TrustedLaunchCoordinator()
    for event in (
        LaunchEvent.BEGIN,
        LaunchEvent.INSTALLATION_VERIFIED,
        LaunchEvent.EXECUTABLE_VERIFIED,
    ):
        coordinator.advance(event)
    return coordinator


class CoreSessionSupervisorTests(unittest.TestCase):
    def _active(self, *, pipe_close_failures=0, handle_close_failures=0, first_wait=WAIT_OBJECT_0):
        coordinator = trusted_coordinator()
        session = TrustedProcessSession()
        supervisor = CoreSessionSupervisor(coordinator, session)
        supervisor.record_process_created(4242)
        api = FakeProcessApi([first_wait], code=31,
                             close_failures=handle_close_failures)
        monitor = WindowsProcessHandleMonitor(101, api=api)
        supervisor.attach_process_monitor(monitor)
        pipe = FakePipe(close_failures=pipe_close_failures)
        supervisor.attach_pipe(pipe, 4242)
        supervisor.record_client_connected(4242)
        return supervisor, coordinator, session, api, monitor, pipe

    def test_timeout_does_not_change_session_or_release_handle(self):
        supervisor, _, session, api, monitor, _ = self._active(first_wait=WAIT_TIMEOUT)
        result = supervisor.poll_process(10)
        self.assertEqual(result.status, ProcessWaitStatus.TIMEOUT)
        self.assertEqual(session.snapshot.state, ProcessSessionState.ACTIVE)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.closed, [])

    def test_exit_closes_pipe_before_process_handle(self):
        supervisor, coordinator, session, api, monitor, pipe = self._active()
        result = supervisor.poll_process(10)
        self.assertEqual(result.status, ProcessWaitStatus.EXITED)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.closed, [])
        self.assertEqual(coordinator.snapshot.state, LaunchState.STOPPING)
        result = supervisor.cleanup_after_exit()
        self.assertEqual(pipe.close_calls, 1)
        self.assertEqual(api.closed, [101])
        self.assertEqual(result.session.state, ProcessSessionState.CLOSED)
        self.assertEqual(result.launch_state, LaunchState.STOPPED)
        self.assertFalse(result.session.process_handle_owned)

    def test_pipe_close_failure_retains_process_handle_and_is_retryable(self):
        supervisor, _, session, api, monitor, pipe = self._active(pipe_close_failures=1)
        supervisor.poll_process(10)
        with self.assertRaisesRegex(CoreSessionSupervisorError, "SESSION_PIPE_CLOSE_FAILED"):
            supervisor.cleanup_after_exit()
        self.assertTrue(session.snapshot.pipe_owned)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.closed, [])
        supervisor.cleanup_after_exit()
        self.assertEqual(pipe.close_calls, 2)
        self.assertEqual(api.closed, [101])
        self.assertEqual(session.snapshot.state, ProcessSessionState.CLOSED)

    def test_process_handle_close_failure_occurs_only_after_pipe_close(self):
        supervisor, _, session, api, monitor, pipe = self._active(handle_close_failures=1)
        supervisor.poll_process(10)
        with self.assertRaisesRegex(CoreSessionSupervisorError, "SESSION_PROCESS_HANDLE_CLOSE_FAILED"):
            supervisor.cleanup_after_exit()
        self.assertFalse(session.snapshot.pipe_owned)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(pipe.close_calls, 1)
        self.assertEqual(api.closed, [])
        supervisor.cleanup_after_exit()
        self.assertEqual(api.closed, [101])
        self.assertEqual(pipe.close_calls, 1)
        self.assertEqual(session.snapshot.state, ProcessSessionState.CLOSED)

    def test_process_exit_before_client_connect_still_tears_down_safely(self):
        coordinator = trusted_coordinator()
        session = TrustedProcessSession()
        supervisor = CoreSessionSupervisor(coordinator, session)
        supervisor.record_process_created(4242)
        api = FakeProcessApi([WAIT_OBJECT_0], code=0)
        monitor = WindowsProcessHandleMonitor(104, api=api)
        supervisor.attach_process_monitor(monitor)
        pipe = FakePipe()
        supervisor.attach_pipe(pipe, 4242)
        supervisor.poll_process(10)
        self.assertEqual(coordinator.snapshot.state, LaunchState.STOPPING)
        supervisor.cleanup_after_exit()
        self.assertEqual(pipe.close_calls, 1)
        self.assertEqual(api.closed, [104])
        self.assertEqual(coordinator.snapshot.state, LaunchState.STOPPED)

    def test_exit_without_pipe_closes_only_process_handle(self):
        coordinator = trusted_coordinator()
        session = TrustedProcessSession()
        supervisor = CoreSessionSupervisor(coordinator, session)
        supervisor.record_process_created(4242)
        api = FakeProcessApi([WAIT_OBJECT_0], code=0)
        monitor = WindowsProcessHandleMonitor(105, api=api)
        supervisor.attach_process_monitor(monitor)
        supervisor.poll_process(10)
        result = supervisor.cleanup_after_exit()
        self.assertEqual(api.closed, [105])
        self.assertFalse(result.session.pipe_owned)
        self.assertEqual(result.session.state, ProcessSessionState.CLOSED)

    def test_cleanup_is_refused_before_process_exit(self):
        supervisor, _, _, _, _, _ = self._active()
        with self.assertRaisesRegex(CoreSessionSupervisorError, "SESSION_PROCESS_EXIT_NOT_CONFIRMED"):
            supervisor.cleanup_after_exit()

    def test_wait_failure_preserves_pipe_and_handle_ownership(self):
        coordinator = trusted_coordinator()
        session = TrustedProcessSession()
        supervisor = CoreSessionSupervisor(coordinator, session)
        supervisor.record_process_created(4242)
        api = FakeProcessApi([OSError("wait failed")])
        monitor = WindowsProcessHandleMonitor(102, api=api)
        supervisor.attach_process_monitor(monitor)
        pipe = FakePipe()
        supervisor.attach_pipe(pipe, 4242)
        supervisor.record_client_connected(4242)
        with self.assertRaisesRegex(CoreSessionSupervisorError, "SESSION_PROCESS_OBSERVATION_FAILED"):
            supervisor.poll_process(10)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.closed, [])
        self.assertTrue(session.snapshot.pipe_owned)
        self.assertEqual(pipe.close_calls, 0)

    def test_client_pid_mismatch_does_not_activate_session(self):
        coordinator = trusted_coordinator()
        session = TrustedProcessSession()
        supervisor = CoreSessionSupervisor(coordinator, session)
        supervisor.record_process_created(4242)
        monitor = WindowsProcessHandleMonitor(103, api=FakeProcessApi([WAIT_TIMEOUT]))
        supervisor.attach_process_monitor(monitor)
        pipe = FakePipe()
        supervisor.attach_pipe(pipe, 4242)
        with self.assertRaisesRegex(CoreSessionSupervisorError, "SESSION_CLIENT_IDENTITY_REJECTED"):
            supervisor.record_client_connected(9999)
        self.assertFalse(session.snapshot.pipe_connected)
        self.assertEqual(coordinator.snapshot.state, LaunchState.IPC_BOUND)


if __name__ == "__main__":
    unittest.main()
