"""Fake-adapter contract tests for owning Windows process-handle monitoring."""
import unittest
from unittest.mock import patch

from jarvis_core.windows_process_monitor import (
    MAX_WAIT_MS, STILL_ACTIVE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    ProcessWaitStatus, WindowsProcessHandleMonitor, WindowsProcessMonitorError,
    _WindowsProcessApi,
)


class FakeProcessApi:
    def __init__(self, outcomes=None, code=23):
        self.outcomes = list(outcomes or [WAIT_TIMEOUT])
        self.code = code
        self.wait_calls = []
        self.exit_calls = []
        self.closed = []

    def wait(self, handle, timeout_ms):
        self.wait_calls.append((handle, timeout_ms))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def exit_code(self, handle):
        self.exit_calls.append(handle)
        if isinstance(self.code, Exception):
            raise self.code
        return self.code

    def close(self, handle):
        self.closed.append(handle)


class FakeWin32Function:
    def __init__(self, callback):
        self.callback = callback
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.callback(*args)


class FakeKernel32:
    def __init__(self, exit_code=37):
        self.calls = []
        self.exit_code_value = exit_code
        self.WaitForSingleObject = FakeWin32Function(self._wait)
        self.GetExitCodeProcess = FakeWin32Function(self._get_exit_code)
        self.CloseHandle = FakeWin32Function(self._close)

    def _wait(self, handle, timeout_ms):
        self.calls.append(("wait", handle.value, timeout_ms))
        return WAIT_TIMEOUT

    def _get_exit_code(self, handle, output):
        self.calls.append(("exit_code", handle.value))
        import ctypes
        ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32))[0] = self.exit_code_value
        return 1

    def _close(self, handle):
        self.calls.append(("close", handle.value))
        return 1


class WindowsProcessMonitorTests(unittest.TestCase):
    def test_win32_adapter_binds_and_marshals_kernel_calls(self):
        kernel = FakeKernel32(exit_code=41)
        adapter = _WindowsProcessApi(kernel=kernel)
        self.assertEqual(adapter.wait(0x1234, 321), WAIT_TIMEOUT)
        self.assertEqual(adapter.exit_code(0x1234), 41)
        adapter.close(0x1234)
        self.assertEqual(kernel.calls, [
            ("wait", 0x1234, 321),
            ("exit_code", 0x1234),
            ("close", 0x1234),
        ])
        self.assertIsNotNone(kernel.WaitForSingleObject.argtypes)
        self.assertIsNotNone(kernel.GetExitCodeProcess.argtypes)
        self.assertIsNotNone(kernel.CloseHandle.argtypes)

    def test_win32_adapter_reports_wait_failed_with_last_error(self):
        kernel = FakeKernel32()
        kernel.WaitForSingleObject = FakeWin32Function(lambda handle, timeout: WAIT_FAILED)
        adapter = _WindowsProcessApi(kernel=kernel)
        with patch("jarvis_core.windows_process_monitor.ctypes.get_last_error", return_value=6, create=True):
            with self.assertRaises(OSError) as raised:
                adapter.wait(0x1234, 10)
        self.assertEqual(raised.exception.errno, 6)

    def test_win32_adapter_reports_exit_code_failure(self):
        kernel = FakeKernel32()
        kernel.GetExitCodeProcess = FakeWin32Function(lambda handle, output: 0)
        adapter = _WindowsProcessApi(kernel=kernel)
        with patch("jarvis_core.windows_process_monitor.ctypes.get_last_error", return_value=87, create=True):
            with self.assertRaises(OSError) as raised:
                adapter.exit_code(0x1234)
        self.assertEqual(raised.exception.errno, 87)

    def test_win32_adapter_reports_close_failure(self):
        kernel = FakeKernel32()
        kernel.CloseHandle = FakeWin32Function(lambda handle: 0)
        adapter = _WindowsProcessApi(kernel=kernel)
        with patch("jarvis_core.windows_process_monitor.ctypes.get_last_error", return_value=6, create=True):
            with self.assertRaises(OSError) as raised:
                adapter.close(0x1234)
        self.assertEqual(raised.exception.errno, 6)

    def test_rejects_invalid_handles(self):
        for handle in (0, -1, True, False, "42", None):
            with self.subTest(handle=handle):
                with self.assertRaises(WindowsProcessMonitorError):
                    WindowsProcessHandleMonitor(handle, api=FakeProcessApi())

    def test_timeout_retains_handle_and_does_not_query_exit_code(self):
        api = FakeProcessApi([WAIT_TIMEOUT, WAIT_OBJECT_0], code=17)
        monitor = WindowsProcessHandleMonitor(42, api=api)
        result = monitor.wait(100)
        self.assertEqual(result.status, ProcessWaitStatus.TIMEOUT)
        self.assertEqual(monitor.state, "owned")
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.exit_calls, [])
        self.assertEqual(api.closed, [])
        exited = monitor.wait(200)
        self.assertEqual(exited.status, ProcessWaitStatus.EXITED)
        self.assertEqual(exited.exit_code, 17)
        self.assertEqual(api.closed, [42])
        self.assertEqual(monitor.state, "exited")
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(monitor.wait(0), exited)
        monitor.close()
        self.assertEqual(api.closed, [42])

    def test_signaled_exit_reads_code_then_closes_once(self):
        api = FakeProcessApi([WAIT_OBJECT_0], code=0)
        monitor = WindowsProcessHandleMonitor(7, api=api)
        result = monitor.wait(0)
        self.assertEqual(result, type(result)(ProcessWaitStatus.EXITED, 0))
        self.assertEqual(api.exit_calls, [7])
        self.assertEqual(api.closed, [7])

    def test_concurrent_close_waits_until_blocking_wait_releases_ownership(self):
        import threading

        entered_wait = threading.Event()
        release_wait = threading.Event()
        close_started = threading.Event()

        class BlockingApi(FakeProcessApi):
            def wait(self, handle, timeout_ms):
                entered_wait.set()
                if not release_wait.wait(2):
                    raise AssertionError("test wait release timed out")
                return WAIT_TIMEOUT

        api = BlockingApi()
        monitor = WindowsProcessHandleMonitor(81, api=api)
        wait_errors = []
        close_errors = []

        def run_wait():
            try:
                monitor.wait(100)
            except Exception as exc:
                wait_errors.append(exc)

        def run_close():
            close_started.set()
            try:
                monitor.close()
            except Exception as exc:
                close_errors.append(exc)

        waiter = threading.Thread(target=run_wait)
        waiter.start()
        self.assertTrue(entered_wait.wait(1))
        closer = threading.Thread(target=run_close)
        closer.start()
        self.assertTrue(close_started.wait(1))
        self.assertEqual(api.closed, [])
        release_wait.set()
        waiter.join(2)
        closer.join(2)
        self.assertFalse(waiter.is_alive())
        self.assertFalse(closer.is_alive())
        self.assertEqual(wait_errors, [])
        self.assertEqual(close_errors, [])
        self.assertEqual(api.closed, [81])
        self.assertEqual(monitor.state, "closed")

    def test_close_is_idempotent_and_prevents_future_wait(self):
        api = FakeProcessApi()
        monitor = WindowsProcessHandleMonitor(8, api=api)
        monitor.close()
        monitor.close()
        self.assertEqual(api.closed, [8])
        self.assertEqual(monitor.state, "closed")
        self.assertFalse(monitor.handle_owned)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_NOT_OWNED"):
            monitor.wait(1)

    def test_explicit_close_after_timeout_releases_handle_without_claiming_exit(self):
        api = FakeProcessApi([WAIT_TIMEOUT])
        monitor = WindowsProcessHandleMonitor(93, api=api)
        self.assertEqual(monitor.wait(5).status, ProcessWaitStatus.TIMEOUT)
        self.assertFalse(monitor.process_exited)
        self.assertTrue(monitor.handle_owned)

        monitor.close()

        self.assertEqual(monitor.state, "closed")
        self.assertFalse(monitor.process_exited)
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(api.closed, [93])
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_NOT_OWNED"):
            monitor.wait(0)

    def test_repeated_explicit_close_failure_preserves_failed_state(self):
        class CloseFailsTwice(FakeProcessApi):
            def __init__(self):
                super().__init__()
                self.close_attempts = 0

            def close(self, handle):
                self.close_attempts += 1
                if self.close_attempts <= 2:
                    raise OSError("close still failing")
                self.closed.append(handle)

        api = CloseFailsTwice()
        monitor = WindowsProcessHandleMonitor(94, api=api)
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_CLOSE_FAILED"):
                    monitor.close()
                self.assertEqual(monitor.state, "failed")
                self.assertFalse(monitor.process_exited)
                self.assertTrue(monitor.handle_owned)
                self.assertEqual(api.closed, [])
        monitor.close()
        self.assertEqual(api.close_attempts, 3)
        self.assertEqual(api.closed, [94])
        self.assertEqual(monitor.state, "closed")
        self.assertFalse(monitor.handle_owned)

    def test_rejects_unbounded_or_invalid_timeouts(self):
        api = FakeProcessApi()
        monitor = WindowsProcessHandleMonitor(9, api=api)
        for timeout in (-1, MAX_WAIT_MS + 1, 0xFFFFFFFF, True, 1.5):
            with self.subTest(timeout=timeout):
                with self.assertRaises(WindowsProcessMonitorError):
                    monitor.wait(timeout)
        self.assertEqual(api.wait_calls, [])
        monitor.close()

    def test_unexpected_wait_result_fails_and_closes(self):
        api = FakeProcessApi([0x80])
        monitor = WindowsProcessHandleMonitor(10, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_WAIT_RESULT_INVALID"):
            monitor.wait(10)
        self.assertEqual(api.closed, [10])
        self.assertEqual(monitor.state, "failed")

    def test_wait_api_failure_attempts_cleanup(self):
        api = FakeProcessApi([OSError("private detail")])
        monitor = WindowsProcessHandleMonitor(11, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_MONITOR_API_FAILED"):
            monitor.wait(10)
        self.assertEqual(api.closed, [11])
        self.assertEqual(monitor.state, "failed")
        self.assertFalse(monitor.handle_owned)

    def test_exit_code_api_failure_attempts_cleanup(self):
        api = FakeProcessApi([WAIT_OBJECT_0], code=OSError("private detail"))
        monitor = WindowsProcessHandleMonitor(12, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_MONITOR_API_FAILED"):
            monitor.wait(10)
        self.assertEqual(api.closed, [12])

    def test_still_active_after_signal_is_inconsistent(self):
        api = FakeProcessApi([WAIT_OBJECT_0], code=STILL_ACTIVE)
        monitor = WindowsProcessHandleMonitor(13, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_EXIT_STATUS_INCONSISTENT"):
            monitor.wait(10)
        self.assertEqual(api.closed, [13])

    def test_exit_close_failure_is_not_retried_implicitly(self):
        class CloseFailsOnce(FakeProcessApi):
            def __init__(self):
                super().__init__([WAIT_OBJECT_0], code=0)
                self.close_attempts = 0

            def close(self, handle):
                self.close_attempts += 1
                if self.close_attempts == 1:
                    raise OSError("close failed")
                self.closed.append(handle)

        api = CloseFailsOnce()
        monitor = WindowsProcessHandleMonitor(16, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_CLOSE_FAILED"):
            monitor.wait(10)

        # A failed CloseHandle is not immediately retried by the wait error path.
        self.assertEqual(api.close_attempts, 1)
        self.assertEqual(api.closed, [])
        self.assertEqual(monitor.state, "exited_handle_owned")
        self.assertTrue(monitor.process_exited)
        self.assertTrue(monitor.handle_owned)
        # Once exit is confirmed, another wait is invalid while the handle is retained.
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_NOT_OWNED"):
            monitor.wait(10)
        self.assertEqual(api.close_attempts, 1)

        # The retained ownership can be released through an explicit retry.
        monitor.close()
        monitor.close()
        self.assertEqual(api.close_attempts, 2)
        self.assertEqual(api.closed, [16])
        self.assertEqual(monitor.state, "exited")
        self.assertTrue(monitor.process_exited)

    def test_explicit_close_retry_failure_preserves_exited_ownership_state(self):
        class CloseFailsTwice(FakeProcessApi):
            def __init__(self):
                super().__init__([WAIT_OBJECT_0], code=5)
                self.close_attempts = 0

            def close(self, handle):
                self.close_attempts += 1
                if self.close_attempts <= 2:
                    raise OSError("close failed")
                self.closed.append(handle)

        api = CloseFailsTwice()
        monitor = WindowsProcessHandleMonitor(18, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_CLOSE_FAILED"):
            monitor.wait(10)
        self.assertEqual(monitor.state, "exited_handle_owned")
        self.assertTrue(monitor.process_exited)

        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_CLOSE_FAILED"):
            monitor.close()
        self.assertEqual(monitor.state, "exited_handle_owned")
        self.assertTrue(monitor.process_exited)
        self.assertEqual(api.close_attempts, 2)

        monitor.close()
        self.assertEqual(api.close_attempts, 3)
        self.assertEqual(api.closed, [18])
        self.assertEqual(monitor.state, "exited")
        self.assertTrue(monitor.process_exited)
        self.assertFalse(monitor.handle_owned)
        # Once explicit cleanup succeeds, the previously observed result is cached.
        result = monitor.wait(0)
        self.assertEqual(result.status, ProcessWaitStatus.EXITED)
        self.assertEqual(result.exit_code, 5)
        self.assertEqual(api.wait_calls, [(18, 10)])
        self.assertEqual(api.exit_calls, [18])

    def test_exit_query_and_cleanup_close_failure_retains_unexited_handle(self):
        class CleanupCloseFailsOnce(FakeProcessApi):
            def __init__(self):
                super().__init__([WAIT_OBJECT_0], code=OSError("exit query failed"))
                self.close_attempts = 0

            def close(self, handle):
                self.close_attempts += 1
                if self.close_attempts == 1:
                    raise OSError("cleanup close failed")
                self.closed.append(handle)

        api = CleanupCloseFailsOnce()
        monitor = WindowsProcessHandleMonitor(17, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_MONITOR_API_FAILED"):
            monitor.wait(10)

        self.assertFalse(monitor.process_exited)
        self.assertEqual(monitor.state, "failed")
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.close_attempts, 1)
        self.assertEqual(api.closed, [])
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_NOT_OWNED"):
            monitor.wait(10)

        monitor.close()
        monitor.close()
        self.assertEqual(api.close_attempts, 2)
        self.assertEqual(api.closed, [17])
        self.assertEqual(monitor.state, "closed")
        self.assertFalse(monitor.handle_owned)
        self.assertFalse(monitor.process_exited)

    def test_wait_error_reports_failed_cleanup_without_losing_primary_cause(self):
        class CleanupCloseFailsOnce(FakeProcessApi):
            def __init__(self):
                super().__init__([OSError("wait failed")])
                self.close_attempts = 0

            def close(self, handle):
                self.close_attempts += 1
                if self.close_attempts == 1:
                    raise OSError("cleanup close failed")
                self.closed.append(handle)

        api = CleanupCloseFailsOnce()
        monitor = WindowsProcessHandleMonitor(95, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_MONITOR_API_FAILED") as raised:
            monitor.wait(10)

        self.assertIsInstance(raised.exception.__cause__, OSError)
        self.assertTrue(any(
            "PROCESS_HANDLE_CLOSE_FAILED" in note
            for note in raised.exception.__cause__.__notes__
        ))
        self.assertEqual(monitor.state, "failed")
        self.assertFalse(monitor.process_exited)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.close_attempts, 1)

        monitor.close()
        self.assertEqual(api.close_attempts, 2)
        self.assertEqual(api.closed, [95])
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(monitor.state, "closed")

    def test_supervisor_can_observe_exit_without_releasing_handle(self):
        api = FakeProcessApi([WAIT_OBJECT_0], code=23)
        monitor = WindowsProcessHandleMonitor(121, api=api)
        result = monitor.wait(10, release_on_exit=False, release_on_error=False)
        self.assertEqual(result.status, ProcessWaitStatus.EXITED)
        self.assertEqual(result.exit_code, 23)
        self.assertTrue(monitor.process_exited)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(monitor.state, "exited_handle_owned")
        self.assertEqual(api.closed, [])
        self.assertEqual(
            monitor.wait(0, release_on_exit=False, release_on_error=False), result
        )
        self.assertEqual(api.closed, [])
        monitor.close()
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(api.closed, [121])

    def test_supervisor_observation_error_does_not_release_handle(self):
        api = FakeProcessApi([OSError("wait failed")])
        monitor = WindowsProcessHandleMonitor(122, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_MONITOR_API_FAILED"):
            monitor.wait(10, release_on_exit=False, release_on_error=False)
        self.assertFalse(monitor.process_exited)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(monitor.state, "failed")
        self.assertEqual(api.closed, [])
        monitor.close()
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(api.closed, [122])

    def test_context_manager_releases_handle_on_normal_exit(self):
        api = FakeProcessApi()
        with WindowsProcessHandleMonitor(19, api=api) as monitor:
            self.assertTrue(monitor.handle_owned)
            self.assertEqual(monitor.state, "owned")
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(monitor.state, "closed")
        self.assertEqual(api.closed, [19])

    def test_close_failure_retains_ownership_for_retry(self):
        class FlakyClose(FakeProcessApi):
            def close(self, handle):
                if not self.closed:
                    raise OSError("close failed")
                self.closed.append(handle)
        api = FlakyClose()
        monitor = WindowsProcessHandleMonitor(14, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_HANDLE_CLOSE_FAILED"):
            monitor.close()
        self.assertEqual(monitor.state, "failed")
        self.assertTrue(monitor.handle_owned)
        self.assertFalse(monitor.process_exited)
        api.close = lambda handle: api.closed.append(handle)
        monitor.close()
        self.assertEqual(api.closed, [14])
        self.assertFalse(monitor.handle_owned)
        self.assertEqual(monitor.state, "closed")


    def test_wait_failure_and_cleanup_close_failure_retains_handle_for_retry(self):
        class CleanupCloseFailsOnce(FakeProcessApi):
            def __init__(self):
                super().__init__([OSError("wait failed")])
                self.close_attempts = 0

            def close(self, handle):
                self.close_attempts += 1
                if self.close_attempts == 1:
                    raise OSError("cleanup close failed")
                self.closed.append(handle)

        api = CleanupCloseFailsOnce()
        monitor = WindowsProcessHandleMonitor(15, api=api)
        with self.assertRaisesRegex(WindowsProcessMonitorError, "PROCESS_MONITOR_API_FAILED"):
            monitor.wait(10)

        # Failed automatic cleanup must not discard the still-owned HANDLE.
        self.assertEqual(monitor.state, "failed")
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(api.closed, [])
        self.assertEqual(api.close_attempts, 1)

        # An explicit retry may release the retained handle exactly once.
        monitor.close()
        monitor.close()
        self.assertEqual(api.closed, [15])
        self.assertEqual(api.close_attempts, 2)
        self.assertEqual(monitor.state, "closed")
        self.assertFalse(monitor.handle_owned)


    def test_late_initialization_failure_precedes_handle_ownership_transfer(self):
        class FailsBeforeOwnershipTransfer(WindowsProcessHandleMonitor):
            def __setattr__(self, name, value):
                if name == "_result":
                    object.__setattr__(
                        self, "handle_was_already_assigned", hasattr(self, "_handle")
                    )
                    raise MemoryError("simulated final state initialization failure")
                super().__setattr__(name, value)

        api = FakeProcessApi()
        monitor = FailsBeforeOwnershipTransfer.__new__(FailsBeforeOwnershipTransfer)
        with self.assertRaisesRegex(MemoryError, "simulated final state"):
            FailsBeforeOwnershipTransfer.__init__(monitor, 96, api=api)

        self.assertFalse(monitor.handle_was_already_assigned)
        self.assertFalse(hasattr(monitor, "_handle"))
        self.assertEqual(api.closed, [])

    def test_adapter_construction_failure_does_not_transfer_handle(self):
        with patch(
            "jarvis_core.windows_process_monitor._WindowsProcessApi",
            side_effect=RuntimeError("adapter initialization failed"),
        ) as adapter_factory:
            with self.assertRaisesRegex(RuntimeError, "adapter initialization failed"):
                WindowsProcessHandleMonitor(91)
        adapter_factory.assert_called_once_with()

    def test_context_body_exception_remains_primary_when_close_fails(self):
        class AlwaysCloseFails(FakeProcessApi):
            def close(self, handle):
                raise OSError("native close failure")

        api = AlwaysCloseFails()
        monitor = WindowsProcessHandleMonitor(92, api=api)
        with self.assertRaisesRegex(ValueError, "body failure") as raised:
            with monitor:
                raise ValueError("body failure")

        self.assertIsInstance(raised.exception.__cause__, WindowsProcessMonitorError)
        self.assertRegex(str(raised.exception.__cause__), "PROCESS_HANDLE_CLOSE_FAILED")
        self.assertIsInstance(raised.exception.__cause__.__cause__, OSError)
        self.assertTrue(monitor.handle_owned)
        self.assertEqual(monitor.state, "failed")

if __name__ == "__main__":
    unittest.main()
