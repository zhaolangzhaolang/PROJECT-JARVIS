"""Owning Windows process-handle lifetime monitor; deliberately no process creation."""
from __future__ import annotations

import ctypes
import sys
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF
STILL_ACTIVE = 259
MAX_WAIT_MS = 60_000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class WindowsProcessMonitorError(RuntimeError):
    """Stable, non-sensitive process-monitor failure."""


class _ProcessApi(Protocol):
    def wait(self, handle: int, timeout_ms: int) -> int: ...
    def exit_code(self, handle: int) -> int: ...
    def close(self, handle: int) -> None: ...


class _WindowsProcessApi:
    """Thin Win32 adapter. It never opens or creates a process."""

    def __init__(self, *, kernel: object | None = None) -> None:
        # The optional kernel seam exists only for deterministic adapter tests.
        # Production construction still loads Kernel32 exclusively on Windows.
        if kernel is None:
            if sys.platform != "win32":
                raise WindowsProcessMonitorError("PROCESS_PLATFORM_UNSUPPORTED")
            kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
        self._kernel = kernel
        self._kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self._kernel.WaitForSingleObject.restype = ctypes.c_uint32
        self._kernel.GetExitCodeProcess.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)
        ]
        self._kernel.GetExitCodeProcess.restype = ctypes.c_int
        self._kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        self._kernel.CloseHandle.restype = ctypes.c_int

    def wait(self, handle: int, timeout_ms: int) -> int:
        result = int(self._kernel.WaitForSingleObject(
            ctypes.c_void_p(handle), timeout_ms
        ))
        if result == WAIT_FAILED:
            raise OSError(ctypes.get_last_error(), "WaitForSingleObject failed")
        return result

    def exit_code(self, handle: int) -> int:
        value = ctypes.c_uint32()
        if not self._kernel.GetExitCodeProcess(
            ctypes.c_void_p(handle), ctypes.byref(value)
        ):
            raise OSError(ctypes.get_last_error(), "GetExitCodeProcess failed")
        return int(value.value)

    def close(self, handle: int) -> None:
        if not self._kernel.CloseHandle(ctypes.c_void_p(handle)):
            raise OSError(ctypes.get_last_error(), "CloseHandle failed")


class ProcessWaitStatus(str, Enum):
    EXITED = "exited"
    TIMEOUT = "timeout"


@dataclass(frozen=True)
class ProcessWaitResult:
    status: ProcessWaitStatus
    exit_code: int | None = None


class WindowsProcessHandleMonitor:
    """Own an already-created process HANDLE; never create or open a process.

    The caller must transfer a real process handle with SYNCHRONIZE and
    PROCESS_QUERY_LIMITED_INFORMATION rights. Ownership transfers only when
    construction succeeds. This class never accepts a PID, launches an
    executable, or starts IPC.
    """

    def __init__(self, handle: int, *, api: _ProcessApi | None = None) -> None:
        if (isinstance(handle, bool) or not isinstance(handle, int)
                or handle <= 0 or handle == _INVALID_HANDLE_VALUE
                or handle > (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1):
            raise WindowsProcessMonitorError("PROCESS_HANDLE_INVALID")
        # Complete fallible dependency setup before accepting HANDLE ownership.
        process_api = api if api is not None else _WindowsProcessApi()
        lock = threading.Lock()
        self._api = process_api
        self._lock = lock
        self._state = "owned"
        self._process_exited = False
        self._exit_code: int | None = None
        self._result: ProcessWaitResult | None = None
        # Make ownership assignment the final initialization operation: even
        # an unexpected failure while setting up monitor state cannot leave a
        # partially constructed instance claiming the caller's HANDLE.
        self._handle: int | None = handle

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def process_exited(self) -> bool:
        """Whether the OS signaled process termination, independent of handle release."""
        with self._lock:
            return self._process_exited

    @property
    def handle_owned(self) -> bool:
        """Whether this monitor still owns the HANDLE and must release it."""
        with self._lock:
            return self._handle is not None

    def wait(
        self, timeout_ms: int, *, release_on_exit: bool = True,
        release_on_error: bool = True,
    ) -> ProcessWaitResult:
        """Wait for exit; optionally retain HANDLE for ordered external teardown.

        The defaults preserve the original auto-release behavior. A session
        supervisor must set both release flags false so it can close IPC before
        releasing the process HANDLE, including when observation itself fails.
        """
        if (isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int)
                or not 0 <= timeout_ms <= MAX_WAIT_MS):
            raise WindowsProcessMonitorError("PROCESS_WAIT_TIMEOUT_INVALID")
        if not isinstance(release_on_exit, bool) or not isinstance(release_on_error, bool):
            raise WindowsProcessMonitorError("PROCESS_WAIT_POLICY_INVALID")
        with self._lock:
            if self._result is not None:
                return self._result
            if self._process_exited:
                if release_on_exit and self._state == "exited_handle_owned":
                    raise WindowsProcessMonitorError("PROCESS_HANDLE_NOT_OWNED")
                assert self._exit_code is not None
                result = ProcessWaitResult(ProcessWaitStatus.EXITED, self._exit_code)
                if self._handle is None:
                    self._result = result
                    return result
                if not release_on_exit:
                    return result
                try:
                    self._api.close(self._handle)
                except Exception as exc:
                    self._state = "exited_handle_owned"
                    raise WindowsProcessMonitorError("PROCESS_HANDLE_CLOSE_FAILED") from exc
                self._handle = None
                self._state = "exited"
                self._result = result
                return result
            if self._handle is None or self._state != "owned":
                raise WindowsProcessMonitorError("PROCESS_HANDLE_NOT_OWNED")
            handle = self._handle
            try:
                outcome = self._api.wait(handle, timeout_ms)
                if outcome == WAIT_TIMEOUT:
                    return ProcessWaitResult(ProcessWaitStatus.TIMEOUT)
                if outcome != WAIT_OBJECT_0:
                    raise WindowsProcessMonitorError("PROCESS_WAIT_RESULT_INVALID")
                code = self._api.exit_code(handle)
                if code == STILL_ACTIVE:
                    raise WindowsProcessMonitorError("PROCESS_EXIT_STATUS_INCONSISTENT")
                self._process_exited = True
                self._exit_code = code
            except Exception as exc:
                self._state = "failed"
                if release_on_error:
                    try:
                        self._api.close(handle)
                        self._handle = None
                    except Exception:
                        exc.add_note(
                            "PROCESS_HANDLE_CLOSE_FAILED: HANDLE ownership retained for explicit retry"
                        )
                if isinstance(exc, WindowsProcessMonitorError):
                    raise
                raise WindowsProcessMonitorError("PROCESS_MONITOR_API_FAILED") from exc

            result = ProcessWaitResult(ProcessWaitStatus.EXITED, code)
            if not release_on_exit:
                self._state = "exited_handle_owned"
                return result
            try:
                self._api.close(handle)
            except Exception as exc:
                self._state = "exited_handle_owned"
                raise WindowsProcessMonitorError("PROCESS_HANDLE_CLOSE_FAILED") from exc
            self._handle = None
            self._state = "exited"
            self._result = result
            return result

    def close(self) -> None:
        with self._lock:
            if self._handle is None:
                return
            handle = self._handle
            try:
                self._api.close(handle)
            except Exception as exc:
                # Preserve the confirmed-exit fact while retaining HANDLE ownership.
                self._state = (
                    "exited_handle_owned" if self._process_exited else "failed"
                )
                raise WindowsProcessMonitorError("PROCESS_HANDLE_CLOSE_FAILED") from exc
            self._handle = None
            if self._process_exited:
                self._state = "exited"
                assert self._exit_code is not None
                self._result = ProcessWaitResult(
                    ProcessWaitStatus.EXITED, self._exit_code
                )
            else:
                self._state = "closed"

    def __enter__(self) -> "WindowsProcessHandleMonitor":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.close()
        except WindowsProcessMonitorError as close_error:
            if exc is not None:
                # Keep the body exception primary and preserve cleanup failure
                # as its explicit cause.
                raise exc.with_traceback(tb) from close_error
            raise
