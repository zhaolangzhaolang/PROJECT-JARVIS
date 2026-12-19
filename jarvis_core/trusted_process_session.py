"""Pure ownership ledger for a trusted desktop process session.

This module performs no Win32 calls and owns no OS resources. Core composition
code records successful adapter outcomes here. The ledger enforces teardown
ordering and reports outstanding ownership; it does not prove that a PID and
HANDLE originate from the same CreateProcessW call.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from enum import Enum


class ProcessSessionError(RuntimeError):
    """Stable, non-sensitive process-session contract failure."""


class ProcessSessionState(str, Enum):
    EMPTY = "empty"
    PROCESS_CREATED = "process_created"
    HANDLE_RETAINED = "handle_retained"
    PIPE_BOUND = "pipe_bound"
    ACTIVE = "active"
    STOPPING = "stopping"
    CLOSED = "closed"
    FAILED = "failed"


@dataclass(frozen=True)
class ProcessSessionSnapshot:
    state: ProcessSessionState
    process_id: int | None
    process_handle_owned: bool
    monitor_owns_process_handle: bool
    pipe_owned: bool
    pipe_connected: bool
    process_exited: bool
    sequence: int
    failure_code: str | None


class TrustedProcessSession:
    """Track resource facts and require pipe teardown before process HANDLE release.

    This is a Core-internal orchestration ledger, not a security boundary.
    Callers must report facts only after the corresponding native operation
    succeeds. The process HANDLE remains owned until explicitly released.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._state = ProcessSessionState.EMPTY
        self._process_id: int | None = None
        self._process_handle_owned = False
        self._monitor_owns_process_handle = False
        self._pipe_owned = False
        self._pipe_connected = False
        self._process_exited = False
        self._sequence = 0
        self._failure_code: str | None = None

    @property
    def snapshot(self) -> ProcessSessionSnapshot:
        with self._lock:
            return ProcessSessionSnapshot(
                self._state, self._process_id, self._process_handle_owned,
                self._monitor_owns_process_handle, self._pipe_owned, self._pipe_connected, self._process_exited,
                self._sequence, self._failure_code,
            )

    @staticmethod
    def _valid_pid(process_id: int) -> bool:
        return (
            isinstance(process_id, int) and not isinstance(process_id, bool)
            and 0 < process_id <= 0xFFFFFFFF
        )

    def _record(self) -> ProcessSessionSnapshot:
        self._sequence += 1
        return self.snapshot

    def record_process_created(self, process_id: int) -> ProcessSessionSnapshot:
        if not self._valid_pid(process_id):
            raise ProcessSessionError("PROCESS_SESSION_PID_INVALID")
        with self._lock:
            if self._state is not ProcessSessionState.EMPTY:
                raise ProcessSessionError("PROCESS_SESSION_TRANSITION_INVALID")
            self._process_id = process_id
            self._process_handle_owned = True  # creator retains raw HANDLE until transfer
            self._state = ProcessSessionState.PROCESS_CREATED
            return self._record()

    def record_process_handle_retained(self) -> ProcessSessionSnapshot:
        with self._lock:
            if self._state is not ProcessSessionState.PROCESS_CREATED:
                raise ProcessSessionError("PROCESS_SESSION_TRANSITION_INVALID")
            self._monitor_owns_process_handle = True
            self._state = ProcessSessionState.HANDLE_RETAINED
            return self._record()

    def record_pipe_bound(self, client_pid: int) -> ProcessSessionSnapshot:
        if not self._valid_pid(client_pid):
            raise ProcessSessionError("PROCESS_SESSION_PID_INVALID")
        with self._lock:
            if (self._state is not ProcessSessionState.HANDLE_RETAINED
                    or not self._process_handle_owned
                    or not self._monitor_owns_process_handle
                    or client_pid != self._process_id):
                raise ProcessSessionError("PROCESS_SESSION_PIPE_IDENTITY_MISMATCH")
            self._pipe_owned = True
            self._state = ProcessSessionState.PIPE_BOUND
            return self._record()

    def record_client_connected(self, client_pid: int) -> ProcessSessionSnapshot:
        with self._lock:
            if (not self._valid_pid(client_pid)
                    or self._state is not ProcessSessionState.PIPE_BOUND
                    or not self._pipe_owned
                    or client_pid != self._process_id):
                raise ProcessSessionError("PROCESS_SESSION_PIPE_IDENTITY_MISMATCH")
            self._pipe_connected = True
            self._state = ProcessSessionState.ACTIVE
            return self._record()

    def begin_stop(self) -> ProcessSessionSnapshot:
        with self._lock:
            if self._state not in (
                ProcessSessionState.PROCESS_CREATED,
                ProcessSessionState.HANDLE_RETAINED,
                ProcessSessionState.PIPE_BOUND,
                ProcessSessionState.ACTIVE,
                ProcessSessionState.FAILED,
            ):
                if self._state is ProcessSessionState.STOPPING:
                    return self.snapshot
                if self._state is ProcessSessionState.CLOSED:
                    return self.snapshot
                raise ProcessSessionError("PROCESS_SESSION_TRANSITION_INVALID")
            self._state = ProcessSessionState.STOPPING
            return self._record()

    def record_process_exited(self) -> ProcessSessionSnapshot:
        """Record OS-confirmed process exit and immediately begin teardown."""
        with self._lock:
            if (not self._process_handle_owned
                    or self._state not in (
                        ProcessSessionState.HANDLE_RETAINED,
                        ProcessSessionState.PIPE_BOUND,
                        ProcessSessionState.ACTIVE,
                    )):
                raise ProcessSessionError("PROCESS_SESSION_EXIT_STATE_INVALID")
            self._process_exited = True
            self._state = ProcessSessionState.STOPPING
            return self._record()

    def record_pipe_closed(self) -> ProcessSessionSnapshot:
        with self._lock:
            if self._state is not ProcessSessionState.STOPPING or not self._pipe_owned:
                raise ProcessSessionError("PROCESS_SESSION_PIPE_NOT_OWNED")
            self._pipe_connected = False
            self._pipe_owned = False
            return self._record()

    def record_process_handle_released(self) -> ProcessSessionSnapshot:
        with self._lock:
            if (self._state is not ProcessSessionState.STOPPING
                    or self._pipe_owned or self._pipe_connected
                    or not self._process_handle_owned):
                raise ProcessSessionError("PROCESS_SESSION_RELEASE_ORDER_INVALID")
            self._process_handle_owned = False
            self._monitor_owns_process_handle = False
            return self._record()

    def complete_stop(self) -> ProcessSessionSnapshot:
        with self._lock:
            if (self._state is not ProcessSessionState.STOPPING
                    or self._pipe_owned or self._pipe_connected
                    or self._process_handle_owned):
                raise ProcessSessionError("PROCESS_SESSION_RESOURCES_REMAIN")
            self._state = ProcessSessionState.CLOSED
            return self._record()

    def fail(self, failure_code: str) -> ProcessSessionSnapshot:
        import re
        if (not isinstance(failure_code, str)
                or re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", failure_code) is None):
            raise ProcessSessionError("PROCESS_SESSION_FAILURE_CODE_INVALID")
        with self._lock:
            if self._state in (ProcessSessionState.EMPTY, ProcessSessionState.CLOSED):
                raise ProcessSessionError("PROCESS_SESSION_TRANSITION_INVALID")
            self._state = ProcessSessionState.FAILED
            self._failure_code = failure_code
            return self._record()
