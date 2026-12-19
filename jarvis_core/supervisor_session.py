"""Core-owned orchestration for an already-created trusted desktop session.

This supervisor performs no process creation, trust verification, pipe creation,
or IPC reads/writes. Native adapters are supplied by the trusted composition
root after their operations succeed. It preserves process HANDLE ownership until
the pipe has been closed, including when process observation or cleanup fails.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from jarvis_core.trusted_launch import (
    LaunchEvent, LaunchState, TrustedLaunchCoordinator,
)
from jarvis_core.trusted_process_session import (
    ProcessSessionError, ProcessSessionSnapshot, ProcessSessionState,
    TrustedProcessSession,
)
from jarvis_core.windows_process_monitor import (
    ProcessWaitResult, ProcessWaitStatus, WindowsProcessHandleMonitor,
)


class _ClosablePipe(Protocol):
    def close(self) -> None: ...


class CoreSessionSupervisorError(RuntimeError):
    """Stable, non-sensitive session-supervision failure."""


@dataclass(frozen=True)
class CoreSessionSnapshot:
    launch_state: LaunchState
    session: ProcessSessionSnapshot
    process_monitor_state: str | None


class CoreSessionSupervisor:
    """Coordinate lifecycle facts and ordered cleanup for one desktop session.

    The supplied coordinator must already be at EXECUTABLE_TRUSTED. The session
    ledger must be empty. Monitor and pipe objects must be created by trusted
    Core composition code from the same native process-creation result.
    """

    def __init__(
        self,
        coordinator: TrustedLaunchCoordinator,
        session: TrustedProcessSession,
    ) -> None:
        if coordinator.snapshot.state is not LaunchState.EXECUTABLE_TRUSTED:
            raise CoreSessionSupervisorError("SESSION_LAUNCH_NOT_TRUSTED")
        if session.snapshot.state is not ProcessSessionState.EMPTY:
            raise CoreSessionSupervisorError("SESSION_LEDGER_NOT_EMPTY")
        self._coordinator = coordinator
        self._session = session
        self._monitor: WindowsProcessHandleMonitor | None = None
        self._pipe: _ClosablePipe | None = None

    @property
    def snapshot(self) -> CoreSessionSnapshot:
        monitor_state = None if self._monitor is None else self._monitor.state
        return CoreSessionSnapshot(
            self._coordinator.snapshot.state,
            self._session.snapshot,
            monitor_state,
        )

    def record_process_created(self, process_id: int) -> CoreSessionSnapshot:
        if self._coordinator.snapshot.state is not LaunchState.EXECUTABLE_TRUSTED:
            raise CoreSessionSupervisorError("SESSION_LAUNCH_ORDER_INVALID")
        try:
            self._session.record_process_created(process_id)
            self._coordinator.advance(LaunchEvent.PROCESS_CREATED)
        except (ProcessSessionError, RuntimeError) as exc:
            raise CoreSessionSupervisorError("SESSION_PROCESS_CREATE_RECORD_FAILED") from exc
        return self.snapshot

    def attach_process_monitor(
        self, monitor: WindowsProcessHandleMonitor
    ) -> CoreSessionSnapshot:
        if (self._session.snapshot.state is not ProcessSessionState.PROCESS_CREATED
                or self._coordinator.snapshot.state is not LaunchState.PROCESS_CREATED):
            raise CoreSessionSupervisorError("SESSION_MONITOR_ATTACH_ORDER_INVALID")
        if not isinstance(monitor, WindowsProcessHandleMonitor) or not monitor.handle_owned:
            raise CoreSessionSupervisorError("SESSION_MONITOR_HANDLE_NOT_OWNED")
        try:
            self._session.record_process_handle_retained()
            self._coordinator.advance(LaunchEvent.PROCESS_HANDLE_RETAINED)
        except (ProcessSessionError, RuntimeError) as exc:
            raise CoreSessionSupervisorError("SESSION_MONITOR_ATTACH_FAILED") from exc
        self._monitor = monitor
        return self.snapshot

    def attach_pipe(self, pipe: _ClosablePipe, client_pid: int) -> CoreSessionSnapshot:
        if not callable(getattr(pipe, "close", None)):
            raise CoreSessionSupervisorError("SESSION_PIPE_ADAPTER_INVALID")
        if (self._session.snapshot.state is not ProcessSessionState.HANDLE_RETAINED
                or self._coordinator.snapshot.state is not LaunchState.PROCESS_HANDLE_RETAINED):
            raise CoreSessionSupervisorError("SESSION_PIPE_ATTACH_ORDER_INVALID")
        try:
            self._session.record_pipe_bound(client_pid)
            self._coordinator.advance(LaunchEvent.IPC_BOUND)
        except (ProcessSessionError, RuntimeError) as exc:
            raise CoreSessionSupervisorError("SESSION_PIPE_ATTACH_FAILED") from exc
        self._pipe = pipe
        return self.snapshot

    def record_client_connected(self, client_pid: int) -> CoreSessionSnapshot:
        if (self._session.snapshot.state is not ProcessSessionState.PIPE_BOUND
                or self._coordinator.snapshot.state is not LaunchState.IPC_BOUND):
            raise CoreSessionSupervisorError("SESSION_CLIENT_CONNECT_ORDER_INVALID")
        try:
            self._session.record_client_connected(client_pid)
            self._coordinator.advance(LaunchEvent.SESSION_ESTABLISHED)
        except (ProcessSessionError, RuntimeError) as exc:
            raise CoreSessionSupervisorError("SESSION_CLIENT_IDENTITY_REJECTED") from exc
        return self.snapshot

    def poll_process(self, timeout_ms: int) -> ProcessWaitResult:
        """Observe process exit without releasing its HANDLE before pipe teardown."""
        if self._monitor is None or not self._monitor.handle_owned:
            raise CoreSessionSupervisorError("SESSION_PROCESS_MONITOR_UNAVAILABLE")
        if self._session.snapshot.state not in (
            ProcessSessionState.HANDLE_RETAINED,
            ProcessSessionState.PIPE_BOUND,
            ProcessSessionState.ACTIVE,
        ):
            raise CoreSessionSupervisorError("SESSION_PROCESS_POLL_ORDER_INVALID")
        try:
            result = self._monitor.wait(
                timeout_ms, release_on_exit=False, release_on_error=False
            )
        except Exception as exc:
            # Keep both the monitor's HANDLE and the ledger ownership facts.
            self._session.fail("PROCESS_MONITOR_FAILED")
            raise CoreSessionSupervisorError("SESSION_PROCESS_OBSERVATION_FAILED") from exc
        if result.status is ProcessWaitStatus.EXITED:
            self._session.record_process_exited()
            launch_state = self._coordinator.snapshot.state
            if launch_state is LaunchState.SESSION_ACTIVE:
                self._coordinator.advance(LaunchEvent.PROCESS_EXITED)
            else:
                self._coordinator.advance(LaunchEvent.BEGIN_STOP)
        return result

    def cleanup_after_exit(self) -> CoreSessionSnapshot:
        """Close IPC first, then release the process HANDLE; safe to retry."""
        current = self._session.snapshot
        if not current.process_exited:
            raise CoreSessionSupervisorError("SESSION_PROCESS_EXIT_NOT_CONFIRMED")
        if current.state is ProcessSessionState.FAILED:
            self._session.begin_stop()
        elif current.state is not ProcessSessionState.STOPPING:
            raise CoreSessionSupervisorError("SESSION_CLEANUP_ORDER_INVALID")

        current = self._session.snapshot
        if current.pipe_owned:
            if self._pipe is None:
                self._session.fail("PIPE_ADAPTER_MISSING")
                raise CoreSessionSupervisorError("SESSION_PIPE_ADAPTER_MISSING")
            try:
                self._pipe.close()
            except Exception as exc:
                self._session.fail("PIPE_CLOSE_FAILED")
                raise CoreSessionSupervisorError("SESSION_PIPE_CLOSE_FAILED") from exc
            self._session.record_pipe_closed()

        current = self._session.snapshot
        if current.process_handle_owned:
            if self._monitor is None or not self._monitor.handle_owned:
                self._session.fail("PROCESS_HANDLE_OWNERSHIP_MISMATCH")
                raise CoreSessionSupervisorError("SESSION_PROCESS_HANDLE_UNAVAILABLE")
            try:
                self._monitor.close()
            except Exception as exc:
                self._session.fail("PROCESS_HANDLE_CLOSE_FAILED")
                raise CoreSessionSupervisorError("SESSION_PROCESS_HANDLE_CLOSE_FAILED") from exc
            self._session.record_process_handle_released()

        try:
            self._session.complete_stop()
            if self._coordinator.snapshot.state is not LaunchState.STOPPING:
                raise CoreSessionSupervisorError("SESSION_LAUNCH_STOP_STATE_INVALID")
            self._coordinator.advance(LaunchEvent.STOP_COMPLETED)
        except (ProcessSessionError, RuntimeError) as exc:
            raise CoreSessionSupervisorError("SESSION_STOP_COMPLETION_FAILED") from exc
        return self.snapshot
