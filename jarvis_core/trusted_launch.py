"""Pure in-memory state model for trusted desktop launch coordination.

This module performs no verification, process creation, HANDLE operations, or IPC.
Events may only be supplied by trusted Core composition code after real adapters
have completed their work. Python-level event typing is an orchestration guard,
not an OS security boundary or proof of executable/process trust.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from enum import Enum


class LaunchCoordinatorError(RuntimeError):
    """Stable, non-sensitive launch-coordination error."""


class LaunchState(str, Enum):
    STOPPED = "stopped"
    VERIFYING_INSTALLATION = "verifying_installation"
    INSTALLATION_VERIFIED = "installation_verified"
    EXECUTABLE_TRUSTED = "executable_trusted"
    PROCESS_CREATED = "process_created"
    PROCESS_HANDLE_RETAINED = "process_handle_retained"
    IPC_BOUND = "ipc_bound"
    SESSION_ACTIVE = "session_active"
    STOPPING = "stopping"
    FAILED = "failed"


class LaunchEvent(str, Enum):
    BEGIN = "begin"
    INSTALLATION_VERIFIED = "installation_verified"
    EXECUTABLE_VERIFIED = "executable_verified"
    PROCESS_CREATED = "process_created"
    PROCESS_HANDLE_RETAINED = "process_handle_retained"
    IPC_BOUND = "ipc_bound"
    SESSION_ESTABLISHED = "session_established"
    PROCESS_EXITED = "process_exited"
    BEGIN_STOP = "begin_stop"
    STOP_COMPLETED = "stop_completed"
    FAILED = "failed"


@dataclass(frozen=True)
class LaunchSnapshot:
    state: LaunchState
    sequence: int
    failure_code: str | None
    history: tuple[LaunchEvent, ...]


_TRANSITIONS: dict[tuple[LaunchState, LaunchEvent], LaunchState] = {
    (LaunchState.STOPPED, LaunchEvent.BEGIN): LaunchState.VERIFYING_INSTALLATION,
    (LaunchState.VERIFYING_INSTALLATION, LaunchEvent.INSTALLATION_VERIFIED): LaunchState.INSTALLATION_VERIFIED,
    (LaunchState.INSTALLATION_VERIFIED, LaunchEvent.EXECUTABLE_VERIFIED): LaunchState.EXECUTABLE_TRUSTED,
    (LaunchState.EXECUTABLE_TRUSTED, LaunchEvent.PROCESS_CREATED): LaunchState.PROCESS_CREATED,
    (LaunchState.PROCESS_CREATED, LaunchEvent.PROCESS_HANDLE_RETAINED): LaunchState.PROCESS_HANDLE_RETAINED,
    (LaunchState.PROCESS_HANDLE_RETAINED, LaunchEvent.IPC_BOUND): LaunchState.IPC_BOUND,
    (LaunchState.IPC_BOUND, LaunchEvent.SESSION_ESTABLISHED): LaunchState.SESSION_ACTIVE,
    (LaunchState.SESSION_ACTIVE, LaunchEvent.PROCESS_EXITED): LaunchState.STOPPING,
    (LaunchState.STOPPING, LaunchEvent.STOP_COMPLETED): LaunchState.STOPPED,
}
_ACTIVE_STATES = frozenset({
    LaunchState.VERIFYING_INSTALLATION, LaunchState.INSTALLATION_VERIFIED,
    LaunchState.EXECUTABLE_TRUSTED,
    LaunchState.PROCESS_CREATED, LaunchState.PROCESS_HANDLE_RETAINED,
    LaunchState.IPC_BOUND, LaunchState.SESSION_ACTIVE,
})


class TrustedLaunchCoordinator:
    """Enforce launch/session ordering without performing any OS side effects.

    Only the Core-owned composition root should report events. In particular,
    INSTALLATION_VERIFIED and EXECUTABLE_VERIFIED must follow real native trust
    checks; PROCESS_HANDLE_RETAINED must follow ownership transfer of the exact
    CreateProcessW HANDLE; IPC_BOUND must follow binding to that same process PID.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = LaunchState.STOPPED
        self._sequence = 0
        self._failure_code: str | None = None
        self._history: list[LaunchEvent] = []

    @property
    def snapshot(self) -> LaunchSnapshot:
        with self._lock:
            return LaunchSnapshot(
                self._state, self._sequence, self._failure_code,
                tuple(self._history),
            )

    def advance(
        self, event: LaunchEvent, *, failure_code: str | None = None
    ) -> LaunchSnapshot:
        """Apply one typed event; invalid or out-of-order events fail closed."""
        if not isinstance(event, LaunchEvent):
            raise LaunchCoordinatorError("LAUNCH_EVENT_INVALID")
        if event is LaunchEvent.FAILED:
            if (not isinstance(failure_code, str)
                    or re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", failure_code) is None):
                raise LaunchCoordinatorError("LAUNCH_FAILURE_CODE_INVALID")
        elif failure_code is not None:
            raise LaunchCoordinatorError("LAUNCH_FAILURE_CODE_UNEXPECTED")

        with self._lock:
            if event is LaunchEvent.FAILED:
                if self._state in (LaunchState.STOPPED, LaunchState.FAILED):
                    raise LaunchCoordinatorError("LAUNCH_TRANSITION_INVALID")
                self._state = LaunchState.FAILED
                self._failure_code = failure_code
            elif event is LaunchEvent.BEGIN_STOP:
                if self._state not in _ACTIVE_STATES:
                    raise LaunchCoordinatorError("LAUNCH_TRANSITION_INVALID")
                self._state = LaunchState.STOPPING
            else:
                target = _TRANSITIONS.get((self._state, event))
                if target is None:
                    raise LaunchCoordinatorError("LAUNCH_TRANSITION_INVALID")
                self._state = target
                if target is LaunchState.STOPPED:
                    self._failure_code = None

            self._sequence += 1
            self._history.append(event)
            return LaunchSnapshot(
                self._state, self._sequence, self._failure_code,
                tuple(self._history),
            )
