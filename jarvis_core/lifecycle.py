"""Side-effect-free lifecycle state model for the JARVIS Core prototype."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping


class LifecycleError(RuntimeError):
    """Invalid Core lifecycle transition."""


class CoreState(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    READY = "ready"
    DEGRADED = "degraded"
    STOPPING = "stopping"
    FAILED = "failed"


@dataclass(frozen=True)
class LifecycleSnapshot:
    state: CoreState
    checks: Mapping[str, bool]
    reason: str | None


class CoreLifecycle:
    """In-memory state machine only; it starts no services and performs no I/O."""

    def __init__(self, required_checks: tuple[str, ...] = ()):
        if len(set(required_checks)) != len(required_checks) or any(
            not isinstance(name, str) or not name.strip() for name in required_checks
        ):
            raise ValueError("required check names must be unique non-empty strings")
        self._required = tuple(required_checks)
        self._checks: dict[str, bool] = {}
        self._state = CoreState.STOPPED
        self._reason: str | None = None

    def snapshot(self) -> LifecycleSnapshot:
        return LifecycleSnapshot(self._state, dict(self._checks), self._reason)

    def begin_start(self) -> LifecycleSnapshot:
        if self._state not in (CoreState.STOPPED, CoreState.FAILED):
            raise LifecycleError("Core can start only from stopped or failed state")
        self._checks = {}
        self._reason = None
        self._state = CoreState.STARTING
        return self.snapshot()

    def record_check(self, name: str, passed: bool) -> LifecycleSnapshot:
        if self._state not in (CoreState.STARTING, CoreState.DEGRADED):
            raise LifecycleError("readiness checks are accepted only while starting or degraded")
        if name not in self._required:
            raise LifecycleError("unknown readiness check")
        if not isinstance(passed, bool):
            raise ValueError("readiness result must be boolean")
        self._checks[name] = passed
        if not passed:
            self._state = CoreState.DEGRADED
            self._reason = f"readiness check failed: {name}"
        elif self._state == CoreState.DEGRADED and all(
            self._checks.get(item) is True for item in self._required
        ):
            self._state = CoreState.STARTING
            self._reason = None
        return self.snapshot()

    def mark_ready(self) -> LifecycleSnapshot:
        if self._state not in (CoreState.STARTING, CoreState.DEGRADED):
            raise LifecycleError("Core can become ready only after startup begins")
        missing = [name for name in self._required if self._checks.get(name) is not True]
        if missing:
            raise LifecycleError("required readiness checks are incomplete or failed")
        self._state = CoreState.READY
        self._reason = None
        return self.snapshot()

    def begin_stop(self) -> LifecycleSnapshot:
        if self._state not in (CoreState.STARTING, CoreState.READY, CoreState.DEGRADED, CoreState.FAILED):
            raise LifecycleError("Core cannot stop from its current state")
        self._state = CoreState.STOPPING
        self._reason = None
        return self.snapshot()

    def mark_stopped(self) -> LifecycleSnapshot:
        if self._state != CoreState.STOPPING:
            raise LifecycleError("Core can become stopped only while stopping")
        self._state = CoreState.STOPPED
        self._checks = {}
        self._reason = None
        return self.snapshot()

    def fail(self, reason: str) -> LifecycleSnapshot:
        if self._state in (CoreState.STOPPED, CoreState.STOPPING):
            raise LifecycleError("Core cannot fail from its current state")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 240:
            raise ValueError("failure reason must be a short non-empty string")
        self._state = CoreState.FAILED
        self._reason = reason
        return self.snapshot()
