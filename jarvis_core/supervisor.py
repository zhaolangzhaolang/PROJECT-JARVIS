"""Trusted-check orchestration for the JARVIS Core prototype.

The supervisor composes explicitly injected in-process checks with the lifecycle
state model. It does not discover plugins, start services, or own an output sink.
Only trusted Core code should supply check callables.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping

from jarvis_core.lifecycle import CoreLifecycle, LifecycleSnapshot
from jarvis_core.operational_log import build_operational_event


ReadinessCheck = Callable[[], bool]


@dataclass(frozen=True)
class SupervisorResult:
    snapshot: LifecycleSnapshot
    events: tuple[dict[str, object], ...]


class CoreSupervisor:
    """Run a fixed set of trusted readiness checks and update Core lifecycle."""

    def __init__(self, checks: Mapping[str, ReadinessCheck]) -> None:
        if not isinstance(checks, Mapping) or not checks:
            raise ValueError("at least one readiness check is required")
        names = tuple(checks.keys())
        if any(not isinstance(name, str) or not name for name in names):
            raise ValueError("readiness check names must be non-empty strings")
        if any(not callable(check) for check in checks.values()):
            raise ValueError("every readiness check must be callable")
        self._checks = dict(checks)
        self._lifecycle = CoreLifecycle(required_checks=names)
        # Validate names against the operational-event schema at construction time.
        for name in names:
            build_operational_event(
                "core.readiness.check", component="supervisor",
                correlation_id="schema_validation",
                details={"operation": "readiness_check", "outcome": "passed",
                         "check_name": name, "state": "starting"},
            )

    @property
    def snapshot(self) -> LifecycleSnapshot:
        """Return a defensive lifecycle snapshot without running checks."""
        return self._lifecycle.snapshot()

    def start(self, *, correlation_id: str) -> SupervisorResult:
        """Run all injected checks once; failures degrade readiness, never bypass it."""
        # Validate caller-supplied correlation metadata before mutating lifecycle state.
        started_event = build_operational_event(
            "core.readiness.started",
            component="supervisor",
            level="info",
            correlation_id=correlation_id,
            details={"operation": "startup", "outcome": "started", "state": "starting"},
        )
        self._lifecycle.begin_start()
        events: list[dict[str, object]] = [started_event]
        for name, check in self._checks.items():
            try:
                outcome = check()
                passed = outcome is True
                error_code = None if passed else "CHECK_FAILED"
            except Exception:
                # Do not serialize exception text, traceback, arguments, or paths.
                passed = False
                error_code = "CHECK_EXCEPTION"

            snapshot = self._lifecycle.record_check(name, passed)
            details: dict[str, object] = {
                "operation": "readiness_check",
                "outcome": "passed" if passed else "failed",
                "check_name": name,
                "state": snapshot.state.value,
            }
            if error_code is not None:
                details["error_code"] = error_code
            events.append(build_operational_event(
                "core.readiness.check",
                component="supervisor",
                level="info" if passed else "error",
                correlation_id=correlation_id,
                details=details,
            ))

        if all(self._lifecycle.snapshot().checks.get(name) is True for name in self._checks):
            snapshot = self._lifecycle.mark_ready()
        else:
            snapshot = self._lifecycle.snapshot()

        events.append(build_operational_event(
            "core.readiness.completed",
            component="supervisor",
            level="info" if snapshot.state.value == "ready" else "warning",
            correlation_id=correlation_id,
            details={
                "operation": "startup",
                "outcome": "ready" if snapshot.state.value == "ready" else "degraded",
                "state": snapshot.state.value,
            },
        ))
        return SupervisorResult(snapshot=snapshot, events=tuple(events))

    def stop(self) -> LifecycleSnapshot:
        """Complete the in-memory stop transition; no service teardown is performed."""
        self._lifecycle.begin_stop()
        return self._lifecycle.mark_stopped()
