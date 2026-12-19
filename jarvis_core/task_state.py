"""Deterministic task lifecycle rules for JARVIS Core.

Pure functions only: no database, clocks, threads, skills, or external effects.
Persistence layers must apply returned transitions with an atomic version check.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Final


TASK_STATES: Final[frozenset[str]] = frozenset({
    "queued", "understanding", "planning", "awaiting_approval", "ready",
    "running", "verifying", "paused", "failed", "cancelled", "completed",
})
TERMINAL_STATES: Final[frozenset[str]] = frozenset({
    "failed", "cancelled", "completed",
})
ACTIVE_STATES: Final[frozenset[str]] = frozenset({
    "understanding", "planning", "running", "verifying",
})
RECONCILIATION_STATES: Final[frozenset[str]] = frozenset({
    "running", "verifying",
})

# Only Core may choose transitions. Model and skill output cannot set task state.
_ALLOWED: Final[dict[str, frozenset[str]]] = {
    "queued": frozenset({"understanding", "paused", "failed", "cancelled"}),
    "understanding": frozenset({"planning", "paused", "failed", "cancelled"}),
    "planning": frozenset({"awaiting_approval", "ready", "paused", "failed", "cancelled"}),
    "awaiting_approval": frozenset({"ready", "paused", "failed", "cancelled"}),
    "ready": frozenset({"running", "paused", "failed", "cancelled"}),
    "running": frozenset({"verifying", "awaiting_approval", "paused", "failed"}),
    "verifying": frozenset({"running", "awaiting_approval", "paused", "failed", "completed"}),
    "paused": frozenset({
        "queued", "understanding", "planning", "awaiting_approval",
        "ready", "running", "verifying", "failed", "cancelled",
    }),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "completed": frozenset(),
}


class TaskStateError(ValueError):
    """A rejected task transition with a stable machine-readable code."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class TaskTransition:
    from_state: str
    to_state: str
    expected_version: int
    new_version: int
    recovery_verified: bool = False


@dataclass(frozen=True)
class CancelDecision:
    state: str
    cancel_requested: bool
    requires_executor_ack: bool
    requires_reconciliation: bool = False


@dataclass(frozen=True)
class RecoveryDecision:
    state: str
    version: int
    recovery_required: bool
    reason: str


def _reject(code: str, message: str) -> None:
    raise TaskStateError(code, message)


def transition_task(
    current_state: str,
    target_state: str,
    *,
    expected_version: int,
    current_version: int,
    recovery_verified: bool = False,
) -> TaskTransition:
    """Validate one state transition and return the next optimistic-lock version."""
    if current_state not in TASK_STATES or target_state not in TASK_STATES:
        _reject("TASK_STATE_UNKNOWN", "Unknown task state.")
    if isinstance(expected_version, bool) or isinstance(current_version, bool):
        _reject("TASK_VERSION_INVALID", "Task version must be an integer.")
    if not isinstance(expected_version, int) or not isinstance(current_version, int):
        _reject("TASK_VERSION_INVALID", "Task version must be an integer.")
    if current_version < 1 or expected_version < 1:
        _reject("TASK_VERSION_INVALID", "Task version must be positive.")
    if expected_version != current_version:
        _reject("TASK_VERSION_CONFLICT", "Task was changed by another writer.")
    if current_state in TERMINAL_STATES:
        _reject("TASK_TERMINAL_IMMUTABLE", "Terminal tasks cannot transition.")
    if target_state not in _ALLOWED[current_state]:
        _reject("TASK_TRANSITION_INVALID", f"Transition {current_state} -> {target_state} is not allowed.")
    if current_state == "paused" and target_state in RECONCILIATION_STATES and not recovery_verified:
        _reject("TASK_RECOVERY_REQUIRED", "Reconcile interrupted work before resuming execution.")
    return TaskTransition(
        from_state=current_state,
        to_state=target_state,
        expected_version=current_version,
        new_version=current_version + 1,
        recovery_verified=recovery_verified,
    )


def request_task_cancel(
    current_state: str,
    *,
    cancel_requested: bool = False,
    recovery_required: bool = False,
) -> CancelDecision:
    """Record cancellation intent; executing work needs explicit executor acknowledgement."""
    if current_state not in TASK_STATES:
        _reject("TASK_STATE_UNKNOWN", "Unknown task state.")
    if current_state in TERMINAL_STATES:
        _reject("TASK_TERMINAL_IMMUTABLE", "Terminal tasks cannot be cancelled again.")
    needs_reconciliation = (
        current_state in RECONCILIATION_STATES
        or (current_state == "paused" and recovery_required)
    )
    if cancel_requested or needs_reconciliation:
        return CancelDecision(
            state=current_state,
            cancel_requested=True,
            requires_executor_ack=current_state in RECONCILIATION_STATES,
            requires_reconciliation=needs_reconciliation,
        )
    return CancelDecision(
        state="cancelled",
        cancel_requested=True,
        requires_executor_ack=False,
    )


def finalize_task_cancel(
    current_state: str,
    *,
    cancel_requested: bool,
    executor_stopped: bool,
    side_effects_reconciled: bool,
    recovery_required: bool = False,
) -> str:
    """Finalize cancellation only after execution stopped and uncertain effects were reconciled."""
    if current_state not in TASK_STATES:
        _reject("TASK_STATE_UNKNOWN", "Unknown task state.")
    if current_state in TERMINAL_STATES:
        _reject("TASK_TERMINAL_IMMUTABLE", "Terminal tasks cannot be cancelled again.")
    if not cancel_requested:
        _reject("TASK_CANCEL_NOT_REQUESTED", "Cancellation was not requested.")
    if current_state in RECONCILIATION_STATES and not executor_stopped:
        _reject("TASK_CANCEL_NOT_CONFIRMED", "Executor has not confirmed that work stopped.")
    if (current_state in RECONCILIATION_STATES or
            (current_state == "paused" and recovery_required)) and not side_effects_reconciled:
        _reject("TASK_RECOVERY_REQUIRED", "Possible side effects must be reconciled before final cancellation.")
    return "cancelled"


def recover_after_restart(current_state: str, *, current_version: int) -> RecoveryDecision:
    """Never replay an in-flight step after restart; quarantine it for reconciliation."""
    if current_state not in TASK_STATES:
        _reject("TASK_STATE_UNKNOWN", "Unknown task state.")
    if isinstance(current_version, bool) or not isinstance(current_version, int) or current_version < 1:
        _reject("TASK_VERSION_INVALID", "Task version must be a positive integer.")
    if current_state in TERMINAL_STATES:
        return RecoveryDecision(current_state, current_version, False, "terminal_task_unchanged")
    if current_state in RECONCILIATION_STATES:
        return RecoveryDecision(
            "paused", current_version + 1, True,
            "interrupted_execution_requires_external_state_reconciliation",
        )
    if current_state == "paused":
        return RecoveryDecision(
            "paused", current_version, True,
            "previously_paused_task_requires_explicit_resume_decision",
        )
    return RecoveryDecision(
        current_state, current_version, False,
        "no_in_flight_execution_to_replay",
    )
