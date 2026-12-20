"""Explicit, in-process task admission and priority scheduling.

The SQLite repository remains the durable source of task state. This scheduler
holds only transient queue/worker reservations; it creates no threads, invokes
no skills, changes no task state, and never retries interrupted work.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import threading
import uuid

from jarvis_core.resource_governor import (
    ResourceGovernor, ResourceGovernorError, ResourceLease,
)


class TaskSchedulerError(RuntimeError):
    """Stable task scheduler contract error."""


class ScheduledTaskState(str, Enum):
    QUEUED = "queued"
    PAUSED = "paused"
    CLAIMED = "claimed"
    CANCEL_REQUESTED = "cancel_requested"


@dataclass(frozen=True)
class TaskScheduleRequest:
    task_id: str
    priority: int
    memory_mb: int
    task_version: int = 1


@dataclass(frozen=True)
class ScheduledTaskLease:
    task_id: str
    claim_token: str
    priority: int
    task_version: int
    resource_lease: ResourceLease


@dataclass(frozen=True)
class ScheduledTaskSnapshot:
    task_id: str
    priority: int
    memory_mb: int
    state: ScheduledTaskState
    sequence: int
    task_version: int


@dataclass(frozen=True)
class TaskSchedulerSnapshot:
    pending: tuple[ScheduledTaskSnapshot, ...]
    active: tuple[ScheduledTaskSnapshot, ...]
    paused: tuple[ScheduledTaskSnapshot, ...]


@dataclass
class _Entry:
    request: TaskScheduleRequest
    sequence: int
    state: ScheduledTaskState
    claim: ScheduledTaskLease | None = None


class TaskScheduler:
    """Priority/FIFO admission controller; callers own durable task transitions."""

    def __init__(self, governor: ResourceGovernor, *, max_pending: int = 256) -> None:
        if not isinstance(governor, ResourceGovernor):
            raise TaskSchedulerError("TASK_SCHEDULER_GOVERNOR_INVALID")
        if type(max_pending) is not int or not 1 <= max_pending <= 4096:
            raise TaskSchedulerError("TASK_SCHEDULER_QUEUE_LIMIT_INVALID")
        self._governor = governor
        self._max_pending = max_pending
        self._entries: dict[str, _Entry] = {}
        self._sequence = 0
        self._lock = threading.RLock()

    @property
    def snapshot(self) -> TaskSchedulerSnapshot:
        with self._lock:
            entries = sorted(self._entries.values(), key=lambda item: item.sequence)
            def project(state: ScheduledTaskState) -> tuple[ScheduledTaskSnapshot, ...]:
                selected = [item for item in entries if item.state is state]
                if state is ScheduledTaskState.QUEUED:
                    selected.sort(key=lambda item: (-item.request.priority, item.sequence))
                return tuple(ScheduledTaskSnapshot(
                    task_id=item.request.task_id,
                    priority=item.request.priority,
                    memory_mb=item.request.memory_mb,
                    state=item.state,
                    sequence=item.sequence,
                    task_version=item.request.task_version,
                ) for item in selected)
            return TaskSchedulerSnapshot(
                pending=project(ScheduledTaskState.QUEUED),
                active=project(ScheduledTaskState.CLAIMED) + project(ScheduledTaskState.CANCEL_REQUESTED),
                paused=project(ScheduledTaskState.PAUSED),
            )

    def submit(self, request: TaskScheduleRequest) -> None:
        if not isinstance(request, TaskScheduleRequest):
            raise TaskSchedulerError("TASK_SCHEDULE_REQUEST_INVALID")
        if (not isinstance(request.task_id, str)
                or not request.task_id
                or len(request.task_id) > 128):
            raise TaskSchedulerError("TASK_SCHEDULE_ID_INVALID")
        if type(request.priority) is not int or not 0 <= request.priority <= 100:
            raise TaskSchedulerError("TASK_SCHEDULE_PRIORITY_INVALID")
        if type(request.memory_mb) is not int or request.memory_mb < 0:
            raise TaskSchedulerError("TASK_SCHEDULE_MEMORY_INVALID")
        if type(request.task_version) is not int or request.task_version < 1:
            raise TaskSchedulerError("TASK_SCHEDULE_VERSION_INVALID")
        with self._lock:
            if request.task_id in self._entries:
                raise TaskSchedulerError("TASK_SCHEDULE_DUPLICATE")
            if len(self._entries) >= self._max_pending:
                raise TaskSchedulerError("TASK_SCHEDULE_QUEUE_FULL")
            self._sequence += 1
            self._entries[request.task_id] = _Entry(
                request=request, sequence=self._sequence,
                state=ScheduledTaskState.QUEUED,
            )

    def claim_next(self) -> ScheduledTaskLease | None:
        """Claim the highest-priority task that currently fits declared budgets."""
        with self._lock:
            pending = sorted(
                (item for item in self._entries.values()
                 if item.state is ScheduledTaskState.QUEUED),
                key=lambda item: (-item.request.priority, item.sequence),
            )
            for entry in pending:
                try:
                    resource_lease = self._governor.reserve(
                        entry.request.task_id,
                        memory_mb=entry.request.memory_mb,
                    )
                except ResourceGovernorError as exc:
                    if exc.args and "RESOURCE_WORKER_BUDGET_EXHAUSTED" in str(exc):
                        return None
                    if exc.args and "RESOURCE_MEMORY_BUDGET_EXHAUSTED" in str(exc):
                        continue
                    raise TaskSchedulerError("TASK_SCHEDULER_RESOURCE_REJECTED") from exc
                claim = ScheduledTaskLease(
                    task_id=entry.request.task_id,
                    claim_token=uuid.uuid4().hex,
                    priority=entry.request.priority,
                    task_version=entry.request.task_version,
                    resource_lease=resource_lease,
                )
                entry.claim = claim
                entry.state = ScheduledTaskState.CLAIMED
                return claim
            return None

    def owns_active_claim(self, *, task_id: str, claim: ScheduledTaskLease) -> bool:
        """Check lease object identity against the currently active queue entry."""
        with self._lock:
            entry = self._entries.get(task_id)
            return bool(
                entry is not None
                and entry.state in {ScheduledTaskState.CLAIMED, ScheduledTaskState.CANCEL_REQUESTED}
                and entry.claim is claim
            )

    def update_pending_priority(
        self, *, task_id: str, priority: int, task_version: int
    ) -> None:
        """Refresh durable priority/version without changing FIFO position."""
        if type(priority) is not int or not 0 <= priority <= 100:
            raise TaskSchedulerError("TASK_SCHEDULE_PRIORITY_INVALID")
        if type(task_version) is not int or task_version < 1:
            raise TaskSchedulerError("TASK_SCHEDULE_VERSION_INVALID")
        with self._lock:
            entry = self._entries.get(task_id)
            if entry is None or entry.state not in {
                ScheduledTaskState.QUEUED, ScheduledTaskState.PAUSED,
            }:
                raise TaskSchedulerError("TASK_SCHEDULER_REFRESH_STATE_INVALID")
            if task_version < entry.request.task_version:
                raise TaskSchedulerError("TASK_SCHEDULER_STALE_VERSION")
            entry.request = TaskScheduleRequest(
                task_id=entry.request.task_id, priority=priority,
                memory_mb=entry.request.memory_mb, task_version=task_version,
            )

    def remove_pending(self, task_id: str) -> bool:
        """Drop a transient queued/paused entry after its durable state changed."""
        with self._lock:
            entry = self._entries.get(task_id)
            if entry is None:
                return False
            if entry.state not in {ScheduledTaskState.QUEUED, ScheduledTaskState.PAUSED}:
                raise TaskSchedulerError("TASK_SCHEDULER_REMOVE_STATE_INVALID")
            del self._entries[task_id]
            return True

    def pause(self, task_id: str) -> None:
        with self._lock:
            entry = self._entries.get(task_id)
            if entry is None or entry.state is not ScheduledTaskState.QUEUED:
                raise TaskSchedulerError("TASK_SCHEDULER_PAUSE_STATE_INVALID")
            entry.state = ScheduledTaskState.PAUSED

    def resume(self, task_id: str) -> None:
        with self._lock:
            entry = self._entries.get(task_id)
            if entry is None or entry.state is not ScheduledTaskState.PAUSED:
                raise TaskSchedulerError("TASK_SCHEDULER_RESUME_STATE_INVALID")
            entry.state = ScheduledTaskState.QUEUED

    def request_cancel(self, task_id: str) -> ScheduledTaskLease | None:
        """Remove pending work; active work retains its lease until stop is confirmed."""
        with self._lock:
            entry = self._entries.get(task_id)
            if entry is None:
                raise TaskSchedulerError("TASK_SCHEDULER_TASK_NOT_FOUND")
            if entry.state is ScheduledTaskState.QUEUED or entry.state is ScheduledTaskState.PAUSED:
                del self._entries[task_id]
                return None
            if entry.state is ScheduledTaskState.CLAIMED:
                entry.state = ScheduledTaskState.CANCEL_REQUESTED
                return entry.claim
            raise TaskSchedulerError("TASK_SCHEDULER_CANCEL_STATE_INVALID")

    def release_claim_for_retry(
        self, *, task_id: str, claim: ScheduledTaskLease
    ) -> None:
        """Release a failed durable claim and restore its unchanged queue entry."""
        with self._lock:
            entry = self._entries.get(task_id)
            if (entry is None or entry.claim is not claim or claim.task_id != task_id
                    or entry.state not in {
                        ScheduledTaskState.CLAIMED,
                        ScheduledTaskState.CANCEL_REQUESTED,
                    }):
                raise TaskSchedulerError("TASK_SCHEDULER_CLAIM_MISMATCH")
            try:
                self._governor.release(claim.resource_lease)
            except ResourceGovernorError as exc:
                raise TaskSchedulerError("TASK_SCHEDULER_RESOURCE_RELEASE_FAILED") from exc
            entry.claim = None
            entry.state = ScheduledTaskState.QUEUED

    def acknowledge_stopped(
        self, *, task_id: str, claim: ScheduledTaskLease, stopped: bool
    ) -> None:
        """Release worker capacity only after the caller confirms execution stopped."""
        if stopped is not True:
            raise TaskSchedulerError("TASK_SCHEDULER_STOP_NOT_CONFIRMED")
        with self._lock:
            entry = self._entries.get(task_id)
            if (entry is None or entry.claim is not claim
                    or claim.task_id != task_id
                    or entry.state not in {
                        ScheduledTaskState.CLAIMED,
                        ScheduledTaskState.CANCEL_REQUESTED,
                    }):
                raise TaskSchedulerError("TASK_SCHEDULER_CLAIM_MISMATCH")
            try:
                self._governor.release(claim.resource_lease)
            except ResourceGovernorError as exc:
                raise TaskSchedulerError("TASK_SCHEDULER_RESOURCE_RELEASE_FAILED") from exc
            del self._entries[task_id]
