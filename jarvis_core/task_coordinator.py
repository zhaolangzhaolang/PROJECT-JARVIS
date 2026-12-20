"""Durable task-to-scheduler coordination owned by Core.

This component hydrates only persisted ready tasks, revalidates task version and
state transactionally before claiming, and never invokes a worker or skill.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable
import uuid
import threading

from jarvis_core.sqlite_store import SQLiteTaskRepository, StorageError, utc_now
from jarvis_core.task_scheduler import (
    ScheduledTaskLease, ScheduledTaskState, TaskScheduleRequest, TaskScheduler,
    TaskSchedulerError,
)


class TaskCoordinatorError(RuntimeError):
    """Stable coordinator contract error."""


@dataclass(frozen=True)
class CoordinatedTaskClaim:
    task_id: str
    step_id: str
    running_version: int
    scheduler_lease: ScheduledTaskLease


@dataclass(frozen=True)
class TaskCoordinatorRefresh:
    added: int
    updated: int
    observed: int


class TaskCoordinator:
    """Bridge durable ready-task records to the transient priority scheduler."""

    def __init__(
        self,
        repository: SQLiteTaskRepository,
        scheduler: TaskScheduler,
        *,
        clock: Callable[[], str] = utc_now,
        max_hydrate: int = 256,
    ) -> None:
        if not isinstance(repository, SQLiteTaskRepository):
            raise TaskCoordinatorError("TASK_COORDINATOR_REPOSITORY_INVALID")
        if not isinstance(scheduler, TaskScheduler):
            raise TaskCoordinatorError("TASK_COORDINATOR_SCHEDULER_INVALID")
        if not callable(clock):
            raise TaskCoordinatorError("TASK_COORDINATOR_CLOCK_INVALID")
        if type(max_hydrate) is not int or not 1 <= max_hydrate <= 4096:
            raise TaskCoordinatorError("TASK_COORDINATOR_LIMIT_INVALID")
        self._repository = repository
        self._scheduler = scheduler
        self._clock = clock
        self._max_hydrate = max_hydrate
        self._active_claims: dict[str, CoordinatedTaskClaim] = {}
        self._lock = threading.RLock()

    def refresh(self) -> TaskCoordinatorRefresh:
        """Hydrate/refresh durable candidates without changing durable task state."""
        try:
            rows = self._repository.list_schedulable_tasks(limit=self._max_hydrate)
            snapshot = self._scheduler.snapshot
            existing = {
                item.task_id: item
                for item in (*snapshot.pending, *snapshot.active, *snapshot.paused)
            }
            added = 0
            updated = 0
            for row in rows:
                current = existing.get(row["task_id"])
                if current is None:
                    self._scheduler.submit(TaskScheduleRequest(
                        task_id=row["task_id"],
                        priority=row["priority"],
                        memory_mb=row["estimated_memory_mb"],
                        task_version=row["version"],
                    ))
                    added += 1
                elif current.state in {ScheduledTaskState.QUEUED, ScheduledTaskState.PAUSED}:
                    if current.state is ScheduledTaskState.PAUSED:
                        self._scheduler.resume(row["task_id"])
                    if (current.priority != row["priority"]
                            or current.task_version != row["version"]):
                        self._scheduler.update_pending_priority(
                            task_id=row["task_id"], priority=row["priority"],
                            task_version=row["version"],
                        )
                        updated += 1
            return TaskCoordinatorRefresh(added=added, updated=updated, observed=len(rows))
        except (StorageError, TaskSchedulerError) as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_REFRESH_FAILED") from exc

    def claim_next(self, *, correlation_id: str | None = None) -> CoordinatedTaskClaim | None:
        """Reserve resources, then atomically revalidate and claim a durable ready task."""
        trace = correlation_id or ("schedule_" + uuid.uuid4().hex[:24])
        if not isinstance(trace, str) or not trace:
            raise TaskCoordinatorError("TASK_COORDINATOR_CORRELATION_INVALID")
        self.refresh()
        stale_codes = {
            "TASK_NOT_FOUND", "TASK_NOT_SCHEDULABLE",
            "TASK_VERSION_CONFLICT", "TASK_NO_READY_STEP",
        }
        for _ in range(self._max_hydrate):
            lease = self._scheduler.claim_next()
            if lease is None:
                return None
            try:
                durable = self._repository.claim_ready_task(
                    task_id=lease.task_id,
                    expected_version=lease.task_version,
                    now=self._clock(),
                    correlation_id=trace,
                )
            except StorageError as exc:
                if exc.code in stale_codes:
                    self._scheduler.acknowledge_stopped(
                        task_id=lease.task_id, claim=lease, stopped=True
                    )
                    continue
                self._scheduler.release_claim_for_retry(
                    task_id=lease.task_id, claim=lease
                )
                raise TaskCoordinatorError("TASK_COORDINATOR_DURABLE_CLAIM_FAILED") from exc
            except Exception:
                self._scheduler.release_claim_for_retry(
                    task_id=lease.task_id, claim=lease
                )
                raise
            coordinated_claim = CoordinatedTaskClaim(
                task_id=durable["task_id"],
                step_id=durable["step_id"],
                running_version=durable["version"],
                scheduler_lease=lease,
            )
            with self._lock:
                self._active_claims[coordinated_claim.task_id] = coordinated_claim
            return coordinated_claim
        return None

    def pause(
        self, *, task_id: str, expected_version: int, correlation_id: str
    ) -> int:
        """Persist pause before removing its transient scheduler entry."""
        try:
            version = self._repository.pause_ready_task(
                task_id=task_id, expected_version=expected_version,
                now=self._clock(), correlation_id=correlation_id,
            )
            self._scheduler.remove_pending(task_id)
            return version
        except StorageError as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_PAUSE_FAILED") from exc
        except TaskSchedulerError as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_PAUSE_SYNC_FAILED") from exc

    def resume(
        self, *, task_id: str, expected_version: int, correlation_id: str
    ) -> int:
        """Persist a safe resume, then make the ready task schedulable again."""
        try:
            version = self._repository.resume_paused_task(
                task_id=task_id, expected_version=expected_version,
                now=self._clock(), correlation_id=correlation_id,
            )
            self.refresh()
            return version
        except StorageError as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_RESUME_FAILED") from exc

    def set_priority(
        self, *, task_id: str, priority: int, expected_version: int,
        correlation_id: str,
    ) -> int:
        """Persist priority first; then refresh its still-pending scheduler entry."""
        try:
            version = self._repository.set_task_priority(
                task_id=task_id, priority=priority,
                expected_version=expected_version,
                now=self._clock(), correlation_id=correlation_id,
            )
            snapshot = self._scheduler.snapshot
            pending_ids = {
                item.task_id for item in (*snapshot.pending, *snapshot.paused)
            }
            if task_id in pending_ids:
                self._scheduler.update_pending_priority(
                    task_id=task_id, priority=priority, task_version=version
                )
            return version
        except StorageError as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_PRIORITY_UPDATE_FAILED") from exc
        except TaskSchedulerError as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_PRIORITY_REFRESH_FAILED") from exc

    def owns_repository(self, repository: SQLiteTaskRepository) -> bool:
        """Require all Core execution components to share one repository object."""
        return self._repository is repository

    def validate_active_claim(self, claim: CoordinatedTaskClaim) -> bool:
        """Return true only for the exact active lease issued by this coordinator."""
        if not isinstance(claim, CoordinatedTaskClaim):
            return False
        with self._lock:
            return bool(
                self._active_claims.get(claim.task_id) is claim
                and self._scheduler.owns_active_claim(
                    task_id=claim.task_id, claim=claim.scheduler_lease
                )
                and claim.running_version == claim.scheduler_lease.task_version + 1
            )

    def acknowledge_stopped(
        self, *, claim: CoordinatedTaskClaim, stopped: bool
    ) -> None:
        """Release admission capacity only after an external owner confirms stop."""
        if not isinstance(claim, CoordinatedTaskClaim):
            raise TaskCoordinatorError("TASK_COORDINATOR_CLAIM_INVALID")
        try:
            self._scheduler.acknowledge_stopped(
                task_id=claim.task_id,
                claim=claim.scheduler_lease,
                stopped=stopped,
            )
            if stopped:
                with self._lock:
                    if self._active_claims.get(claim.task_id) is claim:
                        del self._active_claims[claim.task_id]
        except TaskSchedulerError as exc:
            raise TaskCoordinatorError("TASK_COORDINATOR_STOP_ACK_FAILED") from exc
