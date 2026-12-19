"""Tests for deterministic Core task scheduling and resource admission."""
import unittest

from jarvis_core.resource_governor import ResourceGovernor
from jarvis_core.task_scheduler import (
    ScheduledTaskState, TaskScheduleRequest, TaskScheduler,
    TaskSchedulerError,
)


class TaskSchedulerTests(unittest.TestCase):
    def test_priority_then_fifo_order(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024))
        scheduler.submit(TaskScheduleRequest("low", 10, 100))
        scheduler.submit(TaskScheduleRequest("high-first", 90, 100))
        scheduler.submit(TaskScheduleRequest("high-second", 90, 100))
        claim = scheduler.claim_next()
        self.assertEqual(claim.task_id, "high-first")
        scheduler.acknowledge_stopped(task_id=claim.task_id, claim=claim, stopped=True)
        claim = scheduler.claim_next()
        self.assertEqual(claim.task_id, "high-second")

    def test_resource_budget_skips_large_task_for_smaller_task(self):
        governor = ResourceGovernor(max_workers=2, max_memory_mb=512)
        scheduler = TaskScheduler(governor)
        scheduler.submit(TaskScheduleRequest("large", 100, 768))
        scheduler.submit(TaskScheduleRequest("small", 50, 256))
        claim = scheduler.claim_next()
        self.assertEqual(claim.task_id, "small")
        self.assertEqual([x.task_id for x in scheduler.snapshot.pending], ["large"])

    def test_worker_limit_prevents_overclaim(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024))
        scheduler.submit(TaskScheduleRequest("one", 1, 10))
        scheduler.submit(TaskScheduleRequest("two", 2, 10))
        claim = scheduler.claim_next()
        self.assertIsNone(scheduler.claim_next())
        scheduler.acknowledge_stopped(task_id=claim.task_id, claim=claim, stopped=True)
        self.assertIsNotNone(scheduler.claim_next())

    def test_pause_resume_and_pending_cancel(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024))
        scheduler.submit(TaskScheduleRequest("paused", 10, 10))
        scheduler.submit(TaskScheduleRequest("cancelled", 20, 10))
        scheduler.pause("paused")
        scheduler.request_cancel("cancelled")
        self.assertEqual([x.task_id for x in scheduler.snapshot.paused], ["paused"])
        scheduler.resume("paused")
        self.assertEqual(scheduler.claim_next().task_id, "paused")

    def test_active_cancel_keeps_resource_until_stop_acknowledged(self):
        governor = ResourceGovernor(max_workers=1, max_memory_mb=1024)
        scheduler = TaskScheduler(governor)
        scheduler.submit(TaskScheduleRequest("active", 50, 128))
        claim = scheduler.claim_next()
        self.assertEqual(scheduler.request_cancel("active"), claim)
        self.assertEqual(governor.snapshot.active_workers, 1)
        with self.assertRaisesRegex(TaskSchedulerError, "TASK_SCHEDULER_STOP_NOT_CONFIRMED"):
            scheduler.acknowledge_stopped(task_id="active", claim=claim, stopped=False)
        scheduler.acknowledge_stopped(task_id="active", claim=claim, stopped=True)
        self.assertEqual(governor.snapshot.active_workers, 0)

    def test_claim_cannot_be_forged(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024))
        scheduler.submit(TaskScheduleRequest("task", 1, 10))
        claim = scheduler.claim_next()
        from jarvis_core.task_scheduler import ScheduledTaskLease
        forged = ScheduledTaskLease(
            claim.task_id, claim.claim_token, claim.priority, claim.task_version, claim.resource_lease
        )
        with self.assertRaisesRegex(TaskSchedulerError, "TASK_SCHEDULER_CLAIM_MISMATCH"):
            scheduler.acknowledge_stopped(task_id="task", claim=forged, stopped=True)

    def test_rejects_bool_priority_and_memory(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024))
        with self.assertRaisesRegex(TaskSchedulerError, "TASK_SCHEDULE_PRIORITY_INVALID"):
            scheduler.submit(TaskScheduleRequest("bad-priority", True, 1))
        with self.assertRaisesRegex(TaskSchedulerError, "TASK_SCHEDULE_MEMORY_INVALID"):
            scheduler.submit(TaskScheduleRequest("bad-memory", 1, True))

    def test_pending_priority_refresh_keeps_durable_version(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024))
        scheduler.submit(TaskScheduleRequest("task", 10, 20, task_version=2))
        scheduler.update_pending_priority(task_id="task", priority=90, task_version=3)
        self.assertEqual(scheduler.snapshot.pending[0].priority, 90)
        self.assertEqual(scheduler.snapshot.pending[0].task_version, 3)

    def test_queue_limit(self):
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=1024), max_pending=1)
        scheduler.submit(TaskScheduleRequest("one", 1, 10))
        with self.assertRaisesRegex(TaskSchedulerError, "TASK_SCHEDULE_QUEUE_FULL"):
            scheduler.submit(TaskScheduleRequest("two", 1, 10))


if __name__ == "__main__":
    unittest.main()
