"""Tests for durable task hydration and transactional scheduler claims."""
import sqlite3
import unittest
from pathlib import Path

from jarvis_core.resource_governor import ResourceGovernor
from jarvis_core.sqlite_store import (
    Migration, SQLiteTaskRepository, StorageError, apply_migrations,
)
from jarvis_core.task_coordinator import TaskCoordinator, TaskCoordinatorError
from jarvis_core.task_scheduler import TaskScheduler


ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = [
    Migration(int(path.name[:3]), path.name, path.read_text(encoding="utf-8"))
    for path in sorted((ROOT / "database").glob("[0-9][0-9][0-9]_*.sql"))
]
NOW = "2026-12-20T12:00:00Z"


class TaskCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        apply_migrations(self.conn, MIGRATIONS)
        self.repo = SQLiteTaskRepository(self.conn)
        self.conn.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,?)",
            ("session_1", "desktop_text", "standard", NOW, NOW),
        )
        self.scheduler = TaskScheduler(ResourceGovernor(max_workers=2, max_memory_mb=1024))
        self.coordinator = TaskCoordinator(
            self.repo, self.scheduler, clock=lambda: NOW,
        )

    def tearDown(self):
        self.conn.close()

    def add_task(self, task_id, *, priority=50, memory=128, version=1, status="ready", ready_step=True):
        request_id = "request_" + task_id
        self.conn.execute(
            "INSERT INTO requests(request_id,session_id,user_goal,constraints_json,created_at) VALUES(?,?,?,?,?)",
            (request_id, "session_1", "Test task", "{}", NOW),
        )
        self.conn.execute(
            """INSERT INTO tasks(task_id,request_id,status,created_at,updated_at,version,
               priority,estimated_memory_mb) VALUES(?,?,?,?,?,?,?,?)""",
            (task_id, request_id, status, NOW, NOW, version, priority, memory),
        )
        if ready_step:
            self.conn.execute(
                """INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,
                   status,input_json,idempotency_key,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                ("step_" + task_id, task_id, 0, "demo.skill", "1.0",
                 "ready", "{}", "idem_" + task_id, NOW, NOW),
            )

    def test_restart_hydration_reads_durable_priority_and_version(self):
        self.add_task("low", priority=10)
        self.add_task("high", priority=90, memory=256, version=4)
        fresh_scheduler = TaskScheduler(ResourceGovernor(max_workers=2, max_memory_mb=1024))
        fresh = TaskCoordinator(self.repo, fresh_scheduler, clock=lambda: NOW)
        result = fresh.refresh()
        self.assertEqual((result.added, result.observed), (2, 2))
        self.assertEqual([item.task_id for item in fresh_scheduler.snapshot.pending], ["high", "low"])
        self.assertEqual(fresh_scheduler.snapshot.pending[0].task_version, 4)

    def test_claim_revalidates_version_and_commits_state_event_and_audit(self):
        self.add_task("claim-me", priority=80)
        claim = self.coordinator.claim_next(correlation_id="trace_claim_1")
        self.assertEqual(claim.task_id, "claim-me")
        self.assertEqual(claim.step_id, "step_claim-me")
        task = self.conn.execute(
            "SELECT status,version FROM tasks WHERE task_id='claim-me'"
        ).fetchone()
        self.assertEqual(tuple(task), ("running", 2))
        event = self.conn.execute(
            "SELECT event_type,sequence FROM task_events WHERE task_id='claim-me'"
        ).fetchone()
        self.assertEqual(tuple(event), ("task.state_changed", 1))
        audit = self.conn.execute(
            "SELECT action,correlation_id FROM audit_events WHERE task_id='claim-me'"
        ).fetchone()
        self.assertEqual(tuple(audit), ("task.transition", "trace_claim_1"))
        self.assertEqual(self.scheduler.snapshot.active[0].task_id, "claim-me")
        self.coordinator.acknowledge_stopped(claim=claim, stopped=True)
        self.assertEqual(self.scheduler.snapshot.active, ())

    def test_stale_ready_candidate_is_rejected_and_resource_released(self):
        self.add_task("stale")
        self.coordinator.refresh()
        self.conn.execute(
            "UPDATE tasks SET status='paused',version=version+1 WHERE task_id='stale'"
        )
        self.assertIsNone(self.coordinator.claim_next(correlation_id="trace_stale"))
        self.assertEqual(self.scheduler.snapshot.active, ())
        self.assertEqual(self.scheduler.snapshot.pending, ())

    def test_pause_and_resume_are_durable_and_audited(self):
        self.add_task("pause-me")
        self.coordinator.refresh()
        paused_version = self.coordinator.pause(
            task_id="pause-me", expected_version=1,
            correlation_id="trace_pause",
        )
        self.assertEqual(paused_version, 2)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM tasks WHERE task_id='pause-me'"
        ).fetchone()[0], "paused")
        self.assertEqual(self.scheduler.snapshot.pending, ())
        resumed_version = self.coordinator.resume(
            task_id="pause-me", expected_version=paused_version,
            correlation_id="trace_resume",
        )
        self.assertEqual(resumed_version, 3)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM tasks WHERE task_id='pause-me'"
        ).fetchone()[0], "ready")
        self.assertEqual(self.scheduler.snapshot.pending[0].task_id, "pause-me")
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM task_events WHERE task_id='pause-me'"
        ).fetchone()[0], 2)
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE task_id='pause-me'"
        ).fetchone()[0], 2)

    def test_resume_refuses_unreconciled_interrupted_steps(self):
        self.add_task("recovery-required", status="paused")
        self.conn.execute(
            "UPDATE task_steps SET status='unknown' WHERE task_id='recovery-required'"
        )
        with self.assertRaisesRegex(StorageError, "TASK_RECOVERY_REQUIRED"):
            self.repo.resume_paused_task(
                task_id="recovery-required", expected_version=1,
                now=NOW, correlation_id="trace_no_recovery",
            )
        self.assertEqual(self.conn.execute(
            "SELECT status,version FROM tasks WHERE task_id='recovery-required'"
        ).fetchone()[:], ("paused", 1))

    def test_priority_change_is_persisted_audited_and_refreshed(self):
        self.add_task("first-task", priority=10)
        self.add_task("second", priority=20)
        self.coordinator.refresh()
        version = self.coordinator.set_priority(
            task_id="first-task", priority=95, expected_version=1,
            correlation_id="trace_priority",
        )
        self.assertEqual(version, 2)
        self.assertEqual(self.scheduler.snapshot.pending[0].task_id, "first-task")
        self.assertEqual(self.scheduler.snapshot.pending[0].task_version, 2)
        event = self.conn.execute(
            "SELECT event_type FROM task_events WHERE task_id='first-task'"
        ).fetchone()[0]
        audit = self.conn.execute(
            "SELECT action FROM audit_events WHERE task_id='first-task'"
        ).fetchone()[0]
        self.assertEqual(event, "task.priority_changed")
        self.assertEqual(audit, "task.priority.set")

    def test_priority_audit_failure_rolls_back_metadata_and_version(self):
        self.add_task("audit-fail")
        self.conn.execute(
            """CREATE TRIGGER reject_task_priority_audit BEFORE INSERT ON audit_events
               BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.set_task_priority(
                task_id="audit-fail", priority=90, expected_version=1,
                now=NOW, correlation_id="trace_priority_fail",
            )
        row = self.conn.execute(
            "SELECT priority,version FROM tasks WHERE task_id='audit-fail'"
        ).fetchone()
        self.assertEqual(tuple(row), (50, 1))
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM task_events WHERE task_id='audit-fail'"
        ).fetchone()[0], 0)

    def test_claim_audit_failure_rolls_back_and_releases_scheduler_resources(self):
        self.add_task("audit-claim-fail")
        self.conn.execute(
            """CREATE TRIGGER reject_task_claim_audit BEFORE INSERT ON audit_events
               BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.coordinator.claim_next(correlation_id="trace_claim_fail")
        task = self.conn.execute(
            "SELECT status,version FROM tasks WHERE task_id='audit-claim-fail'"
        ).fetchone()
        self.assertEqual(tuple(task), ("ready", 1))
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM task_events WHERE task_id='audit-claim-fail'"
        ).fetchone()[0], 0)
        self.assertEqual(self.scheduler.snapshot.active, ())
        self.assertEqual(self.scheduler.snapshot.pending[0].task_id, "audit-claim-fail")

    def test_task_without_ready_step_is_not_hydrated(self):
        self.add_task("no-step", ready_step=False)
        self.assertEqual(self.coordinator.refresh().observed, 0)
        self.assertEqual(self.scheduler.snapshot.pending, ())

    def test_scheduler_does_not_replay_running_tasks_after_restart(self):
        self.add_task("already-running", status="running")
        self.assertEqual(self.coordinator.refresh().observed, 0)


if __name__ == "__main__":
    unittest.main()
