"""Runtime READY/CoreClock facade tests for action-source resolution."""
import json
import sqlite3
import unittest
from datetime import datetime, timezone

from jarvis_core.core_clock import CoreClock
from jarvis_core.runtime_composition import (
    CoreRuntimeComposition, RuntimeCompositionError,
)
from jarvis_core.sqlite_store import SQLiteTaskRepository


def stable_clock():
    wall = datetime(2026, 12, 20, tzinfo=timezone.utc)
    ticks = iter(range(1, 10000))
    return CoreClock(
        _wall_source=lambda: wall,
        _monotonic_source=lambda: next(ticks) * 1_000_000,
    )


class RuntimeActionSourceTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE sessions(session_id TEXT PRIMARY KEY, privacy_mode TEXT);
            CREATE TABLE requests(request_id TEXT PRIMARY KEY, session_id TEXT);
            CREATE TABLE tasks(
                task_id TEXT PRIMARY KEY, request_id TEXT, status TEXT,
                version INTEGER, cancel_requested INTEGER
            );
            CREATE TABLE task_steps(
                step_id TEXT PRIMARY KEY, task_id TEXT, skill_id TEXT,
                skill_version TEXT, status TEXT, input_json TEXT
            );
        """)
        self.conn.execute("INSERT INTO sessions VALUES('session_1','standard')")
        self.conn.execute("INSERT INTO requests VALUES('request_1','session_1')")
        self.conn.execute("INSERT INTO tasks VALUES('task_1','request_1','ready',1,0)")
        self.conn.execute(
            "INSERT INTO task_steps VALUES(?,?,?,?,?,?)",
            ("step_1", "task_1", "jarvis.test.echo", "0.1", "ready",
             json.dumps({"message": "runtime test"})),
        )
        self.repo = SQLiteTaskRepository(self.conn)
        self.runtime = CoreRuntimeComposition(
            {"database": lambda: True}, _core_clock=stable_clock()
        )

    def tearDown(self):
        self.conn.close()

    def test_facade_requires_ready_runtime_and_core_repository_binding(self):
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            self.runtime.resolve_echo_action_source(task_id="task_1", step_id="step_1")
        self.runtime.start(correlation_id="action_source_runtime_001")
        with self.assertRaisesRegex(
            RuntimeCompositionError, "RUNTIME_ACTION_SOURCE_REPOSITORY_NOT_BOUND"
        ):
            self.runtime.resolve_echo_action_source(task_id="task_1", step_id="step_1")
        self.runtime.create_task_coordinator(self.repo)
        resolved = self.runtime.resolve_echo_action_source(
            task_id="task_1", step_id="step_1"
        )
        self.assertEqual(resolved.canonical_input.parameters_json, '{"message":"runtime test"}')
        self.runtime.stop()

    def test_runtime_builds_review_only_preview_without_database_writes(self):
        before = self.conn.total_changes
        self.runtime.start(correlation_id="action_source_preview_001")
        self.runtime.create_task_coordinator(self.repo)
        preview = self.runtime.build_echo_safe_preview_for_step(
            task_id="task_1", step_id="step_1",
        )
        self.assertEqual(preview.message, "runtime test")
        self.assertEqual(preview.policy_decision, "approval_required")
        self.assertEqual(self.conn.total_changes, before)
        self.runtime.stop()

    def test_facade_does_not_accept_caller_canonical_input_or_time(self):
        self.runtime.start(correlation_id="action_source_runtime_002")
        self.runtime.create_task_coordinator(self.repo)
        with self.assertRaises(TypeError):
            self.runtime.resolve_echo_action_source(
                task_id="task_1", step_id="step_1", now="2099-01-01T00:00:00Z"
            )
        self.runtime.stop()


if __name__ == "__main__":
    unittest.main()
