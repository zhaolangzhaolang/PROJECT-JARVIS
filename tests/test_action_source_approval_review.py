"""Tests for source-bound approval review in one SQLite read snapshot."""
import json
import sqlite3
import unittest

from jarvis_core.action_snapshot import create_action_snapshot
from jarvis_core.action_source import (
    ActionSourceError,
    _FIXTURE_CATALOGUE_DIGEST,
    build_echo_approval_review_from_step,
    verify_echo_approval_review_from_step_is_current,
)
from jarvis_core.canonical_action_input import build_canonical_action_input
from jarvis_core.sqlite_store import SQLiteTaskRepository
from jarvis_core.validation import CoreValidationError

NOW = "2026-12-20T12:00:00Z"
CREATED = "2026-12-20T11:59:00Z"
EXPIRES = "2026-12-20T13:00:00Z"


class SourceBoundApprovalReviewTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE sessions(
                session_id TEXT PRIMARY KEY, privacy_mode TEXT NOT NULL
            );
            CREATE TABLE requests(
                request_id TEXT PRIMARY KEY, session_id TEXT NOT NULL
            );
            CREATE TABLE tasks(
                task_id TEXT PRIMARY KEY, request_id TEXT NOT NULL,
                status TEXT NOT NULL, version INTEGER NOT NULL,
                cancel_requested INTEGER NOT NULL
            );
            CREATE TABLE task_steps(
                step_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                skill_id TEXT NOT NULL, skill_version TEXT NOT NULL,
                status TEXT NOT NULL, input_json TEXT NOT NULL
            );
            CREATE TABLE action_snapshots(
                snapshot_id TEXT PRIMARY KEY, snapshot_json TEXT NOT NULL,
                snapshot_digest TEXT NOT NULL, task_id TEXT NOT NULL,
                step_id TEXT NOT NULL, session_id TEXT NOT NULL,
                skill_id TEXT NOT NULL, skill_version TEXT NOT NULL,
                manifest_digest TEXT NOT NULL
            );
            CREATE TABLE approvals(
                approval_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                step_id TEXT NOT NULL, skill_id TEXT NOT NULL,
                operation TEXT NOT NULL, target_ref TEXT NOT NULL,
                target_digest TEXT NOT NULL, parameters_digest TEXT NOT NULL,
                data_scope_digest TEXT NOT NULL, expires_at TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL,
                snapshot_id TEXT, snapshot_digest TEXT
            );
        """)
        self.conn.execute("INSERT INTO sessions VALUES('session_1','standard')")
        self.conn.execute("INSERT INTO requests VALUES('request_1','session_1')")
        self.conn.execute("INSERT INTO tasks VALUES('task_1','request_1','ready',1,0)")
        self.conn.execute(
            "INSERT INTO task_steps VALUES(?,?,?,?,?,?)",
            ("step_1", "task_1", "jarvis.test.echo", "0.1", "ready",
             '{"message":"source-bound message"}'),
        )
        self.repo = SQLiteTaskRepository(self.conn)
        self.canonical = build_canonical_action_input(
            parameters={"message": "source-bound message"},
            permissions=(), network_access=False,
            sends_data_to_external_services=False,
            external_services=(), privacy="local_only",
        )
        snapshot = create_action_snapshot(
            task_id="task_1", step_id="step_1", session_id="session_1",
            manifest={"skill_id": "jarvis.test.echo", "skill_version": "0.1"},
            manifest_digest=_FIXTURE_CATALOGUE_DIGEST,
            operation="jarvis.test.echo", target_ref="dry-run://echo",
            canonical_input=self.canonical, privacy="local_only",
            risk_level="L1", reversibility="reversible",
            policy_decision="approval_required", created_at=CREATED,
        )
        payload = {
            **snapshot.payload(), "snapshot_digest": snapshot.snapshot_digest,
        }
        snapshot_json = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        self.conn.execute(
            "INSERT INTO action_snapshots VALUES(?,?,?,?,?,?,?,?,?)",
            ("snapshot_1", snapshot_json, snapshot.snapshot_digest,
             "task_1", "step_1", "session_1", "jarvis.test.echo", "0.1",
             _FIXTURE_CATALOGUE_DIGEST),
        )
        self.conn.execute(
            "INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("approval_1", "task_1", "step_1", "jarvis.test.echo",
             "jarvis.test.echo", "dry-run://echo",
             self._digest("dry-run://echo"), self.canonical.parameters_digest,
             self.canonical.data_scope_digest, EXPIRES, "pending", CREATED,
             "snapshot_1", snapshot.snapshot_digest),
        )

    @staticmethod
    def _digest(value):
        import hashlib
        return "sha256:" + hashlib.sha256(
            json.dumps(value, separators=(",", ":")).encode()
        ).hexdigest()

    def tearDown(self):
        self.conn.close()

    def build(self):
        return build_echo_approval_review_from_step(
            self.repo, approval_id="approval_1",
            task_id="task_1", step_id="step_1", now=NOW,
        )

    def test_review_uses_current_step_and_one_read_snapshot(self):
        observed = []
        original = self.repo._verify_bound_approval_snapshot

        def verify_in_transaction(row):
            observed.append(self.conn.in_transaction)
            return original(row)

        self.repo._verify_bound_approval_snapshot = verify_in_transaction
        before = self.conn.total_changes
        envelope = self.build()
        self.assertEqual(envelope.preview.message, "source-bound message")
        self.assertEqual(envelope.preview.session_id, "session_1")
        self.assertEqual(envelope.manifest_digest, _FIXTURE_CATALOGUE_DIGEST)
        self.assertEqual(observed, [True])
        self.assertEqual(self.conn.total_changes, before)
        self.assertFalse(self.conn.in_transaction)

    def test_unchanged_source_is_current_and_changed_source_is_stale(self):
        envelope = self.build()
        verify_echo_approval_review_from_step_is_current(
            self.repo, envelope=envelope, task_id="task_1",
            step_id="step_1", now=NOW,
        )
        verify_echo_approval_review_from_step_is_current(
            self.repo, envelope=envelope, task_id="task_1",
            step_id="step_1", now="2026-12-20T12:01:00Z",
        )
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_REVIEW_STALE"):
            verify_echo_approval_review_from_step_is_current(
                self.repo, envelope=envelope, task_id="task_1",
                step_id="step_1", now=EXPIRES,
            )
        self.conn.execute(
            "UPDATE task_steps SET input_json=? WHERE step_id=?",
            ('{"message":"changed"}', "step_1"),
        )
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_REVIEW_STALE"):
            verify_echo_approval_review_from_step_is_current(
                self.repo, envelope=envelope, task_id="task_1",
                step_id="step_1", now=NOW,
            )

    def test_review_rejects_mismatched_identity_state_and_approval(self):
        with self.assertRaises(ActionSourceError):
            build_echo_approval_review_from_step(
                self.repo, approval_id="approval_1",
                task_id="task_other", step_id="step_1", now=NOW,
            )
        self.conn.execute("UPDATE tasks SET status='running'")
        with self.assertRaises(ActionSourceError):
            self.build()
        self.conn.execute("UPDATE tasks SET status='ready'")
        self.conn.execute("UPDATE approvals SET status='approved'")
        with self.assertRaises(ActionSourceError):
            self.build()

    def test_awaiting_approval_task_is_reviewable_but_cancelled_task_is_not(self):
        self.conn.execute("UPDATE tasks SET status='awaiting_approval'")
        self.assertEqual(self.build().approval_status, "pending")
        self.conn.execute("UPDATE tasks SET cancel_requested=1")
        with self.assertRaises(ActionSourceError):
            self.build()

    def test_rejects_caller_owned_transaction(self):
        self.conn.execute("BEGIN")
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_TRANSACTION_ACTIVE"):
            self.build()
        self.assertTrue(self.conn.in_transaction)
        self.conn.rollback()

    def test_step_change_prevents_review_of_old_snapshot(self):
        self.conn.execute(
            "UPDATE task_steps SET input_json=? WHERE step_id=?",
            ('{"message":"not approved"}', "step_1"),
        )
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_APPROVAL_REVIEW_FAILED"):
            self.build()


if __name__ == "__main__":
    unittest.main()
