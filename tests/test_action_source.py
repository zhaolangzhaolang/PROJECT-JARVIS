"""Adversarial tests for the read-only echo action-source resolver."""
import json
import sqlite3
import unittest
from dataclasses import replace

from jarvis_core.action_source import (
    ActionSourceError,
    build_echo_safe_preview_from_source,
    resolve_echo_action_source,
)
from jarvis_core.canonical_action_input import verify_canonical_action_input
from jarvis_core.sqlite_store import SQLiteTaskRepository


class ActionSourceTests(unittest.TestCase):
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
        """)
        self.conn.execute("INSERT INTO sessions VALUES('session_1','standard')")
        self.conn.execute("INSERT INTO requests VALUES('request_1','session_1')")
        self.conn.execute(
            "INSERT INTO tasks VALUES('task_1','request_1','ready',1,0)"
        )
        self.conn.execute(
            "INSERT INTO task_steps VALUES(?,?,?,?,?,?)",
            ("step_1", "task_1", "jarvis.test.echo", "0.1", "ready",
             json.dumps({"message": "hello"}, separators=(",", ":"))),
        )
        self.repo = SQLiteTaskRepository(self.conn)

    def tearDown(self):
        self.conn.close()

    def resolve(self):
        return resolve_echo_action_source(
            self.repo, task_id="task_1", step_id="step_1"
        )

    def set_input(self, raw):
        self.conn.execute(
            "UPDATE task_steps SET input_json=? WHERE step_id='step_1'", (raw,)
        )

    def test_resolves_only_core_catalogue_fields_and_canonical_local_scope(self):
        before = self.conn.total_changes
        result = self.resolve()
        verify_canonical_action_input(result.canonical_input)
        self.assertEqual(result.operation, "jarvis.test.echo")
        self.assertEqual(result.target_ref, "dry-run://echo")
        self.assertEqual(result.canonical_input.parameters_json, '{"message":"hello"}')
        self.assertEqual(
            result.canonical_input.data_scope_json,
            '{"external_services":[],"network_access":false,"permissions":[],"privacy":"local_only","sends_data_to_external_services":false}',
        )
        self.assertEqual(self.conn.total_changes, before)
        self.assertFalse(self.conn.in_transaction)

    def test_builds_ephemeral_review_only_preview_from_resolved_source(self):
        before = self.conn.total_changes
        preview = build_echo_safe_preview_from_source(
            self.resolve(), created_at="2026-12-20T12:00:00Z",
        )
        self.assertEqual(preview.operation_id, "jarvis.test.echo")
        self.assertEqual(preview.target_id, "dry-run://echo")
        self.assertEqual(preview.privacy, "local_only")
        self.assertEqual(preview.policy_decision, "approval_required")
        self.assertEqual(preview.message, "hello")
        self.assertEqual(self.conn.total_changes, before)

    def test_preview_rejects_forged_source_authority_fields(self):
        source = self.resolve()
        forged = replace(source, operation="shell.exec")
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_FIXTURE_MISMATCH"):
            build_echo_safe_preview_from_source(
                forged, created_at="2026-12-20T12:00:00Z",
            )
        forged_target = replace(source, target_ref="file:///secret")
        with self.assertRaises(ActionSourceError):
            build_echo_safe_preview_from_source(
                forged_target, created_at="2026-12-20T12:00:00Z",
            )

    def test_rejects_duplicate_keys_nonfinite_and_malformed_json(self):
        for raw in (
            '{"message":"first","message":"second"}',
            '{"message":NaN}',
            '{"message":Infinity}',
            '{"message":',
            '[]',
        ):
            with self.subTest(raw=raw):
                self.set_input(raw)
                with self.assertRaises(ActionSourceError):
                    self.resolve()
                self.assertFalse(self.conn.in_transaction)

    def test_rejects_authority_shaped_extra_fields(self):
        for raw in (
            '{"message":"hello","operation":"shell.exec"}',
            '{"message":"hello","target_ref":"file:///secret"}',
            '{"message":"hello","permissions":[{"type":"filesystem.read","scope":"/"}]}',
            '{"message":"hello","privacy":"public"}',
            '{"message":"hello","risk_level":"L0","policy_decision":"allowed"}',
            '{"message":"hello","manifest_digest":"sha256:' + "a" * 64 + '"}',
        ):
            with self.subTest(raw=raw):
                self.set_input(raw)
                with self.assertRaises(ActionSourceError):
                    self.resolve()

    def test_rejects_invalid_message_content_and_size(self):
        for message in ("", " edge ", "line\nbreak", "safe\u202Etext",
                        "api_key=not-a-secret", "x" * 257, "\ud800"):
            with self.subTest(message=repr(message)):
                raw = json.dumps({"message": message}, ensure_ascii=True)
                self.set_input(raw)
                with self.assertRaises(ActionSourceError):
                    self.resolve()

    def test_rejects_wrong_identity_state_and_cancelled_task(self):
        self.conn.execute("UPDATE task_steps SET skill_id='other.skill'")
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_FIXTURE_MISMATCH"):
            self.resolve()
        self.conn.execute("UPDATE task_steps SET skill_id='jarvis.test.echo'")
        self.conn.execute("UPDATE tasks SET status='running'")
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_STATE_INVALID"):
            self.resolve()
        self.conn.execute("UPDATE tasks SET status='ready',cancel_requested=1")
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_STATE_INVALID"):
            self.resolve()

    def test_rejects_missing_or_mismatched_task_step(self):
        with self.assertRaises(ActionSourceError):
            resolve_echo_action_source(self.repo, task_id="missing", step_id="step_1")
        with self.assertRaises(ActionSourceError):
            resolve_echo_action_source(self.repo, task_id="task_1", step_id="missing")

    def test_rejects_caller_owned_transaction(self):
        self.conn.execute("BEGIN")
        with self.assertRaisesRegex(ActionSourceError, "ACTION_SOURCE_TRANSACTION_ACTIVE"):
            self.resolve()
        self.assertTrue(self.conn.in_transaction)
        self.conn.rollback()

    def test_database_is_unchanged_after_success_and_failure(self):
        before = self.conn.total_changes
        self.resolve()
        self.assertEqual(self.conn.total_changes, before)
        self.set_input('{"message":"api_key=x"}')
        before_failure = self.conn.total_changes
        with self.assertRaises(ActionSourceError):
            self.resolve()
        self.assertEqual(self.conn.total_changes, before_failure)


if __name__ == "__main__":
    unittest.main()
