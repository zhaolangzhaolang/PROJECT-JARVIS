"""Isolated SQLite migration and approval tests for JARVIS V0.1.

Run from the repository root with: python -m unittest discover -s tests
Uses only Python's standard library. Creates an in-memory database.
"""
import hashlib
import sqlite3
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "database" / "001_initial_schema.sql"


def apply_migration(conn, sql_text):
    """Apply complete SQL statements and migration metadata in one transaction."""
    digest = hashlib.sha256(sql_text.encode("utf-8")).hexdigest()
    conn.execute("BEGIN IMMEDIATE")
    pending = ""
    try:
        for line in sql_text.splitlines(keepends=True):
            pending += line
            if sqlite3.complete_statement(pending):
                statement = pending.strip()
                pending = ""
                if statement:
                    conn.execute(statement)

        # complete_statement() returns False for trailing comments without SQL.
        trailing_sql = [
            line for line in pending.splitlines()
            if line.strip() and not line.lstrip().startswith("--")
        ]
        if trailing_sql:
            raise RuntimeError("Incomplete SQL statement at end of migration")

        conn.execute(
            "INSERT INTO schema_migrations(version,name,checksum,applied_at) VALUES(?,?,?,?)",
            (1, "001_initial_schema.sql", digest,
             datetime.now(timezone.utc).isoformat())
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


class DatabaseSchemaTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.conn.execute("SELECT json_valid('{}')").fetchone()
        sql_text = MIGRATION.read_text(encoding="utf-8")
        apply_migration(self.conn, sql_text)

    def tearDown(self):
        self.conn.close()

    def seed_approval(self):
        now = "2026-12-19T12:00:00Z"
        self.conn.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,?)",
            ("session_0001", "desktop_text", "standard", now, now)
        )
        self.conn.execute(
            "INSERT INTO requests(request_id,session_id,user_goal,constraints_json,created_at) VALUES(?,?,?,?,?)",
            ("request_0001", "session_0001", "Test action", "{}", now)
        )
        self.conn.execute(
            "INSERT INTO tasks(task_id,request_id,status,created_at,updated_at) VALUES(?,?,?,?,?)",
            ("task_0001", "request_0001", "awaiting_approval", now, now)
        )
        self.conn.execute(
            """INSERT INTO task_steps
            (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,idempotency_key,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_0001", "task_0001", 0, "files.read", "0.1", "pending",
             "{}", "idempotency_0001", now, now)
        )
        digest = "sha256:" + ("a" * 64)
        self.conn.execute(
            """INSERT INTO approvals
            (approval_id,task_id,step_id,skill_id,operation,target_ref,target_digest,
             parameters_digest,data_scope_digest,expires_at,status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("approval_0001", "task_0001", "step_0001", "files.read", "read",
             "file:report.txt", digest, digest, digest, "2099-01-01T00:00:00Z",
             "pending", now)
        )
        self.conn.commit()

    def test_migration_record_written(self):
        row = self.conn.execute(
            "SELECT version,name,length(checksum) FROM schema_migrations"
        ).fetchone()
        self.assertEqual(row, (1, "001_initial_schema.sql", 64))

    def test_foreign_key_rejects_orphan_task(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO tasks(task_id,request_id,status,created_at,updated_at) VALUES(?,?,?,?,?)",
                ("orphan_0001", "missing_0001", "queued", "now", "now")
            )

    def test_invalid_approval_digest_is_rejected(self):
        self.seed_approval()
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """UPDATE approvals SET target_digest='not-a-digest'
                WHERE approval_id='approval_0001'"""
            )

    def test_failed_migration_rolls_back_ddl_and_metadata(self):
        conn = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(sqlite3.OperationalError):
                apply_migration(
                    conn,
                    "CREATE TABLE should_rollback(id INTEGER);\n"
                    "THIS IS NOT VALID SQL;\n"
                )
            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            self.assertEqual(tables, [])
        finally:
            conn.close()

    def test_approval_can_be_consumed_only_once(self):
        self.seed_approval()
        self.conn.execute(
            "UPDATE approvals SET status='approved',approved_by='user',approved_at='2026-12-19T12:01:00Z' WHERE approval_id='approval_0001'"
        )
        self.conn.commit()
        self.conn.execute("BEGIN IMMEDIATE")
        first = self.conn.execute(
            """UPDATE approvals SET status='consumed',consumed_at=?
            WHERE approval_id=? AND status='approved' AND expires_at>?""",
            ("2026-12-19T12:02:00Z", "approval_0001", "2026-12-19T12:02:00Z")
        )
        self.assertEqual(first.rowcount, 1)
        self.conn.commit()
        self.conn.execute("BEGIN IMMEDIATE")
        second = self.conn.execute(
            """UPDATE approvals SET status='consumed',consumed_at=?
            WHERE approval_id=? AND status='approved' AND expires_at>?""",
            ("2026-12-19T12:03:00Z", "approval_0001", "2026-12-19T12:03:00Z")
        )
        self.assertEqual(second.rowcount, 0)
        self.conn.commit()


if __name__ == "__main__":
    unittest.main()
