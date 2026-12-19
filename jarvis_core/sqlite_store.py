"""Transactional SQLite persistence for JARVIS Core.

Only Core should own these connections. No skill/model code receives a connection.
This module persists task state, task events and security audit records atomically.
"""
from __future__ import annotations

import hashlib
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Mapping, Any

from jarvis_core.event_log import validate_audit_record, validate_task_event
from jarvis_core.task_state import recover_after_restart, transition_task


class StorageError(RuntimeError):
    """Storage failure with a stable code suitable for Core handling."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def connect_database(path: str) -> sqlite3.Connection:
    """Open a Core-owned connection with required safety pragmas."""
    conn = sqlite3.connect(path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        conn.close()
        raise StorageError("DB_FOREIGN_KEYS_UNAVAILABLE", "SQLite foreign keys could not be enabled.")
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        conn.execute("SELECT json_valid('{}')").fetchone()
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise StorageError("DB_JSON_UNAVAILABLE", "SQLite JSON functions are required.") from exc
    return conn


def _statements(sql_text: str) -> list[str]:
    pending = ""
    statements: list[str] = []
    for line in sql_text.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            statement = pending.strip()
            pending = ""
            if statement:
                statements.append(statement)
    # A trailing comment is fine; incomplete executable SQL is not.
    if any(line.strip() and not line.lstrip().startswith("--") for line in pending.splitlines()):
        raise StorageError("MIGRATION_INCOMPLETE_SQL", "Migration ends with an incomplete SQL statement.")
    return statements


def apply_migrations(conn: sqlite3.Connection, migrations: Iterable[Migration]) -> None:
    """Apply ordered migrations atomically, recording SHA-256 in each transaction.

    Migration SQL is trusted, version-controlled application code. Never pass model
    or user supplied SQL here. The connection must not already be in a transaction.
    """
    if conn.in_transaction:
        raise StorageError("MIGRATION_TRANSACTION_ACTIVE", "Migration runner requires an idle connection.")
    ordered = sorted(migrations, key=lambda item: item.version)
    if len({m.version for m in ordered}) != len(ordered) or any(m.version < 1 for m in ordered):
        raise StorageError("MIGRATION_VERSION_INVALID", "Migration versions must be unique positive integers.")
    if any(not m.name or not m.sql for m in ordered):
        raise StorageError("MIGRATION_INVALID", "Migration name and SQL are required.")

    for migration in ordered:
        digest = hashlib.sha256(migration.sql.encode("utf-8")).hexdigest()
        conn.execute("BEGIN IMMEDIATE")
        try:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).fetchone() is not None
            if table_exists:
                existing = conn.execute(
                    "SELECT name, checksum FROM schema_migrations WHERE version=?",
                    (migration.version,),
                ).fetchone()
                if existing:
                    if existing["name"] != migration.name or existing["checksum"] != digest:
                        raise StorageError("MIGRATION_CHECKSUM_MISMATCH",
                                           f"Applied migration {migration.version} differs from source.")
                    conn.commit()
                    continue
                maximum = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()[0]
            else:
                maximum = 0
            if migration.version != maximum + 1:
                raise StorageError("MIGRATION_HISTORY_GAP",
                                   "Migrations must be applied contiguously with no skipped version.")
            for statement in _statements(migration.sql):
                conn.execute(statement)
            # Initial migration creates this table; later migrations must not recreate it.
            conn.execute(
                "INSERT INTO schema_migrations(version,name,checksum,applied_at) VALUES(?,?,?,?)",
                (migration.version, migration.name, digest, utc_now()),
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


class SQLiteTaskRepository:
    """Small transactional repository; no external calls occur inside its transactions."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.conn.row_factory = sqlite3.Row

    def transition(
        self,
        *,
        task_id: str,
        target_state: str,
        expected_version: int,
        event: Mapping[str, Any],
        audit: Mapping[str, Any] | None = None,
        recovery_verified: bool = False,
    ) -> int:
        """Update task projection and append mandatory event/audit in one transaction."""
        if audit is None:
            raise StorageError("AUDIT_REQUIRED", "Every persisted task state transition requires an audit record.")
        if (audit.get("task_id") != task_id
                or audit.get("step_id") != event.get("step_id")
                or audit.get("action") != "task.transition"
                or audit.get("correlation_id") != event.get("correlation_id")):
            raise StorageError("AUDIT_TRANSITION_MISMATCH",
                               "Transition audit must bind to the same task, step and correlation.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                "SELECT status, version FROM tasks WHERE task_id=?", (task_id,)
            ).fetchone()
            if row is None:
                raise StorageError("TASK_NOT_FOUND", "Task does not exist.")
            decision = transition_task(
                row["status"], target_state,
                expected_version=expected_version,
                current_version=row["version"],
                recovery_verified=recovery_verified,
            )
            updated = self.conn.execute(
                """UPDATE tasks SET status=?, version=?, updated_at=?
                   WHERE task_id=? AND version=? AND status=?""",
                (decision.to_state, decision.new_version, event["timestamp"],
                 task_id, expected_version, decision.from_state),
            )
            if updated.rowcount != 1:
                raise StorageError("TASK_VERSION_CONFLICT", "Task changed during transition.")
            self._insert_task_event(event, task_id)
            if audit is not None:
                self._insert_audit(audit)
            self.conn.commit()
            return decision.new_version
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def recover_interrupted_tasks(self, *, now: str | None = None) -> list[dict[str, Any]]:
        """Quarantine in-flight tasks after process restart; never replay their steps.

        Running/verifying tasks are moved to paused, their in-flight steps become
        interrupted, and a TaskEvent plus mandatory Audit Record commit atomically.
        External side effects remain unknown until a separate reconciliation phase.
        """
        recovery_time = now or utc_now()
        recovered: list[dict[str, Any]] = []
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            rows = self.conn.execute(
                """SELECT task_id, status, version FROM tasks
                   WHERE status IN ('running','verifying') ORDER BY created_at, task_id"""
            ).fetchall()
            for row in rows:
                decision = recover_after_restart(row["status"], current_version=row["version"])
                task_id = row["task_id"]
                changed = self.conn.execute(
                    """UPDATE tasks SET status='paused', version=?, updated_at=?
                       WHERE task_id=? AND status=? AND version=?""",
                    (decision.version, recovery_time, task_id, row["status"], row["version"]),
                )
                if changed.rowcount != 1:
                    raise StorageError("TASK_VERSION_CONFLICT",
                                       "Task changed while restart recovery was running.")

                step_rows = self.conn.execute(
                    """SELECT step_id FROM task_steps
                       WHERE task_id=? AND status IN ('running','verifying')
                       ORDER BY ordinal""",
                    (task_id,),
                ).fetchall()
                step_ids = [item["step_id"] for item in step_rows]
                if step_ids:
                    self.conn.execute(
                        """UPDATE task_steps SET status='interrupted', updated_at=?
                           WHERE task_id=? AND status IN ('running','verifying')""",
                        (recovery_time, task_id),
                    )

                correlation_id = str(uuid.uuid4())
                event = {
                    "schema_version": "0.1",
                    "event_id": str(uuid.uuid4()),
                    "task_id": task_id,
                    "step_id": None,
                    "sequence": self.conn.execute(
                        "SELECT COALESCE(MAX(sequence),0)+1 FROM task_events WHERE task_id=?",
                        (task_id,),
                    ).fetchone()[0],
                    "event_type": "task.recovered_after_restart",
                    "actor": {"type": "system", "id": "jarvis-recovery"},
                    "timestamp": recovery_time,
                    "payload": {
                        "from_state": row["status"],
                        "to_state": "paused",
                        "recovery_required": True,
                        "reason": decision.reason,
                        "interrupted_step_ids": step_ids,
                        "side_effects_reconciled": False,
                    },
                    "correlation_id": correlation_id,
                }
                self._insert_task_event(event, task_id)
                audit = {
                    "audit_id": str(uuid.uuid4()),
                    "task_id": task_id,
                    "step_id": None,
                    "actor_type": "system",
                    "actor_id": "jarvis-recovery",
                    "action": "task.recovery",
                    "target_ref": f"task:{task_id}",
                    "policy_decision": "not_applicable",
                    "approval_ref": None,
                    "result": "success",
                    "error_code": None,
                    "timestamp": recovery_time,
                    "correlation_id": correlation_id,
                }
                self._insert_audit(audit)
                recovered.append({
                    "task_id": task_id,
                    "from_state": row["status"],
                    "state": "paused",
                    "version": decision.version,
                    "interrupted_step_ids": step_ids,
                    "recovery_required": True,
                })
            self.conn.commit()
            return recovered
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def append_event(self, event: Mapping[str, Any]) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self._insert_task_event(event, event["task_id"])
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def append_audit(self, audit: Mapping[str, Any], *, required: bool = True) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            if required:
                raise StorageError("AUDIT_WRITE_FAILED", "Required audit record did not commit.")
            raise

    def consume_approval(
        self,
        *,
        approval_id: str,
        now: str,
        audit: Mapping[str, Any],
    ) -> None:
        """Consume an approved, unexpired ticket and write audit atomically."""
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            approval = self.conn.execute(
                "SELECT task_id, step_id FROM approvals WHERE approval_id=?",
                (approval_id,),
            ).fetchone()
            if approval is None:
                raise StorageError("APPROVAL_NOT_CONSUMABLE",
                                   "Approval is missing, expired, or already consumed.")
            if (audit.get("approval_ref") != approval_id
                    or audit.get("task_id") != approval["task_id"]
                    or audit.get("step_id") != approval["step_id"]
                    or audit.get("action") != "approval.consume"):
                raise StorageError("APPROVAL_AUDIT_MISMATCH",
                                   "Audit record must bind to the exact consumed approval, task and step.")
            changed = self.conn.execute(
                """UPDATE approvals SET status='consumed', consumed_at=?
                   WHERE approval_id=? AND status='approved' AND expires_at>?""",
                (now, approval_id, now),
            )
            if changed.rowcount != 1:
                raise StorageError("APPROVAL_NOT_CONSUMABLE",
                                   "Approval is missing, expired, or already consumed.")
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def _insert_task_event(self, event: Mapping[str, Any], task_id: str) -> None:
        steps = [r[0] for r in self.conn.execute(
            "SELECT step_id FROM task_steps WHERE task_id=?", (task_id,)
        ).fetchall()]
        maximum = self.conn.execute(
            "SELECT COALESCE(MAX(sequence),0) FROM task_events WHERE task_id=?", (task_id,)
        ).fetchone()[0]
        existing_ids = [r[0] for r in self.conn.execute(
            "SELECT event_id FROM task_events WHERE task_id=?", (task_id,)
        ).fetchall()]
        validate_task_event(event, task_id=task_id, expected_sequence=maximum + 1,
                            step_ids=steps, existing_event_ids=existing_ids)
        actor = event["actor"]
        self.conn.execute(
            """INSERT INTO task_events
               (event_id,task_id,step_id,sequence,event_type,actor_type,actor_id,
                timestamp,payload_json,correlation_id)
               VALUES(?,?,?,?,?,?,?,?,json(?),?)""",
            (event["event_id"], task_id, event["step_id"], event["sequence"],
             event["event_type"], actor["type"], actor["id"], event["timestamp"],
             __import__("json").dumps(event["payload"], separators=(",", ":"), sort_keys=True),
             event["correlation_id"]),
        )

    def _insert_audit(self, audit: Mapping[str, Any]) -> None:
        steps_by_task: dict[str, list[str]] = {}
        for row in self.conn.execute("SELECT task_id, step_id FROM task_steps").fetchall():
            steps_by_task.setdefault(row["task_id"], []).append(row["step_id"])
        validate_audit_record(audit, step_ids_by_task=steps_by_task)
        self.conn.execute(
            """INSERT INTO audit_events
               (audit_id,task_id,step_id,actor_type,actor_id,action,target_ref,
                policy_decision,approval_ref,result,error_code,timestamp,correlation_id)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            tuple(audit[key] for key in (
                "audit_id","task_id","step_id","actor_type","actor_id","action",
                "target_ref","policy_decision","approval_ref","result","error_code",
                "timestamp","correlation_id",
            )),
        )
