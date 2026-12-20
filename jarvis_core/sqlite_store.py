"""Transactional SQLite persistence for JARVIS Core.

Only Core should own these connections. No skill/model code receives a connection.
This module persists task state, task events and security audit records atomically.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable, Mapping, Any

from jarvis_core.action_snapshot import verify_action_snapshot
from jarvis_core.policy import sha256_digest
from jarvis_core.resource_scope import resource_is_within_scope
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


def _normalize_utc_timestamp(value: str, *, code: str, field: str) -> tuple[str, datetime]:
    """Parse an offset-aware timestamp and normalize it to a stable UTC Z form."""
    if not isinstance(value, str) or not value:
        raise StorageError(code, f"{field} must be a timezone-aware ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timezone required")
    except ValueError as exc:
        raise StorageError(code, f"{field} must be a timezone-aware ISO-8601 timestamp.") from exc
    normalized = parsed.astimezone(timezone.utc)
    return normalized.isoformat().replace("+00:00", "Z"), normalized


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

    def list_schedulable_tasks(self, *, limit: int = 256) -> list[dict[str, Any]]:
        """Read durable ready tasks with a ready step in deterministic priority order."""
        if type(limit) is not int or not 1 <= limit <= 4096:
            raise StorageError("TASK_SCHEDULE_LIMIT_INVALID", "limit must be between 1 and 4096.")
        rows = self.conn.execute(
            """SELECT t.task_id, t.status, t.version, t.priority,
                      t.estimated_memory_mb, t.created_at,
                      (SELECT s.step_id FROM task_steps s
                       WHERE s.task_id=t.task_id AND s.status='ready'
                       ORDER BY s.ordinal LIMIT 1) AS next_step_id
               FROM tasks t
               WHERE t.status='ready' AND t.cancel_requested=0
                 AND EXISTS (SELECT 1 FROM task_steps s
                             WHERE s.task_id=t.task_id AND s.status='ready')
               ORDER BY t.priority DESC, t.created_at, t.task_id
               LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def set_task_priority(
        self, *, task_id: str, priority: int, expected_version: int,
        now: str, correlation_id: str,
    ) -> int:
        """Persist a queued task priority change with event and audit atomically."""
        if type(priority) is not int or not 0 <= priority <= 100:
            raise StorageError("TASK_PRIORITY_INVALID", "priority must be an integer from 0 through 100.")
        if not isinstance(task_id, str) or not task_id or not isinstance(correlation_id, str) or not correlation_id:
            raise StorageError("TASK_PRIORITY_INVALID", "task_id and correlation_id are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                "SELECT status, version, priority FROM tasks WHERE task_id=?", (task_id,)
            ).fetchone()
            if row is None:
                raise StorageError("TASK_NOT_FOUND", "Task does not exist.")
            if row["status"] not in {"queued", "ready", "paused"}:
                raise StorageError("TASK_PRIORITY_STATE_INVALID", "Priority can change only before execution.")
            if type(expected_version) is not int or expected_version != row["version"]:
                raise StorageError("TASK_VERSION_CONFLICT", "Task version changed.")
            if row["priority"] == priority:
                self.conn.commit()
                return row["version"]
            new_version = row["version"] + 1
            changed = self.conn.execute(
                """UPDATE tasks SET priority=?, version=?, updated_at=?
                   WHERE task_id=? AND version=? AND status=?""",
                (priority, new_version, now, task_id, expected_version, row["status"]),
            )
            if changed.rowcount != 1:
                raise StorageError("TASK_VERSION_CONFLICT", "Task changed during priority update.")
            sequence = self.conn.execute(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM task_events WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
            self._insert_task_event({
                "schema_version": "0.1", "event_id": str(uuid.uuid4()),
                "task_id": task_id, "step_id": None, "sequence": sequence,
                "event_type": "task.priority_changed",
                "actor": {"type": "core", "id": "jarvis-core"},
                "timestamp": now,
                "payload": {"from_priority": row["priority"], "to_priority": priority,
                            "version": new_version},
                "correlation_id": correlation_id,
            }, task_id)
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": task_id, "step_id": None,
                "actor_type": "core", "actor_id": "jarvis-core",
                "action": "task.priority.set", "target_ref": f"task:{task_id}",
                "policy_decision": "not_applicable", "approval_ref": None,
                "result": "success", "error_code": None, "timestamp": now,
                "correlation_id": correlation_id,
            })
            self.conn.commit()
            return new_version
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def pause_ready_task(
        self, *, task_id: str, expected_version: int,
        now: str, correlation_id: str,
    ) -> int:
        """Pause queued/ready work with an atomic state event and audit."""
        return self._set_schedulable_task_state(
            task_id=task_id, expected_version=expected_version,
            target_state="paused", now=now, correlation_id=correlation_id,
        )

    def resume_paused_task(
        self, *, task_id: str, expected_version: int,
        now: str, correlation_id: str,
    ) -> int:
        """Resume only reconciled paused work with at least one ready step."""
        return self._set_schedulable_task_state(
            task_id=task_id, expected_version=expected_version,
            target_state="ready", now=now, correlation_id=correlation_id,
        )

    def _set_schedulable_task_state(
        self, *, task_id: str, expected_version: int, target_state: str,
        now: str, correlation_id: str,
    ) -> int:
        if target_state not in {"paused", "ready"}:
            raise StorageError("TASK_SCHEDULER_STATE_INVALID", "Unsupported scheduler state target.")
        if not isinstance(task_id, str) or not task_id or not isinstance(correlation_id, str) or not correlation_id:
            raise StorageError("TASK_SCHEDULER_STATE_INVALID", "task_id and correlation_id are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                "SELECT status,version FROM tasks WHERE task_id=?", (task_id,)
            ).fetchone()
            if row is None:
                raise StorageError("TASK_NOT_FOUND", "Task does not exist.")
            expected_from = {"paused"} if target_state == "ready" else {"queued", "ready"}
            if row["status"] not in expected_from:
                raise StorageError("TASK_SCHEDULER_STATE_INVALID", "Task is not in a pausable/resumable state.")
            if type(expected_version) is not int or expected_version != row["version"]:
                raise StorageError("TASK_VERSION_CONFLICT", "Task version changed.")
            if target_state == "ready":
                uncertain = self.conn.execute(
                    """SELECT 1 FROM task_steps WHERE task_id=?
                       AND status IN ('running','verifying','unknown','interrupted') LIMIT 1""",
                    (task_id,),
                ).fetchone()
                if uncertain is not None:
                    raise StorageError("TASK_RECOVERY_REQUIRED",
                                       "Interrupted or uncertain steps must be reconciled before resume.")
                step = self.conn.execute(
                    """SELECT step_id FROM task_steps
                       WHERE task_id=? AND status='ready' ORDER BY ordinal LIMIT 1""",
                    (task_id,),
                ).fetchone()
                if step is None:
                    raise StorageError("TASK_NO_READY_STEP", "A paused task needs a ready step before resume.")
                event_step_id = step["step_id"]
            else:
                step = self.conn.execute(
                    """SELECT step_id FROM task_steps
                       WHERE task_id=? AND status='ready' ORDER BY ordinal LIMIT 1""",
                    (task_id,),
                ).fetchone()
                event_step_id = step["step_id"] if step else None
            decision = transition_task(
                row["status"], target_state,
                expected_version=expected_version, current_version=row["version"],
            )
            changed = self.conn.execute(
                """UPDATE tasks SET status=?,version=?,updated_at=?
                   WHERE task_id=? AND status=? AND version=?""",
                (target_state, decision.new_version, now, task_id,
                 row["status"], expected_version),
            )
            if changed.rowcount != 1:
                raise StorageError("TASK_VERSION_CONFLICT", "Task changed during scheduler state update.")
            sequence = self.conn.execute(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM task_events WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
            self._insert_task_event({
                "schema_version": "0.1", "event_id": str(uuid.uuid4()),
                "task_id": task_id, "step_id": event_step_id, "sequence": sequence,
                "event_type": "task.state_changed",
                "actor": {"type": "core", "id": "jarvis-core"},
                "timestamp": now,
                "payload": {"from_state": row["status"], "to_state": target_state,
                            "version": decision.new_version},
                "correlation_id": correlation_id,
            }, task_id)
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": task_id,
                "step_id": event_step_id, "actor_type": "core",
                "actor_id": "jarvis-core", "action": "task.transition",
                "target_ref": f"task:{task_id}", "policy_decision": "allowed",
                "approval_ref": None, "result": "success", "error_code": None,
                "timestamp": now, "correlation_id": correlation_id,
            })
            self.conn.commit()
            return decision.new_version
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def claim_ready_task(
        self, *, task_id: str, expected_version: int,
        now: str, correlation_id: str,
    ) -> dict[str, Any]:
        """Atomically revalidate and move a ready task to running with event/audit."""
        if (not isinstance(task_id, str) or not task_id
                or not isinstance(correlation_id, str) or not correlation_id):
            raise StorageError("TASK_CLAIM_INVALID", "task_id and correlation_id are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT status, version, cancel_requested FROM tasks
                   WHERE task_id=?""", (task_id,)
            ).fetchone()
            if row is None:
                raise StorageError("TASK_NOT_FOUND", "Task does not exist.")
            if row["status"] != "ready" or row["cancel_requested"] != 0:
                raise StorageError("TASK_NOT_SCHEDULABLE", "Task is no longer ready for scheduling.")
            if type(expected_version) is not int or row["version"] != expected_version:
                raise StorageError("TASK_VERSION_CONFLICT", "Task changed after scheduler hydration.")
            step = self.conn.execute(
                """SELECT step_id FROM task_steps
                   WHERE task_id=? AND status='ready'
                   ORDER BY ordinal LIMIT 1""", (task_id,)
            ).fetchone()
            if step is None:
                raise StorageError("TASK_NO_READY_STEP", "Task has no ready step.")
            decision = transition_task(
                "ready", "running",
                expected_version=expected_version, current_version=row["version"],
            )
            changed = self.conn.execute(
                """UPDATE tasks SET status='running', version=?, updated_at=?
                   WHERE task_id=? AND status='ready' AND version=? AND cancel_requested=0""",
                (decision.new_version, now, task_id, expected_version),
            )
            if changed.rowcount != 1:
                raise StorageError("TASK_VERSION_CONFLICT", "Task changed during scheduling claim.")
            sequence = self.conn.execute(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM task_events WHERE task_id=?",
                (task_id,),
            ).fetchone()[0]
            self._insert_task_event({
                "schema_version": "0.1", "event_id": str(uuid.uuid4()),
                "task_id": task_id, "step_id": step["step_id"], "sequence": sequence,
                "event_type": "task.state_changed",
                "actor": {"type": "core", "id": "jarvis-core"},
                "timestamp": now,
                "payload": {"from_state": "ready", "to_state": "running",
                            "version": decision.new_version, "scheduler_claim": True},
                "correlation_id": correlation_id,
            }, task_id)
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": task_id,
                "step_id": step["step_id"], "actor_type": "core",
                "actor_id": "jarvis-core", "action": "task.transition",
                "target_ref": f"task:{task_id}", "policy_decision": "allowed",
                "approval_ref": None, "result": "success", "error_code": None,
                "timestamp": now, "correlation_id": correlation_id,
            })
            self.conn.commit()
            return {
                "task_id": task_id, "state": "running",
                "version": decision.new_version, "step_id": step["step_id"],
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def prepare_invocation(
        self,
        *,
        invocation: Mapping[str, Any],
        outbox_id: str,
        now: str,
    ) -> str:
        """Persist a skill invocation and its outbox message before any dispatch."""
        required = (
            "invocation_id", "task_id", "step_id", "skill_id", "skill_version",
            "idempotency_key", "input", "deadline", "correlation_id",
        )
        if any(key not in invocation for key in required) or not isinstance(outbox_id, str) or not outbox_id:
            raise StorageError("INVOCATION_INVALID", "Invocation fields and outbox_id are required.")
        for key in required:
            if key == "input":
                continue
            if not isinstance(invocation[key], str) or not invocation[key]:
                raise StorageError("INVOCATION_INVALID", f"{key} must be a non-empty string.")
        try:
            input_json = json.dumps(invocation["input"], sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise StorageError("INVOCATION_INVALID", "Invocation input must be finite JSON data.") from exc
        digest = "sha256:" + hashlib.sha256(input_json.encode("utf-8")).hexdigest()
        request = {
            "schema_version": "0.1",
            "invocation_id": invocation["invocation_id"],
            "task_id": invocation["task_id"],
            "step_id": invocation["step_id"],
            "skill_id": invocation["skill_id"],
            "skill_version": invocation["skill_version"],
            "idempotency_key": invocation["idempotency_key"],
            "input": invocation["input"],
            "input_digest": digest,
            "deadline": invocation["deadline"],
            "correlation_id": invocation["correlation_id"],
        }
        request_json = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            task = self.conn.execute(
                "SELECT status FROM tasks WHERE task_id=?", (invocation["task_id"],)
            ).fetchone()
            step = self.conn.execute(
                """SELECT status, skill_id, skill_version, idempotency_key
                   FROM task_steps WHERE step_id=? AND task_id=?""",
                (invocation["step_id"], invocation["task_id"]),
            ).fetchone()
            if task is None or task["status"] != "running":
                raise StorageError("INVOCATION_TASK_NOT_RUNNING", "Task must be running before dispatch preparation.")
            if (step is None or step["status"] != "ready"
                    or step["skill_id"] != invocation["skill_id"]
                    or step["skill_version"] != invocation["skill_version"]
                    or step["idempotency_key"] != invocation["idempotency_key"]):
                raise StorageError("INVOCATION_STEP_MISMATCH",
                                   "Invocation must match a ready step and its registered skill version/idempotency key.")
            self.conn.execute(
                """INSERT INTO skill_invocations
                   (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                    request_json,input_digest,status,deadline,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,json(?),?,'prepared',?,?,?)""",
                (invocation["invocation_id"], invocation["task_id"], invocation["step_id"],
                 invocation["skill_id"], invocation["skill_version"], invocation["idempotency_key"],
                 request_json, digest, invocation["deadline"], now, now),
            )
            self.conn.execute(
                """INSERT INTO execution_outbox
                   (outbox_id,invocation_id,status,attempts,created_at)
                   VALUES(?,?,'pending',0,?)""",
                (outbox_id, invocation["invocation_id"], now),
            )
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": invocation["task_id"],
                "step_id": invocation["step_id"], "actor_type": "core",
                "actor_id": "jarvis-core", "action": "skill.invocation_prepared",
                "target_ref": f"invocation:{invocation['invocation_id']}",
                "policy_decision": "allowed", "approval_ref": None,
                "result": "success", "error_code": None, "timestamp": now,
                "correlation_id": invocation["correlation_id"],
            })
            self.conn.commit()
            return digest
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def claim_next_outbox(
        self, *, claim_token: str, now: str, capability_token: str | None = None,
        outbox_id: str | None = None, allow_legacy_test_only: bool = False,
    ) -> dict[str, Any] | None:
        """Atomically claim and redeem a one-time capability before dispatch.

        The uncredentialed branch exists only for isolated legacy repository tests;
        production callers must never set allow_legacy_test_only.
        """
        if not claim_token:
            raise StorageError("OUTBOX_CLAIM_INVALID", "A non-empty claim token is required.")
        if capability_token is None and not allow_legacy_test_only:
            raise StorageError("CAPABILITY_REQUIRED",
                               "Production outbox claims require a one-time execution capability.")
        if capability_token is not None and not outbox_id:
            raise StorageError("OUTBOX_ID_REQUIRED",
                               "Capability redemption must target one exact outbox item.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT o.outbox_id, o.invocation_id, i.task_id, i.step_id,
                          i.request_json, json_extract(i.request_json,'$.correlation_id') AS correlation_id
                   FROM execution_outbox o
                   JOIN skill_invocations i ON i.invocation_id=o.invocation_id
                   JOIN tasks t ON t.task_id=i.task_id
                   WHERE o.status='pending' AND t.status='running' AND t.cancel_requested=0
                     AND (? IS NULL OR o.outbox_id=?)
                   ORDER BY o.created_at, o.outbox_id LIMIT 1""",
                (outbox_id, outbox_id),
            ).fetchone()
            if row is None:
                self.conn.commit()
                return None
            if capability_token is not None:
                token_hash = hashlib.sha256(capability_token.encode("utf-8")).hexdigest()
                capability = self.conn.execute(
                    """SELECT c.*, i.status AS invocation_status, i.skill_id AS invocation_skill_id,
                              i.skill_version AS invocation_skill_version, i.input_digest,
                              i.request_json, a.status AS approval_status,
                              a.snapshot_id AS approval_snapshot_id,
                              a.snapshot_digest AS approval_snapshot_digest,
                              s.snapshot_json, s.snapshot_digest AS stored_snapshot_digest
                       FROM execution_capabilities c
                       JOIN skill_invocations i ON i.invocation_id=c.invocation_id
                       JOIN approvals a ON a.approval_id=c.approval_id
                       JOIN action_snapshots s ON s.snapshot_id=a.snapshot_id
                       WHERE c.token_hash=? AND c.invocation_id=?""",
                    (token_hash, row["invocation_id"]),
                ).fetchone()
                if (capability is None or capability["status"] != "issued"
                        or capability["expires_at"] <= now
                        or capability["invocation_status"] != "prepared"
                        or capability["approval_status"] != "consumed"
                        or capability["approval_snapshot_digest"] != capability["stored_snapshot_digest"]
                        or capability["snapshot_digest"] != capability["stored_snapshot_digest"]):
                    raise StorageError("CAPABILITY_NOT_REDEEMABLE",
                                       "Outbox claim requires a live capability bound to a consumed approval.")
                approval = self.conn.execute(
                    "SELECT * FROM approvals WHERE approval_id=?", (capability["approval_id"],)
                ).fetchone()
                self._verify_bound_approval_snapshot(approval)
                snapshot_payload = json.loads(capability["snapshot_json"])
                stored_snapshot_digest = snapshot_payload.pop("snapshot_digest", None)
                request_payload = json.loads(capability["request_json"])
                registry_row = self.conn.execute(
                    """SELECT manifest_json,manifest_digest FROM skill_registry
                       WHERE skill_id=? AND skill_version=?
                         AND verification_status='verified' AND lifecycle_status='enabled'""",
                    (capability["skill_id"], capability["skill_version"]),
                ).fetchone()
                if registry_row is None:
                    raise StorageError("SKILL_NOT_VERIFIED_ENABLED",
                                       "Dispatch requires a currently verified and enabled skill.")
                manifest = json.loads(registry_row["manifest_json"])
                canonical_manifest = json.dumps(
                    manifest, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False, allow_nan=False,
                )
                calculated_manifest_digest = "sha256:" + hashlib.sha256(
                    canonical_manifest.encode("utf-8")
                ).hexdigest()
                if (calculated_manifest_digest != registry_row["manifest_digest"]
                        or registry_row["manifest_digest"] != snapshot_payload["manifest_digest"]
                        or manifest.get("skill_id") != capability["skill_id"]
                        or manifest.get("skill_version") != capability["skill_version"]):
                    raise StorageError("SKILL_MANIFEST_MISMATCH",
                                       "Current verified Manifest differs from the approved snapshot.")
                grants = self.conn.execute(
                    """SELECT permission_type,scope FROM session_permission_grants
                       WHERE session_id=? AND revoked_at IS NULL""",
                    (snapshot_payload["session_id"],),
                ).fetchall()
                active_grants = [
                    {"type": grant["permission_type"], "scope": grant["scope"]}
                    for grant in grants
                ]
                for required in manifest.get("permissions", []):
                    permission_type = required.get("type")
                    required_scope = required.get("scope")
                    if not isinstance(permission_type, str) or not isinstance(required_scope, str):
                        raise StorageError("SKILL_PERMISSION_MANIFEST_INVALID",
                                           "Manifest permission declaration is malformed.")
                    try:
                        target_is_scoped = resource_is_within_scope(
                            permission_type, snapshot_payload["target_ref"], required_scope
                        )
                        grant_covers_scope = any(
                            grant["type"] == permission_type
                            and resource_is_within_scope(
                                permission_type, required_scope, grant["scope"]
                            )
                            for grant in active_grants
                        )
                    except Exception:
                        target_is_scoped = False
                        grant_covers_scope = False
                    if not target_is_scoped or not grant_covers_scope:
                        raise StorageError("SESSION_PERMISSION_NOT_GRANTED",
                                           "Active session grants do not cover the full skill scope and target.")
                if (stored_snapshot_digest != capability["stored_snapshot_digest"]
                        or sha256_digest(snapshot_payload) != capability["stored_snapshot_digest"]
                        or capability["skill_id"] != snapshot_payload["skill_id"]
                        or capability["skill_version"] != snapshot_payload["skill_version"]
                        or capability["operation"] != snapshot_payload["operation"]
                        or capability["target_ref"] != snapshot_payload["target_ref"]
                        or capability["parameters_digest"] != snapshot_payload["parameters_digest"]
                        or capability["data_scope_digest"] != snapshot_payload["data_scope_digest"]
                        or capability["invocation_skill_id"] != snapshot_payload["skill_id"]
                        or capability["invocation_skill_version"] != snapshot_payload["skill_version"]
                        or capability["input_digest"] != snapshot_payload["parameters_digest"]
                        or request_payload["input_digest"] != capability["input_digest"]):
                    raise StorageError("CAPABILITY_SNAPSHOT_MISMATCH",
                                       "Capability, invocation and approved snapshot do not match.")
                changed = self.conn.execute(
                    """UPDATE execution_capabilities SET status='consumed', consumed_at=?
                       WHERE capability_id=? AND status='issued' AND expires_at>?""",
                    (now, capability["capability_id"], now),
                )
                if changed.rowcount != 1:
                    raise StorageError("CAPABILITY_NOT_REDEEMABLE", "Capability was already consumed or expired.")
                self._insert_audit({
                    "audit_id": str(uuid.uuid4()), "task_id": row["task_id"],
                    "step_id": row["step_id"], "actor_type": "core",
                    "actor_id": "jarvis-core", "action": "capability.consume",
                    "target_ref": f"capability:{capability['capability_id']}",
                    "policy_decision": "allowed", "approval_ref": capability["approval_id"],
                    "result": "success", "error_code": None, "timestamp": now,
                    "correlation_id": row["correlation_id"],
                })
            changed = self.conn.execute(
                """UPDATE execution_outbox SET status='claimed', attempts=attempts+1,
                   claim_token=?, claimed_at=? WHERE outbox_id=? AND status='pending'""",
                (claim_token, now, row["outbox_id"]),
            )
            if changed.rowcount != 1:
                raise StorageError("OUTBOX_CLAIM_CONFLICT", "Outbox item was claimed by another worker.")
            changed = self.conn.execute(
                """UPDATE skill_invocations SET status='dispatching', updated_at=?
                   WHERE invocation_id=? AND status='prepared'""",
                (now, row["invocation_id"]),
            )
            if changed.rowcount != 1:
                raise StorageError("INVOCATION_STATE_CONFLICT", "Invocation is not in prepared state.")
            changed = self.conn.execute(
                """UPDATE task_steps SET status='running', updated_at=?
                   WHERE step_id=? AND status='ready'""",
                (now, row["step_id"]),
            )
            if changed.rowcount != 1:
                raise StorageError("INVOCATION_STEP_STATE_CONFLICT", "Step is not ready for dispatch.")
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": row["task_id"],
                "step_id": row["step_id"], "actor_type": "core",
                "actor_id": "jarvis-core", "action": "skill.dispatch_claimed",
                "target_ref": f"invocation:{row['invocation_id']}",
                "policy_decision": "allowed", "approval_ref": None,
                "result": "success", "error_code": None, "timestamp": now,
                "correlation_id": row["correlation_id"],
            })
            result = {
                "outbox_id": row["outbox_id"],
                "invocation_id": row["invocation_id"],
                "claim_token": claim_token,
                "request": json.loads(row["request_json"]),
            }
            self.conn.commit()
            return result
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def persist_worker_receipt(
        self, *, invocation_id: str, claim_token: str, receipt_kind: str,
        payload: Mapping[str, Any], request_digest: str, now: str,
    ) -> str:
        """Persist one immutable worker ACK/result receipt and mandatory audit atomically.

        Receipt persistence is not task completion. A result must still pass the
        Core ResultVerifier; this method never advances task or step state.
        """
        if (not isinstance(receipt_kind, str) or receipt_kind not in {"ack", "result"}
                or not isinstance(invocation_id, str) or not invocation_id
                or not isinstance(claim_token, str) or not claim_token
                or not isinstance(payload, Mapping)):
            raise StorageError("WORKER_RECEIPT_INVALID", "Receipt identity, kind and payload are required.")
        try:
            payload_json = json.dumps(
                dict(payload), sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            )
            payload_digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        except (TypeError, ValueError) as exc:
            raise StorageError("WORKER_RECEIPT_INVALID", "Receipt payload must be canonical JSON data.") from exc
        if not isinstance(request_digest, str):
            raise StorageError("WORKER_RECEIPT_DIGEST_INVALID", "Request digest must be SHA-256 text.")
        receipt_id = str(uuid.uuid4())
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT i.task_id, i.step_id, i.request_json, i.status,
                          o.status AS outbox_status, o.claim_token
                   FROM skill_invocations i
                   JOIN execution_outbox o ON o.invocation_id=i.invocation_id
                   WHERE i.invocation_id=?""", (invocation_id,)
            ).fetchone()
            if (row is None or row["claim_token"] != claim_token
                    or row["outbox_status"] not in {"claimed", "delivered"}
                    or row["status"] not in {"dispatching", "accepted"}):
                raise StorageError("WORKER_RECEIPT_CLAIM_MISMATCH",
                                   "Receipt does not match a current Core dispatch claim.")
            stored_request = json.loads(row["request_json"])
            expected_digest = sha256_digest(stored_request)
            expected_digest_hex = expected_digest.removeprefix("sha256:")
            if request_digest not in {expected_digest, expected_digest_hex}:
                raise StorageError("WORKER_RECEIPT_REQUEST_MISMATCH",
                                   "Receipt request digest differs from the persisted invocation.")
            stored_request_digest = expected_digest_hex
            if (payload.get("request_digest") is not None
                    and payload.get("request_digest") != expected_digest):
                raise StorageError("WORKER_RECEIPT_REQUEST_MISMATCH",
                                   "Receipt payload digest binding differs from the persisted invocation.")
            if payload.get("invocation_id") != invocation_id:
                raise StorageError("WORKER_RECEIPT_INVOCATION_MISMATCH",
                                   "Receipt payload must bind to the claimed invocation.")
            if receipt_kind == "result":
                ack_row = self.conn.execute(
                    """SELECT request_digest, payload_json FROM execution_receipts
                       WHERE invocation_id=? AND receipt_kind='ack'""",
                    (invocation_id,),
                ).fetchone()
                if ack_row is None:
                    raise StorageError("WORKER_RECEIPT_ACK_REQUIRED",
                                       "A matching durable ACK must be recorded before a result.")
                try:
                    ack_payload = json.loads(ack_row["payload_json"])
                except (TypeError, ValueError) as exc:
                    raise StorageError("WORKER_RECEIPT_ACK_CORRUPT",
                                       "Stored ACK payload is not valid JSON.") from exc
                if (ack_row["request_digest"] != stored_request_digest
                        or ack_payload.get("invocation_id") != invocation_id
                        or ack_payload.get("accepted") is not True):
                    raise StorageError("WORKER_RECEIPT_ACK_MISMATCH",
                                       "Result requires an accepted ACK for the same request.")
            self.conn.execute(
                """INSERT INTO execution_receipts
                   (receipt_id, invocation_id, receipt_kind, request_digest,
                    payload_digest, payload_json, received_at, verification_status)
                   VALUES(?,?,?,?,?,?,?,'received')""",
                (receipt_id, invocation_id, receipt_kind, stored_request_digest,
                 payload_digest, payload_json, now),
            )
            correlation_id = stored_request.get("correlation_id")
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": row["task_id"],
                "step_id": row["step_id"], "actor_type": "core",
                "actor_id": "jarvis-core", "action": f"worker.receipt.{receipt_kind}",
                "target_ref": f"invocation:{invocation_id}",
                "policy_decision": "not_applicable", "approval_ref": None,
                "result": "received", "error_code": None, "timestamp": now,
                "correlation_id": correlation_id,
            })
            self.conn.commit()
            return receipt_id
        except sqlite3.IntegrityError as exc:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise StorageError("WORKER_RECEIPT_DUPLICATE",
                               "A receipt of this kind already exists for the invocation.") from exc
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def list_execution_reconciliation(
        self, *, limit: int = 256, invocation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return a read-only, digest-checked snapshot of invocation/outbox/receipt state."""
        if type(limit) is not int or not 1 <= limit <= 4096:
            raise StorageError("RECONCILIATION_LIMIT_INVALID", "limit must be between 1 and 4096.")
        if invocation_id is not None and (not isinstance(invocation_id, str) or not invocation_id):
            raise StorageError("RECONCILIATION_INVOCATION_INVALID", "invocation_id must be non-empty.")
        rows = self.conn.execute(
            """SELECT i.invocation_id, i.task_id, i.step_id, i.skill_id,
                      i.skill_version, i.input_digest AS invocation_input_digest,
                      i.status AS invocation_status, i.deadline,
                      i.request_json AS invocation_request_json,
                      i.created_at AS invocation_created_at, i.updated_at AS invocation_updated_at,
                      o.outbox_id, o.status AS outbox_status, o.attempts,
                      o.created_at AS outbox_created_at, o.claimed_at, o.delivered_at,
                      a.receipt_id AS ack_receipt_id, a.request_digest AS ack_request_digest,
                      a.payload_digest AS ack_payload_digest, a.payload_json AS ack_payload_json,
                      a.verification_status AS ack_verification_status, a.received_at AS ack_received_at,
                      r.receipt_id AS result_receipt_id, r.request_digest AS result_request_digest,
                      r.payload_digest AS result_payload_digest, r.payload_json AS result_payload_json,
                      r.verification_status AS result_verification_status, r.received_at AS result_received_at
               FROM skill_invocations i
               JOIN execution_outbox o ON o.invocation_id=i.invocation_id
               LEFT JOIN execution_receipts a
                 ON a.invocation_id=i.invocation_id AND a.receipt_kind='ack'
               LEFT JOIN execution_receipts r
                 ON r.invocation_id=i.invocation_id AND r.receipt_kind='result'
               WHERE (? IS NULL OR i.invocation_id=?)
               ORDER BY i.created_at, i.invocation_id LIMIT ?""",
            (invocation_id, invocation_id, limit),
        ).fetchall()
        snapshots: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                request = json.loads(item.pop("invocation_request_json"))
                canonical_request = json.dumps(
                    request, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False, allow_nan=False,
                )
                request_digest = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
            except (TypeError, ValueError) as exc:
                raise StorageError("RECONCILIATION_REQUEST_CORRUPT",
                                   "Persisted invocation request is not valid canonical JSON.") from exc
            if (not isinstance(request, Mapping)
                    or request.get("invocation_id") != item["invocation_id"]
                    or request.get("task_id") != item["task_id"]
                    or request.get("step_id") != item["step_id"]
                    or request.get("skill_id") != item["skill_id"]
                    or request.get("skill_version") != item["skill_version"]
                    or request.get("input_digest") != item["invocation_input_digest"]
                    or request.get("deadline") != item["deadline"]):
                raise StorageError("RECONCILIATION_REQUEST_BINDING_INVALID",
                                   "Persisted invocation request differs from its indexed invocation fields.")
            item.pop("invocation_input_digest")
            item["invocation_request"] = request
            for prefix in ("ack", "result"):
                payload_json = item.pop(prefix + "_payload_json")
                payload_digest = item.get(prefix + "_payload_digest")
                if payload_json is None:
                    item[prefix + "_payload"] = None
                    continue
                try:
                    payload = json.loads(payload_json)
                    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=False, allow_nan=False)
                    actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                except (TypeError, ValueError) as exc:
                    raise StorageError("WORKER_RECEIPT_CORRUPT",
                                       "Stored receipt payload is not valid canonical JSON.") from exc
                if actual != payload_digest:
                    raise StorageError("WORKER_RECEIPT_DIGEST_MISMATCH",
                                       "Stored receipt payload digest does not match.")
                if (not isinstance(payload, Mapping)
                        or payload.get("invocation_id") != item["invocation_id"]):
                    raise StorageError("WORKER_RECEIPT_INVOCATION_MISMATCH",
                                       "Stored receipt payload is not bound to its invocation.")
                payload_request_digest = payload.get("request_digest")
                stored_request_digest = item.get(prefix + "_request_digest")
                if (payload_request_digest is not None
                        and payload_request_digest != "sha256:" + stored_request_digest):
                    raise StorageError("WORKER_RECEIPT_REQUEST_MISMATCH",
                                       "Stored receipt request digest binding is inconsistent.")
                item[prefix + "_payload"] = payload
            for prefix in ("ack", "result"):
                stored_digest = item.get(prefix + "_request_digest")
                if stored_digest is not None and stored_digest != request_digest:
                    raise StorageError("WORKER_RECEIPT_REQUEST_MISMATCH",
                                       "Receipt request digest differs from persisted invocation request.")
            if (item.get("ack_request_digest") is not None
                    and item.get("result_request_digest") is not None
                    and item["ack_request_digest"] != item["result_request_digest"]):
                raise StorageError("WORKER_RECEIPT_REQUEST_MISMATCH",
                                   "ACK and Result receipts refer to different requests.")
            snapshots.append(item)
        return snapshots

    def get_execution_receipt(self, *, receipt_id: str) -> dict[str, Any]:
        """Read one receipt and verify its stored canonical payload digest."""
        if not isinstance(receipt_id, str) or not receipt_id:
            raise StorageError("WORKER_RECEIPT_ID_INVALID", "receipt_id is required.")
        row = self.conn.execute(
            """SELECT receipt_id, invocation_id, receipt_kind, request_digest,
                      payload_digest, payload_json, received_at, verification_status
               FROM execution_receipts WHERE receipt_id=?""",
            (receipt_id,),
        ).fetchone()
        if row is None:
            raise StorageError("WORKER_RECEIPT_NOT_FOUND", "Execution receipt does not exist.")
        try:
            payload = json.loads(row["payload_json"])
            canonical = json.dumps(
                payload, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            )
            actual_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except (TypeError, ValueError) as exc:
            raise StorageError("WORKER_RECEIPT_CORRUPT", "Stored receipt payload is not valid canonical JSON.") from exc
        if actual_digest != row["payload_digest"]:
            raise StorageError("WORKER_RECEIPT_DIGEST_MISMATCH", "Stored receipt payload digest does not match.")
        return {**dict(row), "payload": payload}

    def set_execution_receipt_verification(
        self, *, receipt_id: str, verification_status: str,
        verifier_ref: str, now: str,
    ) -> None:
        """Perform a one-way, audited receipt decision from received to a terminal state.

        This records a Core verifier's decision only. It never changes task,
        step, invocation, outbox or resource state.
        """
        if (not isinstance(receipt_id, str) or not receipt_id
                or not isinstance(verification_status, str)
                or verification_status not in {"verified", "rejected", "unknown"}
                or not isinstance(verifier_ref, str) or not verifier_ref
                or not isinstance(now, str) or not now):
            raise StorageError("WORKER_RECEIPT_VERIFICATION_INVALID",
                               "Receipt, terminal status and verifier identity are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT r.verification_status, r.invocation_id,
                          i.task_id, i.step_id, i.request_json
                   FROM execution_receipts r
                   JOIN skill_invocations i ON i.invocation_id=r.invocation_id
                   WHERE r.receipt_id=?""",
                (receipt_id,),
            ).fetchone()
            if row is None:
                raise StorageError("WORKER_RECEIPT_NOT_FOUND", "Execution receipt does not exist.")
            if row["verification_status"] != "received":
                raise StorageError("WORKER_RECEIPT_STATE_CONFLICT",
                                   "Receipt verification is one-way and may occur only once.")
            try:
                correlation_id = json.loads(row["request_json"]).get("correlation_id")
            except (TypeError, ValueError):
                correlation_id = None
            changed = self.conn.execute(
                """UPDATE execution_receipts SET verification_status=?
                   WHERE receipt_id=? AND verification_status='received'""",
                (verification_status, receipt_id),
            )
            if changed.rowcount != 1:
                raise StorageError("WORKER_RECEIPT_STATE_CONFLICT",
                                   "Receipt verification state changed concurrently.")
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": row["task_id"],
                "step_id": row["step_id"], "actor_type": "core",
                "actor_id": verifier_ref, "action": "worker.receipt.verification",
                "target_ref": f"receipt:{receipt_id}",
                "policy_decision": "not_applicable", "approval_ref": None,
                "result": verification_status, "error_code": None,
                "timestamp": now, "correlation_id": correlation_id,
            })
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def set_execution_receipts_verification(
        self, *, receipt_ids: Iterable[str], verification_status: str,
        verifier_ref: str, now: str,
    ) -> None:
        """Atomically decide a related receipt set and append all mandatory audits."""
        ids = tuple(receipt_ids)
        if (not ids or len(ids) > 2 or len(set(ids)) != len(ids)
                or any(not isinstance(value, str) or not value for value in ids)
                or not isinstance(verification_status, str)
                or verification_status not in {"verified", "rejected", "unknown"}
                or not isinstance(verifier_ref, str) or not verifier_ref
                or not isinstance(now, str) or not now):
            raise StorageError("WORKER_RECEIPT_VERIFICATION_INVALID",
                               "Unique receipt IDs, terminal status and verifier identity are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            records = []
            for receipt_id in ids:
                row = self.conn.execute(
                    """SELECT r.verification_status, r.invocation_id, r.receipt_kind,
                              i.task_id, i.step_id, i.request_json
                       FROM execution_receipts r
                       JOIN skill_invocations i ON i.invocation_id=r.invocation_id
                       WHERE r.receipt_id=?""", (receipt_id,)
                ).fetchone()
                if row is None:
                    raise StorageError("WORKER_RECEIPT_NOT_FOUND", "Execution receipt does not exist.")
                if row["verification_status"] != "received":
                    raise StorageError("WORKER_RECEIPT_STATE_CONFLICT",
                                       "Every receipt must still be in received state.")
                try:
                    correlation_id = json.loads(row["request_json"]).get("correlation_id")
                except (TypeError, ValueError):
                    correlation_id = None
                records.append((receipt_id, dict(row), correlation_id))
            if (len({item[1]["invocation_id"] for item in records}) != 1
                    or len({item[1]["receipt_kind"] for item in records}) != len(records)):
                raise StorageError("WORKER_RECEIPT_SET_MISMATCH",
                                   "A receipt decision set must contain distinct kinds for one invocation.")
            for receipt_id, row, correlation_id in records:
                changed = self.conn.execute(
                    """UPDATE execution_receipts SET verification_status=?
                       WHERE receipt_id=? AND verification_status='received'""",
                    (verification_status, receipt_id),
                )
                if changed.rowcount != 1:
                    raise StorageError("WORKER_RECEIPT_STATE_CONFLICT",
                                       "Receipt verification state changed concurrently.")
                self._insert_audit({
                    "audit_id": str(uuid.uuid4()), "task_id": row["task_id"],
                    "step_id": row["step_id"], "actor_type": "core",
                    "actor_id": verifier_ref, "action": "worker.receipt.verification",
                    "target_ref": f"receipt:{receipt_id}",
                    "policy_decision": "not_applicable", "approval_ref": None,
                    "result": verification_status, "error_code": None,
                    "timestamp": now, "correlation_id": correlation_id,
                })
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def acknowledge_dispatch(
        self, *, invocation_id: str, claim_token: str, executor_ref: str, now: str
    ) -> None:
        """Record executor receipt; this is not proof that the requested action completed."""
        if not executor_ref:
            raise StorageError("OUTBOX_ACK_INVALID", "Executor reference must be non-empty.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT i.task_id, i.step_id, json_extract(i.request_json,'$.correlation_id') AS correlation_id
                   FROM skill_invocations i
                   JOIN execution_outbox o ON o.invocation_id=i.invocation_id
                   WHERE i.invocation_id=? AND i.status='dispatching'
                     AND o.status='claimed' AND o.claim_token=?""",
                (invocation_id, claim_token),
            ).fetchone()
            if row is None:
                raise StorageError("OUTBOX_ACK_MISMATCH", "No matching active dispatch claim exists.")
            changed = self.conn.execute(
                """UPDATE skill_invocations SET status='accepted', executor_ref=?, updated_at=?
                   WHERE invocation_id=? AND status='dispatching'""",
                (executor_ref, now, invocation_id),
            )
            if changed.rowcount != 1:
                raise StorageError("INVOCATION_STATE_CONFLICT", "Invocation dispatch state changed.")
            changed = self.conn.execute(
                """UPDATE execution_outbox SET status='delivered', delivered_at=?
                   WHERE invocation_id=? AND status='claimed' AND claim_token=?""",
                (now, invocation_id, claim_token),
            )
            if changed.rowcount != 1:
                raise StorageError("OUTBOX_ACK_MISMATCH", "Outbox claim changed before acknowledgement.")
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": row["task_id"],
                "step_id": row["step_id"], "actor_type": "core",
                "actor_id": "jarvis-core", "action": "skill.dispatch_acknowledged",
                "target_ref": f"invocation:{invocation_id}",
                "policy_decision": "not_applicable", "approval_ref": None,
                "result": "accepted", "error_code": None, "timestamp": now,
                "correlation_id": row["correlation_id"],
            })
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def recover_interrupted_tasks(self, *, now: str | None = None) -> list[dict[str, Any]]:
        """Quarantine in-flight tasks after process restart; never replay their steps.

        Running/verifying tasks are moved to paused. Steps with an active invocation
        become unknown; other in-flight steps become interrupted. Outbox claims and
        mandatory recovery audit commit atomically. External side effects remain unknown.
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

                active_invocations = self.conn.execute(
                    """SELECT invocation_id, step_id FROM skill_invocations
                       WHERE task_id=? AND status IN ('dispatching','accepted','running')
                       ORDER BY created_at""",
                    (task_id,),
                ).fetchall()
                active_step_ids = {item["step_id"] for item in active_invocations}
                unknown_invocation_ids = [item["invocation_id"] for item in active_invocations]
                if unknown_invocation_ids:
                    marks = ",".join("?" for _ in unknown_invocation_ids)
                    self.conn.execute(
                        f"UPDATE skill_invocations SET status='unknown', updated_at=? "
                        f"WHERE invocation_id IN ({marks})",
                        (recovery_time, *unknown_invocation_ids),
                    )
                    self.conn.execute(
                        f"UPDATE execution_outbox SET status='unknown' "
                        f"WHERE status='claimed' AND invocation_id IN ({marks})",
                        tuple(unknown_invocation_ids),
                    )

                step_rows = self.conn.execute(
                    """SELECT step_id FROM task_steps
                       WHERE task_id=? AND (
                           status IN ('running','verifying')
                           OR step_id IN (
                               SELECT step_id FROM skill_invocations
                               WHERE task_id=? AND status='unknown'
                           )
                       ) ORDER BY ordinal""",
                    (task_id, task_id),
                ).fetchall()
                step_ids = [item["step_id"] for item in step_rows]
                if step_ids:
                    self.conn.execute(
                        """UPDATE task_steps SET status='interrupted', updated_at=?
                           WHERE task_id=? AND status IN ('running','verifying')
                             AND step_id NOT IN (
                               SELECT step_id FROM skill_invocations
                               WHERE task_id=? AND status='unknown'
                             )""",
                        (recovery_time, task_id, task_id),
                    )
                    self.conn.execute(
                        """UPDATE task_steps SET status='unknown', updated_at=?
                           WHERE task_id=? AND step_id IN (
                               SELECT step_id FROM skill_invocations
                               WHERE task_id=? AND status='unknown'
                           )""",
                        (recovery_time, task_id, task_id),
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
                        "interrupted_step_ids": [sid for sid in step_ids if sid not in active_step_ids],
                        "unknown_step_ids": sorted(active_step_ids),
                        "unknown_invocation_ids": unknown_invocation_ids,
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
                    "interrupted_step_ids": [sid for sid in step_ids if sid not in active_step_ids],
                    "unknown_step_ids": sorted(active_step_ids),
                    "unknown_invocation_ids": unknown_invocation_ids,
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

    def persist_action_snapshot(self, *, snapshot: Any, snapshot_id: str,
                                audit: Mapping[str, Any]) -> None:
        """Persist a verified immutable action snapshot and its audit atomically."""
        verify_action_snapshot(snapshot)
        payload = snapshot.payload()
        if not snapshot_id:
            raise StorageError("ACTION_SNAPSHOT_INVALID", "snapshot_id is required.")
        if (audit.get("task_id") != snapshot.task_id
                or audit.get("step_id") != snapshot.step_id
                or audit.get("action") != "action_snapshot.persist"
                or audit.get("target_ref") != f"action-snapshot:{snapshot_id}"
                or audit.get("correlation_id") is None):
            raise StorageError("ACTION_SNAPSHOT_AUDIT_MISMATCH",
                               "Snapshot audit must bind to the exact task, step and snapshot.")
        snapshot_json = json.dumps(
            {**payload, "snapshot_digest": snapshot.snapshot_digest},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        )
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            step = self.conn.execute(
                """SELECT t.session_id FROM task_steps s
                   JOIN tasks k ON k.task_id=s.task_id
                   JOIN requests r ON r.request_id=k.request_id
                   JOIN sessions t ON t.session_id=r.session_id
                   WHERE s.step_id=? AND s.task_id=?""",
                (snapshot.step_id, snapshot.task_id),
            ).fetchone()
            if step is None or step["session_id"] != snapshot.session_id:
                raise StorageError("ACTION_SNAPSHOT_CONTEXT_MISMATCH",
                                   "Snapshot task, step and session must match persisted ownership.")
            self.conn.execute(
                """INSERT INTO action_snapshots
                   (snapshot_id,task_id,step_id,session_id,skill_id,skill_version,
                    manifest_digest,snapshot_digest,snapshot_json,created_at)
                   VALUES(?,?,?,?,?,?,?,?,json(?),?)""",
                (snapshot_id, snapshot.task_id, snapshot.step_id, snapshot.session_id,
                 snapshot.skill_id, snapshot.skill_version, snapshot.manifest_digest,
                 snapshot.snapshot_digest, snapshot_json, snapshot.created_at),
            )
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def create_bound_approval(self, *, approval_id: str, snapshot_id: str,
                              expires_at: str, now: str,
                              audit: Mapping[str, Any]) -> None:
        """Create a pending approval ticket bound to one persisted snapshot."""
        if not approval_id or not snapshot_id or not expires_at:
            raise StorageError("APPROVAL_INVALID", "Approval identity and expiry are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                "SELECT * FROM action_snapshots WHERE snapshot_id=?", (snapshot_id,)
            ).fetchone()
            if row is None:
                raise StorageError("ACTION_SNAPSHOT_NOT_FOUND", "Cannot approve a missing action snapshot.")
            snap = json.loads(row["snapshot_json"])
            snapshot_payload = dict(snap)
            stored_digest = snapshot_payload.pop("snapshot_digest", None)
            if (stored_digest != row["snapshot_digest"]
                    or sha256_digest(snapshot_payload) != row["snapshot_digest"]
                    or snap.get("task_id") != row["task_id"]
                    or snap.get("step_id") != row["step_id"]
                    or snap.get("skill_id") != row["skill_id"]
                    or snap.get("skill_version") != row["skill_version"]):
                raise StorageError("ACTION_SNAPSHOT_CORRUPT", "Persisted snapshot identity does not match its row.")
            if snap.get("policy_decision") != "approval_required":
                raise StorageError("APPROVAL_NOT_REQUIRED",
                                   "Only actions whose Core policy requires approval can create a ticket.")
            try:
                expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                created = datetime.fromisoformat(now.replace("Z", "+00:00"))
            except ValueError as exc:
                raise StorageError("APPROVAL_INVALID", "Approval timestamps must be ISO-8601.") from exc
            if expiry.tzinfo is None or created.tzinfo is None or expiry <= created:
                raise StorageError("APPROVAL_INVALID", "Approval expiry must be timezone-aware and in the future.")
            if (audit.get("task_id") != row["task_id"]
                    or audit.get("step_id") != row["step_id"]
                    or audit.get("action") != "approval.create"
                    or audit.get("approval_ref") != approval_id
                    or audit.get("target_ref") != f"action-snapshot:{snapshot_id}"):
                raise StorageError("APPROVAL_AUDIT_MISMATCH",
                                   "Approval audit must bind to this exact snapshot and ticket.")
            self.conn.execute(
                """INSERT INTO approvals
                   (approval_id,task_id,step_id,skill_id,operation,target_ref,
                    target_digest,parameters_digest,data_scope_digest,expires_at,status,
                    created_at,snapshot_id,snapshot_digest)
                   VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?,?,?)""",
                (approval_id, row["task_id"], row["step_id"], row["skill_id"],
                 snap["operation"], snap["target_ref"], sha256_digest(snap["target_ref"]),
                 snap["parameters_digest"], snap["data_scope_digest"], expires_at,
                 now, snapshot_id, row["snapshot_digest"]),
            )
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def _verify_bound_approval_snapshot(self, approval: Mapping[str, Any]) -> None:
        """Recompute persisted snapshot integrity and compare every approval binding field."""
        approval = dict(approval)
        snapshot_id = approval.get("snapshot_id")
        if snapshot_id is None:
            return
        snap = self.conn.execute(
            "SELECT * FROM action_snapshots WHERE snapshot_id=?", (snapshot_id,)
        ).fetchone()
        if snap is None or snap["snapshot_digest"] != approval.get("snapshot_digest"):
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH",
                               "Approval snapshot reference or digest is inconsistent.")
        payload = json.loads(snap["snapshot_json"])
        stored_digest = payload.pop("snapshot_digest", None)
        if (stored_digest != snap["snapshot_digest"]
                or sha256_digest(payload) != snap["snapshot_digest"]):
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH",
                               "Persisted action snapshot contents fail digest verification.")
        expected = {
            "task_id": payload["task_id"],
            "step_id": payload["step_id"],
            "skill_id": payload["skill_id"],
            "operation": payload["operation"],
            "target_ref": payload["target_ref"],
            "target_digest": sha256_digest(payload["target_ref"]),
            "parameters_digest": payload["parameters_digest"],
            "data_scope_digest": payload["data_scope_digest"],
        }
        if any(approval.get(key) != value for key, value in expected.items()):
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH",
                               "Approval fields do not match the immutable action snapshot.")

    def decide_approval(self, *, approval_id: str, decision: str,
                        principal: Any, now: str,
                        audit: Mapping[str, Any]) -> str:
        """Deprecated legacy decision API; fail closed without touching storage.

        Owner-key authentication alone does not prove that the owner reviewed
        the exact human-readable approval envelope. A future decision path must
        bind a one-time challenge to that review digest and independent user
        presence. Keep this signature temporarily for compatibility diagnostics,
        but do not inspect arguments, read or mutate the database, or append audit.
        """
        raise StorageError(
            "APPROVAL_REVIEW_AUTH_REQUIRED",
            "Legacy approval decisions are disabled; an authenticated review-bound decision path is required.",
        )

    def consume_approval_and_prepare_invocation(
        self, *, approval_id: str, invocation: Mapping[str, Any],
        outbox_id: str, now: str, consume_audit: Mapping[str, Any],
        capability_id: str | None = None,
        capability_audit: Mapping[str, Any] | None = None,
        expected_task_version: int | None = None,
    ) -> str | Mapping[str, str]:
        """Atomically consume approval, create invocation/outbox and optionally issue capability.

        With capability_id set, the bearer token is returned once and only its hash is
        persisted. Every database write and audit record shares this transaction.
        """
        required = ("invocation_id", "task_id", "step_id", "skill_id", "skill_version",
                    "idempotency_key", "input", "deadline", "correlation_id")
        if (any(key not in invocation for key in required)
                or not isinstance(outbox_id, str) or not outbox_id
                or any(not isinstance(invocation[k], str) or not invocation[k]
                       for k in required if k != "input")):
            raise StorageError("INVOCATION_INVALID", "Invocation fields and outbox_id are required.")
        try:
            input_json = json.dumps(invocation["input"], sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False, allow_nan=False)
            now_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
            deadline_dt = datetime.fromisoformat(invocation["deadline"].replace("Z", "+00:00"))
        except (TypeError, ValueError) as exc:
            raise StorageError("INVOCATION_INVALID", "Input must be finite JSON and timestamps valid ISO-8601.") from exc
        if now_dt.tzinfo is None or deadline_dt.tzinfo is None or deadline_dt <= now_dt:
            raise StorageError("INVOCATION_INVALID", "Invocation deadline must be timezone-aware and in the future.")
        if capability_id is not None and (not capability_id or capability_audit is None):
            raise StorageError("CAPABILITY_INVALID", "Capability ID and issue audit are required together.")
        bearer_token = secrets.token_urlsafe(32) if capability_id is not None else None
        token_hash = hashlib.sha256(bearer_token.encode("utf-8")).hexdigest() if bearer_token else None
        input_digest = sha256_digest(invocation["input"])
        request = {
            "schema_version": "0.1",
            "invocation_id": invocation["invocation_id"],
            "task_id": invocation["task_id"],
            "step_id": invocation["step_id"],
            "skill_id": invocation["skill_id"],
            "skill_version": invocation["skill_version"],
            "idempotency_key": invocation["idempotency_key"],
            "input": invocation["input"],
            "input_digest": input_digest,
            "deadline": invocation["deadline"],
            "correlation_id": invocation["correlation_id"],
        }
        request_json = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            approval = self.conn.execute(
                "SELECT * FROM approvals WHERE approval_id=?", (approval_id,)
            ).fetchone()
            if approval is None or approval["status"] != "approved" or approval["expires_at"] <= now:
                raise StorageError("APPROVAL_NOT_CONSUMABLE",
                                   "Approval must be approved, unexpired and not previously consumed.")
            self._verify_bound_approval_snapshot(approval)
            if approval["snapshot_id"] is None:
                raise StorageError("APPROVAL_SNAPSHOT_REQUIRED",
                                   "Execution requires an approval bound to an immutable action snapshot.")
            snap_row = self.conn.execute(
                "SELECT snapshot_json FROM action_snapshots WHERE snapshot_id=?",
                (approval["snapshot_id"],),
            ).fetchone()
            snap = json.loads(snap_row["snapshot_json"])
            if (invocation["task_id"] != approval["task_id"]
                    or invocation["step_id"] != approval["step_id"]
                    or invocation["skill_id"] != snap["skill_id"]
                    or invocation["skill_version"] != snap["skill_version"]
                    or input_digest != snap["parameters_digest"]):
                raise StorageError("INVOCATION_APPROVAL_MISMATCH",
                                   "Invocation identity or input does not match the approved snapshot.")
            if deadline_dt > datetime.fromisoformat(approval["expires_at"].replace("Z", "+00:00")):
                raise StorageError("INVOCATION_DEADLINE_EXCEEDS_APPROVAL",
                                   "Invocation deadline cannot outlive its approval ticket.")
            if (consume_audit.get("approval_ref") != approval_id
                    or consume_audit.get("task_id") != approval["task_id"]
                    or consume_audit.get("step_id") != approval["step_id"]
                    or consume_audit.get("action") != "approval.consume"
                    or consume_audit.get("correlation_id") != invocation["correlation_id"]):
                raise StorageError("APPROVAL_AUDIT_MISMATCH",
                                   "Consume audit must bind to the exact approval and invocation trace.")
            task = self.conn.execute(
                "SELECT status, cancel_requested, version FROM tasks WHERE task_id=?",
                (invocation["task_id"],),
            ).fetchone()
            step = self.conn.execute(
                """SELECT status, skill_id, skill_version, idempotency_key
                   FROM task_steps WHERE step_id=? AND task_id=?""",
                (invocation["step_id"], invocation["task_id"]),
            ).fetchone()
            if task is None or task["status"] != "running" or task["cancel_requested"]:
                raise StorageError("INVOCATION_TASK_NOT_RUNNING",
                                   "Task must be running and not cancelling before invocation preparation.")
            if (expected_task_version is not None
                    and (type(expected_task_version) is not int
                         or task["version"] != expected_task_version)):
                raise StorageError("TASK_VERSION_CONFLICT",
                                   "Task version no longer matches the coordinator claim.")
            if (step is None or step["status"] != "ready"
                    or step["skill_id"] != invocation["skill_id"]
                    or step["skill_version"] != invocation["skill_version"]
                    or step["idempotency_key"] != invocation["idempotency_key"]):
                raise StorageError("INVOCATION_STEP_MISMATCH",
                                   "Invocation must match the ready step and its idempotency key.")
            changed = self.conn.execute(
                """UPDATE approvals SET status='consumed', consumed_at=?
                   WHERE approval_id=? AND status='approved' AND expires_at>?""",
                (now, approval_id, now),
            )
            if changed.rowcount != 1:
                raise StorageError("APPROVAL_NOT_CONSUMABLE", "Approval changed concurrently.")
            self.conn.execute(
                """INSERT INTO skill_invocations
                   (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                    request_json,input_digest,status,deadline,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,json(?),?,'prepared',?,?,?)""",
                (invocation["invocation_id"], invocation["task_id"], invocation["step_id"],
                 invocation["skill_id"], invocation["skill_version"], invocation["idempotency_key"],
                 request_json, input_digest, invocation["deadline"], now, now),
            )
            self.conn.execute(
                """INSERT INTO execution_outbox
                   (outbox_id,invocation_id,status,attempts,created_at)
                   VALUES(?,?,'pending',0,?)""",
                (outbox_id, invocation["invocation_id"], now),
            )
            if capability_id is not None:
                if (capability_audit.get("task_id") != approval["task_id"]
                        or capability_audit.get("step_id") != approval["step_id"]
                        or capability_audit.get("action") != "capability.issue"
                        or capability_audit.get("approval_ref") != approval_id
                        or capability_audit.get("target_ref") != f"capability:{capability_id}"
                        or capability_audit.get("correlation_id") != invocation["correlation_id"]):
                    raise StorageError("CAPABILITY_AUDIT_MISMATCH",
                                       "Capability issue audit must bind to this approval, invocation and token.")
                expires_at = min(
                    deadline_dt,
                    datetime.fromisoformat(approval["expires_at"].replace("Z", "+00:00"))
                ).isoformat().replace("+00:00", "Z")
                self.conn.execute(
                    """INSERT INTO execution_capabilities
                       (capability_id,invocation_id,approval_id,token_hash,snapshot_digest,
                        skill_id,skill_version,operation,target_ref,parameters_digest,
                        data_scope_digest,expires_at,status,issued_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'issued',?)""",
                    (capability_id, invocation["invocation_id"], approval_id, token_hash,
                     approval["snapshot_digest"], snap["skill_id"], snap["skill_version"],
                     snap["operation"], snap["target_ref"], snap["parameters_digest"],
                     snap["data_scope_digest"], expires_at, now),
                )
                self._insert_audit(capability_audit)
            self._insert_audit(consume_audit)
            self._insert_audit({
                "audit_id": str(uuid.uuid4()), "task_id": invocation["task_id"],
                "step_id": invocation["step_id"], "actor_type": "core",
                "actor_id": "jarvis-core", "action": "skill.invocation_prepared",
                "target_ref": f"invocation:{invocation['invocation_id']}",
                "policy_decision": "allowed", "approval_ref": approval_id,
                "result": "success", "error_code": None, "timestamp": now,
                "correlation_id": invocation["correlation_id"],
            })
            self.conn.commit()
            if capability_id is not None:
                return {"input_digest": input_digest, "capability_token": bearer_token}
            return input_digest
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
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
                "SELECT * FROM approvals WHERE approval_id=?",
                (approval_id,),
            ).fetchone()
            if approval is None:
                raise StorageError("APPROVAL_NOT_CONSUMABLE",
                                   "Approval is missing, expired, or already consumed.")
            self._verify_bound_approval_snapshot(approval)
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

    def issue_execution_capability(
        self, *, capability_id: str, approval_id: str, invocation_id: str,
        now: str, audit: Mapping[str, Any],
    ) -> str:
        """Issue a random bearer token bound to one prepared invocation; persist only its hash."""
        if not capability_id or not approval_id or not invocation_id:
            raise StorageError("CAPABILITY_INVALID", "Capability, approval and invocation IDs are required.")
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT a.*, s.snapshot_json, s.snapshot_digest AS stored_snapshot_digest,
                          i.status AS invocation_status, i.task_id AS invocation_task_id,
                          i.step_id AS invocation_step_id, i.skill_id AS invocation_skill_id,
                          i.skill_version AS invocation_skill_version, i.input_digest,
                          i.deadline, o.status AS outbox_status
                   FROM approvals a
                   JOIN action_snapshots s ON s.snapshot_id=a.snapshot_id
                   JOIN skill_invocations i ON i.invocation_id=?
                   JOIN execution_outbox o ON o.invocation_id=i.invocation_id
                   WHERE a.approval_id=?""",
                (invocation_id, approval_id),
            ).fetchone()
            if row is None or row["status"] != "consumed":
                raise StorageError("CAPABILITY_APPROVAL_INVALID",
                                   "Capability requires the consumed approval for this invocation.")
            if (row["invocation_status"] != "prepared" or row["outbox_status"] != "pending"
                    or row["task_id"] != row["invocation_task_id"]
                    or row["step_id"] != row["invocation_step_id"]
                    or row["skill_id"] != row["invocation_skill_id"]
                    or row["snapshot_digest"] != row["stored_snapshot_digest"]):
                raise StorageError("CAPABILITY_INVOCATION_MISMATCH",
                                   "Capability must match the prepared invocation and consumed snapshot approval.")
            self._verify_bound_approval_snapshot(row)
            snap = json.loads(row["snapshot_json"])
            if row["input_digest"] != snap["parameters_digest"]:
                raise StorageError("CAPABILITY_INPUT_MISMATCH",
                                   "Invocation input digest differs from approved snapshot parameters.")
            try:
                now_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
                deadline_dt = datetime.fromisoformat(row["deadline"].replace("Z", "+00:00"))
                approval_expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
            except ValueError as exc:
                raise StorageError("CAPABILITY_INVALID", "Capability timestamps must be ISO-8601.") from exc
            if (now_dt.tzinfo is None or deadline_dt.tzinfo is None or approval_expiry.tzinfo is None
                    or min(deadline_dt, approval_expiry) <= now_dt):
                raise StorageError("CAPABILITY_EXPIRED", "Approval or invocation deadline has expired.")
            if (audit.get("task_id") != row["task_id"]
                    or audit.get("step_id") != row["step_id"]
                    or audit.get("action") != "capability.issue"
                    or audit.get("approval_ref") != approval_id
                    or audit.get("target_ref") != f"capability:{capability_id}"
                    or audit.get("correlation_id") != json.loads(
                        self.conn.execute("SELECT request_json FROM skill_invocations WHERE invocation_id=?",
                                          (invocation_id,)).fetchone()[0]
                    )["correlation_id"]):
                raise StorageError("CAPABILITY_AUDIT_MISMATCH",
                                   "Capability audit must bind to the exact approval, invocation trace and token.")
            expires_at = min(deadline_dt, approval_expiry).isoformat().replace("+00:00", "Z")
            self.conn.execute(
                """INSERT INTO execution_capabilities
                   (capability_id,invocation_id,approval_id,token_hash,snapshot_digest,
                    skill_id,skill_version,operation,target_ref,parameters_digest,
                    data_scope_digest,expires_at,status,issued_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'issued',?)""",
                (capability_id, invocation_id, approval_id, token_hash,
                 row["stored_snapshot_digest"], snap["skill_id"], snap["skill_version"],
                 snap["operation"], snap["target_ref"], snap["parameters_digest"],
                 snap["data_scope_digest"], expires_at, now),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return token
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def consume_execution_capability(
        self, *, token: str, invocation_id: str, now: str,
        audit: Mapping[str, Any],
    ) -> None:
        """Redeem a capability once, only while its exact invocation remains dispatchable."""
        if not isinstance(token, str) or not token or not invocation_id:
            raise StorageError("CAPABILITY_INVALID", "A bearer token and invocation ID are required.")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT c.*, i.status AS invocation_status, o.status AS outbox_status,
                          i.task_id, i.step_id, i.skill_id AS invocation_skill_id,
                          i.skill_version AS invocation_skill_version, i.input_digest,
                          json_extract(i.request_json,'$.correlation_id') AS correlation_id
                   FROM execution_capabilities c
                   JOIN skill_invocations i ON i.invocation_id=c.invocation_id
                   JOIN execution_outbox o ON o.invocation_id=i.invocation_id
                   WHERE c.token_hash=? AND c.invocation_id=?""",
                (token_hash, invocation_id),
            ).fetchone()
            if row is None or row["status"] != "issued":
                raise StorageError("CAPABILITY_NOT_REDEEMABLE",
                                   "Capability is unknown, revoked, expired or already consumed.")
            if row["expires_at"] <= now:
                raise StorageError("CAPABILITY_EXPIRED", "Capability has expired.")
            if row["invocation_status"] != "prepared" or row["outbox_status"] != "pending":
                raise StorageError("CAPABILITY_INVOCATION_NOT_READY",
                                   "Invocation is no longer in its prepared/pending state.")
            approval = self.conn.execute(
                "SELECT * FROM approvals WHERE approval_id=?", (row["approval_id"],)
            ).fetchone()
            if (approval is None or approval["status"] != "consumed"
                    or approval["snapshot_digest"] != row["snapshot_digest"]):
                raise StorageError("CAPABILITY_APPROVAL_MISMATCH",
                                   "Capability no longer matches its consumed approval.")
            self._verify_bound_approval_snapshot(approval)
            snapshot_row = self.conn.execute(
                "SELECT snapshot_json, snapshot_digest FROM action_snapshots WHERE snapshot_id=?",
                (approval["snapshot_id"],),
            ).fetchone()
            snapshot_payload = json.loads(snapshot_row["snapshot_json"])
            stored_digest = snapshot_payload.pop("snapshot_digest", None)
            if (stored_digest != snapshot_row["snapshot_digest"]
                    or sha256_digest(snapshot_payload) != snapshot_row["snapshot_digest"]
                    or row["snapshot_digest"] != snapshot_row["snapshot_digest"]
                    or row["skill_id"] != snapshot_payload["skill_id"]
                    or row["skill_version"] != snapshot_payload["skill_version"]
                    or row["operation"] != snapshot_payload["operation"]
                    or row["target_ref"] != snapshot_payload["target_ref"]
                    or row["parameters_digest"] != snapshot_payload["parameters_digest"]
                    or row["data_scope_digest"] != snapshot_payload["data_scope_digest"]
                    or row["invocation_skill_id"] != snapshot_payload["skill_id"]
                    or row["invocation_skill_version"] != snapshot_payload["skill_version"]
                    or row["input_digest"] != snapshot_payload["parameters_digest"]):
                raise StorageError("CAPABILITY_SNAPSHOT_MISMATCH",
                                   "Capability, invocation and immutable snapshot bindings differ.")
            if (audit.get("task_id") != row["task_id"]
                    or audit.get("step_id") != row["step_id"]
                    or audit.get("action") != "capability.consume"
                    or audit.get("approval_ref") != row["approval_id"]
                    or audit.get("target_ref") != f"capability:{row['capability_id']}"
                    or audit.get("correlation_id") != row["correlation_id"]):
                raise StorageError("CAPABILITY_AUDIT_MISMATCH",
                                   "Capability redemption audit must bind to the exact invocation and approval.")
            changed = self.conn.execute(
                """UPDATE execution_capabilities SET status='consumed', consumed_at=?
                   WHERE capability_id=? AND status='issued' AND expires_at>?""",
                (now, row["capability_id"], now),
            )
            if changed.rowcount != 1:
                raise StorageError("CAPABILITY_NOT_REDEEMABLE", "Capability changed concurrently.")
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise


    def add_skill_trust_root(
        self, *, trust_root: Mapping[str, Any], actor_id: str,
        now: str, audit: Mapping[str, Any],
    ) -> None:
        """Add an owner-approved public Ed25519 trust root with an append-only event."""
        from jarvis_core.provenance import validate_trust_root, canonical_json

        validate_trust_root(trust_root)
        if trust_root.get("status") != "trusted" or not actor_id:
            raise StorageError("TRUST_ROOT_INVALID", "A new trust root must be trusted and have an owner actor.")
        key_id = trust_root["key_id"]
        fingerprint = trust_root["key_fingerprint"]
        expected_target = f"trust-root:{key_id}:{fingerprint}"
        if (audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("action") != "trust_root.add"
                or audit.get("target_ref") != expected_target
                or audit.get("actor_id") != actor_id
                or audit.get("policy_decision") != "allowed"):
            raise StorageError("TRUST_ROOT_AUDIT_MISMATCH", "Trust-root audit must bind to the exact key identity.")
        try:
            now_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise StorageError("TRUST_ROOT_TIME_INVALID", "Creation time must be ISO-8601.") from exc
        if now_dt.tzinfo is None or now_dt.utcoffset() is None:
            raise StorageError("TRUST_ROOT_TIME_INVALID", "Creation time must be timezone-aware.")
        event_id = str(uuid.uuid4())
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO skill_trust_roots
                   (key_id,publisher_id,algorithm,public_key_b64,key_fingerprint,status,
                    valid_from,valid_until,created_by,created_at)
                   VALUES(?,?,?,?,?,'trusted',?,?,?,?)""",
                (key_id, trust_root["publisher_id"], trust_root["algorithm"],
                 trust_root["public_key_b64"], fingerprint, trust_root["valid_from"],
                 trust_root.get("valid_until"), actor_id, now),
            )
            self.conn.execute(
                """INSERT INTO skill_trust_root_events
                   (event_id,key_id,event_type,actor_id,occurred_at,evidence_json)
                   VALUES(?,?,'trust_root.added',?,?,?)""",
                (event_id, key_id, actor_id, now, canonical_json(dict(trust_root))),
            )
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_skill_trust_root(
        self, *, publisher_id: str, key_fingerprint: str,
    ) -> dict[str, Any] | None:
        """Resolve a trust root by the signed publisher/key identity."""
        columns = {item["name"] for item in self.conn.execute(
            "PRAGMA table_info(skill_trust_roots)"
        ).fetchall()}
        revision_column = "root_revision" if "root_revision" in columns else "0 AS root_revision"
        row = self.conn.execute(
            f"""SELECT key_id,publisher_id,algorithm,public_key_b64,key_fingerprint,
                       valid_from,valid_until,status,{revision_column}
                FROM skill_trust_roots WHERE publisher_id=? AND key_fingerprint=?""",
            (publisher_id, key_fingerprint),
        ).fetchone()
        if row is None:
            return None
        return dict(row)

    def add_skill_trust_root_v02(
        self, *, trust_root: Mapping[str, Any], actor_id: str,
        now: str, audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Enroll a revision-1 trust root with a revision-bound event and audit."""
        from jarvis_core.provenance import validate_trust_root, canonical_json

        validate_trust_root(trust_root)
        if trust_root.get("status") != "trusted" or not isinstance(actor_id, str) or not actor_id:
            raise StorageError("TRUST_ROOT_INVALID", "A new V0.2 trust root must be trusted and have an owner actor.")
        key_id = trust_root["key_id"]
        fingerprint = trust_root["key_fingerprint"]
        canonical_now, _ = _normalize_utc_timestamp(
            now, code="TRUST_ROOT_TIME_INVALID", field="now"
        )
        target = f"trust-root:{key_id}:{fingerprint}#r1"
        if (
            not isinstance(audit, Mapping)
            or audit.get("task_id") is not None or audit.get("step_id") is not None
            or audit.get("actor_type") != "core" or audit.get("actor_id") != actor_id
            or audit.get("action") != "trust_root.add.v02"
            or audit.get("target_ref") != target
            or audit.get("policy_decision") != "allowed"
            or audit.get("timestamp") != canonical_now
            or not audit.get("correlation_id")
        ):
            raise StorageError("TRUST_ROOT_AUDIT_MISMATCH", "V0.2 enrollment audit must bind to revision 1.")
        event_id = str(uuid.uuid4())
        bound_evidence = {
            "schema_version": "0.2",
            "key_id": key_id,
            "key_fingerprint": fingerprint,
            "root_revision": 1,
            "correlation_id": audit["correlation_id"],
            "details_digest": "sha256:" + hashlib.sha256(canonical_json(dict(trust_root)).encode("utf-8")).hexdigest(),
            "details": dict(trust_root),
        }
        evidence_json = canonical_json(bound_evidence)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO skill_trust_roots
                   (key_id,publisher_id,algorithm,public_key_b64,key_fingerprint,status,
                    valid_from,valid_until,created_by,created_at,root_revision)
                   VALUES(?,?,?,?,?,'trusted',?,?,?,?,1)""",
                (key_id, trust_root["publisher_id"], trust_root["algorithm"],
                 trust_root["public_key_b64"], fingerprint, trust_root["valid_from"],
                 trust_root.get("valid_until"), actor_id, canonical_now),
            )
            self.conn.execute(
                """INSERT INTO skill_trust_root_events
                   (event_id,key_id,event_type,actor_id,occurred_at,evidence_json,root_revision)
                   VALUES(?,?,'trust_root.added',?,?,?,1)""",
                (event_id, key_id, actor_id, canonical_now, evidence_json),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "key_id": key_id, "publisher_id": trust_root["publisher_id"],
                "key_fingerprint": fingerprint, "status": "trusted",
                "root_revision": 1, "event_id": event_id,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_skill_trust_root_evidence_v02(self, *, key_id: str) -> dict[str, Any]:
        """Return only a complete revisioned trust-root event/audit chain."""
        from jarvis_core.provenance import canonical_json
        if not isinstance(key_id, str) or not key_id:
            raise StorageError("TRUST_ROOT_ID_INVALID", "A trust-root key ID is required.")
        root = self.conn.execute(
            """SELECT key_id,publisher_id,algorithm,public_key_b64,key_fingerprint,
                      valid_from,valid_until,status,created_by,created_at,
                      revoked_by,revoked_at,root_revision
               FROM skill_trust_roots WHERE key_id=?""",
            (key_id,),
        ).fetchone()
        if root is None:
            raise StorageError("TRUST_ROOT_NOT_FOUND", "Trust root does not exist.")
        value = dict(root)
        revision = value["root_revision"]
        if revision not in (1, 2):
            raise StorageError("TRUST_ROOT_LEGACY_UNVERSIONED",
                               "Legacy trust roots cannot provide V0.2 trust evidence.")
        events = self.conn.execute(
            """SELECT event_id,event_type,actor_id,occurred_at,evidence_json,root_revision
               FROM skill_trust_root_events
               WHERE key_id=? AND root_revision IS NOT NULL
               ORDER BY root_revision""",
            (key_id,),
        ).fetchall()
        if len(events) != revision:
            raise StorageError("TRUST_ROOT_EVENT_CHAIN_INCOMPLETE",
                               "Trust-root revision history is incomplete.")
        expected_types = ["trust_root.added"] + (["trust_root.revoked"] if revision == 2 else [])
        fingerprint = value["key_fingerprint"]
        normalized_events = []
        audit_correlations = []
        for expected_revision, (event, expected_type) in enumerate(zip(events, expected_types), 1):
            if event["root_revision"] != expected_revision or event["event_type"] != expected_type:
                raise StorageError("TRUST_ROOT_EVENT_CHAIN_INVALID",
                                   "Trust-root event revisions or transitions are invalid.")
            target = f"trust-root:{key_id}:{fingerprint}#r{expected_revision}"
            action = "trust_root.add.v02" if expected_revision == 1 else "trust_root.revoke.v02"
            audits = self.conn.execute(
                """SELECT correlation_id FROM audit_events
                   WHERE task_id IS NULL AND step_id IS NULL AND action=? AND target_ref=?
                     AND actor_type='core' AND actor_id=? AND policy_decision='allowed'
                     AND timestamp=? AND result='success' AND error_code IS NULL
                     AND length(correlation_id)>0""",
                (action, target, event["actor_id"], event["occurred_at"]),
            ).fetchall()
            if len(audits) != 1:
                raise StorageError(
                    "TRUST_ROOT_AUDIT_CHAIN_AMBIGUOUS" if audits else "TRUST_ROOT_AUDIT_CHAIN_INCOMPLETE",
                    "Trust-root revision must have exactly one matching Core audit.",
                )
            audit = audits[0]
            audit_correlations.append(audit["correlation_id"])
            try:
                evidence = json.loads(event["evidence_json"])
            except (TypeError, ValueError) as exc:
                raise StorageError("TRUST_ROOT_EVENT_EVIDENCE_INVALID",
                                   "Trust-root event evidence is malformed.") from exc
            if not isinstance(evidence, dict):
                raise StorageError("TRUST_ROOT_EVENT_EVIDENCE_INVALID",
                                   "Trust-root event evidence must be an object.")
            normalized_events.append({
                "event_id": event["event_id"], "event_type": event["event_type"],
                "actor_id": event["actor_id"], "occurred_at": event["occurred_at"],
                "root_revision": event["root_revision"], "evidence": evidence,
            })
        enrollment_envelope = normalized_events[0]["evidence"]
        expected_enrollment_evidence = {
            "schema_version": "0.2",
            "key_id": key_id,
            "key_fingerprint": fingerprint,
            "root_revision": 1,
            "correlation_id": audit_correlations[0],
        }
        if (
            not isinstance(enrollment_envelope, dict)
            or any(enrollment_envelope.get(field) != expected
                   for field, expected in expected_enrollment_evidence.items())
            or set(enrollment_envelope) != set(expected_enrollment_evidence) | {"details", "details_digest"}
            or not isinstance(enrollment_envelope.get("details"), dict)
            or enrollment_envelope.get("details_digest") != "sha256:" + hashlib.sha256(
                canonical_json(enrollment_envelope["details"]).encode("utf-8")
            ).hexdigest()
        ):
            raise StorageError(
                "TRUST_ROOT_ENROLLMENT_EVIDENCE_MISMATCH",
                "Trust-root enrollment evidence is not bound to its identity and revision.",
            )
        enrollment = enrollment_envelope["details"]
        normalized_events[0]["evidence"] = enrollment
        identity_fields = (
            "key_id", "publisher_id", "algorithm", "public_key_b64",
            "key_fingerprint", "valid_from", "valid_until",
        )
        for field in identity_fields:
            if enrollment.get(field) != value.get(field):
                raise StorageError("TRUST_ROOT_IDENTITY_EVIDENCE_MISMATCH",
                                   "Current trust-root identity differs from its enrollment evidence.")
        if normalized_events[0]["actor_id"] != value["created_by"] or (
            normalized_events[0]["occurred_at"] != value["created_at"]
        ):
            raise StorageError("TRUST_ROOT_ENROLLMENT_BINDING_MISMATCH",
                               "Trust-root enrollment actor/time differs from its event.")
        try:
            from jarvis_core.provenance import validate_trust_root
            validate_trust_root({
                "schema_version": "0.1",
                **{field: value[field] for field in identity_fields},
                "status": value["status"],
            })
        except Exception as exc:
            raise StorageError("TRUST_ROOT_IDENTITY_INVALID",
                               "Stored trust-root identity failed cryptographic/schema validation.") from exc
        if revision == 2:
            revocation = normalized_events[1]
            if revocation["actor_id"] != value["revoked_by"] or (
                revocation["occurred_at"] != value["revoked_at"]
            ):
                raise StorageError("TRUST_ROOT_REVOCATION_BINDING_MISMATCH",
                                   "Trust-root revocation actor/time differs from its event.")
            revocation_evidence = revocation["evidence"]
            expected_revocation_evidence = {
                "schema_version": "0.2",
                "key_id": key_id,
                "key_fingerprint": fingerprint,
                "revoked_by": value["revoked_by"],
                "revoked_at": value["revoked_at"],
                "root_revision": 2,
                "correlation_id": audit_correlations[1],
            }
            if (
                not isinstance(revocation_evidence, dict)
                or any(revocation_evidence.get(field) != expected
                       for field, expected in expected_revocation_evidence.items())
                or set(revocation_evidence) != set(expected_revocation_evidence) | {"details", "details_digest"}
                or not isinstance(revocation_evidence.get("details"), dict)
                or revocation_evidence.get("details_digest") != "sha256:" + hashlib.sha256(
                    canonical_json(revocation_evidence["details"]).encode("utf-8")
                ).hexdigest()
            ):
                raise StorageError(
                    "TRUST_ROOT_REVOCATION_EVIDENCE_MISMATCH",
                    "Trust-root revocation evidence is not bound to its identity and revision.",
                )
            revocation["evidence"] = revocation_evidence["details"]
        expected_status = "trusted" if revision == 1 else "revoked"
        if value["status"] != expected_status:
            raise StorageError("TRUST_ROOT_STATE_REVISION_MISMATCH",
                               "Trust-root status does not match its revision history.")
        if (revision == 1 and (value["revoked_at"] is not None or value["revoked_by"] is not None)) or (
            revision == 2 and (not value["revoked_at"] or not value["revoked_by"])
        ):
            raise StorageError("TRUST_ROOT_STATE_REVISION_MISMATCH",
                               "Trust-root revocation fields do not match its revision history.")
        value["events"] = normalized_events
        return value

    def revoke_skill_trust_root_v02(
        self, *, key_id: str, expected_revision: int, revoked_by: str,
        revoked_at: str, evidence: Mapping[str, Any], audit: Mapping[str, Any],
    ) -> int:
        """CAS-revoke a revisioned trust root, event and audit in one transaction."""
        from jarvis_core.provenance import canonical_json
        if not isinstance(key_id, str) or not key_id or not isinstance(revoked_by, str) or not revoked_by:
            raise StorageError("TRUST_ROOT_INVALID", "Trust-root ID and revoking actor are required.")
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision != 1:
            raise StorageError("TRUST_ROOT_REVISION_INVALID", "Only an active revision-1 trust root can be revoked.")
        canonical_revoked, _ = _normalize_utc_timestamp(
            revoked_at, code="TRUST_ROOT_TIME_INVALID", field="revoked_at"
        )
        if not isinstance(evidence, Mapping) or any(not isinstance(k, str) for k in evidence):
            raise StorageError("TRUST_ROOT_EVENT_EVIDENCE_INVALID", "Revocation evidence must be an object.")
        if not isinstance(audit, Mapping):
            raise StorageError("TRUST_ROOT_AUDIT_MISMATCH", "A revision-bound revocation audit is required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            current = self.get_skill_trust_root_evidence_v02(key_id=key_id)
            if current["root_revision"] != expected_revision or current["status"] != "trusted":
                raise StorageError("TRUST_ROOT_REVISION_CONFLICT", "Trust-root revision changed or is not trusted.")
            if canonical_revoked < current["created_at"]:
                raise StorageError("TRUST_ROOT_TIME_INVALID", "Revocation cannot precede enrollment.")
            next_revision = expected_revision + 1
            target = f"trust-root:{key_id}:{current['key_fingerprint']}#r{next_revision}"
            if (
                audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("actor_type") != "core" or audit.get("actor_id") != revoked_by
                or audit.get("action") != "trust_root.revoke.v02"
                or audit.get("target_ref") != target
                or audit.get("policy_decision") != "allowed"
                or audit.get("timestamp") != canonical_revoked
                or not audit.get("correlation_id")
            ):
                raise StorageError("TRUST_ROOT_AUDIT_MISMATCH",
                                   "Revocation audit must bind to the exact next trust-root revision.")
            changed = self.conn.execute(
                """UPDATE skill_trust_roots
                   SET status='revoked',revoked_by=?,revoked_at=?,root_revision=?
                   WHERE key_id=? AND status='trusted' AND root_revision=?""",
                (revoked_by, canonical_revoked, next_revision, key_id, expected_revision),
            )
            if changed.rowcount != 1:
                raise StorageError("TRUST_ROOT_REVISION_CONFLICT", "Trust root changed during revocation.")
            bound_evidence = {
                "schema_version": "0.2",
                "key_id": key_id,
                "key_fingerprint": current["key_fingerprint"],
                "revoked_by": revoked_by,
                "revoked_at": canonical_revoked,
                "root_revision": next_revision,
                "correlation_id": audit["correlation_id"],
                "details_digest": "sha256:" + hashlib.sha256(canonical_json(dict(evidence)).encode("utf-8")).hexdigest(),
                "details": dict(evidence),
            }
            self.conn.execute(
                """INSERT INTO skill_trust_root_events
                   (event_id,key_id,event_type,actor_id,occurred_at,evidence_json,root_revision)
                   VALUES(?,?,'trust_root.revoked',?,?,?,?)""",
                (str(uuid.uuid4()), key_id, revoked_by, canonical_revoked,
                 json.dumps(bound_evidence, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False, allow_nan=False), next_revision),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return next_revision
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def ingest_verified_skill_artifact(
        self, *, package: bytes, signed_statement: Mapping[str, Any],
        signature_b64: str, provenance_id: str, verifier_id: str,
        verifier_version: str, actor_id: str, now: str,
        audit: Mapping[str, Any], source_ref: str | None = None,
    ) -> dict[str, Any]:
        """Verify bounded package bytes and atomically persist staged registry + provenance + audit.

        No extraction, package execution, network access, or skill activation occurs.
        ZIP inspection runs before the write lock. The trust root is re-read and
        the signature revalidated inside BEGIN IMMEDIATE to prevent revocation races.
        """
        from jarvis_core.artifact_inspection import (
            ArtifactInspectionError, verify_and_inspect_skill_archive,
        )
        from jarvis_core.provenance import (
            ProvenanceValidationError, canonical_json, sha256_digest, verify_release_signature,
        )

        if not isinstance(package, bytes) or not package:
            raise StorageError("ARTIFACT_INPUT_INVALID", "Artifact package must be non-empty immutable bytes.")
        if not all(isinstance(value, str) and value for value in
                   (provenance_id, verifier_id, verifier_version, actor_id)):
            raise StorageError("PROVENANCE_INPUT_INVALID", "Provenance, verifier and actor identifiers are required.")
        try:
            verified_at = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise StorageError("PROVENANCE_TIME_INVALID", "Verification time must be ISO-8601.") from exc
        if verified_at.tzinfo is None or verified_at.utcoffset() is None:
            raise StorageError("PROVENANCE_TIME_INVALID", "Verification time must be timezone-aware.")
        statement_json = canonical_json(dict(signed_statement))
        statement = json.loads(statement_json)
        expected_target = (
            f"skill:{statement.get('skill_id')}@{statement.get('skill_version')}"
            f"#artifact:{statement.get('artifact_digest')}"
        )
        if (audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("action") != "skill.provenance.ingest"
                or audit.get("target_ref") != expected_target
                or audit.get("actor_id") != actor_id
                or audit.get("policy_decision") != "allowed"):
            raise StorageError("PROVENANCE_AUDIT_MISMATCH", "Ingestion audit must bind to the exact signed artifact.")

        initial_root = self.get_skill_trust_root(
            publisher_id=statement.get("publisher_id"),
            key_fingerprint=statement.get("key_fingerprint"),
        )
        if initial_root is None:
            raise StorageError("TRUST_ROOT_NOT_FOUND", "No Core-owned trust root matches the signed publisher/key.")
        initial_root = {"schema_version": "0.1", **initial_root}
        initial_root_revision = initial_root.get("root_revision", 0)
        if initial_root_revision:
            if initial_root_revision not in (1, 2):
                raise StorageError("TRUST_ROOT_REVISION_UNSUPPORTED",
                                   "Artifact ingestion requires a supported trust-root revision.")
            revisioned_evidence = self.get_skill_trust_root_evidence_v02(
                key_id=initial_root["key_id"]
            )
            if revisioned_evidence["root_revision"] != initial_root_revision:
                raise StorageError("TRUST_ROOT_CHANGED",
                                   "Trust-root revision changed before artifact inspection.")
        try:
            # root_revision is Core-owned concurrency metadata, not part of the
            # publisher-facing TrustRoot provenance schema.
            verification_root = {
                key: value for key, value in initial_root.items()
                if key != "root_revision"
            }
            inspection = verify_and_inspect_skill_archive(
                package, trust_root=verification_root, signed_statement=statement,
                signature_b64=signature_b64, now=verified_at,
            )
        except (ProvenanceValidationError, ArtifactInspectionError, KeyError, TypeError) as exc:
            code = getattr(exc, "code", None) or str(exc).split(":", 1)[0]
            raise StorageError(f"ARTIFACT_VERIFICATION_FAILED:{code}", str(exc)) from exc

        manifest = inspection.manifest
        manifest_json = canonical_json(manifest)
        manifest_digest = sha256_digest(manifest_json.encode("utf-8"))
        if manifest_digest != inspection.manifest_digest:
            raise StorageError("MANIFEST_DIGEST_INTERNAL_MISMATCH", "Inspector and Core canonical digests disagree.")

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            trust_columns = {item["name"] for item in self.conn.execute(
                "PRAGMA table_info(skill_trust_roots)"
            ).fetchall()}
            revision_column = (
                "root_revision" if "root_revision" in trust_columns else "0 AS root_revision"
            )
            trust_row = self.conn.execute(
                f"""SELECT key_id,publisher_id,algorithm,public_key_b64,key_fingerprint,
                           valid_from,valid_until,status,{revision_column}
                    FROM skill_trust_roots WHERE publisher_id=? AND key_fingerprint=?""",
                (statement.get("publisher_id"), statement.get("key_fingerprint")),
            ).fetchone()
            if trust_row is None:
                raise StorageError("TRUST_ROOT_NOT_FOUND", "No Core-owned trust root matches the signed publisher/key.")
            trust_root = {"schema_version": "0.1", **dict(trust_row)}
            if (trust_root["key_id"] != initial_root["key_id"]
                    or trust_root.get("root_revision", 0) != initial_root_revision):
                raise StorageError("TRUST_ROOT_CHANGED",
                                   "Trust-root identity or revision changed during artifact inspection.")
            if initial_root_revision:
                locked_evidence = self.get_skill_trust_root_evidence_v02(
                    key_id=trust_root["key_id"]
                )
                if locked_evidence["root_revision"] != initial_root_revision:
                    raise StorageError("TRUST_ROOT_CHANGED",
                                       "Trust-root evidence revision changed during artifact inspection.")
            try:
                # Keep Core revision metadata out of the publisher-facing schema here too.
                final_verification_root = {
                    key: value for key, value in trust_root.items()
                    if key != "root_revision"
                }
                verify_release_signature(
                    final_verification_root, statement, signature_b64, now=verified_at
                )
            except ProvenanceValidationError as exc:
                raise StorageError(f"ARTIFACT_VERIFICATION_FAILED:{exc.code}", str(exc)) from exc

            manifest_json = canonical_json(manifest)
            manifest_digest = sha256_digest(manifest_json.encode("utf-8"))
            if manifest_digest != inspection.manifest_digest:
                raise StorageError("MANIFEST_DIGEST_INTERNAL_MISMATCH", "Inspector and Core canonical digests disagree.")

            duplicate_release = self.conn.execute(
                """SELECT provenance_id FROM skill_provenance_records
                   WHERE signer_key_id=? AND release_id=?""",
                (trust_root["key_id"], statement["release_id"]),
            ).fetchone()
            if duplicate_release is not None:
                raise StorageError("PROVENANCE_RELEASE_REPLAY", "This signed release identity was already ingested.")

            registry = self.conn.execute(
                """SELECT manifest_digest,verification_status,lifecycle_status,provenance_id
                   FROM skill_registry WHERE skill_id=? AND skill_version=?""",
                (manifest["skill_id"], manifest["skill_version"]),
            ).fetchone()
            effective_source_ref = (
                source_ref or statement.get("source_uri")
                or f"signed-release://{statement['publisher_id']}/{statement['release_id']}"
            )
            if registry is None:
                self.conn.execute(
                    """INSERT INTO skill_registry
                       (skill_id,skill_version,manifest_json,manifest_digest,publisher_kind,
                        source_ref,verification_status,lifecycle_status,created_by,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,'pending_review','staged',?,?,?)""",
                    (manifest["skill_id"], manifest["skill_version"], manifest_json,
                     manifest_digest, manifest["publisher"]["kind"], effective_source_ref,
                     actor_id, now, now),
                )
            else:
                if registry["manifest_digest"] != manifest_digest:
                    raise StorageError("SKILL_REGISTRY_MANIFEST_CONFLICT",
                                       "Existing staged registry Manifest differs from the signed artifact.")
                if (registry["lifecycle_status"] != "staged"
                        or registry["verification_status"] not in ("pending_review", "verified")
                        or registry["provenance_id"] is not None):
                    raise StorageError("SKILL_REGISTRY_STATE_CONFLICT",
                                       "Only an unbound staged skill can receive initial provenance evidence.")

            verification_record = {
                "schema_version": "0.1",
                "provenance_id": provenance_id,
                "signed_statement": statement,
                "signature_algorithm": "ed25519",
                "signature_b64": signature_b64,
                "verifier_id": verifier_id,
                "verifier_version": verifier_version,
                "decision": "verified",
                "findings": [],
                "verified_at": now,
            }
            verification_record["evidence_digest"] = sha256_digest(
                canonical_json(verification_record).encode("utf-8")
            )
            evidence_digest = verification_record["evidence_digest"]
            self.conn.execute(
                """INSERT INTO skill_provenance_records
                   (provenance_id,skill_id,skill_version,manifest_digest,artifact_digest,
                    signature_algorithm,signer_key_id,signed_statement_json,signature_b64,
                    release_id,source_uri,source_commit,dependency_lock_digest,attestation_digest,
                    verifier_id,verifier_version,decision,findings_json,evidence_digest,verified_at,created_at)
                   VALUES(?,?,?,?,?,'ed25519',?,?,?,?,?,?,?,?,?,?,'verified','[]',?,?,?)""",
                (provenance_id, manifest["skill_id"], manifest["skill_version"],
                 manifest_digest, inspection.artifact_digest, trust_root["key_id"],
                 statement_json, signature_b64, statement["release_id"],
                 statement.get("source_uri"), statement.get("source_commit"),
                 statement.get("dependency_lock_digest"), statement.get("build_attestation_digest"),
                 verifier_id, verifier_version, evidence_digest, now, now),
            )
            changed = self.conn.execute(
                """UPDATE skill_registry
                   SET verification_status='verified',artifact_digest=?,provenance_id=?,updated_at=?
                   WHERE skill_id=? AND skill_version=? AND lifecycle_status='staged'
                     AND manifest_digest=? AND provenance_id IS NULL""",
                (inspection.artifact_digest, provenance_id, now,
                 manifest["skill_id"], manifest["skill_version"], manifest_digest),
            )
            if changed.rowcount != 1:
                raise StorageError("SKILL_REGISTRY_BINDING_FAILED", "Registry could not be bound to verified evidence.")
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "provenance_id": provenance_id,
                "skill_id": manifest["skill_id"],
                "skill_version": manifest["skill_version"],
                "manifest_digest": manifest_digest,
                "artifact_digest": inspection.artifact_digest,
                "evidence_digest": evidence_digest,
                "verification_status": "verified",
                "lifecycle_status": "staged",
                "entry_count": inspection.entry_count,
                "expanded_bytes": inspection.expanded_bytes,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise



    def register_owner_identity(self, *, public_key_b64: str, created_at: str) -> dict[str, str]:
        """Atomically register the first owner public key and its mandatory audit.

        This repository primitive is Core-internal. It does not establish local
        caller identity; only the trusted first-run coordinator may invoke it.
        Any existing owner row, including a revoked identity, permanently
        closes first-run registration.
        """
        from jarvis_core.owner_identity import OwnerIdentityError, owner_key_fingerprint

        try:
            instant = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            if instant.tzinfo is None or instant.utcoffset() is None:
                raise ValueError("timezone required")
            fingerprint = owner_key_fingerprint(public_key_b64)
        except (AttributeError, TypeError, ValueError, OwnerIdentityError) as exc:
            raise StorageError("OWNER_ENROLLMENT_INPUT_INVALID",
                               "Owner public key or creation timestamp is invalid.") from exc

        owner_id = f"owner-{uuid.uuid4()}"
        audit_id = str(uuid.uuid4())
        correlation_id = str(uuid.uuid4())
        target = f"owner:{owner_id}#fingerprint:{fingerprint}"
        audit = {
            "audit_id": audit_id,
            "task_id": None,
            "step_id": None,
            "actor_type": "core",
            "actor_id": "jarvis-core",
            "action": "owner.identity.enroll",
            "target_ref": target,
            "policy_decision": "not_applicable",
            "approval_ref": None,
            "result": "enrolled",
            "error_code": None,
            "timestamp": created_at,
            "correlation_id": correlation_id,
        }

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self.conn.execute(
                "SELECT owner_id,status FROM core_owner_identities LIMIT 1"
            ).fetchone()
            if existing is not None:
                raise StorageError("OWNER_ALREADY_INITIALIZED",
                                   "First-run owner enrollment is permanently closed.")
            self.conn.execute(
                """INSERT INTO core_owner_identities
                   (owner_id,algorithm,public_key_b64,key_fingerprint,status,
                    created_at,created_by)
                   VALUES(?,'ed25519',?,?,'active',?,'jarvis-core-local-bootstrap')""",
                (owner_id, public_key_b64, fingerprint, created_at),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return {"owner_id": owner_id, "key_fingerprint": fingerprint}
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def issue_owner_auth_challenge(
        self, *, owner_id: str, now: str, audit: Mapping[str, Any],
        ttl_seconds: int = 90,
    ) -> dict[str, str]:
        """Create a persisted one-time owner challenge and audit it atomically."""
        from jarvis_core.owner_identity import create_owner_challenge

        challenge = create_owner_challenge(
            owner_id=owner_id, now=now, ttl_seconds=ttl_seconds,
        )
        target = f"owner:{owner_id}#challenge:{challenge['challenge_id']}"
        if (audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("actor_type") != "core"
                or audit.get("actor_id") != "jarvis-core"
                or audit.get("action") != "owner.auth.challenge.issue"
                or audit.get("policy_decision") != "allowed"
                or audit.get("result") != "success"):
            raise StorageError("OWNER_AUTH_AUDIT_MISMATCH",
                               "Challenge issue audit must identify the Core issuer.")
        issue_audit = dict(audit)
        # Challenge ID is generated by Core; callers cannot predict or forge it.
        issue_audit["target_ref"] = target
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            owner = self.conn.execute(
                "SELECT status FROM core_owner_identities WHERE owner_id=?",
                (owner_id,),
            ).fetchone()
            if owner is None or owner["status"] != "active":
                raise StorageError("OWNER_IDENTITY_NOT_ACTIVE",
                                   "Only an active enrolled owner can receive an authentication challenge.")
            self.conn.execute(
                """INSERT INTO owner_auth_challenges
                   (challenge_id,owner_id,nonce_sha256,challenge_json,issued_at,expires_at)
                   VALUES(?,?,?,?,?,?)""",
                (challenge["challenge_id"], owner_id, challenge["nonce_sha256"],
                 challenge["challenge_json"], challenge["issued_at"], challenge["expires_at"]),
            )
            self._insert_audit(issue_audit)
            self.conn.commit()
            return challenge
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def redeem_owner_auth_challenge(
        self, *, challenge_id: str, signature_b64: str, now: str,
        audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Verify and consume a challenge once; terminal result and audit are atomic."""
        from datetime import datetime, timezone
        from jarvis_core.owner_identity import (
            OwnerIdentityError, canonical_owner_challenge,
            owner_key_fingerprint, verify_owner_signature,
        )

        try:
            instant = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise StorageError("OWNER_AUTH_TIME_INVALID", "Authentication time must be ISO-8601.") from exc
        if instant.tzinfo is None or instant.utcoffset() is None:
            raise StorageError("OWNER_AUTH_TIME_INVALID", "Authentication time must include a timezone.")
        now_utc = instant.astimezone(timezone.utc)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT c.challenge_id,c.owner_id,c.nonce_sha256,c.challenge_json,
                          c.issued_at,c.expires_at,c.consumed_at,c.outcome,
                          o.public_key_b64,o.key_fingerprint,o.status AS owner_status
                   FROM owner_auth_challenges c
                   JOIN core_owner_identities o ON o.owner_id=c.owner_id
                   WHERE c.challenge_id=?""",
                (challenge_id,),
            ).fetchone()
            if row is None:
                raise StorageError("OWNER_AUTH_CHALLENGE_NOT_FOUND", "Authentication challenge does not exist.")
            target = f"owner:{row['owner_id']}#challenge:{challenge_id}"
            if (audit.get("task_id") is not None or audit.get("step_id") is not None
                    or audit.get("actor_type") != "core"
                    or audit.get("actor_id") != "jarvis-core"
                    or audit.get("action") != "owner.auth.challenge.redeem"
                    or audit.get("target_ref") != target):
                raise StorageError("OWNER_AUTH_AUDIT_MISMATCH",
                                   "Challenge redemption audit must bind the exact owner and challenge.")
            if row["consumed_at"] is not None:
                raise StorageError("OWNER_AUTH_CHALLENGE_REPLAY",
                                   "Authentication challenge has already been consumed.")

            outcome = "rejected"
            valid = False
            try:
                payload = json.loads(row["challenge_json"])
                if set(payload) != {"audience", "domain", "owner_id", "challenge_id",
                                     "nonce_b64", "issued_at", "expires_at"}:
                    raise ValueError("unexpected challenge fields")
                canonical = canonical_owner_challenge(
                    owner_id=payload["owner_id"],
                    challenge_id=payload["challenge_id"],
                    nonce_b64=payload["nonce_b64"],
                    issued_at=payload["issued_at"],
                    expires_at=payload["expires_at"],
                )
                if (canonical.decode("utf-8") != row["challenge_json"]
                        or payload["owner_id"] != row["owner_id"]
                        or payload["challenge_id"] != challenge_id
                        or payload["issued_at"] != row["issued_at"]
                        or payload["expires_at"] != row["expires_at"]
                        or payload["audience"] != "jarvis-core-owner-auth-v1"
                        or payload["domain"] != "JARVIS_OWNER_AUTH_CHALLENGE"
                        or hashlib.sha256(__import__("base64").b64decode(
                            payload["nonce_b64"], validate=True
                        )).hexdigest() != row["nonce_sha256"]):
                    raise ValueError("challenge binding mismatch")
                issued = datetime.fromisoformat(row["issued_at"].replace("Z", "+00:00"))
                expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
                if (issued.tzinfo is None or issued.utcoffset() is None
                        or expiry.tzinfo is None or expiry.utcoffset() is None):
                    raise ValueError("challenge timestamps must be timezone-aware")
                if now_utc < issued.astimezone(timezone.utc):
                    raise ValueError("challenge is not yet valid")
                if now_utc >= expiry.astimezone(timezone.utc):
                    outcome = "expired"
                elif row["owner_status"] == "active":
                    valid = verify_owner_signature(
                        public_key_b64=row["public_key_b64"],
                        payload_b64=__import__("base64").b64encode(canonical).decode("ascii"),
                        signature_b64=signature_b64,
                        expected_fingerprint=row["key_fingerprint"],
                    )
                    outcome = "authenticated" if valid else "rejected"
            except (ValueError, KeyError, TypeError, OwnerIdentityError):
                valid = False
                outcome = "rejected"

            consumed_at = now_utc.isoformat().replace("+00:00", "Z")
            updated = self.conn.execute(
                """UPDATE owner_auth_challenges
                   SET consumed_at=?,outcome=?
                   WHERE challenge_id=? AND consumed_at IS NULL""",
                (consumed_at, outcome, challenge_id),
            )
            if updated.rowcount != 1:
                raise StorageError("OWNER_AUTH_CHALLENGE_REPLAY",
                                   "Challenge was concurrently consumed.")
            if (audit.get("policy_decision") != ("allowed" if valid else "denied")
                    or audit.get("result") != outcome
                    or audit.get("error_code") != (None if valid else f"OWNER_AUTH_{outcome.upper()}")):
                raise StorageError("OWNER_AUTH_AUDIT_MISMATCH",
                                   "Audit outcome must match the verified authentication result.")
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "owner_id": row["owner_id"],
                "key_fingerprint": row["key_fingerprint"] if valid else None,
                "challenge_id": challenge_id,
                "authenticated": valid,
                "outcome": outcome,
                "authenticated_at": consumed_at if valid else None,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise


    def record_skill_owner_review_as_owner(
        self, *, principal: Any, provenance_id: str, decision: str,
        reason: str, now: str, audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Privileged Core entry point; caller identity comes only from principal."""
        from jarvis_core.owner_auth import require_active_owner

        owner_id = getattr(principal, "owner_id", None)
        if (audit.get("actor_type") != "user"
                or audit.get("actor_id") != owner_id
                or audit.get("action") != "skill.owner_review"):
            raise StorageError("OWNER_REVIEW_PRINCIPAL_AUDIT_MISMATCH",
                               "Review audit must identify the authenticated owner principal.")
        return self._record_skill_owner_review(
            provenance_id=provenance_id,
            reviewer_id=owner_id,
            decision=decision,
            reason=reason,
            now=now,
            audit=audit,
            principal=principal,
        )

    def _record_skill_owner_review(
        self, *, provenance_id: str, reviewer_id: str,
        decision: str, reason: str, now: str,
        audit: Mapping[str, Any], principal: Any | None = None,
    ) -> dict[str, Any]:
        """Persist one immutable owner decision for exact verified artifact evidence.

        This records review only. It never enables, disables, launches or grants
        execution permission to the skill.
        """
        if not all(isinstance(value, str) and value.strip() for value in
                   (provenance_id, reviewer_id, decision, reason)):
            raise StorageError("OWNER_REVIEW_INPUT_INVALID", "Review identity, decision and reason are required.")
        if decision not in ("approved", "rejected"):
            raise StorageError("OWNER_REVIEW_DECISION_INVALID", "Decision must be approved or rejected.")
        try:
            reviewed_at = datetime.fromisoformat(now.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as exc:
            raise StorageError("OWNER_REVIEW_TIME_INVALID", "Review time must be ISO-8601.") from exc
        if reviewed_at.tzinfo is None or reviewed_at.utcoffset() is None:
            raise StorageError("OWNER_REVIEW_TIME_INVALID", "Review time must be timezone-aware.")

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if principal is not None:
                from jarvis_core.owner_auth import require_active_owner
                require_active_owner(
                    principal, owner_id=reviewer_id, now=now, repository=self,
                )
            row = self.conn.execute(
                """SELECT p.provenance_id,p.skill_id,p.skill_version,p.manifest_digest,
                          p.artifact_digest,p.evidence_digest,p.decision,
                          r.verification_status,r.lifecycle_status,r.manifest_digest AS registry_manifest_digest,
                          r.artifact_digest AS registry_artifact_digest,r.provenance_id AS registry_provenance_id
                   FROM skill_provenance_records p
                   JOIN skill_registry r
                     ON r.skill_id=p.skill_id AND r.skill_version=p.skill_version
                   WHERE p.provenance_id=?""",
                (provenance_id,),
            ).fetchone()
            if row is None:
                raise StorageError("OWNER_REVIEW_EVIDENCE_NOT_FOUND", "No provenance evidence exists for this review.")
            if row["decision"] != "verified":
                raise StorageError("OWNER_REVIEW_EVIDENCE_NOT_VERIFIED", "Only verified provenance can be reviewed.")
            if (row["verification_status"] != "verified"
                    or row["lifecycle_status"] != "staged"
                    or row["registry_manifest_digest"] != row["manifest_digest"]
                    or row["registry_artifact_digest"] != row["artifact_digest"]
                    or row["registry_provenance_id"] != provenance_id):
                raise StorageError("OWNER_REVIEW_BINDING_MISMATCH",
                                   "Registry state or digests do not match the verified evidence.")
            expected_target = (
                f"skill:{row['skill_id']}@{row['skill_version']}"
                f"#manifest:{row['manifest_digest']}"
                f"#artifact:{row['artifact_digest']}"
                f"#provenance:{provenance_id}"
                f"#evidence:{row['evidence_digest']}"
            )
            if (audit.get("task_id") is not None or audit.get("step_id") is not None
                    or audit.get("action") != "skill.owner_review"
                    or audit.get("target_ref") != expected_target
                    or audit.get("actor_id") != reviewer_id
                    or audit.get("policy_decision") != "allowed"
                    or audit.get("result") != "success"):
                raise StorageError("OWNER_REVIEW_AUDIT_MISMATCH",
                                   "Audit must bind reviewer and exact verified artifact evidence.")
            review_id = str(uuid.uuid4())
            try:
                self.conn.execute(
                    """INSERT INTO skill_owner_reviews
                       (review_id,provenance_id,skill_id,skill_version,manifest_digest,
                        artifact_digest,evidence_digest,reviewer_id,decision,reason,reviewed_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (review_id, provenance_id, row["skill_id"], row["skill_version"],
                     row["manifest_digest"], row["artifact_digest"], row["evidence_digest"],
                     reviewer_id, decision, reason.strip(), now),
                )
            except sqlite3.IntegrityError as exc:
                if "UNIQUE constraint failed: skill_owner_reviews.provenance_id" in str(exc):
                    raise StorageError("OWNER_REVIEW_ALREADY_RECORDED",
                                       "This exact provenance evidence already has an immutable review.") from exc
                raise
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "review_id": review_id,
                "provenance_id": provenance_id,
                "skill_id": row["skill_id"],
                "skill_version": row["skill_version"],
                "manifest_digest": row["manifest_digest"],
                "artifact_digest": row["artifact_digest"],
                "evidence_digest": row["evidence_digest"],
                "reviewer_id": reviewer_id,
                "decision": decision,
                "reason": reason.strip(),
                "reviewed_at": now,
                "lifecycle_status": row["lifecycle_status"],
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_skill_owner_review(self, *, provenance_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            """SELECT review_id,provenance_id,skill_id,skill_version,manifest_digest,
                      artifact_digest,evidence_digest,reviewer_id,decision,reason,reviewed_at
               FROM skill_owner_reviews WHERE provenance_id=?""",
            (provenance_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def stage_skill_manifest(
        self, *, manifest: Mapping[str, Any], source_ref: str,
        actor_id: str, audit: Mapping[str, Any], now: str,
    ) -> str:
        """Register a manifest as staged only; this API can never enable a skill."""
        from jarvis_core.validation import validate_object

        validate_object("SkillManifest", manifest)
        if not source_ref or not actor_id:
            raise StorageError("SKILL_REGISTRATION_INVALID", "Source reference and actor are required.")
        manifest_json = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
        digest = "sha256:" + hashlib.sha256(manifest_json.encode("utf-8")).hexdigest()
        if (audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("action") != "skill.registry.stage"
                or audit.get("target_ref") != f"skill:{manifest['skill_id']}@{manifest['skill_version']}"
                or audit.get("actor_id") != actor_id
                or audit.get("policy_decision") != "not_applicable"):
            raise StorageError("SKILL_REGISTRY_AUDIT_MISMATCH", "Registration audit must bind to this staged skill.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO skill_registry
                   (skill_id,skill_version,manifest_json,manifest_digest,publisher_kind,
                    source_ref,verification_status,lifecycle_status,created_by,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,'pending_review','staged',?,?,?)""",
                (manifest["skill_id"], manifest["skill_version"], manifest_json, digest,
                 manifest["publisher"]["kind"], source_ref, actor_id, now, now),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return digest
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def stage_skill_manifest_v02(
        self, *, manifest: Mapping[str, Any], source_ref: str,
        actor_id: str, audit: Mapping[str, Any], now: str,
    ) -> dict[str, Any]:
        """Create a staged, revision-1 V0.2 registry record; never enables a skill."""
        from jarvis_core.validation import validate_object

        validate_object("SkillManifest", manifest)
        if not isinstance(source_ref, str) or not source_ref or not isinstance(actor_id, str) or not actor_id:
            raise StorageError("SKILL_REGISTRATION_INVALID", "Source reference and actor are required.")
        canonical_now, _ = _normalize_utc_timestamp(
            now, code="SKILL_REGISTRY_TIMESTAMP_INVALID", field="now"
        )
        manifest_json = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
        digest = "sha256:" + hashlib.sha256(manifest_json.encode("utf-8")).hexdigest()
        target = f"skill:{manifest['skill_id']}@{manifest['skill_version']}#registry:r1"
        if (
            not isinstance(audit, Mapping)
            or audit.get("task_id") is not None or audit.get("step_id") is not None
            or audit.get("actor_type") != "core" or audit.get("actor_id") != actor_id
            or audit.get("action") != "skill.registry.stage.v02"
            or audit.get("target_ref") != target
            or audit.get("policy_decision") != "not_applicable"
            or audit.get("timestamp") != canonical_now
            or not audit.get("correlation_id")
        ):
            raise StorageError("SKILL_REGISTRY_AUDIT_MISMATCH",
                               "V0.2 staging audit must bind to registry revision 1.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO skill_registry
                   (skill_id,skill_version,manifest_json,manifest_digest,publisher_kind,
                    source_ref,verification_status,lifecycle_status,created_by,created_at,
                    updated_at,registry_revision)
                   VALUES(?,?,?,?,?,?,'pending_review','staged',?,?,?,1)""",
                (manifest["skill_id"], manifest["skill_version"], manifest_json, digest,
                 manifest["publisher"]["kind"], source_ref, actor_id, canonical_now, canonical_now),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "skill_id": manifest["skill_id"], "skill_version": manifest["skill_version"],
                "manifest_digest": digest, "verification_status": "pending_review",
                "lifecycle_status": "staged", "registry_revision": 1,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_skill_registry_evidence_v02(
        self, *, skill_id: str, skill_version: str,
    ) -> dict[str, Any]:
        """Read a staged revision-1 registry record with its matching Core audit."""
        row = self.conn.execute(
            """SELECT skill_id,skill_version,manifest_json,manifest_digest,publisher_kind,
                      source_ref,verification_status,lifecycle_status,created_by,created_at,
                      updated_at,registry_revision
               FROM skill_registry WHERE skill_id=? AND skill_version=?""",
            (skill_id, skill_version),
        ).fetchone()
        if row is None:
            raise StorageError("SKILL_REGISTRY_NOT_FOUND", "Skill registry record does not exist.")
        value = dict(row)
        if value["registry_revision"] != 1:
            raise StorageError("SKILL_REGISTRY_LEGACY_OR_UNSUPPORTED_REVISION",
                               "Only a complete V0.2 revision-1 registry record is supported.")
        if value["verification_status"] != "pending_review" or value["lifecycle_status"] != "staged":
            raise StorageError("SKILL_REGISTRY_STATE_UNBOUND",
                               "Registry state has no supported V0.2 transition evidence.")
        try:
            manifest = json.loads(value["manifest_json"])
            from jarvis_core.validation import validate_object
            validate_object("SkillManifest", manifest)
        except Exception as exc:
            raise StorageError("SKILL_REGISTRY_MANIFEST_INVALID",
                               "Stored registry manifest is invalid.") from exc
        canonical_manifest = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
        digest = "sha256:" + hashlib.sha256(canonical_manifest.encode("utf-8")).hexdigest()
        if canonical_manifest != value["manifest_json"] or digest != value["manifest_digest"]:
            raise StorageError("SKILL_REGISTRY_MANIFEST_DIGEST_MISMATCH",
                               "Stored manifest bytes or digest are not canonical.")
        target = f"skill:{skill_id}@{skill_version}#registry:r1"
        audit = self.conn.execute(
            """SELECT 1 FROM audit_events
               WHERE task_id IS NULL AND step_id IS NULL
                 AND actor_type='core' AND actor_id=? AND action='skill.registry.stage.v02'
                 AND target_ref=? AND policy_decision='not_applicable' AND timestamp=?
                 AND result='success' AND error_code IS NULL
                 AND length(correlation_id)>0
               LIMIT 1""",
            (value["created_by"], target, value["created_at"]),
        ).fetchone()
        if audit is None:
            raise StorageError("SKILL_REGISTRY_AUDIT_INCOMPLETE",
                               "Revision-1 registry record lacks its matching Core audit.")
        value["manifest"] = manifest
        return value

    def grant_session_permission(
        self, *, grant_id: str, session_id: str, permission_type: str,
        scope: str, granted_by: str, now: str, audit: Mapping[str, Any],
    ) -> None:
        """Persist an explicit Core-owned session grant and its mandatory audit."""
        values = (grant_id, session_id, permission_type, scope, granted_by)
        if any(not isinstance(value, str) or not value for value in values):
            raise StorageError("SESSION_GRANT_INVALID", "Grant identity, permission and scope are required.")
        expected_target = f"session:{session_id}:{permission_type}:{scope}"
        if (audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("action") != "session.permission.grant"
                or audit.get("target_ref") != expected_target
                or audit.get("actor_id") != granted_by
                or audit.get("policy_decision") != "allowed"):
            raise StorageError("SESSION_GRANT_AUDIT_MISMATCH", "Grant audit must bind to the exact session permission.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO session_permission_grants
                   (grant_id,session_id,permission_type,scope,granted_by,granted_at)
                   VALUES(?,?,?,?,?,?)""",
                (grant_id, session_id, permission_type, scope, granted_by, now),
            )
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def grant_session_permission_v02(
        self, *, grant_id: str, session_id: str, permission_type: str,
        scope: str, granted_by: str, granted_at: str, expires_at: str,
        audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Create an expiring revision-1 grant for an active V0.2 session."""
        values = (grant_id, session_id, permission_type, scope, granted_by)
        if any(not isinstance(value, str) or not value for value in values):
            raise StorageError("SESSION_GRANT_INVALID", "Grant identity, permission and scope are required.")
        canonical_granted, granted_dt = _normalize_utc_timestamp(
            granted_at, code="SESSION_GRANT_TIMESTAMP_INVALID", field="granted_at"
        )
        canonical_expiry, expiry_dt = _normalize_utc_timestamp(
            expires_at, code="SESSION_GRANT_TIMESTAMP_INVALID", field="expires_at"
        )
        if expiry_dt <= granted_dt:
            raise StorageError("SESSION_GRANT_EXPIRY_INVALID", "Grant expiry must be later than grant time.")
        if not isinstance(audit, Mapping):
            raise StorageError("SESSION_GRANT_AUDIT_MISMATCH", "A bound grant audit is required.")
        expected_target = (
            f"session:{session_id}:{permission_type}:{scope}#grant:{grant_id}:r1"
        )
        if (
            audit.get("task_id") is not None or audit.get("step_id") is not None
            or audit.get("actor_type") != "core" or audit.get("actor_id") != granted_by
            or audit.get("action") != "session.permission.grant.v02"
            or audit.get("target_ref") != expected_target
            or audit.get("policy_decision") != "allowed"
            or audit.get("timestamp") != canonical_granted
            or not audit.get("correlation_id")
        ):
            raise StorageError("SESSION_GRANT_AUDIT_MISMATCH",
                               "Grant audit must bind to the exact V0.2 grant and expiry.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            lifecycle = self.conn.execute(
                """SELECT lifecycle_state,lifecycle_revision,observed_at
                   FROM session_lifecycle WHERE session_id=?""",
                (session_id,),
            ).fetchone()
            if lifecycle is None or lifecycle["lifecycle_state"] != "active" or lifecycle["lifecycle_revision"] < 1:
                raise StorageError("SESSION_LIFECYCLE_NOT_ACTIVE",
                                   "V0.2 grants require a revisioned active session.")
            if not self._session_lifecycle_record_complete(
                session_id=session_id, state=lifecycle["lifecycle_state"],
                revision=lifecycle["lifecycle_revision"], observed_at=lifecycle["observed_at"],
            ):
                raise StorageError("SESSION_LIFECYCLE_EVENT_MISSING",
                                   "V0.2 grant requires matching lifecycle event and audit evidence.")
            active_at, active_dt = _normalize_utc_timestamp(
                lifecycle["observed_at"], code="SESSION_LIFECYCLE_EVIDENCE_INVALID",
                field="lifecycle observed_at",
            )
            if granted_dt < active_dt:
                raise StorageError("SESSION_GRANT_TIMESTAMP_INVALID",
                                   "Grant time cannot precede the active lifecycle observation.")
            self.conn.execute(
                """INSERT INTO session_permission_grants
                   (grant_id,session_id,permission_type,scope,granted_by,granted_at,
                    grant_revision,expires_at)
                   VALUES(?,?,?,?,?,?,1,?)""",
                (grant_id, session_id, permission_type, scope, granted_by,
                 canonical_granted, canonical_expiry),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "grant_id": grant_id, "session_id": session_id,
                "permission_type": permission_type, "scope": scope,
                "grant_revision": 1, "granted_at": canonical_granted,
                "expires_at": canonical_expiry,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def revoke_session_permission_v02(
        self, *, grant_id: str, expected_revision: int,
        revoked_by: str, revoked_at: str, audit: Mapping[str, Any],
    ) -> int:
        """CAS-revoke a V0.2 grant and append its mandatory audit atomically."""
        if not isinstance(grant_id, str) or not grant_id or not isinstance(revoked_by, str) or not revoked_by:
            raise StorageError("SESSION_GRANT_INVALID", "Grant ID and revoking actor are required.")
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 1:
            raise StorageError("SESSION_GRANT_REVISION_INVALID", "Expected grant revision must be positive.")
        canonical_revoked, _ = _normalize_utc_timestamp(
            revoked_at, code="SESSION_GRANT_TIMESTAMP_INVALID", field="revoked_at"
        )
        if not isinstance(audit, Mapping):
            raise StorageError("SESSION_GRANT_AUDIT_MISMATCH", "A bound revoke audit is required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT session_id,permission_type,scope,grant_revision,granted_at
                   FROM session_permission_grants
                   WHERE grant_id=? AND revoked_at IS NULL""",
                (grant_id,),
            ).fetchone()
            if row is None:
                raise StorageError("SESSION_GRANT_NOT_ACTIVE", "Grant is missing or already revoked.")
            if row["grant_revision"] != expected_revision or row["grant_revision"] < 1:
                raise StorageError("SESSION_GRANT_REVISION_CONFLICT", "Grant revision changed or is legacy.")
            _, granted_dt = _normalize_utc_timestamp(
                row["granted_at"], code="SESSION_GRANT_TIMESTAMP_INVALID", field="granted_at"
            )
            _, revoked_dt = _normalize_utc_timestamp(
                canonical_revoked, code="SESSION_GRANT_TIMESTAMP_INVALID", field="revoked_at"
            )
            if revoked_dt < granted_dt:
                raise StorageError("SESSION_GRANT_TIMESTAMP_INVALID",
                                   "Revocation time cannot precede grant time.")
            next_revision = expected_revision + 1
            expected_target = (
                f"session:{row['session_id']}:{row['permission_type']}:{row['scope']}"
                f"#grant:{grant_id}:r{next_revision}"
            )
            if (
                audit.get("task_id") is not None or audit.get("step_id") is not None
                or audit.get("actor_type") != "core" or audit.get("actor_id") != revoked_by
                or audit.get("action") != "session.permission.revoke.v02"
                or audit.get("target_ref") != expected_target
                or audit.get("policy_decision") != "allowed"
                or audit.get("timestamp") != canonical_revoked
                or not audit.get("correlation_id")
            ):
                raise StorageError("SESSION_GRANT_AUDIT_MISMATCH",
                                   "Revoke audit must bind to the exact V0.2 grant revision.")
            changed = self.conn.execute(
                """UPDATE session_permission_grants
                   SET revoked_by=?,revoked_at=?,grant_revision=?
                   WHERE grant_id=? AND grant_revision=? AND revoked_at IS NULL""",
                (revoked_by, canonical_revoked, next_revision, grant_id, expected_revision),
            )
            if changed.rowcount != 1:
                raise StorageError("SESSION_GRANT_REVISION_CONFLICT", "Grant changed during revocation.")
            self._insert_audit(audit)
            self.conn.commit()
            return next_revision
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_active_session_permissions_v02(
        self, *, session_id: str, observed_at: str,
    ) -> list[dict[str, Any]]:
        """Return only unexpired revisioned grants for an active V0.2 session."""
        if not isinstance(session_id, str) or not session_id:
            raise StorageError("SESSION_ID_INVALID", "A session ID is required.")
        canonical_observed, _ = _normalize_utc_timestamp(
            observed_at, code="SESSION_GRANT_TIMESTAMP_INVALID", field="observed_at"
        )
        lifecycle = self.conn.execute(
            """SELECT lifecycle_state,lifecycle_revision,observed_at FROM session_lifecycle
               WHERE session_id=?""",
            (session_id,),
        ).fetchone()
        if lifecycle is None:
            raise StorageError("SESSION_LIFECYCLE_EVIDENCE_MISSING",
                               "V0.2 session lifecycle evidence is unavailable.")
        if lifecycle["lifecycle_state"] != "active" or lifecycle["lifecycle_revision"] < 1:
            return []
        if not self._session_lifecycle_record_complete(
            session_id=session_id, state=lifecycle["lifecycle_state"],
            revision=lifecycle["lifecycle_revision"], observed_at=lifecycle["observed_at"],
        ):
            raise StorageError("SESSION_LIFECYCLE_EVENT_MISSING",
                               "V0.2 grant read requires matching lifecycle event and audit evidence.")
        _, active_dt = _normalize_utc_timestamp(
            lifecycle["observed_at"], code="SESSION_LIFECYCLE_EVIDENCE_INVALID",
            field="lifecycle observed_at",
        )
        if active_dt > _normalize_utc_timestamp(
            observed_at, code="SESSION_GRANT_TIMESTAMP_INVALID", field="observed_at"
        )[1]:
            return []
        rows = self.conn.execute(
            """SELECT g.grant_id,g.permission_type,g.scope,g.grant_revision,
                      g.granted_at,g.expires_at,g.granted_by
               FROM session_permission_grants g
               WHERE g.session_id=? AND g.grant_revision=1 AND g.revoked_at IS NULL
                 AND g.expires_at IS NOT NULL AND g.expires_at>?
                 AND EXISTS (
                    SELECT 1 FROM audit_events a
                    WHERE a.task_id IS NULL AND a.step_id IS NULL
                      AND a.action='session.permission.grant.v02'
                      AND a.target_ref=('session:' || g.session_id || ':' || g.permission_type
                          || ':' || g.scope || '#grant:' || g.grant_id || ':r1')
                      AND a.actor_type='core' AND a.actor_id=g.granted_by
                      AND a.policy_decision='allowed' AND a.timestamp=g.granted_at
                 )
               ORDER BY g.permission_type,g.scope,g.grant_id""",
            (session_id, canonical_observed),
        ).fetchall()
        return [dict(row) for row in rows]

    def revoke_session_permission(
        self, *, grant_id: str, revoked_by: str, now: str,
        audit: Mapping[str, Any],
    ) -> None:
        """Revoke one active grant atomically with its mandatory audit record."""
        if not grant_id or not revoked_by:
            raise StorageError("SESSION_GRANT_INVALID", "Grant ID and revoking actor are required.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT session_id,permission_type,scope FROM session_permission_grants
                   WHERE grant_id=? AND revoked_at IS NULL""", (grant_id,)
            ).fetchone()
            if row is None:
                raise StorageError("SESSION_GRANT_NOT_ACTIVE", "Grant is missing or already revoked.")
            expected_target = f"session:{row['session_id']}:{row['permission_type']}:{row['scope']}"
            if (audit.get("task_id") is not None or audit.get("step_id") is not None
                    or audit.get("action") != "session.permission.revoke"
                    or audit.get("target_ref") != expected_target
                    or audit.get("actor_id") != revoked_by
                    or audit.get("policy_decision") != "allowed"):
                raise StorageError("SESSION_GRANT_AUDIT_MISMATCH", "Revoke audit must bind to the exact session permission.")
            changed = self.conn.execute(
                """UPDATE session_permission_grants SET revoked_by=?,revoked_at=?
                   WHERE grant_id=? AND revoked_at IS NULL""",
                (revoked_by, now, grant_id),
            )
            if changed.rowcount != 1:
                raise StorageError("SESSION_GRANT_NOT_ACTIVE", "Grant changed before revocation.")
            self._insert_audit(audit)
            self.conn.commit()
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_active_session_permissions(self, *, session_id: str) -> list[dict[str, str]]:
        """Return only current grants; callers must not accept model-supplied grants."""
        rows = self.conn.execute(
            """SELECT permission_type,scope FROM session_permission_grants
               WHERE session_id=? AND revoked_at IS NULL ORDER BY permission_type,scope""",
            (session_id,),
        ).fetchall()
        return [{"type": row["permission_type"], "scope": row["scope"]} for row in rows]

    def get_session_lifecycle_evidence(self, *, session_id: str) -> dict[str, Any]:
        """Return persisted session identity plus fail-closed V0.2 lifecycle evidence."""
        if not isinstance(session_id, str) or not session_id:
            raise StorageError("SESSION_ID_INVALID", "A session ID is required.")
        row = self.conn.execute(
            """SELECT s.session_id,s.source,s.privacy_mode,s.created_at,s.last_active_at,
                      l.lifecycle_state,l.lifecycle_revision,l.observed_at
               FROM sessions s
               LEFT JOIN session_lifecycle l ON l.session_id=s.session_id
               WHERE s.session_id=?""",
            (session_id,),
        ).fetchone()
        if row is None:
            raise StorageError("SESSION_NOT_FOUND", "Session does not exist.")
        if row["lifecycle_state"] is None:
            raise StorageError(
                "SESSION_LIFECYCLE_EVIDENCE_MISSING",
                "Session has no lifecycle side-table evidence; V0.2 must fail closed.",
            )
        if not self._session_lifecycle_record_complete(
            session_id=session_id, state=row["lifecycle_state"],
            revision=row["lifecycle_revision"], observed_at=row["observed_at"],
        ):
            raise StorageError(
                "SESSION_LIFECYCLE_EVENT_MISSING",
                "Lifecycle state lacks its matching durable event and audit record.",
            )
        return dict(row)

    def _session_lifecycle_record_complete(
        self, *, session_id: str, state: str, revision: int, observed_at: str | None,
    ) -> bool:
        """Require matching event and audit evidence for every non-legacy lifecycle revision."""
        if revision == 0:
            return state == "legacy_unknown" and observed_at is None
        if revision < 0 or state not in {"active", "closed", "expired"} or not observed_at:
            return False
        event = self.conn.execute(
            """SELECT actor_id,observed_at,to_state FROM session_lifecycle_events
               WHERE session_id=? AND lifecycle_revision=?""",
            (session_id, revision),
        ).fetchone()
        if event is None or event["to_state"] != state or event["observed_at"] != observed_at:
            return False
        target = f"session:{session_id}#lifecycle:{state}:r{revision}"
        audit = self.conn.execute(
            """SELECT 1 FROM audit_events
               WHERE task_id IS NULL AND step_id IS NULL
                 AND action='session.lifecycle.transition'
                 AND target_ref=? AND actor_type='core' AND actor_id=?
                 AND policy_decision='allowed' AND timestamp=?
               LIMIT 1""",
            (target, event["actor_id"], observed_at),
        ).fetchone()
        return audit is not None

    def create_session_v02(
        self, *, session_id: str, source: str, privacy_mode: str,
        created_at: str, observed_at: str, actor_id: str, event_id: str,
        evidence: Mapping[str, Any], audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Create a V0.2 session and activate its lifecycle in one audited transaction."""
        if not isinstance(session_id, str) or not session_id:
            raise StorageError("SESSION_ID_INVALID", "A session ID is required.")
        if not isinstance(source, str) or source not in {"desktop_text", "desktop_voice", "mobile", "api"}:
            raise StorageError("SESSION_SOURCE_INVALID", "Unknown session source.")
        if not isinstance(privacy_mode, str) or privacy_mode not in {"standard", "private", "local_only"}:
            raise StorageError("SESSION_PRIVACY_MODE_INVALID", "Unknown session privacy mode.")
        if not isinstance(actor_id, str) or not actor_id or not isinstance(event_id, str) or not event_id:
            raise StorageError("SESSION_LIFECYCLE_IDENTITY_INVALID",
                               "Lifecycle actor and event ID are required.")
        if not isinstance(evidence, Mapping) or any(not isinstance(key, str) for key in evidence):
            raise StorageError("SESSION_LIFECYCLE_EVIDENCE_INVALID",
                               "Evidence must be an object with string keys.")
        if not isinstance(audit, Mapping):
            raise StorageError("SESSION_LIFECYCLE_AUDIT_MISMATCH", "A bound audit record is required.")
        try:
            created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            observed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
            if created.tzinfo is None or observed.tzinfo is None or observed < created:
                raise ValueError("timestamps must be timezone-aware and ordered")
            evidence_json = json.dumps(
                dict(evidence), sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise StorageError("SESSION_LIFECYCLE_EVIDENCE_INVALID",
                               "Session timestamps and evidence must be valid finite JSON.") from exc
        expected_target = f"session:{session_id}#lifecycle:active:r1"
        if (
            audit.get("task_id") is not None
            or audit.get("step_id") is not None
            or audit.get("actor_type") != "core"
            or audit.get("actor_id") != actor_id
            or audit.get("action") != "session.lifecycle.transition"
            or audit.get("target_ref") != expected_target
            or audit.get("policy_decision") != "allowed"
            or audit.get("timestamp") != observed_at
            or not audit.get("correlation_id")
        ):
            raise StorageError("SESSION_LIFECYCLE_AUDIT_MISMATCH",
                               "Session creation audit must bind to the initial active transition.")

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                """INSERT INTO sessions(session_id,source,privacy_mode,created_at,last_active_at)
                   VALUES(?,?,?,?,?)""",
                (session_id, source, privacy_mode, created_at, observed_at),
            )
            changed = self.conn.execute(
                """UPDATE session_lifecycle
                   SET lifecycle_state='active',lifecycle_revision=1,observed_at=?
                   WHERE session_id=? AND lifecycle_state='legacy_unknown'
                     AND lifecycle_revision=0""",
                (observed_at, session_id),
            )
            if changed.rowcount != 1:
                raise StorageError("SESSION_LIFECYCLE_REVISION_CONFLICT",
                                   "New session could not be activated from its initial state.")
            self.conn.execute(
                """INSERT INTO session_lifecycle_events
                   (event_id,session_id,lifecycle_revision,from_state,to_state,
                    actor_id,observed_at,evidence_json)
                   VALUES(?,?,1,'legacy_unknown','active',?,?,json(?))""",
                (event_id, session_id, actor_id, observed_at, evidence_json),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "session_id": session_id,
                "source": source,
                "privacy_mode": privacy_mode,
                "lifecycle_state": "active",
                "lifecycle_revision": 1,
                "observed_at": observed_at,
                "event_id": event_id,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def transition_session_lifecycle(
        self, *, session_id: str, expected_revision: int, target_state: str,
        actor_id: str, observed_at: str, event_id: str,
        evidence: Mapping[str, Any], audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """CAS-transition a V0.2 session lifecycle with event and audit atomically."""
        if not isinstance(session_id, str) or not session_id:
            raise StorageError("SESSION_ID_INVALID", "A session ID is required.")
        if (isinstance(expected_revision, bool) or not isinstance(expected_revision, int)
                or expected_revision < 0):
            raise StorageError("SESSION_LIFECYCLE_REVISION_INVALID",
                               "Expected lifecycle revision must be a non-negative integer.")
        if not isinstance(target_state, str) or target_state not in {"active", "closed", "expired"}:
            raise StorageError("SESSION_LIFECYCLE_STATE_INVALID", "Unknown target lifecycle state.")
        if not isinstance(actor_id, str) or not actor_id or not isinstance(event_id, str) or not event_id:
            raise StorageError("SESSION_LIFECYCLE_IDENTITY_INVALID",
                               "Lifecycle actor and event ID are required.")
        if not isinstance(evidence, Mapping) or any(not isinstance(key, str) for key in evidence):
            raise StorageError("SESSION_LIFECYCLE_EVIDENCE_INVALID",
                               "Evidence must be an object with string keys.")
        if not isinstance(audit, Mapping):
            raise StorageError("SESSION_LIFECYCLE_AUDIT_MISMATCH", "A bound audit record is required.")
        try:
            parsed_observation = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
            if parsed_observation.tzinfo is None:
                raise ValueError("timezone required")
            evidence_json = json.dumps(
                dict(evidence), sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise StorageError("SESSION_LIFECYCLE_EVIDENCE_INVALID",
                               "Observation must be timezone-aware and evidence must be finite JSON.") from exc
        expected_target = (
            f"session:{session_id}#lifecycle:{target_state}:r{expected_revision + 1}"
        )
        if (
            audit.get("task_id") is not None
            or audit.get("step_id") is not None
            or audit.get("actor_type") != "core"
            or audit.get("actor_id") != actor_id
            or audit.get("action") != "session.lifecycle.transition"
            or audit.get("target_ref") != expected_target
            or audit.get("policy_decision") != "allowed"
            or audit.get("timestamp") != observed_at
            or not audit.get("correlation_id")
        ):
            raise StorageError("SESSION_LIFECYCLE_AUDIT_MISMATCH",
                               "Lifecycle audit must bind to the exact transition and observation.")

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT lifecycle_state,lifecycle_revision
                   FROM session_lifecycle WHERE session_id=?""",
                (session_id,),
            ).fetchone()
            if row is None:
                exists = self.conn.execute(
                    "SELECT 1 FROM sessions WHERE session_id=?", (session_id,)
                ).fetchone()
                code = "SESSION_LIFECYCLE_EVIDENCE_MISSING" if exists else "SESSION_NOT_FOUND"
                raise StorageError(code, "Session lifecycle evidence is unavailable.")
            if not self._session_lifecycle_record_complete(
                session_id=session_id, state=row["lifecycle_state"],
                revision=row["lifecycle_revision"],
                observed_at=self.conn.execute(
                    "SELECT observed_at FROM session_lifecycle WHERE session_id=?", (session_id,)
                ).fetchone()["observed_at"],
            ):
                raise StorageError("SESSION_LIFECYCLE_EVENT_MISSING",
                                   "Current lifecycle state lacks matching event and audit evidence.")
            if row["lifecycle_revision"] != expected_revision:
                raise StorageError("SESSION_LIFECYCLE_REVISION_CONFLICT",
                                   "Session lifecycle revision changed.")
            from_state = row["lifecycle_state"]
            allowed = (
                (from_state == "legacy_unknown" and target_state == "active")
                or (from_state == "active" and target_state in {"closed", "expired"})
            )
            if not allowed:
                raise StorageError("SESSION_LIFECYCLE_TRANSITION_INVALID",
                                   "Lifecycle transition is not permitted.")
            next_revision = expected_revision + 1
            changed = self.conn.execute(
                """UPDATE session_lifecycle
                   SET lifecycle_state=?,lifecycle_revision=?,observed_at=?
                   WHERE session_id=? AND lifecycle_revision=? AND lifecycle_state=?""",
                (target_state, next_revision, observed_at, session_id,
                 expected_revision, from_state),
            )
            if changed.rowcount != 1:
                raise StorageError("SESSION_LIFECYCLE_REVISION_CONFLICT",
                                   "Session lifecycle changed during transition.")
            self.conn.execute(
                """INSERT INTO session_lifecycle_events
                   (event_id,session_id,lifecycle_revision,from_state,to_state,
                    actor_id,observed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,json(?))""",
                (event_id, session_id, next_revision, from_state, target_state,
                 actor_id, observed_at, evidence_json),
            )
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "session_id": session_id,
                "lifecycle_state": target_state,
                "lifecycle_revision": next_revision,
                "observed_at": observed_at,
                "event_id": event_id,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_step_proposal_evidence(self, *, step_id: str) -> dict[str, Any]:
        """Read the current step proposal and clearly distinguish legacy revision zero."""
        if not isinstance(step_id, str) or not step_id:
            raise StorageError("TASK_STEP_ID_INVALID", "A step ID is required.")
        row = self.conn.execute(
            """SELECT s.step_id,s.task_id,s.ordinal,s.skill_id,s.skill_version,s.status,
                      s.input_json,s.idempotency_key,s.proposal_revision,s.updated_at,
                      r.session_id
               FROM task_steps s
               JOIN tasks t ON t.task_id=s.task_id
               JOIN requests r ON r.request_id=t.request_id
               WHERE s.step_id=?""",
            (step_id,),
        ).fetchone()
        if row is None:
            raise StorageError("TASK_STEP_NOT_FOUND", "Task step does not exist.")
        input_value = json.loads(row["input_json"])
        if not isinstance(input_value, dict) or any(not isinstance(key, str) for key in input_value):
            raise StorageError("TASK_STEP_PROPOSAL_CORRUPT",
                               "Persisted step input is not a JSON object.")
        proposal = {
            "step_id": row["step_id"],
            "task_id": row["task_id"],
            "session_id": row["session_id"],
            "ordinal": row["ordinal"],
            "skill_id": row["skill_id"],
            "skill_version": row["skill_version"],
            "input": input_value,
            "idempotency_key": row["idempotency_key"],
            "proposal_revision": row["proposal_revision"],
            "proposal_status": "versioned" if row["proposal_revision"] >= 1 else "legacy_unversioned",
            "step_status": row["status"],
            "updated_at": row["updated_at"],
        }
        proposal["proposal_digest"] = sha256_digest({
            "skill_id": proposal["skill_id"],
            "skill_version": proposal["skill_version"],
            "input": proposal["input"],
            "idempotency_key": proposal["idempotency_key"],
        })
        return proposal

    def replace_step_proposal_v02(
        self, *, step_id: str, expected_revision: int,
        skill_id: str, skill_version: str, input_value: Mapping[str, Any],
        idempotency_key: str, updated_at: str,
        event: Mapping[str, Any], audit: Mapping[str, Any],
    ) -> dict[str, Any]:
        """CAS-replace a pre-execution proposal with matching task event and audit."""
        if not isinstance(step_id, str) or not step_id:
            raise StorageError("TASK_STEP_ID_INVALID", "A step ID is required.")
        if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 0:
            raise StorageError("TASK_STEP_PROPOSAL_REVISION_INVALID",
                               "Expected proposal revision must be a non-negative integer.")
        if any(not isinstance(value, str) or not value for value in
               (skill_id, skill_version, idempotency_key)):
            raise StorageError("TASK_STEP_PROPOSAL_INVALID",
                               "Skill identity and idempotency key are required.")
        if not isinstance(input_value, Mapping) or any(not isinstance(key, str) for key in input_value):
            raise StorageError("TASK_STEP_PROPOSAL_INVALID", "Proposal input must be an object with string keys.")
        if (not isinstance(event, Mapping) or not isinstance(event.get("payload"), Mapping)
                or not isinstance(event.get("actor"), Mapping) or not isinstance(audit, Mapping)):
            raise StorageError("TASK_STEP_PROPOSAL_AUDIT_MISMATCH",
                               "A matching task event and audit record are required.")
        canonical_updated_at, _ = _normalize_utc_timestamp(
            updated_at, code="TASK_STEP_PROPOSAL_TIMESTAMP_INVALID", field="updated_at"
        )
        try:
            input_json = json.dumps(
                dict(input_value), sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise StorageError("TASK_STEP_PROPOSAL_INVALID",
                               "Proposal input must contain finite JSON values.") from exc
        proposal_digest = sha256_digest({
            "skill_id": skill_id, "skill_version": skill_version,
            "input": dict(input_value), "idempotency_key": idempotency_key,
        })

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                """SELECT task_id,status,proposal_revision
                   FROM task_steps WHERE step_id=?""",
                (step_id,),
            ).fetchone()
            if row is None:
                raise StorageError("TASK_STEP_NOT_FOUND", "Task step does not exist.")
            if row["proposal_revision"] != expected_revision:
                raise StorageError("TASK_STEP_PROPOSAL_REVISION_CONFLICT",
                                   "Step proposal revision changed.")
            if row["status"] not in {"pending", "ready"}:
                raise StorageError("TASK_STEP_PROPOSAL_LOCKED",
                                   "A step proposal cannot change after execution has started.")
            next_revision = expected_revision + 1
            task_id = row["task_id"]
            correlation_id = event.get("correlation_id")
            actor = event.get("actor")
            expected_target = f"task-step:{step_id}#proposal:r{next_revision}"
            if (
                event.get("task_id") != task_id or event.get("step_id") != step_id
                or event.get("event_type") != "task.step.proposal_replaced"
                or event.get("timestamp") != canonical_updated_at
                or not isinstance(actor, Mapping) or actor.get("type") != "core"
                or actor.get("id") != audit.get("actor_id")
                or set(event.get("payload", {})) != {"proposal_revision", "proposal_digest"}
                or event.get("payload", {}).get("proposal_revision") != next_revision
                or event.get("payload", {}).get("proposal_digest") != proposal_digest
                or audit.get("task_id") != task_id or audit.get("step_id") != step_id
                or audit.get("actor_type") != "core"
                or audit.get("actor_id") != actor.get("id")
                or audit.get("action") != "task.step.proposal.replace.v02"
                or audit.get("target_ref") != expected_target
                or audit.get("policy_decision") != "allowed"
                or audit.get("timestamp") != canonical_updated_at
                or audit.get("correlation_id") != correlation_id
            ):
                raise StorageError("TASK_STEP_PROPOSAL_AUDIT_MISMATCH",
                                   "Proposal event and audit must bind to the exact new proposal revision.")
            changed = self.conn.execute(
                """UPDATE task_steps
                   SET skill_id=?,skill_version=?,input_json=json(?),idempotency_key=?,
                       proposal_revision=?,updated_at=?
                   WHERE step_id=? AND proposal_revision=? AND status IN ('pending','ready')""",
                (skill_id, skill_version, input_json, idempotency_key,
                 next_revision, canonical_updated_at, step_id, expected_revision),
            )
            if changed.rowcount != 1:
                raise StorageError("TASK_STEP_PROPOSAL_REVISION_CONFLICT",
                                   "Step proposal changed or entered execution.")
            self._insert_task_event(event, task_id)
            self._insert_audit(audit)
            self.conn.commit()
            return {
                "step_id": step_id, "task_id": task_id,
                "proposal_revision": next_revision,
                "proposal_digest": proposal_digest,
                "updated_at": canonical_updated_at,
            }
        except Exception:
            if self.conn.in_transaction:
                self.conn.rollback()
            raise

    def get_enabled_skill_manifest(self, *, skill_id: str, skill_version: str) -> dict[str, Any] | None:
        """Resolve only explicitly enabled and verified registry entries."""
        row = self.conn.execute(
            """SELECT manifest_json FROM skill_registry
               WHERE skill_id=? AND skill_version=?
                 AND lifecycle_status='enabled' AND verification_status='verified'""",
            (skill_id, skill_version),
        ).fetchone()
        return json.loads(row["manifest_json"]) if row else None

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
