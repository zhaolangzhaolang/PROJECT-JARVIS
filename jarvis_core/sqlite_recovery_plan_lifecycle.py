"""Local, one-shot lifecycle tracking for exported recovery-plan snapshots.

This prototype records registration/consumption/invalidation only. It never
executes a recovery action or calls a provider. SQLite is not an independent
anti-rollback trust boundary; full-file rewrite or restoration can erase state.
"""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

from jarvis_core.monotonic_reference import ReferenceConflict, ReferenceRejected
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_plan_bundle import import_recovery_plan_bundle


class RecoveryPlanLifecycleError(RuntimeError):
    """The local recovery-plan lifecycle store is unavailable or invalid."""


class RecoveryPlanLifecycleState(str, Enum):
    REGISTERED = "registered"
    CONSUMED = "consumed"
    INVALIDATED = "invalidated"


@dataclass(frozen=True)
class RecoveryPlanLifecycleRecord:
    lifecycle_id: str
    plan_digest: str
    bundle: bytes
    state: RecoveryPlanLifecycleState
    state_version: int
    registered_at: str
    updated_at: str


def _timestamp(value: str | None) -> str:
    if value is None:
        value = datetime.now().astimezone().isoformat()
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("timestamp must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value


def _event_digest(event: dict) -> str:
    return sha256_digest(canonical_json(event).encode("utf-8"))


class SQLiteRecoveryPlanLifecycleStore:
    """SQLite-backed local CAS lifecycle; consuming a plan does not execute it."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryPlanLifecycleError("lifecycle store initialization failed") from exc

    def _connect(self):
        conn = sqlite3.connect(
            self.path, timeout=self.busy_timeout_ms / 1000, isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            conn.execute("PRAGMA synchronous=FULL")
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            synchronous = conn.execute("PRAGMA synchronous").fetchone()[0]
            if str(mode).lower() != "delete" or synchronous != 2:
                raise RecoveryPlanLifecycleError("requested SQLite durability settings unavailable")
            return conn
        except BaseException:
            conn.close()
            raise

    def _initialize(self) -> None:
        with closing(self._connect()) as conn:
            check = conn.execute("PRAGMA quick_check(1)").fetchone()
            if check is None or check[0] != "ok":
                raise RecoveryPlanLifecycleError("SQLite integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS recovery_plan_lifecycle (
                plan_digest TEXT NOT NULL PRIMARY KEY,
                lifecycle_id TEXT NOT NULL UNIQUE,
                bundle BLOB NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('registered','consumed','invalidated')),
                state_version INTEGER NOT NULL CHECK (state_version >= 1),
                registered_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS recovery_plan_lifecycle_events (
                lifecycle_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK (sequence >= 1),
                previous_event_digest TEXT,
                event_json TEXT NOT NULL,
                event_digest TEXT NOT NULL,
                PRIMARY KEY (lifecycle_id, sequence)
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS lifecycle_events_no_update
                BEFORE UPDATE ON recovery_plan_lifecycle_events
                BEGIN SELECT RAISE(ABORT, 'append-only lifecycle events'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS lifecycle_events_no_delete
                BEFORE DELETE ON recovery_plan_lifecycle_events
                BEGIN SELECT RAISE(ABORT, 'append-only lifecycle events'); END""")
            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            if [row["name"] for row in tables] != [
                "recovery_plan_lifecycle", "recovery_plan_lifecycle_events",
            ]:
                raise RecoveryPlanLifecycleError("unexpected lifecycle schema objects")
            triggers = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name"
            ).fetchall()
            if [row["name"] for row in triggers] != [
                "lifecycle_events_no_delete", "lifecycle_events_no_update",
            ]:
                raise RecoveryPlanLifecycleError("lifecycle append-only triggers are missing or unexpected")
            columns = conn.execute("PRAGMA table_info(recovery_plan_lifecycle)").fetchall()
            expected = [
                ("plan_digest", "TEXT", 1, 1), ("lifecycle_id", "TEXT", 1, 0),
                ("bundle", "BLOB", 1, 0), ("state", "TEXT", 1, 0),
                ("state_version", "INTEGER", 1, 0), ("registered_at", "TEXT", 1, 0),
                ("updated_at", "TEXT", 1, 0),
            ]
            actual = [(r["name"], r["type"].upper(), r["notnull"], r["pk"]) for r in columns]
            if actual != expected:
                raise RecoveryPlanLifecycleError("lifecycle table schema mismatch")

    def _append_event(self, conn, lifecycle_id: str, sequence: int,
                      previous_digest: str | None, event_type: str,
                      plan_digest: str, state_version: int, occurred_at: str) -> None:
        payload = {
            "lifecycle_id": lifecycle_id,
            "sequence": sequence,
            "previous_event_digest": previous_digest,
            "event_type": event_type,
            "plan_digest": plan_digest,
            "state_version": state_version,
            "occurred_at": occurred_at,
        }
        digest = _event_digest(payload)
        conn.execute(
            "INSERT INTO recovery_plan_lifecycle_events VALUES (?, ?, ?, ?, ?)",
            (lifecycle_id, sequence, previous_digest, canonical_json(payload), digest),
        )

    def _record(self, row) -> RecoveryPlanLifecycleRecord:
        bundle = bytes(row["bundle"])
        imported = import_recovery_plan_bundle(bundle)
        if imported.plan_digest != row["plan_digest"]:
            raise RecoveryPlanLifecycleError("stored plan digest does not match bundle")
        return RecoveryPlanLifecycleRecord(
            lifecycle_id=row["lifecycle_id"], plan_digest=row["plan_digest"],
            bundle=bundle, state=RecoveryPlanLifecycleState(row["state"]),
            state_version=row["state_version"], registered_at=row["registered_at"],
            updated_at=row["updated_at"],
        )

    def get(self, plan_digest: str) -> RecoveryPlanLifecycleRecord | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM recovery_plan_lifecycle WHERE plan_digest=?", (plan_digest,),
            ).fetchone()
            return None if row is None else self._record(row)

    def register(self, bundle: bytes, *, registered_at: str | None = None) -> RecoveryPlanLifecycleRecord:
        imported = import_recovery_plan_bundle(bundle)
        timestamp = _timestamp(registered_at)
        digest = imported.plan_digest
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM recovery_plan_lifecycle WHERE plan_digest=?", (digest,),
                ).fetchone()
                if row is not None:
                    if bytes(row["bundle"]) != bundle:
                        raise ReferenceConflict("same plan digest has a different canonical bundle")
                    conn.commit()
                    return self._record(row)
                lifecycle_id = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO recovery_plan_lifecycle VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (digest, lifecycle_id, bundle, RecoveryPlanLifecycleState.REGISTERED.value,
                     1, timestamp, timestamp),
                )
                self._append_event(conn, lifecycle_id, 1, None, "registered", digest, 1, timestamp)
                row = conn.execute(
                    "SELECT * FROM recovery_plan_lifecycle WHERE plan_digest=?", (digest,),
                ).fetchone()
                conn.commit()
                return self._record(row)
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryPlanLifecycleError("plan registration failed") from exc

    def _transition(self, plan_digest: str, *, expected_version: int,
                    current_plan_digest: str, target: RecoveryPlanLifecycleState,
                    occurred_at: str | None) -> RecoveryPlanLifecycleRecord:
        if type(expected_version) is not int or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        if current_plan_digest != plan_digest:
            raise ReferenceConflict("current plan snapshot does not match registered plan")
        timestamp = _timestamp(occurred_at)
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM recovery_plan_lifecycle WHERE plan_digest=?", (plan_digest,),
                ).fetchone()
                if row is None:
                    raise ReferenceRejected("unknown recovery plan lifecycle")
                record = self._record(row)
                if record.state_version != expected_version:
                    raise ReferenceConflict("recovery plan lifecycle version changed")
                if record.state is not RecoveryPlanLifecycleState.REGISTERED:
                    raise ReferenceConflict("recovery plan is already terminal")
                next_version = expected_version + 1
                conn.execute(
                    "UPDATE recovery_plan_lifecycle SET state=?, state_version=?, updated_at=? "
                    "WHERE plan_digest=? AND state_version=?",
                    (target.value, next_version, timestamp, plan_digest, expected_version),
                )
                if conn.execute("SELECT changes()").fetchone()[0] != 1:
                    raise ReferenceConflict("recovery plan lifecycle compare-and-set failed")
                event_row = conn.execute(
                    "SELECT sequence, event_digest FROM recovery_plan_lifecycle_events "
                    "WHERE lifecycle_id=? ORDER BY sequence DESC LIMIT 1",
                    (record.lifecycle_id,),
                ).fetchone()
                self._append_event(
                    conn, record.lifecycle_id, event_row["sequence"] + 1,
                    event_row["event_digest"], target.value, plan_digest, next_version, timestamp,
                )
                updated = conn.execute(
                    "SELECT * FROM recovery_plan_lifecycle WHERE plan_digest=?", (plan_digest,),
                ).fetchone()
                conn.commit()
                return self._record(updated)
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryPlanLifecycleError("plan lifecycle transition failed") from exc

    def consume(self, plan_digest: str, *, expected_version: int,
                current_plan_digest: str, consumed_at: str | None = None) -> RecoveryPlanLifecycleRecord:
        """Mark a plan claimed exactly once; this does not run its proposed action."""
        return self._transition(
            plan_digest, expected_version=expected_version,
            current_plan_digest=current_plan_digest,
            target=RecoveryPlanLifecycleState.CONSUMED, occurred_at=consumed_at,
        )

    def invalidate(self, plan_digest: str, *, expected_version: int,
                   current_plan_digest: str, invalidated_at: str | None = None) -> RecoveryPlanLifecycleRecord:
        """Mark a registered snapshot stale; no recovery action is performed."""
        return self._transition(
            plan_digest, expected_version=expected_version,
            current_plan_digest=current_plan_digest,
            target=RecoveryPlanLifecycleState.INVALIDATED, occurred_at=invalidated_at,
        )

    def verify_event_history(self, plan_digest: str) -> bool:
        """Verify the complete local event sequence and its agreement with state.

        This detects missing/reordered/edited retained events relative to the
        current SQLite rows. It cannot detect a coordinated rewrite of every
        row, trigger, and digest, nor restoration of an older database image.
        """
        import json

        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN")
                state = conn.execute(
                    "SELECT * FROM recovery_plan_lifecycle WHERE plan_digest=?",
                    (plan_digest,),
                ).fetchone()
                if state is None:
                    conn.rollback()
                    return False
                record = self._record(state)
                rows = conn.execute(
                    "SELECT sequence, previous_event_digest, event_json, event_digest "
                    "FROM recovery_plan_lifecycle_events WHERE lifecycle_id=? ORDER BY sequence",
                    (record.lifecycle_id,),
                ).fetchall()
                conn.commit()
        except (sqlite3.Error, RecoveryPlanLifecycleError, ValueError, TypeError):
            return False

        previous = None
        final_payload = None
        for expected_sequence, row in enumerate(rows, start=1):
            try:
                payload = json.loads(row["event_json"])
                if (
                    not isinstance(payload, dict)
                    or set(payload) != {
                        "lifecycle_id", "sequence", "previous_event_digest",
                        "event_type", "plan_digest", "state_version", "occurred_at",
                    }
                    or canonical_json(payload) != row["event_json"]
                    or type(payload["sequence"]) is not int
                    or payload["sequence"] != expected_sequence
                    or type(payload["state_version"]) is not int
                    or payload["state_version"] != expected_sequence
                    or payload["lifecycle_id"] != record.lifecycle_id
                    or payload["plan_digest"] != plan_digest
                    or payload["previous_event_digest"] != previous
                    or row["sequence"] != expected_sequence
                    or row["previous_event_digest"] != previous
                    or not isinstance(payload["occurred_at"], str)
                    or _timestamp(payload["occurred_at"]) != payload["occurred_at"]
                    or _event_digest(payload) != row["event_digest"]
                ):
                    return False
                if expected_sequence == 1 and payload["event_type"] != "registered":
                    return False
                if expected_sequence > 1 and payload["event_type"] not in {
                    RecoveryPlanLifecycleState.CONSUMED.value,
                    RecoveryPlanLifecycleState.INVALIDATED.value,
                }:
                    return False
                previous = row["event_digest"]
                final_payload = payload
            except (TypeError, ValueError, KeyError):
                return False

        if not rows or len(rows) != record.state_version or final_payload is None:
            return False
        return (
            final_payload["state_version"] == record.state_version
            and final_payload["event_type"] == record.state.value
            and final_payload["occurred_at"] == record.updated_at
            and rows[0]["sequence"] == 1
            and json.loads(rows[0]["event_json"])["occurred_at"] == record.registered_at
            and record.state_version in (1, 2)
            and (record.state is RecoveryPlanLifecycleState.REGISTERED) == (record.state_version == 1)
        )


    def export_event_history_chain(self, plan_digest: str) -> dict:
        """Export a verified lifecycle event chain for caller-managed external pinning."""
        import json
        from jarvis_core.retained_history_chain import build_retained_history_chain, retained_history_chain_head

        if not self.verify_event_history(plan_digest):
            raise RecoveryPlanLifecycleError("lifecycle event history failed verification")
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN")
                state = conn.execute(
                    "SELECT lifecycle_id, plan_digest, state, state_version, registered_at, updated_at "
                    "FROM recovery_plan_lifecycle WHERE plan_digest=?", (plan_digest,),
                ).fetchone()
                if state is None:
                    conn.rollback()
                    raise RecoveryPlanLifecycleError("unknown lifecycle plan digest")
                rows = conn.execute(
                    "SELECT event_json FROM recovery_plan_lifecycle_events WHERE lifecycle_id=? ORDER BY sequence",
                    (state["lifecycle_id"],),
                ).fetchall()
                conn.commit()
            chain = build_retained_history_chain([json.loads(row["event_json"]) for row in rows])
            return {
                "schema_version": "0.1", "plan_digest": state["plan_digest"],
                "lifecycle_id": state["lifecycle_id"], "state": state["state"],
                "state_version": state["state_version"], "registered_at": state["registered_at"],
                "updated_at": state["updated_at"], "chain": chain,
                "head_digest": retained_history_chain_head(chain),
            }
        except (sqlite3.Error, OSError, ValueError, TypeError) as exc:
            if isinstance(exc, RecoveryPlanLifecycleError):
                raise
            raise RecoveryPlanLifecycleError("lifecycle chain export failed") from exc
