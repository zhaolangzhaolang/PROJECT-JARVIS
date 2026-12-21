"""Local SQLite persistence for portable decision reconciliation audit history.

This is a local durability prototype, not an independent anti-rollback anchor.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from contextlib import closing
from pathlib import Path

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history import (
    verify_governance_decision_reconciliation_lifecycle_audit_history,
    GovernanceDecisionReconciliationLifecycleAuditHistoryError,
)

SQLITE_AUDIT_HISTORY_SCHEMA_VERSION = "0.1"
SQLITE_AUDIT_HISTORY_EVENT_FORMAT = "jarvis-governance-decision-reconciliation-lifecycle-audit-history-store-event"


class SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(RuntimeError):
    """SQLite governance audit history persistence error."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _valid_time(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


class SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryStore:
    """Persist verified portable audit histories with transactional generation CAS."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        self._initialize()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=self.busy_timeout_ms / 1000,
                               isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        conn.execute("PRAGMA synchronous=FULL")
        mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
        if str(mode).lower() != "delete" or conn.execute("PRAGMA synchronous").fetchone()[0] != 2:
            conn.close()
            raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(
                "SQLite durability settings unavailable"
            )
        return conn

    def _initialize(self):
        with closing(self._connect()) as conn:
            if conn.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("SQLite integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_decision_reconciliation_audit_history (
                stream_id TEXT PRIMARY KEY,
                generation INTEGER NOT NULL CHECK(generation >= 1),
                history_payload BLOB NOT NULL,
                history_digest TEXT NOT NULL,
                head_event_digest TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_decision_reconciliation_audit_history_events (
                stream_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                previous_event_digest TEXT,
                event_json TEXT NOT NULL,
                event_digest TEXT NOT NULL,
                PRIMARY KEY(stream_id, sequence)
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_decision_reconciliation_audit_history_events_no_update
                BEFORE UPDATE ON governance_decision_reconciliation_audit_history_events
                BEGIN SELECT RAISE(ABORT, 'append-only audit history events'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_decision_reconciliation_audit_history_events_no_delete
                BEFORE DELETE ON governance_decision_reconciliation_audit_history_events
                BEGIN SELECT RAISE(ABORT, 'append-only audit history events'); END""")
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            if tables != ["governance_decision_reconciliation_audit_history", "governance_decision_reconciliation_audit_history_events"]:
                raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("unexpected audit history schema")
            triggers = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")]
            if triggers != ["governance_decision_reconciliation_audit_history_events_no_delete",
                            "governance_decision_reconciliation_audit_history_events_no_update"]:
                raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("append-only triggers missing")

    def append(self, history_payload: bytes, *, expected_generation: int,
               updated_at: str) -> dict:
        """Append exactly one generation; CAS and history-prefix checks run in one transaction."""
        if type(expected_generation) is not int or expected_generation < 0:
            raise ValueError("expected_generation must be a non-negative integer")
        if not _valid_time(updated_at):
            raise ValueError("updated_at must be timezone-aware ISO-8601")
        try:
            verified = verify_governance_decision_reconciliation_lifecycle_audit_history(history_payload)
            decoded = json.loads(history_payload.decode("utf-8"))
        except (GovernanceDecisionReconciliationLifecycleAuditHistoryError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("history payload failed verification") from exc
        stream_id = verified["stream_id"]
        generation = verified["entry_count"]
        head = verified["history_head"]
        history_digest = verified["history_digest"]
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM governance_decision_reconciliation_audit_history WHERE stream_id=?",
                    (stream_id,),
                ).fetchone()
                current_generation = 0 if row is None else row["generation"]
                if current_generation != expected_generation:
                    raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("history generation conflict")
                if generation != expected_generation + 1:
                    raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(
                        "append must add exactly one generation"
                    )
                if row is not None:
                    stored_payload = bytes(row["history_payload"])
                    try:
                        stored_verified = verify_governance_decision_reconciliation_lifecycle_audit_history(
                            stored_payload
                        )
                        previous = json.loads(stored_payload.decode("utf-8"))
                    except (GovernanceDecisionReconciliationLifecycleAuditHistoryError,
                            UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(
                            "stored history failed verification"
                        ) from exc
                    if (stored_verified["stream_id"] != stream_id
                            or stored_verified["entry_count"] != current_generation
                            or stored_verified["history_digest"] != row["history_digest"]
                            or stored_verified["history_head"] != row["head_event_digest"]):
                        raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(
                            "stored history snapshot binding mismatch"
                        )
                    if decoded["entries"][:-1] != previous["entries"]:
                        raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(
                            "new history does not preserve exact stored prefix"
                        )
                    previous_event = conn.execute(
                        """SELECT event_digest FROM governance_decision_reconciliation_audit_history_events
                           WHERE stream_id=? ORDER BY sequence DESC LIMIT 1""",
                        (stream_id,),
                    ).fetchone()
                    if previous_event is None:
                        raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError(
                            "stored history event chain is missing"
                        )
                    previous_head = previous_event["event_digest"]
                else:
                    if decoded["entries"][0]["generation"] != 1:
                        raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("initial history must start at generation one")
                    previous_head = None
                event_body = {
                    "format": SQLITE_AUDIT_HISTORY_EVENT_FORMAT,
                    "schema_version": SQLITE_AUDIT_HISTORY_SCHEMA_VERSION,
                    "stream_id": stream_id,
                    "sequence": generation,
                    "previous_store_event_digest": previous_head,
                    "history_digest": history_digest,
                    "history_head_event_digest": head,
                    "updated_at": updated_at,
                }
                event_digest = _digest(event_body)
                event = {**event_body, "event_digest": event_digest}
                if row is None:
                    conn.execute("INSERT INTO governance_decision_reconciliation_audit_history VALUES (?,?,?,?,?,?)",
                                 (stream_id, generation, history_payload, history_digest, head, updated_at))
                else:
                    conn.execute("""UPDATE governance_decision_reconciliation_audit_history
                        SET generation=?,history_payload=?,history_digest=?,head_event_digest=?,updated_at=?
                        WHERE stream_id=? AND generation=?""",
                        (generation, history_payload, history_digest, head, updated_at,
                         stream_id, expected_generation))
                    if conn.execute("SELECT changes()").fetchone()[0] != 1:
                        raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("history CAS failed")
                conn.execute("INSERT INTO governance_decision_reconciliation_audit_history_events VALUES (?,?,?,?,?)",
                             (stream_id, generation, previous_head, canonical_json(event), event_digest))
                conn.execute("COMMIT")
                return {
                    "stream_id": stream_id, "generation": generation,
                    "history_digest": history_digest, "history_head": head,
                    "store_event_digest": event_digest, "updated_at": updated_at,
                }
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def get(self, stream_id: str) -> dict | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM governance_decision_reconciliation_audit_history WHERE stream_id=?",
                               (stream_id,)).fetchone()
        if row is None:
            return None
        payload = bytes(row["history_payload"])
        try:
            verified = verify_governance_decision_reconciliation_lifecycle_audit_history(payload)
        except GovernanceDecisionReconciliationLifecycleAuditHistoryError as exc:
            raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("stored history is invalid") from exc
        if (verified["stream_id"] != stream_id or verified["entry_count"] != row["generation"]
                or verified["history_digest"] != row["history_digest"]
                or verified["history_head"] != row["head_event_digest"]):
            raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("stored snapshot binding mismatch")
        return {
            "stream_id": stream_id, "generation": row["generation"],
            "history_payload": payload, "history_digest": row["history_digest"],
            "history_head": row["head_event_digest"], "updated_at": row["updated_at"],
        }

    def verify_event_history(self, stream_id: str) -> bool:
        record = self.get(stream_id)
        if record is None:
            return False
        with closing(self._connect()) as conn:
            rows = conn.execute("""SELECT sequence,previous_event_digest,event_json,event_digest
                FROM governance_decision_reconciliation_audit_history_events WHERE stream_id=? ORDER BY sequence""",
                (stream_id,)).fetchall()
        previous = None
        final = None
        for sequence, row in enumerate(rows, 1):
            try:
                event = json.loads(row["event_json"])
                if (not isinstance(event, dict) or set(event) != {
                    "format","schema_version","stream_id","sequence","previous_store_event_digest",
                    "history_digest","history_head_event_digest","updated_at","event_digest"}
                    or canonical_json(event) != row["event_json"]
                    or event["format"] != SQLITE_AUDIT_HISTORY_EVENT_FORMAT
                    or event["schema_version"] != SQLITE_AUDIT_HISTORY_SCHEMA_VERSION
                    or event["stream_id"] != stream_id
                    or type(event["sequence"]) is not int or event["sequence"] != sequence
                    or event["event_digest"] != row["event_digest"]
                    or not _valid_time(event["updated_at"])
                    or row["sequence"] != sequence or event["previous_store_event_digest"] != previous
                    or row["previous_event_digest"] != previous or _digest(
                        {key:value for key,value in event.items() if key != "event_digest"}
                    ) != row["event_digest"]):
                    return False
                previous = row["event_digest"]
                final = event
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                return False
        return bool(rows) and len(rows) == record["generation"] and final is not None and (
            final["history_digest"] == record["history_digest"]
            and final["history_head_event_digest"] == record["history_head"]
            and final["updated_at"] == record["updated_at"]
        )

    def read_history(self, stream_id: str) -> dict:
        record = self.get(stream_id)
        if record is None:
            raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("unknown audit history stream")
        if not self.verify_event_history(stream_id):
            raise SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError("store event history invalid")
        return verify_governance_decision_reconciliation_lifecycle_audit_history(record["history_payload"])

    def audit(self, stream_id: str) -> dict:
        record = self.get(stream_id)
        return {
            "stream_id": stream_id, "exists": record is not None,
            "history_valid": record is not None and self.verify_event_history(stream_id),
            "generation": None if record is None else record["generation"],
            "limitations": [
                "local SQLite prototype; full-file rewrite, deletion, or backup rollback is not prevented",
                "append-only triggers and unkeyed hashes are not an independent trust anchor",
                "updated_at is caller supplied and not a trusted timestamp",
                "no external custody, freshness, history completeness, source selection, recovery authorization, or execution",
            ],
        }
