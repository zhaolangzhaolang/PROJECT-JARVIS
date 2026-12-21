"""Durable SQLite adapter for the evidence-key rotation journal.

The adapter is a durable local journal only. It is NOT an independent rollback
pin or checkpoint Anchor. Keep those in separately administered trust stores.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from jarvis_core.evidence_key_rotation_journal import (
    EvidenceKeyRotationJournal, PendingRotation, RotationJournalError,
    RotationJournalEvent, RotationJournalHead, RotationJournalState,
    _event_digest,
)


class SQLiteEvidenceKeyRotationJournalError(RotationJournalError):
    """SQLite journal persistence, integrity, or concurrency failure."""


class SQLiteEvidenceKeyRotationJournal(EvidenceKeyRotationJournal):
    """Single-host SQLite journal with atomic event/projection/head commits."""

    SCHEMA_VERSION = 1

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or not 1 <= busy_timeout_ms <= 60000:
            raise SQLiteEvidenceKeyRotationJournalError("busy timeout must be 1..60000 ms")
        # Resolve the caller's working-directory dependency once. Every later
        # operation opens a fresh connection and must keep addressing the same
        # database even if the process changes its current directory.
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise SQLiteEvidenceKeyRotationJournalError(
                "SQLite journal initialization failed") from exc

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=self.busy_timeout_ms / 1000,
                               isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise SQLiteEvidenceKeyRotationJournalError(
                    "SQLite foreign keys unavailable")
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            conn.execute("PRAGMA synchronous=FULL")
            if conn.execute("PRAGMA synchronous").fetchone()[0] != 2:
                raise SQLiteEvidenceKeyRotationJournalError(
                    "SQLite FULL synchronous mode unavailable")
            return conn
        except Exception:
            conn.close()
            raise

    def _initialize(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            # DELETE mode avoids a second WAL/SHM artifact in this first adapter.
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if str(mode).lower() != "delete":
                raise SQLiteEvidenceKeyRotationJournalError("SQLite DELETE journal mode unavailable")
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("""CREATE TABLE IF NOT EXISTS rotation_journal_meta(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    schema_version INTEGER NOT NULL,
                    head_sequence INTEGER NOT NULL CHECK(head_sequence>=0),
                    head_digest TEXT
                )""")
                conn.execute("""CREATE TABLE IF NOT EXISTS rotation_journal_records(
                    transition_id TEXT PRIMARY KEY,
                    record_json TEXT NOT NULL
                )""")
                conn.execute("""CREATE TABLE IF NOT EXISTS rotation_journal_events(
                    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
                    transition_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('prepared','finalized','aborted')),
                    record_json TEXT NOT NULL,
                    previous_digest TEXT,
                    event_digest TEXT NOT NULL UNIQUE
                )""")
                conn.execute("""CREATE TRIGGER IF NOT EXISTS rotation_journal_events_no_update
                    BEFORE UPDATE ON rotation_journal_events BEGIN
                    SELECT RAISE(ABORT,'rotation journal events are append-only'); END""")
                conn.execute("""CREATE TRIGGER IF NOT EXISTS rotation_journal_events_no_delete
                    BEFORE DELETE ON rotation_journal_events BEGIN
                    SELECT RAISE(ABORT,'rotation journal events are append-only'); END""")
                row = conn.execute("SELECT schema_version FROM rotation_journal_meta WHERE singleton=1").fetchone()
                if row is None:
                    conn.execute("INSERT INTO rotation_journal_meta VALUES(1,?,?,?)",
                                 (self.SCHEMA_VERSION, 0, None))
                elif row["schema_version"] != self.SCHEMA_VERSION:
                    raise SQLiteEvidenceKeyRotationJournalError("unsupported SQLite journal schema version")
                # Force a real write inside this transaction. CREATE IF NOT EXISTS
                # is a no-op for an existing schema and can otherwise let a
                # read-only database appear writable during initialization.
                conn.execute("""UPDATE rotation_journal_meta
                    SET schema_version=schema_version WHERE singleton=1""")
                self._verify_schema(conn)
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        finally:
            conn.close()

    @staticmethod
    def _record_json(record: PendingRotation) -> str:
        return json.dumps({
            "transition_id": record.transition_id,
            "old_key_id": record.old_key_id,
            "old_key_fingerprint": record.old_key_fingerprint,
            "new_key_id": record.new_key_id,
            "new_key_fingerprint": record.new_key_fingerprint,
            "prior_anchor_generation": record.prior_anchor_generation,
            "prior_checkpoint_digest": record.prior_checkpoint_digest,
            "transition_checkpoint_digest": record.transition_checkpoint_digest,
            "state": record.state.value,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    @staticmethod
    def _decode_record(raw: str) -> PendingRotation:
        def reject_duplicate_keys(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate JSON key")
                value[key] = item
            return value

        try:
            value = json.loads(raw, object_pairs_hook=reject_duplicate_keys)
            if not isinstance(value, dict) or set(value) != {
                "transition_id", "old_key_id", "old_key_fingerprint", "new_key_id",
                "new_key_fingerprint", "prior_anchor_generation", "prior_checkpoint_digest",
                "transition_checkpoint_digest", "state",
            }:
                raise ValueError("record fields mismatch")
            value["state"] = RotationJournalState(value["state"])
            record = PendingRotation(**value)
            if raw != SQLiteEvidenceKeyRotationJournal._record_json(record):
                raise ValueError("record JSON is not canonical")
            return record
        except (TypeError, ValueError, KeyError, json.JSONDecodeError) as exc:
            raise SQLiteEvidenceKeyRotationJournalError("stored rotation record is malformed") from exc

    def _append(self, conn: sqlite3.Connection, record: PendingRotation) -> RotationJournalEvent:
        meta = conn.execute("SELECT head_sequence,head_digest FROM rotation_journal_meta WHERE singleton=1").fetchone()
        if meta is None:
            raise SQLiteEvidenceKeyRotationJournalError("journal metadata is missing")
        sequence = meta["head_sequence"] + 1
        previous = meta["head_digest"]
        digest = _event_digest(sequence, record.transition_id, record.state, record, previous)
        raw = self._record_json(record)
        conn.execute("""INSERT INTO rotation_journal_events
            (sequence,transition_id,state,record_json,previous_digest,event_digest)
            VALUES(?,?,?,?,?,?)""",
            (sequence, record.transition_id, record.state.value, raw, previous, digest))
        conn.execute("""INSERT INTO rotation_journal_records(transition_id,record_json)
            VALUES(?,?) ON CONFLICT(transition_id) DO UPDATE SET record_json=excluded.record_json""",
            (record.transition_id, raw))
        conn.execute("UPDATE rotation_journal_meta SET head_sequence=?,head_digest=? WHERE singleton=1",
                     (sequence, digest))
        return RotationJournalEvent(sequence, record.transition_id, record.state,
                                    record, previous, digest)

    @staticmethod
    def _verify_schema(conn: sqlite3.Connection) -> None:
        """Reject runtime schema drift before trusting journal projections."""
        expected = {
            "rotation_journal_meta": [
                ("singleton", "INTEGER", 0, 1),
                ("schema_version", "INTEGER", 1, 0),
                ("head_sequence", "INTEGER", 1, 0),
                ("head_digest", "TEXT", 0, 0),
            ],
            "rotation_journal_records": [
                ("transition_id", "TEXT", 0, 1),
                ("record_json", "TEXT", 1, 0),
            ],
            "rotation_journal_events": [
                ("sequence", "INTEGER", 0, 1),
                ("transition_id", "TEXT", 1, 0),
                ("state", "TEXT", 1, 0),
                ("record_json", "TEXT", 1, 0),
                ("previous_digest", "TEXT", 0, 0),
                ("event_digest", "TEXT", 1, 0),
            ],
        }
        for table, columns in expected.items():
            rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
            actual = [
                (row["name"], str(row["type"]).upper(),
                 int(row["notnull"]), int(row["pk"]))
                for row in rows
            ]
            if actual != columns:
                raise SQLiteEvidenceKeyRotationJournalError(
                    f"SQLite journal schema shape mismatch: {table}")
        expected_triggers = {
            "rotation_journal_events_no_update": (
                "CREATE TRIGGER rotation_journal_events_no_update "
                "BEFORE UPDATE ON rotation_journal_events BEGIN "
                "SELECT RAISE(ABORT,'rotation journal events are append-only'); END"
            ),
            "rotation_journal_events_no_delete": (
                "CREATE TRIGGER rotation_journal_events_no_delete "
                "BEFORE DELETE ON rotation_journal_events BEGIN "
                "SELECT RAISE(ABORT,'rotation journal events are append-only'); END"
            ),
        }
        trigger_rows = conn.execute(
            "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'"
        ).fetchall()
        actual_triggers = {
            row["name"]: row for row in trigger_rows
            if row["tbl_name"] == "rotation_journal_events"
        }
        for name, expected_sql in expected_triggers.items():
            row = actual_triggers.get(name)
            if row is None:
                raise SQLiteEvidenceKeyRotationJournalError(
                    "SQLite journal append-only trigger missing")
            normalize_sql = lambda value: re.sub(r"\\s+", " ", value).strip().lower()
            if normalize_sql(row["sql"] or "") != normalize_sql(expected_sql):
                raise SQLiteEvidenceKeyRotationJournalError(
                    "SQLite journal append-only trigger definition mismatch")

        meta_rows = conn.execute(
            "SELECT singleton FROM rotation_journal_meta").fetchall()
        if len(meta_rows) != 1 or meta_rows[0]["singleton"] != 1:
            raise SQLiteEvidenceKeyRotationJournalError(
                "SQLite journal metadata cardinality or singleton mismatch")

    def _verified_history(self, conn: sqlite3.Connection) -> tuple[list[RotationJournalEvent], dict[str, PendingRotation]]:
        self._verify_schema(conn)
        events: list[RotationJournalEvent] = []
        latest: dict[str, PendingRotation] = {}
        previous = None
        rows = conn.execute("SELECT * FROM rotation_journal_events ORDER BY sequence").fetchall()
        for expected_sequence, row in enumerate(rows, start=1):
            record = self._decode_record(row["record_json"])
            try:
                state = RotationJournalState(row["state"])
            except ValueError as exc:
                raise SQLiteEvidenceKeyRotationJournalError("journal event state is invalid") from exc
            if (row["sequence"] != expected_sequence or row["previous_digest"] != previous
                    or row["transition_id"] != record.transition_id or state is not record.state):
                raise SQLiteEvidenceKeyRotationJournalError("journal event sequence or payload linkage is invalid")
            digest = _event_digest(expected_sequence, record.transition_id, state, record, previous)
            if row["event_digest"] != digest:
                raise SQLiteEvidenceKeyRotationJournalError("journal event digest mismatch")
            prior = latest.get(record.transition_id)
            if prior is None:
                if state is not RotationJournalState.PREPARED:
                    raise SQLiteEvidenceKeyRotationJournalError(
                        "rotation history must begin with PREPARED")
            else:
                if prior.state is not RotationJournalState.PREPARED:
                    raise SQLiteEvidenceKeyRotationJournalError(
                        "rotation history contains an event after a terminal state")
                if state not in (RotationJournalState.FINALIZED, RotationJournalState.ABORTED):
                    raise SQLiteEvidenceKeyRotationJournalError(
                        "PREPARED may transition only to FINALIZED or ABORTED")
                if PendingRotation(**{**record.__dict__, "state": prior.state}) != prior:
                    raise SQLiteEvidenceKeyRotationJournalError(
                        "rotation identity changed between journal events")
            event = RotationJournalEvent(expected_sequence, record.transition_id, state,
                                         record, previous, digest)
            events.append(event)
            latest[record.transition_id] = record
            previous = digest
        stored = {row["transition_id"]: self._decode_record(row["record_json"])
                  for row in conn.execute("SELECT * FROM rotation_journal_records")}
        meta = conn.execute("SELECT * FROM rotation_journal_meta WHERE singleton=1").fetchone()
        if (stored != latest or meta is None or meta["schema_version"] != self.SCHEMA_VERSION
                or meta["head_sequence"] != len(events)
                or meta["head_digest"] != previous):
            raise SQLiteEvidenceKeyRotationJournalError("journal projection or head differs from verified event history")
        return events, latest

    def _read_snapshot(self):
        """Read all integrity surfaces from one SQLite snapshot."""
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            result = self._verified_history(conn)
            conn.commit()
            return result
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.rollback()
            raise SQLiteEvidenceKeyRotationJournalError(
                "SQLite journal read failed") from exc
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def events(self) -> tuple[RotationJournalEvent, ...]:
        return tuple(self._read_snapshot()[0])

    def head(self) -> RotationJournalHead:
        events, _ = self._read_snapshot()
        return RotationJournalHead(len(events), events[-1].event_digest if events else None)

    def read(self, transition_id: str) -> PendingRotation | None:
        _, records = self._read_snapshot()
        return records.get(transition_id)

    def _transition(self, transition_id: str, target: RotationJournalState) -> PendingRotation:
        conn = self._connect()
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
                _, records = self._verified_history(conn)
                current = records.get(transition_id)
                if current is None:
                    raise SQLiteEvidenceKeyRotationJournalError("pending transition does not exist")
                if current.state is target:
                    conn.commit()
                    return current
                if current.state is not RotationJournalState.PREPARED:
                    raise SQLiteEvidenceKeyRotationJournalError("only PREPARED transition can change state")
                updated = PendingRotation(**{**current.__dict__, "state": target})
                self._append(conn, updated)
                conn.commit()
                return updated
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise SQLiteEvidenceKeyRotationJournalError(
                    "SQLite journal transition failed") from exc
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        finally:
            conn.close()

    def prepare(self, record: PendingRotation) -> PendingRotation:
        if not isinstance(record, PendingRotation) or record.state is not RotationJournalState.PREPARED:
            raise SQLiteEvidenceKeyRotationJournalError("prepare requires a PREPARED rotation record")
        conn = self._connect()
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
                _, records = self._verified_history(conn)
                current = records.get(record.transition_id)
                if current is not None:
                    if current == record:
                        conn.commit()
                        return current
                    raise SQLiteEvidenceKeyRotationJournalError(
                        "transition ID already exists with conflicting journal state")
                self._append(conn, record)
                conn.commit()
                return record
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise SQLiteEvidenceKeyRotationJournalError(
                    "SQLite journal prepare failed") from exc
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        finally:
            conn.close()

    def finalize(self, transition_id: str) -> PendingRotation:
        return self._transition(transition_id, RotationJournalState.FINALIZED)

    def abort(self, transition_id: str) -> PendingRotation:
        return self._transition(transition_id, RotationJournalState.ABORTED)
