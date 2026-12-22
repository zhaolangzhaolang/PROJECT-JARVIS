"""Local SQLite review lifecycle for portable governance decision reconciliations.

This records supplied human review metadata only. It does not authenticate reviewers,
select an authoritative device, merge histories, authorize recovery, or execute actions.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime
from pathlib import Path

from jarvis_core.governance_audit_resolution_decision_reconciliation import (
    verify_governance_audit_resolution_decision_reconciliation,
)
from jarvis_core.provenance import canonical_json, sha256_digest

SCHEMA_VERSION = "0.1"
EVENT_FORMAT = "jarvis-governance-decision-reconciliation-review-event"
REVIEW_DECISIONS = {
    "ACKNOWLEDGE_RECONCILIATION", "REQUEST_MORE_EVIDENCE",
    "KEEP_HISTORIES_SEPARATE", "ESCALATE", "CLOSE_WITHOUT_RESOLUTION",
}
DECISION_STATES = {
    "ACKNOWLEDGE_RECONCILIATION": "acknowledged",
    "REQUEST_MORE_EVIDENCE": "needs_evidence",
    "KEEP_HISTORIES_SEPARATE": "kept_separate",
    "ESCALATE": "escalated",
    "CLOSE_WITHOUT_RESOLUTION": "closed",
}
STATES = {"pending_review", *DECISION_STATES.values()}


class GovernanceDecisionReconciliationLifecycleError(RuntimeError):
    """Decision reconciliation review lifecycle failure."""


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _valid_time(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


class SQLiteGovernanceDecisionReconciliationLifecycleStore:
    """Append-only local review ledger with transactional state-version CAS."""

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
            raise GovernanceDecisionReconciliationLifecycleError(
                "SQLite durability settings unavailable"
            )
        return conn

    def _initialize(self):
        with closing(self._connect()) as conn:
            if conn.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                raise GovernanceDecisionReconciliationLifecycleError("SQLite integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_decision_reconciliation_lifecycle (
                reconciliation_digest TEXT PRIMARY KEY,
                lifecycle_id TEXT NOT NULL UNIQUE,
                reconciliation_payload BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN (
                    'pending_review','acknowledged','needs_evidence','kept_separate',
                    'escalated','closed')),
                state_version INTEGER NOT NULL CHECK(state_version >= 1),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                reviewer_label TEXT,
                decision TEXT,
                note TEXT
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_decision_reconciliation_events (
                lifecycle_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                previous_event_digest TEXT,
                event_json TEXT NOT NULL,
                event_digest TEXT NOT NULL,
                PRIMARY KEY(lifecycle_id, sequence)
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_decision_reconciliation_events_no_update
                BEFORE UPDATE ON governance_decision_reconciliation_events
                BEGIN SELECT RAISE(ABORT, 'append-only review events'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_decision_reconciliation_events_no_delete
                BEFORE DELETE ON governance_decision_reconciliation_events
                BEGIN SELECT RAISE(ABORT, 'append-only review events'); END""")
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            if tables != ["governance_decision_reconciliation_events",
                          "governance_decision_reconciliation_lifecycle"]:
                raise GovernanceDecisionReconciliationLifecycleError("unexpected lifecycle schema")
            triggers = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")]
            if triggers != ["governance_decision_reconciliation_events_no_delete",
                            "governance_decision_reconciliation_events_no_update"]:
                raise GovernanceDecisionReconciliationLifecycleError("append-only triggers missing")

    def _record(self, row):
        payload = bytes(row["reconciliation_payload"])
        verified = verify_governance_audit_resolution_decision_reconciliation(payload)
        if verified["reconciliation_digest"] != row["reconciliation_digest"]:
            raise GovernanceDecisionReconciliationLifecycleError(
                "stored reconciliation digest mismatch"
            )
        return {
            "lifecycle_id": row["lifecycle_id"],
            "reconciliation_digest": row["reconciliation_digest"],
            "reconciliation_payload": payload,
            "state": row["state"],
            "state_version": row["state_version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "reviewer_label": row["reviewer_label"],
            "decision": row["decision"],
            "note": row["note"],
        }

    def _append(self, conn, lifecycle_id, sequence, previous, event_type,
                reconciliation_digest, state, version, occurred_at,
                reviewer_label, decision, note):
        body = {
            "format": EVENT_FORMAT, "schema_version": SCHEMA_VERSION,
            "lifecycle_id": lifecycle_id, "sequence": sequence,
            "previous_event_digest": previous, "event_type": event_type,
            "reconciliation_digest": reconciliation_digest, "state": state,
            "state_version": version, "occurred_at": occurred_at,
            "reviewer_label": reviewer_label, "decision": decision, "note": note,
        }
        digest = _digest(body)
        conn.execute("INSERT INTO governance_decision_reconciliation_events VALUES (?,?,?,?,?)",
                     (lifecycle_id, sequence, previous, canonical_json(body), digest))

    def register(self, reconciliation_payload: bytes, *, created_at: str):
        verified = verify_governance_audit_resolution_decision_reconciliation(
            reconciliation_payload
        )
        if not _valid_time(created_at):
            raise ValueError("created_at must be timezone-aware ISO-8601")
        digest = verified["reconciliation_digest"]
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM governance_decision_reconciliation_lifecycle WHERE reconciliation_digest=?",
                    (digest,)).fetchone()
                if row:
                    if bytes(row["reconciliation_payload"]) != reconciliation_payload:
                        raise GovernanceDecisionReconciliationLifecycleError(
                            "reconciliation digest collision"
                        )
                    conn.execute("COMMIT")
                    return self._record(row)
                lifecycle_id = str(uuid.uuid4())
                conn.execute("""INSERT INTO governance_decision_reconciliation_lifecycle
                    VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (digest, lifecycle_id, reconciliation_payload, "pending_review", 1,
                     created_at, created_at, None, None, None))
                self._append(conn, lifecycle_id, 1, None, "registered", digest,
                             "pending_review", 1, created_at, None, None, None)
                row = conn.execute(
                    "SELECT * FROM governance_decision_reconciliation_lifecycle WHERE reconciliation_digest=?",
                    (digest,)).fetchone()
                conn.execute("COMMIT")
                return self._record(row)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def get(self, reconciliation_digest: str):
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM governance_decision_reconciliation_lifecycle WHERE reconciliation_digest=?",
                (reconciliation_digest,)).fetchone()
            return None if row is None else self._record(row)

    def record_review(self, reconciliation_digest: str, *, expected_version: int,
                      decision: str, reviewer_label: str, reviewed_at: str, note: str):
        if type(expected_version) is not int or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        if decision not in REVIEW_DECISIONS:
            raise ValueError("unsupported review decision")
        if not isinstance(reviewer_label, str) or not reviewer_label.strip() or len(reviewer_label) > 160:
            raise ValueError("reviewer_label must be non-empty and at most 160 characters")
        if not _valid_time(reviewed_at):
            raise ValueError("reviewed_at must be timezone-aware ISO-8601")
        if not isinstance(note, str) or not note.strip() or len(note) > 4000:
            raise ValueError("note must be non-empty and at most 4000 characters")
        state = DECISION_STATES[decision]
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM governance_decision_reconciliation_lifecycle WHERE reconciliation_digest=?",
                    (reconciliation_digest,)).fetchone()
                if row is None:
                    raise GovernanceDecisionReconciliationLifecycleError("unknown reconciliation")
                current = self._record(row)
                if current["state_version"] != expected_version:
                    raise GovernanceDecisionReconciliationLifecycleError(
                        "review lifecycle version conflict"
                    )
                if current["state"] == "closed":
                    raise GovernanceDecisionReconciliationLifecycleError(
                        "closed review lifecycle is terminal"
                    )
                version = expected_version + 1
                label, clean_note = reviewer_label.strip(), note.strip()
                changed = conn.execute("""UPDATE governance_decision_reconciliation_lifecycle
                    SET state=?,state_version=?,updated_at=?,reviewer_label=?,decision=?,note=?
                    WHERE reconciliation_digest=? AND state_version=?""",
                    (state, version, reviewed_at, label, decision, clean_note,
                     reconciliation_digest, expected_version)).rowcount
                if changed != 1:
                    raise GovernanceDecisionReconciliationLifecycleError(
                        "review lifecycle compare-and-set failed"
                    )
                last = conn.execute("""SELECT sequence,event_digest
                    FROM governance_decision_reconciliation_events
                    WHERE lifecycle_id=? ORDER BY sequence DESC LIMIT 1""",
                    (current["lifecycle_id"],)).fetchone()
                self._append(conn, current["lifecycle_id"], last["sequence"] + 1,
                             last["event_digest"], "review_recorded",
                             reconciliation_digest, state, version, reviewed_at,
                             label, decision, clean_note)
                updated = conn.execute(
                    "SELECT * FROM governance_decision_reconciliation_lifecycle WHERE reconciliation_digest=?",
                    (reconciliation_digest,)).fetchone()
                conn.execute("COMMIT")
                return self._record(updated)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def _verify_event_history_record(self, record) -> bool:
        """Verify the event chain against one already-verified lifecycle record."""
        with closing(self._connect()) as conn:
            rows = conn.execute("""SELECT sequence,previous_event_digest,event_json,event_digest
                FROM governance_decision_reconciliation_events
                WHERE lifecycle_id=? ORDER BY sequence""",
                (record["lifecycle_id"],)).fetchall()
        previous = None
        final = None
        try:
            for index, row in enumerate(rows, 1):
                event = json.loads(row["event_json"])
                if (not isinstance(event, dict) or set(event) != {
                    "format","schema_version","lifecycle_id","sequence","previous_event_digest",
                    "event_type","reconciliation_digest","state","state_version","occurred_at",
                    "reviewer_label","decision","note"}
                    or canonical_json(event) != row["event_json"]
                    or event["format"] != EVENT_FORMAT
                    or event["schema_version"] != SCHEMA_VERSION
                    or event["lifecycle_id"] != record["lifecycle_id"]
                    or type(event["sequence"]) is not int or event["sequence"] != index
                    or row["sequence"] != index
                    or event["previous_event_digest"] != previous
                    or row["previous_event_digest"] != previous
                    or event["reconciliation_digest"] != record["reconciliation_digest"]
                    or not _valid_time(event["occurred_at"])
                    or _digest(event) != row["event_digest"]):
                    return False
                if index == 1:
                    if (event["event_type"] != "registered" or event["state"] != "pending_review"
                            or event["state_version"] != 1 or event["decision"] is not None
                            or event["reviewer_label"] is not None or event["note"] is not None):
                        return False
                else:
                    if (event["event_type"] != "review_recorded"
                            or event["decision"] not in REVIEW_DECISIONS
                            or event["state"] != DECISION_STATES[event["decision"]]
                            or event["state_version"] != index
                            or not isinstance(event["reviewer_label"], str) or not event["reviewer_label"]
                            or not isinstance(event["note"], str) or not event["note"]):
                        return False
                    if index > 2 and final and final["state"] == "closed":
                        return False
                previous = row["event_digest"]
                final = event
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            return False
        return bool(rows) and len(rows) == record["state_version"] and final is not None and (
            final["state"] == record["state"] and final["state_version"] == record["state_version"]
            and final["occurred_at"] == record["updated_at"]
            and final["reviewer_label"] == record["reviewer_label"]
            and final["decision"] == record["decision"] and final["note"] == record["note"]
        )

    def verify_event_history(self, reconciliation_digest: str) -> bool:
        record = self.get(reconciliation_digest)
        return record is not None and self._verify_event_history_record(record)

    def read_history(self, reconciliation_digest: str):
        record = self.get(reconciliation_digest)
        if record is None or not self._verify_event_history_record(record):
            raise GovernanceDecisionReconciliationLifecycleError(
                "decision reconciliation event history invalid"
            )
        with closing(self._connect()) as conn:
            rows = conn.execute("""SELECT event_json,event_digest
                FROM governance_decision_reconciliation_events
                WHERE lifecycle_id=? ORDER BY sequence""",
                (record["lifecycle_id"],)).fetchall()
        return [{"event": json.loads(row["event_json"]), "event_digest": row["event_digest"]}
                for row in rows]

    def audit(self, reconciliation_digest: str):
        record = self.get(reconciliation_digest)
        valid = record is not None and self._verify_event_history_record(record)
        return {
            "reconciliation_digest": reconciliation_digest, "exists": record is not None,
            "history_valid": valid,
            "state": None if record is None else record["state"],
            "state_version": None if record is None else record["state_version"],
            "limitations": [
                "local SQLite prototype; full-file rewrite, deletion, or backup rollback is not prevented",
                "append-only triggers and unkeyed hashes are not an independent trust anchor",
                "reviewer labels and timestamps are caller-supplied and unauthenticated",
                "recorded review decisions do not authenticate approval or authorize recovery",
            ],
        }
