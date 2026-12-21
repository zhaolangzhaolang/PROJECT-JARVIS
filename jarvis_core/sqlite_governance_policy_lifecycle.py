"""Local SQLite lifecycle ledger for governance trust policy decisions.

This records review/quarantine workflow metadata only. It does not authorize
recovery, select evidence, modify Anchors, or execute operational actions.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime
from pathlib import Path

from jarvis_core.governance_trust_policy import verify_governance_trust_policy_decision
from jarvis_core.provenance import canonical_json, sha256_digest

STORE_SCHEMA_VERSION = "0.1"
EVENT_FORMAT = "jarvis-governance-policy-lifecycle-event"
STATES = {"pending_review", "reviewed", "quarantined", "dismissed"}


class GovernancePolicyLifecycleError(RuntimeError):
    """Governance policy lifecycle persistence or validation failed."""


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


class SQLiteGovernancePolicyLifecycleStore:
    """Append-only local lifecycle history with transactional CAS transitions."""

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
            raise GovernancePolicyLifecycleError("SQLite durability settings unavailable")
        return conn

    def _initialize(self):
        with closing(self._connect()) as conn:
            if conn.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                raise GovernancePolicyLifecycleError("SQLite integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_policy_lifecycle (
                decision_digest TEXT PRIMARY KEY,
                lifecycle_id TEXT NOT NULL UNIQUE,
                decision_payload BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending_review','reviewed','quarantined','dismissed')),
                state_version INTEGER NOT NULL CHECK(state_version >= 1),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                actor TEXT,
                note TEXT
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_policy_lifecycle_events (
                lifecycle_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                previous_event_digest TEXT,
                event_json TEXT NOT NULL,
                event_digest TEXT NOT NULL,
                PRIMARY KEY(lifecycle_id, sequence)
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_policy_events_no_update
                BEFORE UPDATE ON governance_policy_lifecycle_events
                BEGIN SELECT RAISE(ABORT, 'append-only governance policy events'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_policy_events_no_delete
                BEFORE DELETE ON governance_policy_lifecycle_events
                BEGIN SELECT RAISE(ABORT, 'append-only governance policy events'); END""")
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            if tables != ["governance_policy_lifecycle", "governance_policy_lifecycle_events"]:
                raise GovernancePolicyLifecycleError("unexpected lifecycle schema")
            triggers = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")]
            if triggers != ["governance_policy_events_no_delete", "governance_policy_events_no_update"]:
                raise GovernancePolicyLifecycleError("append-only triggers missing")

    def _append(self, conn, lifecycle_id, sequence, previous, event_type,
                decision_digest, state, version, occurred_at, actor, note):
        body = {"format": EVENT_FORMAT, "schema_version": STORE_SCHEMA_VERSION,
                "lifecycle_id": lifecycle_id, "sequence": sequence,
                "previous_event_digest": previous, "event_type": event_type,
                "decision_digest": decision_digest, "state": state,
                "state_version": version, "occurred_at": occurred_at,
                "actor": actor, "note": note}
        digest = _digest(body)
        conn.execute("INSERT INTO governance_policy_lifecycle_events VALUES (?,?,?,?,?)",
                     (lifecycle_id, sequence, previous, canonical_json(body), digest))

    def _record(self, row):
        payload = bytes(row["decision_payload"])
        verified = verify_governance_trust_policy_decision(payload)
        if verified["decision_digest"] != row["decision_digest"]:
            raise GovernancePolicyLifecycleError("stored decision digest mismatch")
        return {"lifecycle_id": row["lifecycle_id"],
                "decision_digest": row["decision_digest"],
                "decision_payload": payload, "disposition": verified["disposition"],
                "state": row["state"], "state_version": row["state_version"],
                "created_at": row["created_at"], "updated_at": row["updated_at"],
                "actor": row["actor"], "note": row["note"]}

    def register(self, decision_payload: bytes, *, created_at: str,
                 actor: str | None = None, note: str | None = None):
        verified = verify_governance_trust_policy_decision(decision_payload)
        if not _valid_time(created_at):
            raise ValueError("created_at must be timezone-aware ISO-8601")
        if actor is not None and (not isinstance(actor, str) or not actor.strip()):
            raise ValueError("actor must be non-empty when supplied")
        if note is not None and not isinstance(note, str):
            raise ValueError("note must be a string when supplied")
        digest = verified["decision_digest"]
        initial = "quarantined" if verified["disposition"] == "QUARANTINE_REQUIRED" else "pending_review"
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM governance_policy_lifecycle WHERE decision_digest=?",
                                   (digest,)).fetchone()
                if row:
                    if bytes(row["decision_payload"]) != decision_payload:
                        raise GovernancePolicyLifecycleError("decision digest collision")
                    conn.execute("COMMIT")
                    return self._record(row)
                lifecycle_id = str(uuid.uuid4())
                conn.execute("INSERT INTO governance_policy_lifecycle VALUES (?,?,?,?,?,?,?,?,?)",
                    (digest, lifecycle_id, decision_payload, initial, 1, created_at,
                     created_at, actor, note))
                self._append(conn, lifecycle_id, 1, None, "registered", digest,
                             initial, 1, created_at, actor, note)
                row = conn.execute("SELECT * FROM governance_policy_lifecycle WHERE decision_digest=?",
                                   (digest,)).fetchone()
                conn.execute("COMMIT")
                return self._record(row)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def get(self, decision_digest: str):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM governance_policy_lifecycle WHERE decision_digest=?",
                               (decision_digest,)).fetchone()
            return None if row is None else self._record(row)

    def transition(self, decision_digest: str, *, expected_version: int,
                   target_state: str, occurred_at: str, actor: str, note: str):
        if type(expected_version) is not int or expected_version < 1:
            raise ValueError("expected_version must be a positive integer")
        if target_state not in STATES - {"pending_review"}:
            raise ValueError("target_state must be reviewed, quarantined, or dismissed")
        if not _valid_time(occurred_at):
            raise ValueError("occurred_at must be timezone-aware ISO-8601")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required")
        if not isinstance(note, str) or not note.strip():
            raise ValueError("a human decision note is required")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM governance_policy_lifecycle WHERE decision_digest=?",
                                   (decision_digest,)).fetchone()
                if row is None:
                    raise GovernancePolicyLifecycleError("unknown policy decision")
                current = self._record(row)
                if current["state_version"] != expected_version:
                    raise GovernancePolicyLifecycleError("lifecycle version conflict")
                if current["state"] != "pending_review":
                    raise GovernancePolicyLifecycleError("lifecycle is already terminal")
                version = expected_version + 1
                conn.execute("""UPDATE governance_policy_lifecycle
                    SET state=?,state_version=?,updated_at=?,actor=?,note=?
                    WHERE decision_digest=? AND state_version=?""",
                    (target_state, version, occurred_at, actor, note, decision_digest, expected_version))
                if conn.execute("SELECT changes()").fetchone()[0] != 1:
                    raise GovernancePolicyLifecycleError("lifecycle compare-and-set failed")
                last = conn.execute("""SELECT sequence,event_digest FROM governance_policy_lifecycle_events
                    WHERE lifecycle_id=? ORDER BY sequence DESC LIMIT 1""",
                    (current["lifecycle_id"],)).fetchone()
                self._append(conn, current["lifecycle_id"], last["sequence"]+1,
                             last["event_digest"], target_state, decision_digest,
                             target_state, version, occurred_at, actor, note)
                updated = conn.execute("SELECT * FROM governance_policy_lifecycle WHERE decision_digest=?",
                                       (decision_digest,)).fetchone()
                conn.execute("COMMIT")
                return self._record(updated)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def verify_event_history(self, decision_digest: str) -> bool:
        record = self.get(decision_digest)
        if record is None:
            return False
        with closing(self._connect()) as conn:
            rows = conn.execute("""SELECT sequence,previous_event_digest,event_json,event_digest
                FROM governance_policy_lifecycle_events WHERE lifecycle_id=? ORDER BY sequence""",
                (record["lifecycle_id"],)).fetchall()
        previous = None
        final = None
        for index, row in enumerate(rows, 1):
            try:
                event = json.loads(row["event_json"])
                if (not isinstance(event, dict) or set(event) != {
                    "format","schema_version","lifecycle_id","sequence","previous_event_digest",
                    "event_type","decision_digest","state","state_version","occurred_at","actor","note"}
                    or canonical_json(event) != row["event_json"]
                    or event["format"] != EVENT_FORMAT or event["schema_version"] != STORE_SCHEMA_VERSION
                    or event["lifecycle_id"] != record["lifecycle_id"] or event["sequence"] != index
                    or row["sequence"] != index or event["previous_event_digest"] != previous
                    or row["previous_event_digest"] != previous or event["decision_digest"] != decision_digest
                    or not _valid_time(event["occurred_at"]) or _digest(event) != row["event_digest"]):
                    return False
                if index == 1 and event["event_type"] != "registered":
                    return False
                if index > 1 and event["event_type"] not in {"reviewed","quarantined","dismissed"}:
                    return False
                previous = row["event_digest"]
                final = event
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                return False
        return bool(rows) and len(rows) == record["state_version"] and final is not None and (
            final["state"] == record["state"] and final["state_version"] == record["state_version"]
            and final["occurred_at"] == record["updated_at"]
            and final["actor"] == record["actor"] and final["note"] == record["note"]
            and ((len(rows) == 1 and record["state"] in {"pending_review", "quarantined"}
                  and final["event_type"] == "registered")
                 or (len(rows) == 2 and record["state"] in {"reviewed", "quarantined", "dismissed"}
                     and final["event_type"] == record["state"]))
        )

    def read_history(self, decision_digest: str):
        if not self.verify_event_history(decision_digest):
            raise GovernancePolicyLifecycleError("policy lifecycle event history invalid")
        record = self.get(decision_digest)
        with closing(self._connect()) as conn:
            rows = conn.execute("""SELECT event_json,event_digest FROM governance_policy_lifecycle_events
                WHERE lifecycle_id=? ORDER BY sequence""", (record["lifecycle_id"],)).fetchall()
        return [{"event": json.loads(row["event_json"]), "event_digest": row["event_digest"]}
                for row in rows]

    def audit(self, decision_digest: str):
        record = self.get(decision_digest)
        valid = record is not None and self.verify_event_history(decision_digest)
        return {"decision_digest": decision_digest, "exists": record is not None,
                "history_valid": valid,
                "state": None if record is None else record["state"],
                "state_version": None if record is None else record["state_version"],
                "limitations": [
                    "local SQLite prototype; full-file rewrite, deletion, or backup rollback is not prevented",
                    "hash chain and append-only triggers are not an independent trust anchor",
                    "timestamps and actor labels are caller-supplied and not independently authenticated",
                    "lifecycle transitions record human review metadata only; they do not authorize recovery or execution",
                ]}
