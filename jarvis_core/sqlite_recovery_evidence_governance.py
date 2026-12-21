"""Local SQLite persistence prototype for inventory evidence governance history.

The store persists immutable governance report snapshots and a per-stream
hash chain. It is not an independent trust anchor and cannot resist whole-file
rollback, deletion, or coordinated rewrite.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_governance import (
    govern_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_governance,
)

STORE_SCHEMA_VERSION = "0.1"
EVENT_FORMAT = "jarvis-inventory-evidence-governance-event"


class GovernanceStoreError(RuntimeError):
    """Governance history persistence or validation failed."""


def _digest(value: dict) -> str:
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _valid_timestamp(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


def _event_body(stream_id: str, generation: int, previous: str | None,
                report: dict, created_at: str) -> dict:
    return {
        "format": EVENT_FORMAT,
        "schema_version": STORE_SCHEMA_VERSION,
        "stream_id": stream_id,
        "generation": generation,
        "previous_event_digest": previous,
        "governance_digest": report["governance_digest"],
        "overall_state": report["overall_state"],
        "created_at": created_at,
    }


class SQLiteInventoryEvidenceGovernanceStore:
    """Append-only local governance snapshots with transactional generation CAS."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise GovernanceStoreError("governance store initialization failed") from exc

    def _connect(self):
        conn = sqlite3.connect(
            self.path, timeout=self.busy_timeout_ms / 1000, isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        conn.execute("PRAGMA synchronous=FULL")
        mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
        sync = conn.execute("PRAGMA synchronous").fetchone()[0]
        if str(mode).lower() != "delete" or sync != 2:
            conn.close()
            raise GovernanceStoreError("requested SQLite durability unavailable")
        return conn

    def _initialize(self):
        with closing(self._connect()) as conn:
            check = conn.execute("PRAGMA quick_check(1)").fetchone()
            if check is None or check[0] != "ok":
                raise GovernanceStoreError("SQLite integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS governance_events (
                stream_id TEXT NOT NULL,
                generation INTEGER NOT NULL CHECK(generation >= 1),
                event_digest TEXT NOT NULL UNIQUE,
                event_json TEXT NOT NULL,
                report_json TEXT NOT NULL,
                PRIMARY KEY(stream_id, generation)
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_events_no_update
                BEFORE UPDATE ON governance_events
                BEGIN SELECT RAISE(ABORT, 'append-only governance events'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS governance_events_no_delete
                BEFORE DELETE ON governance_events
                BEGIN SELECT RAISE(ABORT, 'append-only governance events'); END""")
            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            triggers = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name"
            ).fetchall()
            if [r["name"] for r in tables] != ["governance_events"]:
                raise GovernanceStoreError("unexpected governance schema")
            if [r["name"] for r in triggers] != [
                "governance_events_no_delete", "governance_events_no_update",
            ]:
                raise GovernanceStoreError("governance append-only triggers missing")

    def append(self, stream_id: str, bundle_payloads, *, expected_generation: int,
               created_at: str) -> dict:
        if not isinstance(stream_id, str) or not stream_id.strip():
            raise ValueError("stream_id must be non-empty")
        if type(expected_generation) is not int or expected_generation < 0:
            raise ValueError("expected_generation must be a non-negative integer")
        if not _valid_timestamp(created_at):
            raise ValueError("created_at must be timezone-aware ISO-8601")
        report = govern_inventory_recovery_evidence(bundle_payloads)
        report_json = canonical_json(report)
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT generation,event_digest FROM governance_events "
                    "WHERE stream_id=? ORDER BY generation DESC LIMIT 1",
                    (stream_id,),
                ).fetchone()
                current_generation = 0 if row is None else row["generation"]
                previous_digest = None if row is None else row["event_digest"]
                if current_generation != expected_generation:
                    raise GovernanceStoreError("governance generation conflict")
                generation = current_generation + 1
                body = _event_body(
                    stream_id, generation, previous_digest, report, created_at,
                )
                event = {**body, "event_digest": _digest(body)}
                conn.execute(
                    "INSERT INTO governance_events VALUES (?, ?, ?, ?, ?)",
                    (stream_id, generation, event["event_digest"],
                     canonical_json(event), report_json),
                )
                conn.execute("COMMIT")
                return {"event": event, "report": report}
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def read_history(self, stream_id: str) -> list[dict]:
        if not isinstance(stream_id, str) or not stream_id.strip():
            raise ValueError("stream_id must be non-empty")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT generation,event_digest,event_json,report_json "
                "FROM governance_events WHERE stream_id=? ORDER BY generation",
                (stream_id,),
            ).fetchall()
        history = []
        previous = None
        for expected_generation, row in enumerate(rows, 1):
            try:
                event = json.loads(row["event_json"])
                report = json.loads(row["report_json"])
                if not isinstance(event, dict) or set(event) != {
                    "format", "schema_version", "stream_id", "generation",
                    "previous_event_digest", "governance_digest", "overall_state",
                    "created_at", "event_digest",
                }:
                    raise ValueError("event schema mismatch")
                body = {key: value for key, value in event.items() if key != "event_digest"}
                if (
                    event["format"] != EVENT_FORMAT
                    or event["schema_version"] != STORE_SCHEMA_VERSION
                    or event["stream_id"] != stream_id
                    or event["generation"] != expected_generation
                    or event["previous_event_digest"] != previous
                    or not _valid_timestamp(event["created_at"])
                    or event["event_digest"] != _digest(body)
                    or event["event_digest"] != row["event_digest"]
                    or event["governance_digest"] != report.get("governance_digest")
                ):
                    raise ValueError("event chain or report binding mismatch")
                if report.get("format") != "jarvis-recovery-evidence-inventory-governance":
                    raise ValueError("governance report format mismatch")
                if report.get("governance_digest") != _digest({
                    key: value for key, value in report.items()
                    if key != "governance_digest"
                }):
                    raise ValueError("governance report digest mismatch")
                history.append({"event": event, "report": report})
                previous = event["event_digest"]
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                raise GovernanceStoreError(
                    f"governance history invalid at generation {expected_generation}"
                ) from exc
        return history

    def audit_history(self, stream_id: str) -> dict:
        history = self.read_history(stream_id)
        return {
            "stream_id": stream_id,
            "generation": len(history),
            "head_event_digest": None if not history else history[-1]["event"]["event_digest"],
            "event_count": len(history),
            "complete": bool(history) and all(
                item["event"]["generation"] == index
                for index, item in enumerate(history, 1)
            ),
            "limitations": [
                "history completeness is relative only to rows currently visible in this SQLite file",
                "append-only triggers and unkeyed hashes do not prevent whole-file rewrite, deletion, or rollback",
                "stored reports cannot be independently replayed without the original decision bundle payloads",
                "this local store is not an independent trust anchor or trusted timestamp authority",
            ],
        }
