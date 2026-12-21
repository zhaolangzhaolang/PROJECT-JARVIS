"""SQLite persistence prototype for external archive inventory lifecycle.

This local store provides transactional generation CAS and retained history.
It is not an independent trust anchor and cannot resist full-file rollback,
deletion, coordinated rewrite, or restoration of an older database image.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from jarvis_core.monotonic_reference import ReferenceConflict, ReferenceRejected
from jarvis_core.provenance import canonical_json
from jarvis_core.recovery_evidence_archive_inventory import (
    verify_recovery_evidence_archive_inventory,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import (
    RecoveryEvidenceInventoryLifecycleError,
    audit_inventory_lifecycle_history,
    build_inventory_lifecycle_record,
    verify_inventory_lifecycle_record,
    verify_inventory_lifecycle_transition,
)

STORE_SCHEMA_VERSION = "0.1"


class RecoveryEvidenceInventoryStoreError(RuntimeError):
    """The local inventory lifecycle store is unavailable or inconsistent."""


class SQLiteRecoveryEvidenceInventoryLifecycleStore:
    """Local SQLite generation-CAS store; it never calls an external provider."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryEvidenceInventoryStoreError("inventory store initialization failed") from exc

    def _connect(self):
        conn = sqlite3.connect(
            self.path, timeout=self.busy_timeout_ms / 1000, isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            conn.execute("PRAGMA synchronous=FULL")
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            sync = conn.execute("PRAGMA synchronous").fetchone()[0]
            if str(mode).lower() != "delete" or sync != 2:
                raise RecoveryEvidenceInventoryStoreError("requested SQLite durability unavailable")
            return conn
        except BaseException:
            conn.close()
            raise

    def _initialize(self):
        with closing(self._connect()) as conn:
            check = conn.execute("PRAGMA quick_check(1)").fetchone()
            if check is None or check[0] != "ok":
                raise RecoveryEvidenceInventoryStoreError("SQLite integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS recovery_evidence_inventory_lifecycle (
                repository_instance_id TEXT NOT NULL,
                generation INTEGER NOT NULL CHECK (generation >= 1),
                lifecycle_digest TEXT NOT NULL UNIQUE,
                record_json TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (repository_instance_id, generation)
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS inventory_lifecycle_no_update
                BEFORE UPDATE ON recovery_evidence_inventory_lifecycle
                BEGIN SELECT RAISE(ABORT, 'append-only inventory lifecycle'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS inventory_lifecycle_no_delete
                BEFORE DELETE ON recovery_evidence_inventory_lifecycle
                BEGIN SELECT RAISE(ABORT, 'append-only inventory lifecycle'); END""")
            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            if [row["name"] for row in tables] != ["recovery_evidence_inventory_lifecycle"]:
                raise RecoveryEvidenceInventoryStoreError("unexpected inventory lifecycle schema")
            triggers = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name"
            ).fetchall()
            if [row["name"] for row in triggers] != [
                "inventory_lifecycle_no_delete", "inventory_lifecycle_no_update",
            ]:
                raise RecoveryEvidenceInventoryStoreError("inventory lifecycle append-only triggers missing")
            columns = conn.execute(
                "PRAGMA table_info(recovery_evidence_inventory_lifecycle)"
            ).fetchall()
            expected = [
                ("repository_instance_id", "TEXT", 1, 1),
                ("generation", "INTEGER", 1, 2),
                ("lifecycle_digest", "TEXT", 1, 0),
                ("record_json", "TEXT", 1, 0),
                ("schema_version", "TEXT", 1, 0),
            ]
            actual = [
                (row["name"], row["type"].upper(), row["notnull"], row["pk"])
                for row in columns
            ]
            if actual != expected:
                raise RecoveryEvidenceInventoryStoreError("inventory lifecycle schema mismatch")

    @staticmethod
    def _decode(row) -> dict:
        try:
            record = json.loads(row["record_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise RecoveryEvidenceInventoryStoreError("stored lifecycle record is invalid JSON") from exc
        if (
            row["schema_version"] != STORE_SCHEMA_VERSION
            or not isinstance(record, dict)
            or canonical_json(record) != row["record_json"]
            or not verify_inventory_lifecycle_record(record)
            or record["repository_instance_id"] != row["repository_instance_id"]
            or record["generation"] != row["generation"]
            or record["lifecycle_digest"] != row["lifecycle_digest"]
        ):
            raise RecoveryEvidenceInventoryStoreError("stored lifecycle record failed validation")
        return record

    def _insert(self, conn, record: dict) -> dict:
        conn.execute(
            "INSERT INTO recovery_evidence_inventory_lifecycle VALUES (?, ?, ?, ?, ?)",
            (
                record["repository_instance_id"], record["generation"],
                record["lifecycle_digest"], canonical_json(record), STORE_SCHEMA_VERSION,
            ),
        )
        return record

    def register(self, inventory: dict) -> dict:
        """Register generation 1 exactly once for a repository instance."""
        if not verify_recovery_evidence_archive_inventory(inventory):
            raise ReferenceRejected("inventory failed validation")
        repository_id = inventory["repository_instance_id"]
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                latest = conn.execute(
                    "SELECT * FROM recovery_evidence_inventory_lifecycle "
                    "WHERE repository_instance_id=? ORDER BY generation DESC LIMIT 1",
                    (repository_id,),
                ).fetchone()
                if latest is not None:
                    existing = self._decode(latest)
                    if existing["inventory_digest"] == inventory["inventory_digest"]:
                        conn.commit()
                        return existing
                    raise ReferenceConflict("inventory lifecycle is already enrolled")
                record = build_inventory_lifecycle_record(inventory, generation=1)
                self._insert(conn, record)
                conn.commit()
                return record
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryEvidenceInventoryStoreError("inventory enrollment failed") from exc

    def advance(self, inventory: dict, *, expected_generation: int) -> dict:
        """Append the next inventory generation using a transactional local CAS."""
        if type(expected_generation) is not int or expected_generation < 1:
            raise ValueError("expected_generation must be a positive integer")
        if not verify_recovery_evidence_archive_inventory(inventory):
            raise ReferenceRejected("inventory failed validation")
        repository_id = inventory["repository_instance_id"]
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                latest = conn.execute(
                    "SELECT * FROM recovery_evidence_inventory_lifecycle "
                    "WHERE repository_instance_id=? ORDER BY generation DESC LIMIT 1",
                    (repository_id,),
                ).fetchone()
                if latest is None:
                    raise ReferenceRejected("inventory lifecycle is not enrolled")
                previous = self._decode(latest)
                if previous["generation"] != expected_generation:
                    raise ReferenceConflict("inventory lifecycle generation changed")
                if previous["inventory_digest"] == inventory["inventory_digest"]:
                    conn.commit()
                    return previous
                record = build_inventory_lifecycle_record(
                    inventory,
                    generation=expected_generation + 1,
                    previous_lifecycle_digest=previous["lifecycle_digest"],
                )
                if not verify_inventory_lifecycle_transition(previous, record):
                    raise ReferenceRejected("inventory lifecycle transition is invalid")
                self._insert(conn, record)
                conn.commit()
                return record
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryEvidenceInventoryStoreError("inventory lifecycle advance failed") from exc

    def get_history(self, repository_instance_id: str) -> tuple[dict, ...]:
        """Read and validate the complete currently stored ordered history."""
        if not isinstance(repository_instance_id, str) or not repository_instance_id.strip():
            raise ValueError("repository_instance_id must be non-empty")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM recovery_evidence_inventory_lifecycle "
                "WHERE repository_instance_id=? ORDER BY generation",
                (repository_instance_id,),
            ).fetchall()
        records = tuple(self._decode(row) for row in rows)
        report = audit_inventory_lifecycle_history(list(records))
        if records and not report["complete"]:
            raise RecoveryEvidenceInventoryStoreError("stored inventory lifecycle history is invalid")
        return records

    def audit(
        self,
        repository_instance_id: str,
        *,
        expected_head_digest: str | None = None,
        expected_generation: int | None = None,
    ) -> dict:
        """Read-only audit, optionally checked against caller-retained head/generation."""
        return audit_inventory_lifecycle_history(
            list(self.get_history(repository_instance_id)),
            expected_head_digest=expected_head_digest,
            expected_generation=expected_generation,
        )

    def export_history(self, repository_instance_id: str) -> bytes:
        """Export canonical ordered history; export does not authenticate it."""
        records = self.get_history(repository_instance_id)
        payload = canonical_json({
            "format": "jarvis-recovery-evidence-inventory-lifecycle-history",
            "schema_version": STORE_SCHEMA_VERSION,
            "repository_instance_id": repository_instance_id,
            "records": list(records),
        }).encode("utf-8")
        if len(payload) > 1_048_576:
            raise RecoveryEvidenceInventoryStoreError("lifecycle history exceeds size limit")
        return payload


def import_inventory_lifecycle_history(payload: bytes) -> tuple[dict, ...]:
    """Strictly parse and validate a canonical exported history snapshot.

    Import is offline structural verification only. It does not authenticate
    the exporter, establish freshness, or pin the imported head.
    """
    def reject_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RecoveryEvidenceInventoryStoreError("duplicate JSON object key")
            result[key] = value
        return result

    def reject_constant(value):
        raise RecoveryEvidenceInventoryStoreError("non-finite JSON number is forbidden")

    if not isinstance(payload, bytes) or not payload or len(payload) > 1_048_576:
        raise RecoveryEvidenceInventoryStoreError("history payload must be non-empty bounded bytes")
    try:
        decoded = payload.decode("utf-8", errors="strict")
        envelope = json.loads(
            decoded, object_pairs_hook=reject_pairs, parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RecoveryEvidenceInventoryStoreError("history is not valid UTF-8 JSON") from exc
    if not isinstance(envelope, dict) or set(envelope) != {
        "format", "schema_version", "repository_instance_id", "records",
    }:
        raise RecoveryEvidenceInventoryStoreError("history envelope fields are invalid")
    repository_id = envelope["repository_instance_id"]
    records = envelope["records"]
    if (
        envelope["format"] != "jarvis-recovery-evidence-inventory-lifecycle-history"
        or envelope["schema_version"] != STORE_SCHEMA_VERSION
        or not isinstance(repository_id, str) or not repository_id.strip()
        or not isinstance(records, list)
    ):
        raise RecoveryEvidenceInventoryStoreError("history envelope metadata is invalid")
    if any(
        not isinstance(record, dict)
        or record.get("repository_instance_id") != repository_id
        for record in records
    ):
        raise RecoveryEvidenceInventoryStoreError("history contains a wrong-scope record")
    report = audit_inventory_lifecycle_history(records)
    if records and not report["complete"]:
        raise RecoveryEvidenceInventoryStoreError("imported lifecycle history failed verification")
    if canonical_json(envelope).encode("utf-8") != payload:
        raise RecoveryEvidenceInventoryStoreError("history JSON is not canonical")
    return tuple(records)
