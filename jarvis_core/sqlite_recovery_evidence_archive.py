"""Local SQLite archive for replayable recovery-evidence pipeline outputs.

This is a local durability prototype, not an independent trust anchor. It
stores exact inputs and the deterministic report so a later process can replay
verification. Full-file rewrite, deletion, or restoration can erase history.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from jarvis_core.monotonic_reference import ReferenceConflict, ReferenceRejected
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_pipeline import (
    RecoveryEvidencePipelineResult,
    run_recovery_evidence_verification_pipeline,
)
from jarvis_core.recovery_lifecycle_verification_report import (
    verify_recovery_lifecycle_verification_report,
)

ARCHIVE_SCHEMA_VERSION = "0.1"


class RecoveryEvidenceArchiveError(RuntimeError):
    """The local recovery-evidence archive is unavailable or inconsistent."""


@dataclass(frozen=True)
class ArchivedRecoveryEvidence:
    correlation_id: str
    plan_digest: str
    bundle_digest: str
    snapshot_digest: str
    report_digest: str
    disposition: str
    bundle_payload: bytes
    snapshot_payload: bytes
    report_payload: bytes
    archived_at: str


def _digest(payload: bytes) -> str:
    return sha256_digest(payload)


def _correlation_id(plan_digest: str, bundle_digest: str,
                    snapshot_digest: str, report_digest: str) -> str:
    statement = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "plan_digest": plan_digest,
        "bundle_digest": bundle_digest,
        "snapshot_digest": snapshot_digest,
        "report_digest": report_digest,
    }
    return "jarvis-recovery-evidence:" + sha256_digest(
        canonical_json(statement).encode("utf-8")
    )


class SQLiteRecoveryEvidenceArchive:
    """Append-only local archive; replay verification is explicit and read-only."""

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryEvidenceArchiveError("archive initialization failed") from exc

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
                raise RecoveryEvidenceArchiveError("requested SQLite durability unavailable")
            return conn
        except BaseException:
            conn.close()
            raise

    def _initialize(self):
        with closing(self._connect()) as conn:
            check = conn.execute("PRAGMA quick_check(1)").fetchone()
            if check is None or check[0] != "ok":
                raise RecoveryEvidenceArchiveError("archive integrity check failed")
            conn.execute("""CREATE TABLE IF NOT EXISTS recovery_evidence_archive (
                correlation_id TEXT NOT NULL PRIMARY KEY,
                plan_digest TEXT NOT NULL,
                bundle_digest TEXT NOT NULL,
                snapshot_digest TEXT NOT NULL,
                report_digest TEXT NOT NULL UNIQUE,
                disposition TEXT NOT NULL,
                bundle_payload BLOB NOT NULL,
                snapshot_payload BLOB NOT NULL,
                report_payload BLOB NOT NULL,
                archived_at TEXT NOT NULL,
                schema_version TEXT NOT NULL
            )""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS recovery_evidence_archive_no_update
                BEFORE UPDATE ON recovery_evidence_archive
                BEGIN SELECT RAISE(ABORT, 'append-only recovery evidence archive'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS recovery_evidence_archive_no_delete
                BEFORE DELETE ON recovery_evidence_archive
                BEGIN SELECT RAISE(ABORT, 'append-only recovery evidence archive'); END""")
            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            triggers = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name"
            ).fetchall()
            if [r["name"] for r in tables] != ["recovery_evidence_archive"]:
                raise RecoveryEvidenceArchiveError("unexpected archive schema objects")
            if [r["name"] for r in triggers] != [
                "recovery_evidence_archive_no_delete", "recovery_evidence_archive_no_update",
            ]:
                raise RecoveryEvidenceArchiveError("archive append-only triggers missing")
            columns = conn.execute("PRAGMA table_info(recovery_evidence_archive)").fetchall()
            expected = [
                ("correlation_id", "TEXT", 1, 1), ("plan_digest", "TEXT", 1, 0),
                ("bundle_digest", "TEXT", 1, 0), ("snapshot_digest", "TEXT", 1, 0),
                ("report_digest", "TEXT", 1, 0), ("disposition", "TEXT", 1, 0),
                ("bundle_payload", "BLOB", 1, 0), ("snapshot_payload", "BLOB", 1, 0),
                ("report_payload", "BLOB", 1, 0), ("archived_at", "TEXT", 1, 0),
                ("schema_version", "TEXT", 1, 0),
            ]
            actual = [(r["name"], r["type"].upper(), r["notnull"], r["pk"]) for r in columns]
            if actual != expected:
                raise RecoveryEvidenceArchiveError("archive table schema mismatch")

    @staticmethod
    def _validate_result(bundle_payload: bytes, snapshot_payload: bytes,
                         result: RecoveryEvidencePipelineResult):
        if not isinstance(bundle_payload, bytes) or not bundle_payload:
            raise ReferenceRejected("bundle payload must be non-empty bytes")
        if not isinstance(snapshot_payload, bytes) or not snapshot_payload:
            raise ReferenceRejected("snapshot payload must be non-empty bytes")
        replayed = run_recovery_evidence_verification_pipeline(bundle_payload, snapshot_payload)
        fields = (
            "schema_version", "bundle_valid", "snapshot_valid", "verification_valid",
            "report_built", "report_reverified", "plan_digest", "snapshot_digest",
            "report_digest", "disposition", "report_payload",
        )
        if any(getattr(result, name) != getattr(replayed, name) for name in fields):
            raise ReferenceRejected("pipeline result does not match replayed evidence")
        if not verify_recovery_lifecycle_verification_report(result.report_payload):
            raise ReferenceRejected("verification report is not independently replayable")
        return replayed

    def archive(self, bundle_payload: bytes, snapshot_payload: bytes,
                result: RecoveryEvidencePipelineResult, *, archived_at: str) -> ArchivedRecoveryEvidence:
        """Store a replay-verified result; repeated identical writes are idempotent."""
        if not isinstance(archived_at, str) or not archived_at:
            raise ValueError("archived_at must be a non-empty timestamp string")
        try:
            from datetime import datetime
            parsed = datetime.fromisoformat(archived_at.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise ValueError("archived_at must include a timezone")
        except ValueError as exc:
            raise ValueError("archived_at must be timezone-aware ISO-8601") from exc
        replayed = self._validate_result(bundle_payload, snapshot_payload, result)
        bundle_digest = _digest(bundle_payload)
        snapshot_digest = _digest(snapshot_payload)
        correlation_id = _correlation_id(
            replayed.plan_digest, bundle_digest, snapshot_digest, replayed.report_digest,
        )
        values = (
            correlation_id, replayed.plan_digest, bundle_digest, snapshot_digest,
            replayed.report_digest, replayed.disposition, bundle_payload,
            snapshot_payload, replayed.report_payload, archived_at, ARCHIVE_SCHEMA_VERSION,
        )
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM recovery_evidence_archive WHERE correlation_id=?",
                    (correlation_id,),
                ).fetchone()
                if row is not None:
                    existing = self._record(row)
                    if (
                        existing.bundle_payload != bundle_payload
                        or existing.snapshot_payload != snapshot_payload
                        or existing.report_payload != replayed.report_payload
                    ):
                        raise ReferenceConflict("correlation ID already maps to different evidence")
                    conn.commit()
                    return existing
                conn.execute(
                    "INSERT INTO recovery_evidence_archive VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    values,
                )
                row = conn.execute(
                    "SELECT * FROM recovery_evidence_archive WHERE correlation_id=?",
                    (correlation_id,),
                ).fetchone()
                conn.commit()
                return self._record(row)
        except (sqlite3.Error, OSError) as exc:
            raise RecoveryEvidenceArchiveError("evidence archive write failed") from exc

    def _record(self, row) -> ArchivedRecoveryEvidence:
        bundle = bytes(row["bundle_payload"])
        snapshot = bytes(row["snapshot_payload"])
        report = bytes(row["report_payload"])
        if row["schema_version"] != ARCHIVE_SCHEMA_VERSION:
            raise RecoveryEvidenceArchiveError("unsupported archive schema version")
        if (
            _digest(bundle) != row["bundle_digest"]
            or _digest(snapshot) != row["snapshot_digest"]
            or _digest(report) != row["report_digest"]
            or _correlation_id(
                row["plan_digest"], row["bundle_digest"], row["snapshot_digest"],
                row["report_digest"],
            ) != row["correlation_id"]
        ):
            raise RecoveryEvidenceArchiveError("archived evidence digest or correlation mismatch")
        return ArchivedRecoveryEvidence(
            correlation_id=row["correlation_id"], plan_digest=row["plan_digest"],
            bundle_digest=row["bundle_digest"], snapshot_digest=row["snapshot_digest"],
            report_digest=row["report_digest"], disposition=row["disposition"],
            bundle_payload=bundle, snapshot_payload=snapshot, report_payload=report,
            archived_at=row["archived_at"],
        )

    def get(self, correlation_id: str) -> ArchivedRecoveryEvidence | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM recovery_evidence_archive WHERE correlation_id=?",
                (correlation_id,),
            ).fetchone()
            return None if row is None else self._record(row)

    def list_correlation_ids(self) -> tuple[str, ...]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT correlation_id FROM recovery_evidence_archive ORDER BY archived_at, correlation_id"
            ).fetchall()
            return tuple(row["correlation_id"] for row in rows)

    def verify_archived(self, correlation_id: str) -> bool:
        """Re-read and replay all archived inputs; performs no writes."""
        record = self.get(correlation_id)
        if record is None:
            return False
        result = run_recovery_evidence_verification_pipeline(
            record.bundle_payload, record.snapshot_payload,
        )
        return (
            result.plan_digest == record.plan_digest
            and result.snapshot_digest == record.snapshot_digest
            and result.report_digest == record.report_digest
            and result.disposition == record.disposition
            and result.report_payload == record.report_payload
            and verify_recovery_lifecycle_verification_report(record.report_payload)
        )
