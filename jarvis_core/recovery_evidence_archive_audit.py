"""Read-only integrity audit and deterministic report for the local evidence archive.

An expected ID set can detect omissions relative to a caller-retained inventory.
Without such an independent inventory or pinned report digest, this audit
cannot prove that the local archive contains every record ever written.
"""
from __future__ import annotations

from typing import Iterable

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.sqlite_recovery_evidence_archive import (
    ARCHIVE_SCHEMA_VERSION,
    RecoveryEvidenceArchiveError,
    SQLiteRecoveryEvidenceArchive,
)

AUDIT_SCHEMA_VERSION = "0.1"
REPORT_FORMAT = "jarvis-recovery-evidence-archive-audit"


class RecoveryEvidenceArchiveAuditError(ValueError):
    """An archive audit request or report is malformed."""


def _report_digest(report: dict) -> str:
    body = {key: value for key, value in report.items() if key != "report_digest"}
    return "sha256:" + sha256_digest(canonical_json(body).encode("utf-8"))


def audit_recovery_evidence_archive(
    archive: SQLiteRecoveryEvidenceArchive,
    *,
    expected_correlation_ids: Iterable[str] | None = None,
) -> dict:
    """Audit every locally listed record; optionally compare to an external inventory."""
    if not isinstance(archive, SQLiteRecoveryEvidenceArchive):
        raise TypeError("archive must be SQLiteRecoveryEvidenceArchive")
    try:
        local_ids = archive.list_correlation_ids()
        if len(local_ids) != len(set(local_ids)):
            raise RecoveryEvidenceArchiveAuditError("duplicate local correlation IDs")
        if expected_correlation_ids is None:
            expected = None
        else:
            if isinstance(expected_correlation_ids, (str, bytes)):
                raise RecoveryEvidenceArchiveAuditError("expected inventory must be an iterable of IDs, not a string")
            expected_values = tuple(expected_correlation_ids)
            if any(not isinstance(item, str) or not item for item in expected_values):
                raise RecoveryEvidenceArchiveAuditError("expected IDs must be non-empty strings")
            if len(expected_values) != len(set(expected_values)):
                raise RecoveryEvidenceArchiveAuditError("expected inventory contains duplicates")
            expected = tuple(sorted(expected_values))
        local_sorted = tuple(sorted(local_ids))
        expected_set = set(expected) if expected is not None else set(local_sorted)
        local_set = set(local_sorted)
        missing = sorted(expected_set - local_set)
        unexpected = sorted(local_set - expected_set) if expected is not None else []
        entries = []
        for correlation_id in local_sorted:
            try:
                record = archive.get(correlation_id)
                if record is None:
                    entries.append({
                        "correlation_id": correlation_id,
                        "status": "MISSING_DURING_AUDIT",
                        "verified": False,
                    })
                    continue
                replay_valid = archive.verify_archived(correlation_id)
                entries.append({
                    "correlation_id": correlation_id,
                    "plan_digest": record.plan_digest,
                    "bundle_digest": record.bundle_digest,
                    "snapshot_digest": record.snapshot_digest,
                    "report_digest": record.report_digest,
                    "disposition": record.disposition,
                    "archived_at": record.archived_at,
                    "status": "VERIFIED" if replay_valid else "REPLAY_MISMATCH",
                    "verified": bool(replay_valid),
                })
            except RecoveryEvidenceArchiveError as exc:
                entries.append({
                    "correlation_id": correlation_id,
                    "status": "RECORD_INVALID",
                    "verified": False,
                    "error_type": type(exc).__name__,
                })
        all_verified = (
            all(entry["verified"] for entry in entries)
            and not missing and not unexpected
        )
        report = {
            "format": REPORT_FORMAT,
            "schema_version": AUDIT_SCHEMA_VERSION,
            "archive_schema_version": ARCHIVE_SCHEMA_VERSION,
            "local_record_count": len(local_sorted),
            "expected_record_count": None if expected is None else len(expected),
            "verified_record_count": sum(1 for entry in entries if entry["verified"]),
            "rejected_record_count": sum(1 for entry in entries if not entry["verified"]),
            "missing_correlation_ids": missing,
            "unexpected_correlation_ids": unexpected,
            "inventory_compared": expected is not None,
            "entries": entries,
            "complete_and_verified": bool(all_verified),
            "limitations": [
                "local SQLite contents are not independently authenticated",
                "without a caller-retained inventory, deleted records cannot be inferred",
                "the report digest is unkeyed and is not an external anti-rollback anchor",
                "replay verification does not authorize recovery execution",
            ],
        }
        report["report_digest"] = _report_digest(report)
        return report
    except (sqlite3_error_types()) as exc:
        raise RecoveryEvidenceArchiveAuditError("archive could not be audited") from exc


def sqlite3_error_types():
    # Keep SQLite implementation details out of the public API surface.
    import sqlite3
    return (sqlite3.Error, OSError)


def verify_recovery_evidence_archive_audit_report(
    archive: SQLiteRecoveryEvidenceArchive,
    report: dict,
    *,
    expected_correlation_ids: Iterable[str] | None = None,
) -> bool:
    """Recompute the current audit and compare the complete deterministic report."""
    if not isinstance(report, dict):
        return False
    try:
        if set(report) != {
            "format", "schema_version", "archive_schema_version",
            "local_record_count", "expected_record_count",
            "verified_record_count", "rejected_record_count",
            "missing_correlation_ids", "unexpected_correlation_ids",
            "inventory_compared", "entries", "complete_and_verified",
            "limitations", "report_digest",
        }:
            return False
        if report.get("format") != REPORT_FORMAT:
            return False
        if report.get("schema_version") != AUDIT_SCHEMA_VERSION:
            return False
        if report.get("archive_schema_version") != ARCHIVE_SCHEMA_VERSION:
            return False
        if report.get("report_digest") != _report_digest(report):
            return False
        current = audit_recovery_evidence_archive(
            archive, expected_correlation_ids=expected_correlation_ids,
        )
        return canonical_json(report) == canonical_json(current)
    except (RecoveryEvidenceArchiveAuditError, RecoveryEvidenceArchiveError, TypeError, ValueError):
        return False
