import sqlite3
from contextlib import closing

import pytest

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import (
    RecoveryEvidenceArchiveError,
    SQLiteRecoveryEvidenceArchive,
)
from test_recovery_evidence_pipeline import _inputs


def test_archive_reopens_and_replays_full_pipeline(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    path = tmp_path / "evidence-archive.sqlite"
    archive = SQLiteRecoveryEvidenceArchive(path)
    record = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T12:30:00+00:00",
    )
    assert record.correlation_id.startswith("jarvis-recovery-evidence:")
    assert archive.verify_archived(record.correlation_id) is True
    assert archive.list_correlation_ids() == (record.correlation_id,)

    reopened = SQLiteRecoveryEvidenceArchive(path)
    loaded = reopened.get(record.correlation_id)
    assert loaded == record
    assert reopened.verify_archived(record.correlation_id) is True


def test_archive_is_idempotent_for_same_evidence(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    first = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T12:30:00+00:00",
    )
    second = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T12:31:00+00:00",
    )
    assert second == first
    assert len(archive.list_correlation_ids()) == 1


def test_archive_rejects_pipeline_result_not_matching_inputs(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    other_dir = tmp_path / "other"\n    other_dir.mkdir()\n    other_bundle, _ = _inputs(other_dir)
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    with pytest.raises(ReferenceRejected):
        archive.archive(
            other_bundle, snapshot, result,
            archived_at="2026-12-21T12:30:00+00:00",
        )


def test_archive_rejects_row_mutation_and_append_only_delete(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    path = tmp_path / "archive.sqlite"
    archive = SQLiteRecoveryEvidenceArchive(path)
    record = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T12:30:00+00:00",
    )
    with closing(sqlite3.connect(path)) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE recovery_evidence_archive SET disposition='forged' WHERE correlation_id=?",
                (record.correlation_id,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM recovery_evidence_archive WHERE correlation_id=?",
                (record.correlation_id,),
            )
    assert archive.verify_archived(record.correlation_id) is True


def test_archive_detects_digest_corruption_if_trigger_is_bypassed(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    path = tmp_path / "archive.sqlite"
    archive = SQLiteRecoveryEvidenceArchive(path)
    record = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T12:30:00+00:00",
    )
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("DROP TRIGGER recovery_evidence_archive_no_update")
        conn.execute(
            "UPDATE recovery_evidence_archive SET report_payload=? WHERE correlation_id=?",
            (b"tampered", record.correlation_id),
        )
    with pytest.raises(RecoveryEvidenceArchiveError):
        archive.get(record.correlation_id)
