from jarvis_core.recovery_evidence_archive_audit import (
    audit_recovery_evidence_archive,
    verify_recovery_evidence_archive_audit_report,
)
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import SQLiteRecoveryEvidenceArchive
from test_recovery_evidence_pipeline import _inputs


def _archive_one(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    record = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T13:00:00+00:00",
    )
    return archive, record


def test_archive_audit_replays_records_and_verifies_report(tmp_path):
    archive, record = _archive_one(tmp_path)
    report = audit_recovery_evidence_archive(
        archive, expected_correlation_ids=[record.correlation_id],
    )
    assert report["complete_and_verified"] is True
    assert report["local_record_count"] == 1
    assert report["verified_record_count"] == 1
    assert verify_recovery_evidence_archive_audit_report(
        archive, report, expected_correlation_ids=[record.correlation_id],
    )


def test_archive_audit_detects_missing_ids_against_external_inventory(tmp_path):
    archive, record = _archive_one(tmp_path)
    report = audit_recovery_evidence_archive(
        archive,
        expected_correlation_ids=[record.correlation_id, "jarvis-recovery-evidence:missing"],
    )
    assert report["complete_and_verified"] is False
    assert report["missing_correlation_ids"] == ["jarvis-recovery-evidence:missing"]
    assert report["rejected_record_count"] == 0
    assert not verify_recovery_evidence_archive_audit_report(
        archive, report, expected_correlation_ids=[record.correlation_id],
    )


def test_archive_audit_report_tampering_and_staleness_are_rejected(tmp_path):
    archive, record = _archive_one(tmp_path)
    report = audit_recovery_evidence_archive(archive)
    altered = dict(report)
    altered["complete_and_verified"] = False
    assert not verify_recovery_evidence_archive_audit_report(archive, altered)

    second_dir = tmp_path / "second"
    second_dir.mkdir()
    bundle, snapshot = _inputs(second_dir)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    second = archive.archive(
        bundle, snapshot, result, archived_at="2026-12-21T13:01:00+00:00",
    )
    assert second.correlation_id != record.correlation_id
    assert not verify_recovery_evidence_archive_audit_report(archive, report)


def test_archive_audit_requires_unique_external_inventory(tmp_path):
    archive, record = _archive_one(tmp_path)
    import pytest
    from jarvis_core.recovery_evidence_archive_audit import RecoveryEvidenceArchiveAuditError

    with pytest.raises(RecoveryEvidenceArchiveAuditError):
        audit_recovery_evidence_archive(
            archive, expected_correlation_ids=[record.correlation_id, record.correlation_id],
        )


def test_archive_audit_rejects_string_as_inventory(tmp_path):
    import pytest
    from jarvis_core.recovery_evidence_archive_audit import RecoveryEvidenceArchiveAuditError

    archive, _ = _archive_one(tmp_path)
    with pytest.raises(RecoveryEvidenceArchiveAuditError):
        audit_recovery_evidence_archive(archive, expected_correlation_ids="not-an-id-list")
