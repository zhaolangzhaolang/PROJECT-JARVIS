from copy import deepcopy

from jarvis_core.recovery_evidence_inventory_lifecycle import (
    build_inventory_lifecycle_record,
    _digest,
)
from jarvis_core.recovery_evidence_inventory_recovery import (
    BACKUP_BEHIND_EXPECTED,
    FORK_OR_REWRITE,
    HEALTHY,
    LOCAL_AHEAD_EXPECTED,
    LOCAL_BEHIND_EXPECTED,
    REFERENCE_UNAVAILABLE,
    audit_inventory_lifecycle_recovery,
)
from jarvis_core.recovery_evidence_archive_chain import build_recovery_evidence_archive_chain
from jarvis_core.recovery_evidence_archive_inventory import build_recovery_evidence_archive_inventory
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import SQLiteRecoveryEvidenceArchive
from test_recovery_evidence_pipeline import _inputs


def _append(archive, tmp_path, label, timestamp):
    folder = tmp_path / label
    folder.mkdir()
    bundle, snapshot = _inputs(folder)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    archive.archive(bundle, snapshot, result, archived_at=timestamp)


def _record(archive, created_at, generation, previous=None):
    inventory = build_recovery_evidence_archive_inventory(
        build_recovery_evidence_archive_chain(archive),
        repository_instance_id="recovery-audit-repo",
        created_at=created_at,
    )
    return build_inventory_lifecycle_record(
        inventory, generation=generation, previous_lifecycle_digest=previous,
    )


def _two_generations(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _append(archive, tmp_path, "one", "2026-12-21T18:00:00+00:00")
    first = _record(archive, "2026-12-21T18:01:00+00:00", 1)
    _append(archive, tmp_path, "two", "2026-12-21T18:02:00+00:00")
    second = _record(
        archive, "2026-12-21T18:03:00+00:00", 2, first["lifecycle_digest"],
    )
    return first, second


def test_recovery_audit_classifies_healthy_and_backup_ahead(tmp_path):
    first, second = _two_generations(tmp_path)
    report = audit_inventory_lifecycle_recovery(
        [first, second],
        repository_instance_id="recovery-audit-repo",
        expected_head_digest=second["lifecycle_digest"],
        expected_generation=2,
        backup_records=[first, second],
    )
    assert report["disposition"] == HEALTHY
    assert report["local_status"] == HEALTHY
    assert report["backup_status"] == HEALTHY
    assert report["recovery_executed"] is False

    stale_backup = audit_inventory_lifecycle_recovery(
        [first, second],
        repository_instance_id="recovery-audit-repo",
        expected_head_digest=second["lifecycle_digest"],
        expected_generation=2,
        backup_records=[first],
    )
    assert stale_backup["backup_status"] == BACKUP_BEHIND_EXPECTED


def test_recovery_audit_classifies_local_rollback_and_backup_candidate(tmp_path):
    first, second = _two_generations(tmp_path)
    report = audit_inventory_lifecycle_recovery(
        [first],
        repository_instance_id="recovery-audit-repo",
        expected_head_digest=second["lifecycle_digest"],
        expected_generation=2,
        backup_records=[first, second],
    )
    assert report["local_status"] == LOCAL_BEHIND_EXPECTED
    assert report["backup_status"] == HEALTHY
    assert report["disposition"] == LOCAL_BEHIND_EXPECTED


def test_recovery_audit_classifies_ahead_and_same_generation_fork(tmp_path):
    first, second = _two_generations(tmp_path)
    ahead = audit_inventory_lifecycle_recovery(
        [first, second],
        repository_instance_id="recovery-audit-repo",
        expected_head_digest=first["lifecycle_digest"],
        expected_generation=1,
    )
    assert ahead["local_status"] == LOCAL_AHEAD_EXPECTED

    fork = deepcopy(second)
    fork["inventory_digest"] = "sha256:" + "f" * 64
    fork["lifecycle_digest"] = _digest({
        key: value for key, value in fork.items() if key != "lifecycle_digest"
    })
    conflict = audit_inventory_lifecycle_recovery(
        [first, fork],
        repository_instance_id="recovery-audit-repo",
        expected_head_digest=second["lifecycle_digest"],
        expected_generation=2,
    )
    assert conflict["local_status"] == FORK_OR_REWRITE


def test_recovery_audit_fails_closed_without_external_reference(tmp_path):
    first, _ = _two_generations(tmp_path)
    report = audit_inventory_lifecycle_recovery(
        [first],
        repository_instance_id="recovery-audit-repo",
        expected_head_digest=None,
        expected_generation=None,
    )
    assert report["disposition"] == REFERENCE_UNAVAILABLE
    assert report["external_reference_authenticated_by_engine"] is False
