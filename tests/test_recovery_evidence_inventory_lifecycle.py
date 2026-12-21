from copy import deepcopy

from jarvis_core.recovery_evidence_archive_chain import build_recovery_evidence_archive_chain
from jarvis_core.recovery_evidence_archive_inventory import build_recovery_evidence_archive_inventory
from jarvis_core.recovery_evidence_inventory_lifecycle import (
    audit_inventory_lifecycle_history,
    build_inventory_lifecycle_record,
    verify_inventory_lifecycle_record,
    verify_inventory_lifecycle_transition,
)
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import SQLiteRecoveryEvidenceArchive
from test_recovery_evidence_pipeline import _inputs


def _add_record(archive, tmp_path, name, archived_at):
    folder = tmp_path / name
    folder.mkdir()
    bundle, snapshot = _inputs(folder)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    return archive.archive(bundle, snapshot, result, archived_at=archived_at)


def _inventory(archive):
    return build_recovery_evidence_archive_inventory(
        build_recovery_evidence_archive_chain(archive),
        repository_instance_id="repo-lifecycle-test",
        created_at="2026-12-21T16:00:00+00:00",
    )


def test_inventory_lifecycle_enrollment_and_monotonic_advance(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T15:00:00+00:00")
    first_inventory = _inventory(archive)
    first = build_inventory_lifecycle_record(first_inventory, generation=1)

    _add_record(archive, tmp_path, "two", "2026-12-21T15:01:00+00:00")
    second_inventory = _inventory(archive)
    second = build_inventory_lifecycle_record(
        second_inventory,
        generation=2,
        previous_lifecycle_digest=first["lifecycle_digest"],
    )

    assert verify_inventory_lifecycle_record(first)
    assert verify_inventory_lifecycle_record(second)
    assert verify_inventory_lifecycle_transition(first, second)
    report = audit_inventory_lifecycle_history([first, second])
    assert report["complete"] is True
    assert report["verified_count"] == 2


def test_inventory_lifecycle_rejects_rollback_fork_and_scope_change(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T15:00:00+00:00")
    first = build_inventory_lifecycle_record(_inventory(archive), generation=1)
    _add_record(archive, tmp_path, "two", "2026-12-21T15:01:00+00:00")
    second = build_inventory_lifecycle_record(
        _inventory(archive), generation=2,
        previous_lifecycle_digest=first["lifecycle_digest"],
    )

    forged_predecessor = deepcopy(second)
    forged_predecessor["previous_lifecycle_digest"] = "sha256:" + "0" * 64
    from jarvis_core.recovery_evidence_inventory_lifecycle import _digest
    forged_predecessor["lifecycle_digest"] = _digest({
        key: value for key, value in forged_predecessor.items() if key != "lifecycle_digest"
    })
    assert not verify_inventory_lifecycle_transition(first, forged_predecessor)

    wrong_scope = deepcopy(second)
    wrong_scope["repository_instance_id"] = "other-repo"
    wrong_scope["lifecycle_digest"] = _digest({
        key: value for key, value in wrong_scope.items() if key != "lifecycle_digest"
    })
    assert not verify_inventory_lifecycle_transition(first, wrong_scope)


def test_inventory_lifecycle_audit_rejects_missing_generation(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T15:00:00+00:00")
    first = build_inventory_lifecycle_record(_inventory(archive), generation=1)
    _add_record(archive, tmp_path, "two", "2026-12-21T15:01:00+00:00")
    second = build_inventory_lifecycle_record(
        _inventory(archive), generation=2,
        previous_lifecycle_digest=first["lifecycle_digest"],
    )
    report = audit_inventory_lifecycle_history([second])
    assert report["complete"] is False
    assert report["errors"] == [{"index": 0, "reason": "MISSING_INITIAL_GENERATION"}]


def test_inventory_lifecycle_audit_detects_truncated_tail_with_external_head(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T15:00:00+00:00")
    first = build_inventory_lifecycle_record(_inventory(archive), generation=1)
    _add_record(archive, tmp_path, "two", "2026-12-21T15:01:00+00:00")
    second = build_inventory_lifecycle_record(
        _inventory(archive), generation=2,
        previous_lifecycle_digest=first["lifecycle_digest"],
    )
    truncated = audit_inventory_lifecycle_history(
        [first],
        expected_head_digest=second["lifecycle_digest"],
        expected_generation=2,
    )
    assert truncated["complete"] is False
    assert {item["reason"] for item in truncated["errors"]} == {
        "EXPECTED_HEAD_MISMATCH", "EXPECTED_GENERATION_MISMATCH",
    }
