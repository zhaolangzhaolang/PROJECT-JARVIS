from copy import deepcopy

import pytest

from jarvis_core.recovery_evidence_archive_chain import build_recovery_evidence_archive_chain
from jarvis_core.recovery_evidence_archive_inventory import (
    RecoveryEvidenceInventoryError,
    build_recovery_evidence_archive_inventory,
    export_recovery_evidence_archive_inventory,
    import_recovery_evidence_archive_inventory,
    verify_archive_chain_against_inventory,
    verify_recovery_evidence_archive_inventory,
)
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import SQLiteRecoveryEvidenceArchive
from test_recovery_evidence_pipeline import _inputs


def _archive(tmp_path):
    folder = tmp_path / "inputs"
    folder.mkdir()
    bundle, snapshot = _inputs(folder)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    archive.archive(bundle, snapshot, result, archived_at="2026-12-21T15:00:00+00:00")
    return archive


def test_inventory_round_trip_and_chain_binding(tmp_path):
    chain = build_recovery_evidence_archive_chain(_archive(tmp_path))
    inventory = build_recovery_evidence_archive_inventory(
        chain,
        repository_instance_id="test-repository-instance",
        created_at="2026-12-21T15:01:00+00:00",
    )
    payload = export_recovery_evidence_archive_inventory(inventory)
    restored = import_recovery_evidence_archive_inventory(payload)
    assert restored == inventory
    assert verify_recovery_evidence_archive_inventory(
        restored,
        expected_repository_instance_id="test-repository-instance",
        expected_inventory_digest=inventory["inventory_digest"],
    )
    assert verify_archive_chain_against_inventory(chain, restored)


def test_inventory_rejects_wrong_scope_and_chain_fork(tmp_path):
    chain = build_recovery_evidence_archive_chain(_archive(tmp_path))
    inventory = build_recovery_evidence_archive_inventory(
        chain,
        repository_instance_id="repo-A",
        created_at="2026-12-21T15:01:00+00:00",
    )
    assert not verify_recovery_evidence_archive_inventory(
        inventory, expected_repository_instance_id="repo-B",
    )
    fork = deepcopy(chain)
    fork["head_digest"] = "sha256:" + "0" * 64
    assert not verify_archive_chain_against_inventory(fork, inventory)


def test_inventory_rejects_duplicate_keys_noncanonical_and_unknown_fields(tmp_path):
    chain = build_recovery_evidence_archive_chain(_archive(tmp_path))
    inventory = build_recovery_evidence_archive_inventory(
        chain,
        repository_instance_id="repo-A",
        created_at="2026-12-21T15:01:00+00:00",
    )
    payload = export_recovery_evidence_archive_inventory(inventory)
    with pytest.raises(RecoveryEvidenceInventoryError):
        import_recovery_evidence_archive_inventory(payload.replace(b'"format":', b'"format":"duplicate","format":', 1))
    with pytest.raises(RecoveryEvidenceInventoryError):
        import_recovery_evidence_archive_inventory(b" " + payload)
    unknown = dict(inventory, unexpected=True)
    with pytest.raises(RecoveryEvidenceInventoryError):
        export_recovery_evidence_archive_inventory(unknown)


def test_inventory_requires_timezone_aware_creation_time(tmp_path):
    chain = build_recovery_evidence_archive_chain(_archive(tmp_path))
    with pytest.raises(RecoveryEvidenceInventoryError):
        build_recovery_evidence_archive_inventory(
            chain, repository_instance_id="repo-A", created_at="2026-12-21T15:01:00",
        )
