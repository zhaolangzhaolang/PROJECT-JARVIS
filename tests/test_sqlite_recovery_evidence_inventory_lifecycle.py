import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from jarvis_core.monotonic_reference import ReferenceConflict
from jarvis_core.recovery_evidence_archive_chain import build_recovery_evidence_archive_chain
from jarvis_core.recovery_evidence_archive_inventory import build_recovery_evidence_archive_inventory
from jarvis_core.sqlite_recovery_evidence_inventory_lifecycle import (
    RecoveryEvidenceInventoryStoreError,
    SQLiteRecoveryEvidenceInventoryLifecycleStore,
    import_inventory_lifecycle_history,
)
from jarvis_core.recovery_evidence_pipeline import run_recovery_evidence_verification_pipeline
from jarvis_core.sqlite_recovery_evidence_archive import SQLiteRecoveryEvidenceArchive
from test_recovery_evidence_pipeline import _inputs


def _add_record(archive, tmp_path, name, archived_at):
    folder = tmp_path / name
    folder.mkdir()
    bundle, snapshot = _inputs(folder)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    archive.archive(bundle, snapshot, result, archived_at=archived_at)


def _inventory(archive, created_at):
    return build_recovery_evidence_archive_inventory(
        build_recovery_evidence_archive_chain(archive),
        repository_instance_id="sqlite-inventory-store-test",
        created_at=created_at,
    )


def test_sqlite_inventory_lifecycle_register_advance_and_reopen(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T17:00:00+00:00")
    first_inventory = _inventory(archive, "2026-12-21T17:01:00+00:00")
    path = tmp_path / "inventory-lifecycle.sqlite"
    store = SQLiteRecoveryEvidenceInventoryLifecycleStore(path)
    first = store.register(first_inventory)
    assert first["generation"] == 1

    _add_record(archive, tmp_path, "two", "2026-12-21T17:02:00+00:00")
    second_inventory = _inventory(archive, "2026-12-21T17:03:00+00:00")
    second = store.advance(second_inventory, expected_generation=1)
    assert second["generation"] == 2
    reopened = SQLiteRecoveryEvidenceInventoryLifecycleStore(path)
    history = reopened.get_history("sqlite-inventory-store-test")
    assert [item["generation"] for item in history] == [1, 2]
    report = reopened.audit(
        "sqlite-inventory-store-test",
        expected_head_digest=second["lifecycle_digest"],
        expected_generation=2,
    )
    assert report["complete"] is True
    assert report["verified_count"] == 2
    exported = reopened.export_history("sqlite-inventory-store-test")\n    assert import_inventory_lifecycle_history(exported) == history\n    with pytest.raises(RecoveryEvidenceInventoryStoreError):\n        import_inventory_lifecycle_history(b" " + exported)


def test_sqlite_inventory_lifecycle_rejects_stale_generation(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T17:00:00+00:00")
    inventory = _inventory(archive, "2026-12-21T17:01:00+00:00")
    store = SQLiteRecoveryEvidenceInventoryLifecycleStore(tmp_path / "lifecycle.sqlite")
    store.register(inventory)
    with pytest.raises(ReferenceConflict):
        store.advance(inventory, expected_generation=2)


def test_sqlite_inventory_lifecycle_concurrent_cas_has_one_winner(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T17:00:00+00:00")
    first = _inventory(archive, "2026-12-21T17:01:00+00:00")
    store_path = tmp_path / "lifecycle.sqlite"
    SQLiteRecoveryEvidenceInventoryLifecycleStore(store_path).register(first)

    _add_record(archive, tmp_path, "two", "2026-12-21T17:02:00+00:00")
    candidate = _inventory(archive, "2026-12-21T17:03:00+00:00")

    def advance():
        try:
            return SQLiteRecoveryEvidenceInventoryLifecycleStore(store_path).advance(
                candidate, expected_generation=1,
            )
        except ReferenceConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: advance(), range(2)))
    assert sum(item is not None for item in results) == 1
    history = SQLiteRecoveryEvidenceInventoryLifecycleStore(store_path).get_history(
        "sqlite-inventory-store-test",
    )
    assert len(history) == 2
    assert history[-1]["generation"] == 2


def test_sqlite_inventory_lifecycle_detects_deleted_history_row(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _add_record(archive, tmp_path, "one", "2026-12-21T17:00:00+00:00")
    first = _inventory(archive, "2026-12-21T17:01:00+00:00")
    store_path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryEvidenceInventoryLifecycleStore(store_path)
    store.register(first)
    _add_record(archive, tmp_path, "two", "2026-12-21T17:02:00+00:00")
    second = _inventory(archive, "2026-12-21T17:03:00+00:00")
    store.advance(second, expected_generation=1)

    with sqlite3.connect(store_path) as conn:
        conn.execute("DROP TRIGGER inventory_lifecycle_no_delete")
        conn.execute(
            "DELETE FROM recovery_evidence_inventory_lifecycle WHERE generation=1",
        )
    with pytest.raises(Exception):
        SQLiteRecoveryEvidenceInventoryLifecycleStore(store_path).get_history(
            "sqlite-inventory-store-test",
        )
