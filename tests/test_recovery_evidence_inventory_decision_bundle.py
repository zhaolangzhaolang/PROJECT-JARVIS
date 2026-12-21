from copy import deepcopy

import pytest

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    InventoryDecisionBundleError,
    build_inventory_recovery_decision_bundle,
    export_inventory_recovery_decision_bundle,
    import_inventory_recovery_decision_bundle,
    verify_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import build_inventory_lifecycle_record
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


def _histories(tmp_path):
    archive = SQLiteRecoveryEvidenceArchive(tmp_path / "archive.sqlite")
    _append(archive, tmp_path, "one", "2026-12-21T19:00:00+00:00")
    first_inventory = build_recovery_evidence_archive_inventory(
        build_recovery_evidence_archive_chain(archive),
        repository_instance_id="decision-bundle-test",
        created_at="2026-12-21T19:01:00+00:00",
    )
    first = build_inventory_lifecycle_record(first_inventory, generation=1)
    _append(archive, tmp_path, "two", "2026-12-21T19:02:00+00:00")
    second_inventory = build_recovery_evidence_archive_inventory(
        build_recovery_evidence_archive_chain(archive),
        repository_instance_id="decision-bundle-test",
        created_at="2026-12-21T19:03:00+00:00",
    )
    second = build_inventory_lifecycle_record(
        second_inventory, generation=2,
        previous_lifecycle_digest=first["lifecycle_digest"],
    )
    return [first, second]


def _build(records, backup=None):
    return build_inventory_recovery_decision_bundle(
        records,
        repository_instance_id="decision-bundle-test",
        expected_head_digest=records[-1]["lifecycle_digest"],
        expected_generation=records[-1]["generation"],
        backup_records=backup,
    )


def test_inventory_recovery_decision_bundle_round_trip(tmp_path):
    history = _histories(tmp_path)
    bundle = _build(history, history)
    assert verify_inventory_recovery_decision_bundle(bundle)
    payload = export_inventory_recovery_decision_bundle(bundle)
    assert import_inventory_recovery_decision_bundle(payload) == bundle
    assert export_inventory_recovery_decision_bundle(
        import_inventory_recovery_decision_bundle(payload),
    ) == payload


def test_inventory_recovery_decision_bundle_rejects_audit_or_digest_tampering(tmp_path):
    history = _histories(tmp_path)
    bundle = _build(history)
    altered_audit = deepcopy(bundle)
    altered_audit["audit"]["disposition"] = "HEALTHY"
    assert not verify_inventory_recovery_decision_bundle(altered_audit)

    altered_reference = deepcopy(bundle)
    altered_reference["external_reference"]["expected_generation"] = 1
    assert not verify_inventory_recovery_decision_bundle(altered_reference)


def test_inventory_recovery_decision_bundle_import_is_strict(tmp_path):
    bundle = _build(_histories(tmp_path))
    payload = export_inventory_recovery_decision_bundle(bundle)
    with pytest.raises(InventoryDecisionBundleError):
        import_inventory_recovery_decision_bundle(payload.replace(b'"schema_version":"0.1"', b'"schema_version":"0.1","schema_version":"0.1"'))
    with pytest.raises(InventoryDecisionBundleError):
        import_inventory_recovery_decision_bundle(b" " + payload)
    with pytest.raises(InventoryDecisionBundleError):
        import_inventory_recovery_decision_bundle(payload + b" ")
    with pytest.raises(InventoryDecisionBundleError):
        import_inventory_recovery_decision_bundle(b'{"x":NaN}')
