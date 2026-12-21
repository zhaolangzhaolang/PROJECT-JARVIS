from copy import deepcopy

import pytest

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    build_inventory_recovery_decision_bundle,
    export_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_reconciliation import (
    INCOMPARABLE,
    QUARANTINE_REQUIRED,
    RECONCILED,
    REVIEW_REQUIRED,
    InventoryEvidenceReconciliationError,
    reconcile_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_reconciliation,
)
from test_recovery_evidence_inventory_decision_bundle import _histories


def _payload(records, expected, repository="decision-bundle-test"):
    bundle = build_inventory_recovery_decision_bundle(
        records,
        repository_instance_id=repository,
        expected_head_digest=expected["lifecycle_digest"],
        expected_generation=expected["generation"],
        backup_records=records,
    )
    return export_inventory_recovery_decision_bundle(bundle)


def test_reconcile_identical_evidence_and_verify_report(tmp_path):
    history = _histories(tmp_path)
    payload = _payload(history, history[-1])
    report = reconcile_inventory_recovery_evidence([payload, payload])
    assert report["disposition"] == RECONCILED
    assert report["pairwise_comparison_count"] == 1
    assert report["source_selection"] == "NOT_PERFORMED"
    assert report["external_reference_authenticated"] is False
    assert report["recovery_authorized"] is False
    assert report["recovery_executed"] is False
    assert verify_inventory_recovery_evidence_reconciliation(
        [payload, payload], report,
    )


def test_reconcile_progression_requires_review(tmp_path):
    history = _histories(tmp_path)
    older = _payload(history[:1], history[-1])
    newer = _payload(history, history[-1])
    report = reconcile_inventory_recovery_evidence([older, newer])
    assert report["disposition"] == REVIEW_REQUIRED
    assert report["pairwise_comparisons"][0]["comparison"]["local_history"]["status"] == "REGRESSION"


def test_reconcile_divergence_requires_quarantine(tmp_path):
    history = _histories(tmp_path)
    fork = deepcopy(history)
    fork[-1]["inventory_digest"] = "sha256:" + "b" * 64
    from jarvis_core.recovery_evidence_inventory_lifecycle import _digest
    fork[-1]["lifecycle_digest"] = _digest({
        key: value for key, value in fork[-1].items() if key != "lifecycle_digest"
    })
    left = _payload(history, history[-1])
    right = _payload(fork, fork[-1])
    report = reconcile_inventory_recovery_evidence([left, right])
    assert report["disposition"] == QUARANTINE_REQUIRED


def test_reconcile_different_repository_scopes_are_incomparable(tmp_path):
    history = _histories(tmp_path)
    left = _payload(history, history[-1])
    right = _payload(history, history[-1], repository="other-instance")
    report = reconcile_inventory_recovery_evidence([left, right])
    assert report["disposition"] == INCOMPARABLE


def test_reconcile_rejects_too_few_or_invalid_bundles(tmp_path):
    history = _histories(tmp_path)
    payload = _payload(history, history[-1])
    with pytest.raises(InventoryEvidenceReconciliationError):
        reconcile_inventory_recovery_evidence([payload])
    with pytest.raises(InventoryEvidenceReconciliationError):
        reconcile_inventory_recovery_evidence([payload, b"invalid"])
