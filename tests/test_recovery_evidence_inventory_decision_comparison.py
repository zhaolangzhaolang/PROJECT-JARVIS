from copy import deepcopy

import pytest

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    export_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_decision_comparison import (
    DIVERGENCE,
    IDENTICAL,
    REFERENCE_CONFLICT,
    REGRESSION,
    SCOPE_MISMATCH,
    InventoryDecisionComparisonError,
    compare_inventory_recovery_decision_bundles,
    verify_inventory_recovery_decision_comparison,
)
from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    build_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import (
    build_inventory_lifecycle_record,
    _digest,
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


def test_comparison_identical_and_report_verification(tmp_path):
    history = _histories(tmp_path)
    left = _payload(history, history[-1])
    right = _payload(history, history[-1])
    report = compare_inventory_recovery_decision_bundles(left, right)
    assert report["disposition"] == IDENTICAL
    assert report["local_history"]["status"] == IDENTICAL
    assert verify_inventory_recovery_decision_comparison(left, right, report)
    altered = deepcopy(report)
    altered["disposition"] = "HEALTHY"
    assert not verify_inventory_recovery_decision_comparison(left, right, altered)


def test_comparison_detects_history_regression_and_reference_conflict(tmp_path):
    history = _histories(tmp_path)
    left = _payload(history[:1], history[-1])
    right = _payload(history, history[-1])
    report = compare_inventory_recovery_decision_bundles(left, right)
    assert report["local_history"]["status"] == REGRESSION
    assert report["external_reference_status"] == "MATCH"
    assert report["disposition"] == REGRESSION

    other_reference = _payload(history, history[0])
    conflict = compare_inventory_recovery_decision_bundles(right, other_reference)
    assert conflict["external_reference_status"] == "REFERENCE_CONFLICT"
    assert conflict["disposition"] == REFERENCE_CONFLICT


def test_comparison_detects_same_generation_fork(tmp_path):
    history = _histories(tmp_path)
    fork = deepcopy(history)
    fork[-1]["inventory_digest"] = "sha256:" + "a" * 64
    fork[-1]["lifecycle_digest"] = _digest({
        key: value for key, value in fork[-1].items() if key != "lifecycle_digest"
    })
    left = _payload(history, history[-1])
    right = _payload(fork, fork[-1])
    report = compare_inventory_recovery_decision_bundles(left, right)
    assert report["local_history"]["status"] == DIVERGENCE
    assert report["disposition"] == DIVERGENCE


def test_comparison_rejects_cross_scope_and_invalid_payload(tmp_path):
    history = _histories(tmp_path)
    left = _payload(history, history[-1])
    other = _payload(history, history[-1], repository="another-repository")
    report = compare_inventory_recovery_decision_bundles(left, other)
    assert report["disposition"] == SCOPE_MISMATCH
    with pytest.raises(InventoryDecisionComparisonError):
        compare_inventory_recovery_decision_bundles(left, b"not-json")
