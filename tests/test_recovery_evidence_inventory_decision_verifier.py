from copy import deepcopy

import pytest

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    export_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_decision_verifier import (
    InventoryDecisionVerificationError,
    build_inventory_recovery_decision_verification_report,
    verify_inventory_recovery_decision_verification_report,
)
from test_recovery_evidence_inventory_decision_bundle import _build, _histories


def test_offline_verifier_replays_bundle_and_reports_limits(tmp_path):
    history = _histories(tmp_path)
    payload = export_inventory_recovery_decision_bundle(_build(history, history))
    report = build_inventory_recovery_decision_verification_report(payload)
    assert report["disposition"] == "HEALTHY"
    assert report["checks"]["bundle_imported"] is True
    assert report["checks"]["audit_projection_replayed"] is True
    assert report["checks"]["external_reference_authenticated"] is False
    assert report["checks"]["recovery_authorized"] is False
    assert report["checks"]["recovery_executed"] is False
    assert verify_inventory_recovery_decision_verification_report(payload, report)


def test_offline_verifier_rejects_invalid_bundle_and_modified_report(tmp_path):
    history = _histories(tmp_path)
    payload = export_inventory_recovery_decision_bundle(_build(history))
    report = build_inventory_recovery_decision_verification_report(payload)
    altered = deepcopy(report)
    altered["disposition"] = "HEALTHY"
    assert not verify_inventory_recovery_decision_verification_report(payload, altered)

    with pytest.raises(InventoryDecisionVerificationError):
        build_inventory_recovery_decision_verification_report(payload + b" ")


def test_offline_verifier_report_is_deterministic(tmp_path):
    history = _histories(tmp_path)
    payload = export_inventory_recovery_decision_bundle(_build(history, history))
    first = build_inventory_recovery_decision_verification_report(payload)
    second = build_inventory_recovery_decision_verification_report(payload)
    assert first == second
