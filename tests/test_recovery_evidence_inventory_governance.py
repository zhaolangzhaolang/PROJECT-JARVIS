from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    build_inventory_recovery_decision_bundle,
    export_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import _digest\nfrom jarvis_core.recovery_evidence_inventory_governance import (
    ACCEPTED_FOR_REVIEW,
    INCOMPARABLE,
    INSUFFICIENT_TRUST,
    QUARANTINED,
    REVIEW_REQUIRED,
    govern_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_governance,
)
from test_recovery_evidence_inventory_decision_bundle import _histories


def _payload(records, expected_head, expected_generation, repository="decision-bundle-test"):
    bundle = build_inventory_recovery_decision_bundle(
        records,
        repository_instance_id=repository,
        expected_head_digest=expected_head,
        expected_generation=expected_generation,
        backup_records=records,
    )
    return export_inventory_recovery_decision_bundle(bundle)


def test_governance_healthy_bundle_is_only_accepted_for_review(tmp_path):
    history = _histories(tmp_path)
    payload = _payload(history, history[-1]["lifecycle_digest"], 2)
    report = govern_inventory_recovery_evidence([payload])
    assert report["overall_state"] == ACCEPTED_FOR_REVIEW
    assert report["sources"][0]["governance_state"] == ACCEPTED_FOR_REVIEW
    assert report["sources"][0]["retention_reference_authenticated"] is False
    assert report["recovery_authorized"] is False
    assert report["recovery_executed"] is False
    assert verify_inventory_recovery_evidence_governance([payload], report)


def test_governance_missing_reference_is_insufficient_trust(tmp_path):
    history = _histories(tmp_path)
    bundle = build_inventory_recovery_decision_bundle(
        history,
        repository_instance_id="decision-bundle-test",
        expected_head_digest=None,
        expected_generation=None,
    )
    payload = export_inventory_recovery_decision_bundle(bundle)
    report = govern_inventory_recovery_evidence([payload])
    assert report["overall_state"] == INSUFFICIENT_TRUST
    assert report["policy_actions"]["insufficient_trust"] == [0]


def test_governance_invalid_local_history_is_quarantined(tmp_path):
    history = _histories(tmp_path)
    invalid = [dict(history[0]), dict(history[1])]
    invalid[1]["previous_lifecycle_digest"] = "sha256:" + "f" * 64
    # The bundle builder preserves a replayable audit classification for malformed history.
    payload = export_inventory_recovery_decision_bundle(
        build_inventory_recovery_decision_bundle(
            invalid,
            repository_instance_id="decision-bundle-test",
            expected_head_digest=history[-1]["lifecycle_digest"],
            expected_generation=2,
        )
    )
    report = govern_inventory_recovery_evidence([payload])
    assert report["overall_state"] == QUARANTINED


def test_governance_progression_is_review_required(tmp_path):
    history = _histories(tmp_path)
    older = _payload(history[:1], history[-1]["lifecycle_digest"], 2)
    report = govern_inventory_recovery_evidence([older])
    assert report["overall_state"] == REVIEW_REQUIRED


def test_governance_cross_scope_is_incomparable(tmp_path):
    history = _histories(tmp_path)
    left = _payload(history, history[-1]["lifecycle_digest"], 2)
    right = _payload(
        history, history[-1]["lifecycle_digest"], 2, repository="other-instance",
    )
    report = govern_inventory_recovery_evidence([left, right])
    assert report["overall_state"] == INCOMPARABLE


def test_governance_report_tampering_is_rejected(tmp_path):
    history = _histories(tmp_path)
    payload = _payload(history, history[-1]["lifecycle_digest"], 2)
    report = govern_inventory_recovery_evidence([payload])
    altered = dict(report)
    altered["overall_state"] = QUARANTINED
    assert not verify_inventory_recovery_evidence_governance([payload], altered)
