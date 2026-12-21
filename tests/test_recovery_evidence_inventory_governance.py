import tempfile
import unittest
from pathlib import Path

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    build_inventory_recovery_decision_bundle,
    export_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import _digest
from jarvis_core.recovery_evidence_inventory_governance import (
    ACCEPTED_FOR_REVIEW, INCOMPARABLE, INSUFFICIENT_TRUST, QUARANTINED,
    REVIEW_REQUIRED, govern_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_governance,
)
from test_recovery_evidence_inventory_decision_bundle import _histories


def _payload(records, expected_head, expected_generation, repository="decision-bundle-test"):
    return export_inventory_recovery_decision_bundle(
        build_inventory_recovery_decision_bundle(
            records, repository_instance_id=repository,
            expected_head_digest=expected_head,
            expected_generation=expected_generation, backup_records=records,
        )
    )


class InventoryEvidenceGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.history = _histories(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_healthy_bundle_is_only_accepted_for_review(self):
        payload = _payload(self.history, self.history[-1]["lifecycle_digest"], 2)
        report = govern_inventory_recovery_evidence([payload])
        self.assertEqual(report["overall_state"], ACCEPTED_FOR_REVIEW)
        self.assertEqual(report["sources"][0]["governance_state"], ACCEPTED_FOR_REVIEW)
        self.assertFalse(report["sources"][0]["retention_reference_authenticated"])
        self.assertFalse(report["recovery_authorized"])
        self.assertFalse(report["recovery_executed"])
        self.assertTrue(verify_inventory_recovery_evidence_governance([payload], report))

    def test_missing_reference_is_insufficient_trust(self):
        bundle = build_inventory_recovery_decision_bundle(
            self.history, repository_instance_id="decision-bundle-test",
            expected_head_digest=None, expected_generation=None,
        )
        payload = export_inventory_recovery_decision_bundle(bundle)
        report = govern_inventory_recovery_evidence([payload])
        self.assertEqual(report["overall_state"], INSUFFICIENT_TRUST)
        self.assertEqual(report["policy_actions"]["insufficient_trust"], [0])

    def test_invalid_local_history_is_quarantined(self):
        invalid = [dict(self.history[0]), dict(self.history[1])]
        invalid[1]["previous_lifecycle_digest"] = "sha256:" + "f" * 64
        payload = export_inventory_recovery_decision_bundle(
            build_inventory_recovery_decision_bundle(
                invalid, repository_instance_id="decision-bundle-test",
                expected_head_digest=self.history[-1]["lifecycle_digest"],
                expected_generation=2,
            )
        )
        report = govern_inventory_recovery_evidence([payload])
        self.assertEqual(report["overall_state"], QUARANTINED)

    def test_progression_is_review_required(self):
        older = _payload(self.history[:1], self.history[-1]["lifecycle_digest"], 2)
        report = govern_inventory_recovery_evidence([older])
        self.assertEqual(report["overall_state"], REVIEW_REQUIRED)

    def test_cross_scope_is_incomparable(self):
        left = _payload(self.history, self.history[-1]["lifecycle_digest"], 2)
        other = [dict(record) for record in self.history]
        other[0]["repository_instance_id"] = "other-instance"
        other[0]["lifecycle_digest"] = _digest({
            key: value for key, value in other[0].items() if key != "lifecycle_digest"
        })
        other[1]["repository_instance_id"] = "other-instance"
        other[1]["previous_lifecycle_digest"] = other[0]["lifecycle_digest"]
        other[1]["lifecycle_digest"] = _digest({
            key: value for key, value in other[1].items() if key != "lifecycle_digest"
        })
        right = _payload(other, other[-1]["lifecycle_digest"], 2, "other-instance")
        report = govern_inventory_recovery_evidence([left, right])
        self.assertEqual(report["overall_state"], INCOMPARABLE)

    def test_report_tampering_is_rejected(self):
        payload = _payload(self.history, self.history[-1]["lifecycle_digest"], 2)
        report = govern_inventory_recovery_evidence([payload])
        altered = dict(report)
        altered["overall_state"] = QUARANTINED
        self.assertFalse(verify_inventory_recovery_evidence_governance([payload], altered))


if __name__ == "__main__":
    unittest.main()
