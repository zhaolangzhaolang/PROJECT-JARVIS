from copy import deepcopy
import tempfile
import unittest
from pathlib import Path

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    build_inventory_recovery_decision_bundle, export_inventory_recovery_decision_bundle,
)
from jarvis_core.recovery_evidence_inventory_lifecycle import _digest
from jarvis_core.recovery_evidence_inventory_reconciliation import (
    INCOMPARABLE, QUARANTINE_REQUIRED, RECONCILED, REVIEW_REQUIRED,
    InventoryEvidenceReconciliationError, reconcile_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_reconciliation,
)
from test_recovery_evidence_inventory_decision_bundle import _histories


def _payload(records, expected, repository="decision-bundle-test"):
    return export_inventory_recovery_decision_bundle(
        build_inventory_recovery_decision_bundle(
            records, repository_instance_id=repository,
            expected_head_digest=expected["lifecycle_digest"],
            expected_generation=expected["generation"], backup_records=records,
        )
    )


class InventoryEvidenceReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.history = _histories(Path(self.temp.name))

    def tearDown(self):
        self.temp.cleanup()

    def test_identical_evidence_and_report_verification(self):
        payload = _payload(self.history, self.history[-1])
        report = reconcile_inventory_recovery_evidence([payload, payload])
        self.assertEqual(report["disposition"], RECONCILED)
        self.assertEqual(report["pairwise_comparison_count"], 1)
        self.assertEqual(report["source_selection"], "NOT_PERFORMED")
        self.assertFalse(report["external_reference_authenticated"])
        self.assertFalse(report["recovery_authorized"])
        self.assertFalse(report["recovery_executed"])
        self.assertTrue(verify_inventory_recovery_evidence_reconciliation(
            [payload, payload], report,
        ))

    def test_progression_requires_review(self):
        older = _payload(self.history[:1], self.history[-1])
        newer = _payload(self.history, self.history[-1])
        report = reconcile_inventory_recovery_evidence([older, newer])
        self.assertEqual(report["disposition"], REVIEW_REQUIRED)
        self.assertEqual(
            report["pairwise_comparisons"][0]["comparison"]["local_history"]["status"],
            "REGRESSION",
        )

    def test_divergence_requires_quarantine(self):
        fork = deepcopy(self.history)
        fork[-1]["inventory_digest"] = "sha256:" + "b" * 64
        fork[-1]["lifecycle_digest"] = _digest({
            key: value for key, value in fork[-1].items() if key != "lifecycle_digest"
        })
        left = _payload(self.history, self.history[-1])
        right = _payload(fork, fork[-1])
        report = reconcile_inventory_recovery_evidence([left, right])
        self.assertEqual(report["disposition"], QUARANTINE_REQUIRED)

    def test_different_repository_scopes_are_incomparable(self):
        left = _payload(self.history, self.history[-1])
        right = _payload(self.history, self.history[-1], repository="other-instance")
        report = reconcile_inventory_recovery_evidence([left, right])
        self.assertEqual(report["disposition"], INCOMPARABLE)

    def test_too_few_or_invalid_bundles_rejected(self):
        payload = _payload(self.history, self.history[-1])
        with self.assertRaises(InventoryEvidenceReconciliationError):
            reconcile_inventory_recovery_evidence([payload])
        with self.assertRaises(InventoryEvidenceReconciliationError):
            reconcile_inventory_recovery_evidence([payload, b"invalid"])


if __name__ == "__main__":
    unittest.main()
