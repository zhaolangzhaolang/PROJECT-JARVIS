import unittest
from unittest.mock import patch

import jarvis_core.recovery_evidence_inventory_reconciliation as reconciliation
from jarvis_core.recovery_evidence_inventory_reconciliation import (
    INCOMPARABLE, QUARANTINE_REQUIRED, RECONCILED, REVIEW_REQUIRED,
    InventoryEvidenceReconciliationError, reconcile_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_reconciliation,
)


def _bundle(index, repository="repo-one"):
    return {
        "bundle_digest": "sha256:" + str(index) * 64,
        "repository_instance_id": repository,
        "audit": {
            "local_status": "HEALTHY",
            "backup_status": "HEALTHY",
            "disposition": "TEST",
        },
    }


class InventoryEvidenceReconciliationTests(unittest.TestCase):
    def _run(self, bundles, pairwise_dispositions):
        with patch.object(
            reconciliation, "import_inventory_recovery_decision_bundle",
            side_effect=bundles,
        ), patch.object(
            reconciliation, "build_inventory_recovery_decision_verification_report",
            side_effect=[{"report_digest": "sha256:" + str(i) * 64}
                         for i in range(len(bundles))],
        ), patch.object(
            reconciliation, "compare_inventory_recovery_decision_bundles",
            side_effect=[{"disposition": value} for value in pairwise_dispositions],
        ):
            return reconcile_inventory_recovery_evidence(
                [f"payload-{index}".encode() for index in range(len(bundles))]
            )

    def test_identical_evidence_and_report_verification(self):
        bundles = [_bundle(1), _bundle(1)]
        report = self._run(bundles, ["IDENTICAL"])
        self.assertEqual(report["disposition"], RECONCILED)
        self.assertEqual(report["pairwise_comparison_count"], 1)
        self.assertEqual(report["source_selection"], "NOT_PERFORMED")
        self.assertFalse(report["external_reference_authenticated"])
        self.assertFalse(report["recovery_authorized"])
        self.assertFalse(report["recovery_executed"])
        with patch.object(
            reconciliation, "import_inventory_recovery_decision_bundle",
            side_effect=bundles,
        ), patch.object(
            reconciliation, "build_inventory_recovery_decision_verification_report",
            side_effect=[
                {"report_digest": "sha256:" + "0" * 64},
                {"report_digest": "sha256:" + "1" * 64},
            ],
        ), patch.object(
            reconciliation, "compare_inventory_recovery_decision_bundles",
            return_value={"disposition": "IDENTICAL"},
        ):
            self.assertTrue(verify_inventory_recovery_evidence_reconciliation(
                [b"payload-0", b"payload-1"], report,
            ))

    def test_progression_requires_review(self):
        report = self._run([_bundle(1), _bundle(2)], ["PROGRESSION"])
        self.assertEqual(report["disposition"], REVIEW_REQUIRED)

    def test_divergence_requires_quarantine(self):
        report = self._run([_bundle(1), _bundle(2)], ["DIVERGENCE"])
        self.assertEqual(report["disposition"], QUARANTINE_REQUIRED)

    def test_different_repository_scopes_are_incomparable(self):
        report = self._run(
            [_bundle(1, "repo-one"), _bundle(2, "repo-two")],
            ["SCOPE_MISMATCH"],
        )
        self.assertEqual(report["disposition"], INCOMPARABLE)

    def test_too_few_or_invalid_bundles_rejected(self):
        with self.assertRaises(InventoryEvidenceReconciliationError):
            reconcile_inventory_recovery_evidence([b"payload"])
        with patch.object(
            reconciliation, "import_inventory_recovery_decision_bundle",
            side_effect=ValueError("invalid"),
        ):
            with self.assertRaises(InventoryEvidenceReconciliationError):
                reconcile_inventory_recovery_evidence([b"bad", b"also-bad"])


if __name__ == "__main__":
    unittest.main()
