import unittest
from unittest.mock import patch

import jarvis_core.recovery_evidence_inventory_governance as governance
from jarvis_core.recovery_evidence_inventory_governance import (
    ACCEPTED_FOR_REVIEW, INCOMPARABLE, INSUFFICIENT_TRUST, QUARANTINED,
    REVIEW_REQUIRED, govern_inventory_recovery_evidence,
    verify_inventory_recovery_evidence_governance,
)


def _bundle(index, local_status="HEALTHY", backup_status="HEALTHY",
            repository="repo-one"):
    return {
        "bundle_digest": "sha256:" + str(index) * 64,
        "repository_instance_id": repository,
        "audit": {
            "local_status": local_status,
            "backup_status": backup_status,
            "disposition": "TEST",
        },
    }


class InventoryEvidenceGovernanceTests(unittest.TestCase):
    def _run(self, bundles, reconciliation=None):
        with patch.object(
            governance, "import_inventory_recovery_decision_bundle",
            side_effect=bundles,
        ), patch.object(
            governance, "reconcile_inventory_recovery_evidence",
            return_value=reconciliation,
        ):
            return govern_inventory_recovery_evidence(
                [f"payload-{index}".encode() for index in range(len(bundles))]
            )

    def test_healthy_bundle_is_only_accepted_for_review(self):
        report = self._run([_bundle(1)])
        self.assertEqual(report["overall_state"], ACCEPTED_FOR_REVIEW)
        self.assertEqual(report["sources"][0]["governance_state"], ACCEPTED_FOR_REVIEW)
        self.assertFalse(report["sources"][0]["retention_reference_authenticated"])
        self.assertFalse(report["recovery_authorized"])
        self.assertFalse(report["recovery_executed"])
        with patch.object(
            governance, "import_inventory_recovery_decision_bundle",
            return_value=_bundle(1),
        ):
            self.assertTrue(verify_inventory_recovery_evidence_governance(
                [b"payload-0"], report,
            ))

    def test_missing_reference_is_insufficient_trust(self):
        report = self._run([_bundle(1, local_status="REFERENCE_UNAVAILABLE")])
        self.assertEqual(report["overall_state"], INSUFFICIENT_TRUST)
        self.assertEqual(report["policy_actions"]["insufficient_trust"], [0])

    def test_invalid_local_history_is_quarantined(self):
        report = self._run([_bundle(1, local_status="INVALID_LOCAL_HISTORY")])
        self.assertEqual(report["overall_state"], QUARANTINED)

    def test_progression_is_review_required(self):
        report = self._run([_bundle(1, local_status="LOCAL_BEHIND_EXPECTED")])
        self.assertEqual(report["overall_state"], REVIEW_REQUIRED)

    def test_cross_scope_is_incomparable(self):
        report = self._run(
            [_bundle(1, repository="repo-one"), _bundle(2, repository="repo-two")],
            reconciliation={"disposition": "INCOMPARABLE", "reconciliation_digest": "sha256:" + "a" * 64},
        )
        self.assertEqual(report["overall_state"], INCOMPARABLE)

    def test_report_tampering_is_rejected(self):
        report = self._run([_bundle(1)])
        altered = dict(report)
        altered["overall_state"] = QUARANTINED
        with patch.object(
            governance, "import_inventory_recovery_decision_bundle",
            return_value=_bundle(1),
        ):
            self.assertFalse(verify_inventory_recovery_evidence_governance(
                [b"payload-0"], altered,
            ))


if __name__ == "__main__":
    unittest.main()
