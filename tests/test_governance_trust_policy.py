import unittest
from unittest.mock import patch

from jarvis_core.checkpoint_anchor import CheckpointAnchor
from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.governance_checkpoint import (
    build_governance_checkpoint_statement, create_signed_governance_checkpoint,
)
from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.governance_trust_policy import (
    INSUFFICIENT, MANUAL_REVIEW, QUARANTINE, GovernanceTrustPolicyError,
    build_governance_trust_policy_decision,
    verify_governance_trust_policy_decision,
)
from jarvis_core.governance_trust_report import build_governance_trust_report
from jarvis_core.provenance import canonical_json, sha256_digest


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _history_payload(stream="review-a"):
    body = {"format": "jarvis-recovery-evidence-inventory-governance",
            "schema_version": "0.1", "overall_state": "ACCEPTED_FOR_REVIEW"}
    report = {**body, "governance_digest": _digest(body)}
    event_body = {"format": "jarvis-inventory-evidence-governance-event",
        "schema_version": "0.1", "stream_id": stream, "generation": 1,
        "previous_event_digest": None, "governance_digest": report["governance_digest"],
        "overall_state": report["overall_state"], "created_at": "2026-12-21T20:00:00+00:00"}
    event = {**event_body, "event_digest": _digest(event_body)}
    return build_governance_history_bundle(
        [{"event": event, "report": report}], {1: [b"source-decision-bundle"]}
    )


class GovernanceTrustPolicyTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch(
            "jarvis_core.governance_history_bundle.verify_inventory_recovery_evidence_governance",
            return_value=True,
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.history = _history_payload()
        self.signer = EphemeralEd25519TestSigner(key_id="policy-test")
        statement = build_governance_checkpoint_statement(
            checkpoint_id="policy-cp", scope_id="repo-scope",
            created_at="2026-12-21T20:30:00+00:00",
            history_bundle_payload=self.history, previous_checkpoint_digest=None,
        )
        self.checkpoint = create_signed_governance_checkpoint(
            statement, EvidenceSigningService(self.signer)
        )
        self.anchor = CheckpointAnchor(
            self.signer.key_id, self.signer.public_key_b64, None, 1
        )

    def _report(self, *, checkpoint=True, peer_conflict=False, comparison=False):
        peer = None
        if peer_conflict:
            peer = CheckpointAnchor(
                self.signer.key_id, self.signer.public_key_b64, "sha256:" + "c" * 64, 2
            )
        return build_governance_trust_report(
            self.history,
            signed_checkpoint=self.checkpoint if checkpoint else None,
            anchor=self.anchor if checkpoint else None,
            peer_anchor=peer,
            expected_scope_id="repo-scope",
            comparison_history_bundle_payload=_history_payload("different-stream") if comparison else None,
        )

    def test_consistent_evidence_routes_to_manual_review_only(self):
        payload = build_governance_trust_policy_decision(self._report())
        result = verify_governance_trust_policy_decision(payload)
        self.assertTrue(result["verified"])
        self.assertEqual(result["disposition"], MANUAL_REVIEW)
        self.assertTrue(result["manual_review_required"])
        self.assertFalse(result["recovery_authorized"])

    def test_missing_checkpoint_routes_to_insufficient_trust(self):
        result = verify_governance_trust_policy_decision(
            build_governance_trust_policy_decision(self._report(checkpoint=False))
        )
        self.assertEqual(result["disposition"], INSUFFICIENT)
        self.assertTrue(result["additional_trust_evidence_required"])

    def test_peer_anchor_conflict_routes_to_quarantine(self):
        result = verify_governance_trust_policy_decision(
            build_governance_trust_policy_decision(self._report(peer_conflict=True))
        )
        self.assertEqual(result["disposition"], QUARANTINE)
        self.assertTrue(result["quarantine_required"])

    def test_history_divergence_routes_to_quarantine(self):
        result = verify_governance_trust_policy_decision(
            build_governance_trust_policy_decision(self._report(comparison=True))
        )
        self.assertEqual(result["disposition"], QUARANTINE)

    def test_modified_policy_decision_is_rejected(self):
        payload = build_governance_trust_policy_decision(self._report())
        with self.assertRaises(GovernanceTrustPolicyError):
            verify_governance_trust_policy_decision(payload.replace(b"MANUAL_REVIEW_REQUIRED", b"QUARANTINE_REQUIRED"))

    def test_noncanonical_policy_json_is_rejected(self):
        import json
        payload = build_governance_trust_policy_decision(self._report())
        with self.assertRaises(GovernanceTrustPolicyError):
            verify_governance_trust_policy_decision(json.dumps(json.loads(payload), indent=2).encode())


if __name__ == "__main__":
    unittest.main()
