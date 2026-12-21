import unittest
from unittest.mock import patch

from jarvis_core.checkpoint_anchor import CheckpointAnchor
from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.governance_anchor_audit import (
    ANCHOR_MISMATCH, CONSISTENT_WITH_SUPPLIED_ANCHOR, INSUFFICIENT_ANCHOR,
    audit_governance_checkpoint_against_anchor,
)
from jarvis_core.governance_checkpoint import (
    build_governance_checkpoint_statement, create_signed_governance_checkpoint,
)
from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.provenance import canonical_json, sha256_digest


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _history_payload():
    body = {"format": "jarvis-recovery-evidence-inventory-governance",
            "schema_version": "0.1", "overall_state": "ACCEPTED_FOR_REVIEW"}
    report = {**body, "governance_digest": _digest(body)}
    event_body = {"format": "jarvis-inventory-evidence-governance-event",
        "schema_version": "0.1", "stream_id": "review-a", "generation": 1,
        "previous_event_digest": None, "governance_digest": report["governance_digest"],
        "overall_state": report["overall_state"], "created_at": "2026-12-21T20:00:00+00:00"}
    event = {**event_body, "event_digest": _digest(event_body)}
    return build_governance_history_bundle(
        [{"event": event, "report": report}], {1: [b"source-decision-bundle"]}
    )


class GovernanceAnchorAuditTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch(
            "jarvis_core.governance_history_bundle.verify_inventory_recovery_evidence_governance",
            return_value=True,
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.payload = _history_payload()
        self.signer = EphemeralEd25519TestSigner(key_id="anchor-audit-test")
        statement = build_governance_checkpoint_statement(
            checkpoint_id="candidate-1", scope_id="repo-scope",
            created_at="2026-12-21T20:30:00+00:00",
            history_bundle_payload=self.payload, previous_checkpoint_digest=None,
        )
        self.checkpoint = create_signed_governance_checkpoint(
            statement, EvidenceSigningService(self.signer)
        )
        self.anchor = CheckpointAnchor(
            self.signer.key_id, self.signer.public_key_b64, None, 1
        )

    def test_valid_candidate_matches_supplied_anchor(self):
        result = audit_governance_checkpoint_against_anchor(
            self.checkpoint, self.anchor, expected_scope_id="repo-scope",
            history_bundle_payload=self.payload,
        )
        self.assertEqual(result["disposition"], CONSISTENT_WITH_SUPPLIED_ANCHOR)
        self.assertTrue(result["checkpoint_verified"])
        self.assertFalse(result["anchor_advanced"])

    def test_missing_anchor_is_insufficient(self):
        result = audit_governance_checkpoint_against_anchor(
            self.checkpoint, None, expected_scope_id="repo-scope",
            history_bundle_payload=self.payload,
        )
        self.assertEqual(result["disposition"], INSUFFICIENT_ANCHOR)

    def test_wrong_retained_head_is_anchor_mismatch(self):
        wrong = CheckpointAnchor(
            self.signer.key_id, self.signer.public_key_b64, "sha256:" + "a" * 64, 1
        )
        result = audit_governance_checkpoint_against_anchor(
            self.checkpoint, wrong, expected_scope_id="repo-scope",
            history_bundle_payload=self.payload,
        )
        self.assertEqual(result["disposition"], ANCHOR_MISMATCH)

    def test_peer_anchor_conflict_is_reported_without_selection(self):
        peer = CheckpointAnchor(
            self.signer.key_id, self.signer.public_key_b64, "sha256:" + "b" * 64, 2
        )
        result = audit_governance_checkpoint_against_anchor(
            self.checkpoint, self.anchor, expected_scope_id="repo-scope",
            history_bundle_payload=self.payload, peer_anchor=peer,
        )
        self.assertEqual(result["disposition"], ANCHOR_MISMATCH)
        self.assertEqual(result["peer_anchor_comparison"], "CONFLICT")
        self.assertFalse(result["source_selected"])

    def test_matching_peer_anchor_is_reported(self):
        result = audit_governance_checkpoint_against_anchor(
            self.checkpoint, self.anchor, expected_scope_id="repo-scope",
            history_bundle_payload=self.payload, peer_anchor=self.anchor,
        )
        self.assertEqual(result["peer_anchor_comparison"], "MATCH")


if __name__ == "__main__":
    unittest.main()
