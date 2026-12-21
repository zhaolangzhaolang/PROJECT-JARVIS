import unittest
from unittest.mock import patch

from jarvis_core.checkpoint_anchor import InMemoryCheckpointAnchorStore
from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.governance_checkpoint import (
    GovernanceCheckpointError,
    build_governance_checkpoint_statement,
    create_signed_governance_checkpoint,
    governance_checkpoint_statement_bytes,
    verify_and_advance_governance_checkpoint,
    verify_signed_governance_checkpoint,
)
from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.provenance import canonical_json, sha256_digest


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _history_payload():
    report_body = {
        "format": "jarvis-recovery-evidence-inventory-governance",
        "schema_version": "0.1",
        "overall_state": "ACCEPTED_FOR_REVIEW",
    }
    report = {**report_body, "governance_digest": _digest(report_body)}
    event_body = {
        "format": "jarvis-inventory-evidence-governance-event",
        "schema_version": "0.1",
        "stream_id": "review-a",
        "generation": 1,
        "previous_event_digest": None,
        "governance_digest": report["governance_digest"],
        "overall_state": report["overall_state"],
        "created_at": "2026-12-21T20:00:00+00:00",
    }
    event = {**event_body, "event_digest": _digest(event_body)}
    return build_governance_history_bundle(
        [{"event": event, "report": report}],
        {1: [b"original-source-decision-bundle"]},
    )


class GovernanceCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch(
            "jarvis_core.governance_history_bundle."
            "verify_inventory_recovery_evidence_governance",
            return_value=True,
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.payload = _history_payload()
        self.signer = EphemeralEd25519TestSigner(key_id="governance-checkpoint-test")
        self.service = EvidenceSigningService(self.signer)

    def _statement(self, previous=None):
        return build_governance_checkpoint_statement(
            checkpoint_id="governance-checkpoint-001",
            scope_id="repository-installation-001",
            created_at="2026-12-21T20:30:00+00:00",
            history_bundle_payload=self.payload,
            previous_checkpoint_digest=previous,
        )

    def test_statement_binds_verified_history_heads(self):
        statement = self._statement()
        self.assertEqual(statement["stream_heads"][0]["stream_id"], "review-a")
        self.assertEqual(statement["stream_heads"][0]["generation"], 1)
        encoded = governance_checkpoint_statement_bytes(statement)
        self.assertTrue(encoded.startswith(b"{"))
        self.assertEqual(encoded, governance_checkpoint_statement_bytes(statement))

    def test_signed_checkpoint_verifies_with_external_key_and_scope(self):
        statement = self._statement()
        checkpoint = create_signed_governance_checkpoint(statement, self.service)
        verified = verify_signed_governance_checkpoint(
            checkpoint,
            trusted_public_key_b64=self.signer.public_key_b64,
            expected_key_id=self.signer.key_id,
            expected_previous_checkpoint_digest=None,
            expected_scope_id="repository-installation-001",
            history_bundle_payload=self.payload,
        )
        self.assertTrue(verified["checkpoint_digest"].startswith("sha256:"))

    def test_anchor_advances_only_after_signature_and_chain_validation(self):
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=self.signer.key_id, public_key_b64=self.signer.public_key_b64)
        checkpoint = create_signed_governance_checkpoint(self._statement(), self.service)
        result = verify_and_advance_governance_checkpoint(
            checkpoint, anchor, expected_scope_id="repository-installation-001",
            history_bundle_payload=self.payload,
        )
        self.assertEqual(anchor.read().checkpoint_digest, result["checkpoint_digest"])
        self.assertEqual(result["anchor_generation"], 1)

    def test_wrong_scope_does_not_advance_anchor(self):
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=self.signer.key_id, public_key_b64=self.signer.public_key_b64)
        checkpoint = create_signed_governance_checkpoint(self._statement(), self.service)
        with self.assertRaisesRegex(GovernanceCheckpointError, "scope mismatch"):
            verify_and_advance_governance_checkpoint(
                checkpoint, anchor, expected_scope_id="another-scope",
                history_bundle_payload=self.payload,
            )
        self.assertIsNone(anchor.read().checkpoint_digest)

    def test_wrong_previous_digest_does_not_advance_anchor(self):
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=self.signer.key_id, public_key_b64=self.signer.public_key_b64)
        anchor.advance(expected_digest=None, new_digest="sha256:" + "f" * 64)
        checkpoint = create_signed_governance_checkpoint(self._statement(), self.service)
        before = anchor.read()
        with self.assertRaisesRegex(GovernanceCheckpointError, "independently retained"):
            verify_and_advance_governance_checkpoint(
                checkpoint, anchor, expected_scope_id="repository-installation-001",
                history_bundle_payload=self.payload,
            )
        self.assertEqual(anchor.read(), before)

    def test_modified_statement_invalidates_signature(self):
        checkpoint = create_signed_governance_checkpoint(self._statement(), self.service)
        checkpoint["statement"]["scope_id"] = "changed-scope"
        with self.assertRaises(Exception):
            verify_signed_governance_checkpoint(
                checkpoint,
                trusted_public_key_b64=self.signer.public_key_b64,
                expected_key_id=self.signer.key_id,
                expected_previous_checkpoint_digest=None,
                expected_scope_id="changed-scope",
                history_bundle_payload=self.payload,
            )


    def test_checkpoint_rejects_different_history_payload(self):
        statement = self._statement()
        checkpoint = create_signed_governance_checkpoint(statement, self.service)
        with self.assertRaisesRegex(GovernanceCheckpointError, "bundle digest"):
            verify_signed_governance_checkpoint(
                checkpoint,
                trusted_public_key_b64=self.signer.public_key_b64,
                expected_key_id=self.signer.key_id,
                expected_previous_checkpoint_digest=None,
                expected_scope_id="repository-installation-001",
                history_bundle_payload=self.payload + b"tampered",
            )

    def test_unverified_history_is_rejected_before_checkpoint_creation(self):
        with patch(
            "jarvis_core.governance_checkpoint.verify_governance_history_bundle",
            side_effect=ValueError("invalid history"),
        ):
            with self.assertRaisesRegex(GovernanceCheckpointError, "failed offline verification"):
                self._statement()

    def test_checkpoint_rejects_noncanonical_stream_head_order(self):
        statement = self._statement()
        statement["stream_heads"].append(dict(statement["stream_heads"][0], stream_id="review-0"))
        with self.assertRaisesRegex(GovernanceCheckpointError, "ordered"):
            governance_checkpoint_statement_bytes(statement)


if __name__ == "__main__":
    unittest.main()
