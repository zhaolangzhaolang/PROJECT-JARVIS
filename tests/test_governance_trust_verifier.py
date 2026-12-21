import unittest
from unittest.mock import patch

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.governance_checkpoint import (
    build_governance_checkpoint_statement, create_signed_governance_checkpoint,
)
from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.governance_trust_verifier import (
    INSUFFICIENT_TRUST, TRUSTED, GovernanceTrustVerificationError,
    verify_governance_trust_evidence,
)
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
        [{"event": event, "report": report}],
        {1: [b"original-source-decision-bundle"]},
    )


class GovernanceTrustVerifierTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch(
            "jarvis_core.governance_history_bundle.verify_inventory_recovery_evidence_governance",
            return_value=True,
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.payload = _history_payload()
        self.signer = EphemeralEd25519TestSigner(key_id="trust-test")
        statement = build_governance_checkpoint_statement(
            checkpoint_id="cp-1", scope_id="repo-1",
            created_at="2026-12-21T20:30:00+00:00",
            history_bundle_payload=self.payload, previous_checkpoint_digest=None,
        )
        self.checkpoint = create_signed_governance_checkpoint(
            statement, EvidenceSigningService(self.signer)
        )

    def test_history_without_checkpoint_is_insufficient_trust(self):
        result = verify_governance_trust_evidence(self.payload)
        self.assertEqual(result["disposition"], INSUFFICIENT_TRUST)
        self.assertTrue(result["history_verified"])
        self.assertFalse(result["checkpoint_verified"])

    def test_valid_checkpoint_is_trusted_relative_to_supplied_pin(self):
        result = verify_governance_trust_evidence(
            self.payload, signed_checkpoint=self.checkpoint,
            trusted_public_key_b64=self.signer.public_key_b64,
            expected_key_id=self.signer.key_id, expected_scope_id="repo-1",
            expected_previous_checkpoint_digest=None,
        )
        self.assertEqual(result["disposition"], TRUSTED)
        self.assertTrue(result["checkpoint_verified"])
        self.assertFalse(result["caller_supplied_pin_authenticated_by_this_module"])
        self.assertFalse(result["anchor_advanced"])

    def test_checkpoint_without_external_pin_inputs_is_rejected(self):
        with self.assertRaises(GovernanceTrustVerificationError):
            verify_governance_trust_evidence(self.payload, signed_checkpoint=self.checkpoint)

    def test_wrong_pin_fails_closed(self):
        with self.assertRaises(GovernanceTrustVerificationError):
            verify_governance_trust_evidence(
                self.payload, signed_checkpoint=self.checkpoint,
                trusted_public_key_b64=self.signer.public_key_b64,
                expected_key_id="wrong-key", expected_scope_id="repo-1",
                expected_previous_checkpoint_digest=None,
            )

    def test_invalid_history_is_rejected(self):
        with self.assertRaises(GovernanceTrustVerificationError):
            verify_governance_trust_evidence(b"not-json")

    def test_comparison_divergence_overrides_checkpoint_disposition(self):
        result = verify_governance_trust_evidence(
            self.payload, signed_checkpoint=self.checkpoint,
            trusted_public_key_b64=self.signer.public_key_b64,
            expected_key_id=self.signer.key_id, expected_scope_id="repo-1",
            expected_previous_checkpoint_digest=None,
            comparison_history_bundle_payload=_history_payload("different-stream"),
        )
        self.assertEqual(result["disposition"], "HISTORY_DIVERGENCE")
        self.assertFalse(result["source_selected"])
        self.assertFalse(result["recovery_authorized"])


if __name__ == "__main__":
    unittest.main()
