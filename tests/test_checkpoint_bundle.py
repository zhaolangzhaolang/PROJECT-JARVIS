"""Tests for portable signed checkpoint bundle encoding and decoding."""
import unittest

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.evidence_checkpoint import build_checkpoint_statement, checkpoint_statement_bytes, verify_signed_checkpoint
from jarvis_core.checkpoint_bundle import (
    BUNDLE_FORMAT, BUNDLE_SCHEMA_VERSION, MAX_BUNDLE_BYTES,
    CheckpointBundleError, export_checkpoint_bundle, import_checkpoint_bundle,
)


class CheckpointBundleTests(unittest.TestCase):
    def setUp(self):
        self.signer = EphemeralEd25519TestSigner(key_id="bundle-test-key")
        statement = build_checkpoint_statement(
            checkpoint_id="bundle-cp-1",
            created_at="2026-12-20T12:00:00Z",
            repository_instance_id="bundle-instance",
            trust_root_revision_heads=[],
            previous_checkpoint_digest=None,
        )
        self.checkpoint = {
            "statement": statement,
            "signature": EvidenceSigningService(self.signer).sign(
                "JARVIS_EVIDENCE_TRUST_ROOT_CHECKPOINT",
                checkpoint_statement_bytes(statement),
            ),
        }

    def test_export_import_round_trip_and_offline_verification(self):
        payload = export_checkpoint_bundle(self.checkpoint)
        imported = import_checkpoint_bundle(payload)
        self.assertEqual(imported, self.checkpoint)
        verified = verify_signed_checkpoint(
            imported, trusted_public_key_b64=self.signer.public_key_b64,
            expected_key_id=self.signer.key_id,
            expected_previous_checkpoint_digest=None,
        )
        self.assertTrue(verified["checkpoint_digest"].startswith("sha256:"))

    def test_export_is_deterministic(self):
        self.assertEqual(export_checkpoint_bundle(self.checkpoint), export_checkpoint_bundle(self.checkpoint))

    def test_duplicate_json_keys_are_rejected(self):
        payload = b'{"format":"jarvis-evidence-checkpoint-bundle","format":"evil","schema_version":"0.1","checkpoint":{}}'
        with self.assertRaisesRegex(CheckpointBundleError, "duplicate"):
            import_checkpoint_bundle(payload)

    def test_unknown_format_and_schema_are_rejected(self):
        import json
        bundle = {"format": "other", "schema_version": BUNDLE_SCHEMA_VERSION, "checkpoint": self.checkpoint}
        with self.assertRaisesRegex(CheckpointBundleError, "format"):
            import_checkpoint_bundle(json.dumps(bundle).encode())
        bundle["format"] = BUNDLE_FORMAT
        bundle["schema_version"] = "99"
        with self.assertRaisesRegex(CheckpointBundleError, "schema version"):
            import_checkpoint_bundle(json.dumps(bundle).encode())

    def test_invalid_utf8_and_non_json_are_rejected(self):
        for payload in (b"\xff", b"{not-json"):
            with self.assertRaises(CheckpointBundleError):
                import_checkpoint_bundle(payload)

    def test_non_standard_json_constant_is_rejected(self):
        payload = b'{"format":"jarvis-evidence-checkpoint-bundle","schema_version":"0.1","checkpoint":NaN}'
        with self.assertRaisesRegex(CheckpointBundleError, "constant"):
            import_checkpoint_bundle(payload)

    def test_oversized_and_empty_payloads_are_rejected(self):
        for payload in (b"", b" " * (MAX_BUNDLE_BYTES + 1)):
            with self.assertRaises(CheckpointBundleError):
                import_checkpoint_bundle(payload)

    def test_unknown_bundle_fields_are_rejected(self):
        payload = export_checkpoint_bundle(self.checkpoint)
        altered = payload[:-1] + b',"extra":true}'
        with self.assertRaisesRegex(CheckpointBundleError, "fields"):
            import_checkpoint_bundle(altered)

    def test_noncanonical_json_is_rejected(self):
        payload = export_checkpoint_bundle(self.checkpoint)
        with self.assertRaisesRegex(CheckpointBundleError, "canonical"):
            import_checkpoint_bundle(payload + b" ")

    def test_malformed_signature_envelope_is_rejected(self):
        import json
        bundle = json.loads(export_checkpoint_bundle(self.checkpoint))
        bundle["checkpoint"]["signature"]["unexpected"] = "value"
        payload = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
        with self.assertRaisesRegex(CheckpointBundleError, "signature envelope"):
            import_checkpoint_bundle(payload)

    def test_import_does_not_claim_signature_verification(self):
        imported = import_checkpoint_bundle(export_checkpoint_bundle(self.checkpoint))
        imported["signature"]["signature_b64"] = "A" * 88
        # Structural import is intentionally separate from cryptographic verification.
        self.assertEqual(imported["signature"]["signature_b64"], "A" * 88)
        with self.assertRaises(Exception):
            verify_signed_checkpoint(
                imported, trusted_public_key_b64=self.signer.public_key_b64,
                expected_key_id=self.signer.key_id,
                expected_previous_checkpoint_digest=None,
            )


if __name__ == "__main__":
    unittest.main()
