"""Tests for isolated evidence-signing primitives."""
import base64
import unittest

from jarvis_core.evidence_signing import (
    EphemeralEd25519TestSigner,
    EvidenceSigningError,
    EvidenceSigningProvider,
    EvidenceSigningService,
    verify_evidence_signature,
)


DOMAIN = "JARVIS_EVIDENCE_TRUST_ROOT_CHECKPOINT"


class EvidenceSigningTests(unittest.TestCase):
    def setUp(self):
        self.signer = EphemeralEd25519TestSigner(key_id="test-checkpoint-key")

    def verify(self, envelope, *, domain=DOMAIN, key_id="test-checkpoint-key"):
        return verify_evidence_signature(
            envelope,
            trusted_public_key_b64=self.signer.public_key_b64,
            expected_domain=domain,
            expected_key_id=key_id,
        )

    def test_service_without_provider_fails_closed(self):
        service = EvidenceSigningService()
        self.assertFalse(service.available)
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_SIGNING_UNAVAILABLE"):
            service.sign(DOMAIN, b"checkpoint")

    def test_service_uses_only_explicitly_injected_provider(self):
        service = EvidenceSigningService(self.signer)
        self.assertTrue(service.available)
        envelope = service.sign(DOMAIN, b"checkpoint")
        self.assertEqual(self.verify(envelope), b"checkpoint")

    def test_service_rejects_invalid_message_type(self):
        service = EvidenceSigningService(self.signer)
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_MESSAGE_INVALID"):
            service.sign(DOMAIN, "not-bytes")

    def test_test_signer_satisfies_provider_protocol(self):
        self.assertIsInstance(self.signer, EvidenceSigningProvider)

    def test_round_trip_returns_exact_message(self):
        message = b'{"checkpoint":1,"revision":7}'
        envelope = self.signer.sign(DOMAIN, message)
        self.assertEqual(self.verify(envelope), message)

    def test_same_message_is_bound_to_domain(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_DOMAIN_MISMATCH"):
            self.verify(envelope, domain="JARVIS_EVIDENCE_OTHER")

    def test_key_identity_mismatch_is_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_KEY_ID_MISMATCH"):
            self.verify(envelope, key_id="different-key")

    def test_tampered_message_is_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        envelope["message_b64"] = base64.b64encode(b"tampered").decode("ascii")
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_SIGNATURE_INVALID"):
            self.verify(envelope)

    def test_tampered_fingerprint_is_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        envelope["key_fingerprint"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_KEY_FINGERPRINT_MISMATCH"):
            self.verify(envelope)

    def test_envelope_cannot_self_assert_key_trust_or_revocation_status(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        # Trust lifecycle state belongs to the independently maintained key
        # record, never to a signer-controlled evidence envelope.
        envelope["key_status"] = "trusted"
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_ENVELOPE_INVALID"):
            self.verify(envelope)

        envelope.pop("key_status")
        self.assertEqual(self.verify(envelope), b"checkpoint")

    def test_unknown_fields_are_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        envelope["private_key_b64"] = "must-not-be-accepted"
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_ENVELOPE_INVALID"):
            self.verify(envelope)

    def test_invalid_domain_is_rejected_before_signing(self):
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_DOMAIN_INVALID"):
            self.signer.sign("JARVIS_OWNER_AUTH_CHALLENGE", b"wrong domain")


    def test_empty_message_round_trip(self):
        envelope = self.signer.sign(DOMAIN, b"")
        self.assertEqual(self.verify(envelope), b"")

    def test_noncanonical_message_base64_is_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"abc")
        envelope["message_b64"] = "YWJj===="
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_MESSAGE_INVALID"):
            self.verify(envelope)

    def test_unsupported_schema_is_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        envelope["schema_version"] = "99"
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_SCHEMA_UNSUPPORTED"):
            self.verify(envelope)

    def test_unsupported_algorithm_is_rejected(self):
        envelope = self.signer.sign(DOMAIN, b"checkpoint")
        envelope["algorithm"] = "rsa"
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_ALGORITHM_UNSUPPORTED"):
            self.verify(envelope)

    def test_second_signing_key_cannot_impersonate_trusted_key(self):
        other = EphemeralEd25519TestSigner(key_id="test-checkpoint-key")
        envelope = other.sign(DOMAIN, b"checkpoint")
        with self.assertRaisesRegex(EvidenceSigningError, "EVIDENCE_KEY_FINGERPRINT_MISMATCH"):
            self.verify(envelope)


if __name__ == "__main__":
    unittest.main()
