"""Tests for canonical skill provenance evidence validation."""
import base64
import unittest
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.provenance import (
    ProvenanceValidationError, canonical_json, sha256_digest,
    signed_statement_bytes, validate_trust_root, validate_verification_record,
    verify_release_signature,
)


NOW = "2026-12-19T12:00:00Z"
NOW_DT = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


class ProvenanceValidationTests(unittest.TestCase):
    def trust_root(self):
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        return {
            "schema_version":"0.1","key_id":"publisher-key-1",
            "publisher_id":"publisher.example","algorithm":"ed25519",
            "public_key_b64":base64.b64encode(public_key).decode("ascii"),
            "key_fingerprint":sha256_digest(public_key),
            "valid_from":NOW,"valid_until":None,"status":"trusted",
        }

    def statement(self):
        return {
            "statement_version":"0.1","skill_id":"example.read","skill_version":"1.2.3",
            "release_id":"release-2026-12","manifest_digest":"sha256:"+"a"*64,
            "artifact_digest":"sha256:"+"b"*64,"publisher_id":"publisher.example",
            "key_fingerprint":"sha256:"+"c"*64,
            "source_uri":"https://example.invalid/repo",
            "source_commit":"0123456789abcdef",
            "dependency_lock_digest":None,"build_attestation_digest":None,
        }

    def record(self):
        record = {
            "schema_version":"0.1","provenance_id":"prov-001",
            "signed_statement":self.statement(),"signature_algorithm":"ed25519",
            "signature_b64":base64.b64encode(b"s"*64).decode("ascii"),
            "verifier_id":"jarvis-provenance-verifier",
            "verifier_version":"0.1.0","decision":"verified",
            "findings":[{"code":"SIGNATURE_PENDING","severity":"info",
                         "message":"Fixture only; cryptographic signature verification is not performed by this test."}],
            "verified_at":NOW,
        }
        record["evidence_digest"] = sha256_digest(
            canonical_json(record).encode("utf-8")
        )
        return record

    def test_valid_trust_root_and_fingerprint(self):
        root = self.trust_root()
        self.assertEqual(len(validate_trust_root(root)), 32)

    def test_ed25519_signature_verifies_for_exact_canonical_statement(self):
        root = self.trust_root()
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        statement = self.statement()
        statement["publisher_id"] = root["publisher_id"]
        statement["key_fingerprint"] = root["key_fingerprint"]
        signature = base64.b64encode(
            private_key.sign(signed_statement_bytes(statement))
        ).decode("ascii")
        verify_release_signature(root, statement, signature, now=NOW_DT)

    def test_ed25519_rejects_tampered_statement(self):
        root = self.trust_root()
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        statement = self.statement()
        statement["publisher_id"] = root["publisher_id"]
        statement["key_fingerprint"] = root["key_fingerprint"]
        signature = base64.b64encode(
            private_key.sign(signed_statement_bytes(statement))
        ).decode("ascii")
        statement["artifact_digest"] = "sha256:"+"e"*64
        with self.assertRaisesRegex(ProvenanceValidationError,"PROVENANCE_SIGNATURE_INVALID"):
            verify_release_signature(root, statement, signature, now=NOW_DT)

    def test_ed25519_rejects_revoked_trust_root(self):
        root = self.trust_root()
        root["status"] = "revoked"
        statement = self.statement()
        statement["publisher_id"] = root["publisher_id"]
        statement["key_fingerprint"] = root["key_fingerprint"]
        with self.assertRaisesRegex(ProvenanceValidationError,"TRUST_ROOT_NOT_ACTIVE"):
            verify_release_signature(root, statement, base64.b64encode(b"x"*64).decode("ascii"), now=NOW_DT)

    def test_ed25519_rejects_expired_trust_root(self):
        root = self.trust_root()
        root["valid_until"] = "2026-12-19T11:59:59Z"
        statement = self.statement()
        statement["publisher_id"] = root["publisher_id"]
        statement["key_fingerprint"] = root["key_fingerprint"]
        with self.assertRaisesRegex(ProvenanceValidationError,"TRUST_ROOT_EXPIRED"):
            verify_release_signature(root, statement, base64.b64encode(b"x"*64).decode("ascii"), now=NOW_DT)

    def test_trust_root_validation_requires_explicit_trusted_time(self):
        root = self.trust_root()
        statement = self.statement()
        statement["publisher_id"] = root["publisher_id"]
        statement["key_fingerprint"] = root["key_fingerprint"]
        with self.assertRaisesRegex(ProvenanceValidationError, "PROVENANCE_TRUSTED_TIME_REQUIRED"):
            verify_release_signature(
                root, statement, base64.b64encode(b"x"*64).decode("ascii")
            )

    def test_trust_root_fingerprint_mismatch_is_rejected(self):
        root = self.trust_root()
        root["key_fingerprint"] = "sha256:"+"f"*64
        with self.assertRaisesRegex(ProvenanceValidationError,"TRUST_ROOT_FINGERPRINT_MISMATCH"):
            validate_trust_root(root)

    def test_verification_record_checks_evidence_digest_and_bindings(self):
        result = validate_verification_record(self.record())
        self.assertEqual(result["artifact_digest"],"sha256:"+"b"*64)
        self.assertIn(b'"skill_id":"example.read"',result["signed_statement_bytes"])

    def test_tampered_evidence_is_rejected(self):
        record = self.record()
        record["signed_statement"]["artifact_digest"] = "sha256:"+"d"*64
        with self.assertRaisesRegex(ProvenanceValidationError,"PROVENANCE_EVIDENCE_DIGEST_MISMATCH"):
            validate_verification_record(record)

    def test_signature_must_decode_to_exactly_64_bytes(self):
        record = self.record()
        record["signature_b64"] = base64.b64encode(b"short").decode("ascii")
        record["evidence_digest"] = sha256_digest(
            canonical_json({k:v for k,v in record.items() if k!="evidence_digest"}).encode("utf-8")
        )
        with self.assertRaisesRegex(ProvenanceValidationError,"PROVENANCE_SCHEMA_INVALID"):
            validate_verification_record(record)


if __name__ == "__main__":
    unittest.main()
