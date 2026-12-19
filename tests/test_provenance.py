"""Tests for canonical skill provenance evidence validation."""
import base64
import unittest

from jarvis_core.provenance import (
    ProvenanceValidationError, canonical_json, sha256_digest,
    validate_trust_root, validate_verification_record,
)


NOW = "2026-12-19T12:00:00Z"


class ProvenanceValidationTests(unittest.TestCase):
    def trust_root(self):
        public_key = bytes(range(32))
        return {
            "schema_version":"0.1","key_id":"publisher-key-1",
            "publisher_id":"publisher.example","algorithm":"ed25519",
            "public_key_b64":base64.b64encode(public_key).decode("ascii"),
            "key_fingerprint":sha256_digest(public_key),
            "valid_from":NOW,"valid_until":None,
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
        self.assertEqual(validate_trust_root(root), bytes(range(32)))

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
        with self.assertRaisesRegex(ProvenanceValidationError,"PROVENANCE_SIGNATURE_INVALID"):
            validate_verification_record(record)


if __name__ == "__main__":
    unittest.main()
