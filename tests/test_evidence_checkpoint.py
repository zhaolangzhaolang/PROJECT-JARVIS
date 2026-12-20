"""Tests for deterministic Trust Root checkpoint statement construction."""
import unittest

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService

from jarvis_core.evidence_checkpoint import (
    CANONICALIZATION,
    CheckpointValidationError,
    build_checkpoint_statement,
    checkpoint_statement_bytes,
    checkpoint_statement_digest,
    create_signed_checkpoint,
    verify_signed_checkpoint,
)


class EvidenceCheckpointTests(unittest.TestCase):
    def valid_kwargs(self):
        return {
            "checkpoint_id": "checkpoint-001",
            "created_at": "2026-12-20T12:00:00Z",
            "repository_instance_id": "installation-001",
            "trust_root_revision_heads": [
                {"key_id": "publisher-b", "revision": 2, "event_digest": "sha256:" + "b" * 64},
                {"key_id": "publisher-a", "revision": 1, "event_digest": "sha256:" + "a" * 64},
            ],
            "previous_checkpoint_digest": None,
        }

    def test_signed_checkpoint_round_trip_uses_external_trust_inputs(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))
        verified = verify_signed_checkpoint(
            checkpoint, trusted_public_key_b64=signer.public_key_b64,
            expected_key_id="checkpoint-test-key", expected_previous_checkpoint_digest=None,
        )
        self.assertEqual(verified["statement"], statement)
        self.assertTrue(verified["checkpoint_digest"].startswith("sha256:"))

    def test_checkpoint_rejects_wrong_independent_anchor(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))
        with self.assertRaisesRegex(CheckpointValidationError, "independently retained"):
            verify_signed_checkpoint(
                checkpoint, trusted_public_key_b64=signer.public_key_b64,
                expected_key_id="checkpoint-test-key", expected_previous_checkpoint_digest="sha256:" + "f" * 64,
            )

    def test_checkpoint_rejects_signature_from_untrusted_key(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        other = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(other))
        with self.assertRaisesRegex(Exception, "fingerprint"):
            verify_signed_checkpoint(
                checkpoint, trusted_public_key_b64=signer.public_key_b64,
                expected_key_id="checkpoint-test-key", expected_previous_checkpoint_digest=None,
            )

    def test_heads_are_sorted_and_statement_is_deterministic(self):
        first = build_checkpoint_statement(**self.valid_kwargs())
        second = build_checkpoint_statement(**self.valid_kwargs())
        self.assertEqual(first["canonicalization"], CANONICALIZATION)
        self.assertEqual(
            [head["key_id"] for head in first["trust_root_revision_heads"]],
            ["publisher-a", "publisher-b"],
        )
        self.assertEqual(checkpoint_statement_bytes(first), checkpoint_statement_bytes(second))
        self.assertEqual(checkpoint_statement_digest(first), checkpoint_statement_digest(second))

    def test_duplicate_key_ids_are_rejected(self):
        kwargs = self.valid_kwargs()
        kwargs["trust_root_revision_heads"].append(
            {"key_id": "publisher-a", "revision": 3, "event_digest": "sha256:" + "c" * 64}
        )
        with self.assertRaisesRegex(CheckpointValidationError, "duplicate"):
            build_checkpoint_statement(**kwargs)

    def test_invalid_revision_and_digest_are_rejected(self):
        kwargs = self.valid_kwargs()
        kwargs["trust_root_revision_heads"][0]["revision"] = True
        with self.assertRaisesRegex(CheckpointValidationError, "positive integer"):
            build_checkpoint_statement(**kwargs)
        kwargs = self.valid_kwargs()
        kwargs["trust_root_revision_heads"][0]["event_digest"] = "not-a-digest"
        with self.assertRaisesRegex(CheckpointValidationError, "SHA-256"):
            build_checkpoint_statement(**kwargs)

    def test_timezone_is_required(self):
        kwargs = self.valid_kwargs()
        kwargs["created_at"] = "2026-12-20T12:00:00"
        with self.assertRaisesRegex(CheckpointValidationError, "timezone"):
            build_checkpoint_statement(**kwargs)

    def test_previous_checkpoint_digest_must_be_valid(self):
        kwargs = self.valid_kwargs()
        kwargs["previous_checkpoint_digest"] = "sha256:bad"
        with self.assertRaisesRegex(CheckpointValidationError, "previous_checkpoint_digest"):
            build_checkpoint_statement(**kwargs)

    def test_unknown_canonicalization_is_rejected(self):
        statement = build_checkpoint_statement(**self.valid_kwargs())
        statement["canonicalization"] = "unknown"
        with self.assertRaisesRegex(CheckpointValidationError, "unsupported"):
            checkpoint_statement_bytes(statement)


if __name__ == "__main__":
    unittest.main()
