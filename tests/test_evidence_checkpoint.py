"""Tests for deterministic Trust Root checkpoint statement construction."""
import unittest

from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.checkpoint_anchor import InMemoryCheckpointAnchorStore

from jarvis_core.evidence_checkpoint import (
    CANONICALIZATION,
    CheckpointValidationError,
    build_checkpoint_statement,
    checkpoint_statement_bytes,
    checkpoint_statement_digest,
    create_signed_checkpoint,
    verify_signed_checkpoint,
    verify_and_advance_checkpoint,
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

    def test_anchor_advances_only_after_successful_verification(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))
        result = verify_and_advance_checkpoint(checkpoint, anchor)
        self.assertEqual(anchor.read().checkpoint_digest, result["checkpoint_digest"])
        self.assertEqual(anchor.read().checkpoint_digest, result["checkpoint_digest"])

    def test_invalid_signature_does_not_advance_anchor(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        attacker = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(attacker))
        with self.assertRaises(Exception):
            verify_and_advance_checkpoint(checkpoint, anchor)
        self.assertIsNone(anchor.read().checkpoint_digest)


    def test_chain_mismatch_does_not_advance_anchor(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        anchor.advance(expected_digest=None, new_digest="sha256:" + "f" * 64)
        before = anchor.read()
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))
        with self.assertRaisesRegex(CheckpointValidationError, "independently retained"):
            verify_and_advance_checkpoint(checkpoint, anchor)
        self.assertEqual(anchor.read(), before)

    def test_anchor_storage_failure_is_not_reported_as_success(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))

        class FailingAdvanceStore:
            def read(self):
                return anchor.read()

            def advance(self, *, expected_digest, new_digest):
                raise OSError("simulated durable anchor failure")

        with self.assertRaisesRegex(OSError, "durable anchor failure"):
            verify_and_advance_checkpoint(checkpoint, FailingAdvanceStore())
        self.assertIsNone(anchor.read().checkpoint_digest)

    def test_anchor_read_failure_is_not_treated_as_empty_or_success(self):
        signer = EphemeralEd25519TestSigner(key_id="checkpoint-test-key")
        statement = build_checkpoint_statement(**self.valid_kwargs())
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))

        class FailingReadStore:
            def read(self):
                raise OSError("simulated anchor read failure")

            def advance(self, *, expected_digest, new_digest):
                self.fail("advance must not be called")

        with self.assertRaisesRegex(OSError, "anchor read failure"):
            verify_and_advance_checkpoint(checkpoint, FailingReadStore())

    def _signed_checkpoint(self, signer, *, checkpoint_id, previous_digest):
        kwargs = self.valid_kwargs()
        kwargs["checkpoint_id"] = checkpoint_id
        kwargs["previous_checkpoint_digest"] = previous_digest
        statement = build_checkpoint_statement(**kwargs)
        return create_signed_checkpoint(statement, EvidenceSigningService(signer))

    def test_two_checkpoint_chain_verifies_and_advances(self):
        signer = EphemeralEd25519TestSigner(key_id="chain-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        first = self._signed_checkpoint(signer, checkpoint_id="chain-1", previous_digest=None)
        first_result = verify_and_advance_checkpoint(first, anchor)
        second = self._signed_checkpoint(
            signer, checkpoint_id="chain-2",
            previous_digest=first_result["checkpoint_digest"],
        )
        second_result = verify_and_advance_checkpoint(second, anchor)
        self.assertEqual(anchor.read().checkpoint_digest, second_result["checkpoint_digest"])
        self.assertNotEqual(first_result["checkpoint_digest"], second_result["checkpoint_digest"])

    def test_replay_and_forked_checkpoint_are_rejected(self):
        signer = EphemeralEd25519TestSigner(key_id="chain-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        first = self._signed_checkpoint(signer, checkpoint_id="chain-1", previous_digest=None)
        first_result = verify_and_advance_checkpoint(first, anchor)
        with self.assertRaisesRegex(CheckpointValidationError, "independently retained"):
            verify_and_advance_checkpoint(first, anchor)
        fork = self._signed_checkpoint(
            signer, checkpoint_id="fork", previous_digest="sha256:" + "f" * 64,
        )
        with self.assertRaisesRegex(CheckpointValidationError, "independently retained"):
            verify_and_advance_checkpoint(fork, anchor)
        self.assertEqual(anchor.read().checkpoint_digest, first_result["checkpoint_digest"])

    def test_anchor_cas_conflict_does_not_overwrite_concurrent_advance(self):
        signer = EphemeralEd25519TestSigner(key_id="chain-key")
        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        checkpoint = self._signed_checkpoint(signer, checkpoint_id="chain-1", previous_digest=None)
        class RacingStore:
            def read(inner_self):
                return anchor.read()
            def advance(inner_self, *, expected_digest, new_digest):
                anchor.advance(expected_digest=expected_digest, new_digest="sha256:" + "c" * 64)
                return anchor.advance(expected_digest=expected_digest, new_digest=new_digest)
        with self.assertRaisesRegex(Exception, "conflict"):
            verify_and_advance_checkpoint(checkpoint, RacingStore())
        self.assertEqual(anchor.read().checkpoint_digest, "sha256:" + "c" * 64)

    def test_strict_schema_rejects_unknown_fields_and_version(self):
        statement = build_checkpoint_statement(**self.valid_kwargs())
        statement["unexpected"] = True
        with self.assertRaisesRegex(CheckpointValidationError, "missing or unexpected"):
            checkpoint_statement_bytes(statement)
        statement = build_checkpoint_statement(**self.valid_kwargs())
        statement["schema_version"] = "99"
        with self.assertRaisesRegex(CheckpointValidationError, "schema version"):
            checkpoint_statement_bytes(statement)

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
