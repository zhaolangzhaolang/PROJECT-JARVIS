"""Tests for fail-closed evidence-key rotation coordination."""
import base64
import hashlib
import unittest

from jarvis_core.checkpoint_anchor import InMemoryCheckpointAnchorStore
from jarvis_core.evidence_key_lifecycle import (
    EvidenceKeyRecord,
    KeyLifecycleState,
    validate_evidence_key_rotation,
)
from jarvis_core.evidence_key_rotation import (
    EvidenceKeyRotationCoordinatorError,
    coordinate_evidence_key_rotation,
    recover_evidence_key_rotation,
    RotationRecoveryStatus,
)


def public_key(seed: int) -> str:
    raw = bytes((seed + i) % 256 for i in range(32))
    return base64.b64encode(raw).decode("ascii")


def fingerprint(encoded: str) -> str:
    return "sha256:" + hashlib.sha256(base64.b64decode(encoded)).hexdigest()


class EvidenceKeyRotationCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.old_public = public_key(0)
        self.new_public = public_key(32)
        self.old = EvidenceKeyRecord(
            "old-key", fingerprint(self.old_public), KeyLifecycleState.TRUSTED,
        )
        self.new = EvidenceKeyRecord(
            "new-key", fingerprint(self.new_public), KeyLifecycleState.PENDING_ENROLLMENT,
        )
        self.boundary = "sha256:" + "b" * 64
        self.prior = "sha256:" + "a" * 64
        self.proposal = validate_evidence_key_rotation(
            self.old, self.new,
            old_key_authorization_verified=True,
            new_key_possession_verified=True,
            transition_checkpoint_digest=self.boundary,
        )
        self.store = InMemoryCheckpointAnchorStore()
        self.store.enroll(key_id=self.old.key_id, public_key_b64=self.old_public)
        self.store.advance(expected_digest=None, new_digest=self.prior)

    def coordinate(self, **overrides):
        args = dict(
            anchor_store=self.store,
            proposal=self.proposal,
            old_record=self.old,
            new_record=self.new,
            expected_generation=1,
            expected_anchor_digest=self.prior,
            old_public_key_b64=self.old_public,
            new_public_key_b64=self.new_public,
            old_key_authorization_verified=True,
            new_key_possession_verified=True,
            transition_checkpoint_verified=True,
            rotation_authorization_verified=True,
            verified_transition_checkpoint_digest=self.boundary,
        )
        args.update(overrides)
        return coordinate_evidence_key_rotation(**args)

    def test_success_commits_anchor_and_returns_matching_lifecycle_pair(self):
        result = self.coordinate()
        self.assertEqual(result.anchor.generation, 2)
        self.assertEqual(result.anchor.key_id, self.new.key_id)
        self.assertEqual(result.anchor.public_key_b64, self.new_public)
        self.assertEqual(result.anchor.checkpoint_digest, self.boundary)
        self.assertEqual(result.lifecycle.retired_key.state, KeyLifecycleState.RETIRED)
        self.assertEqual(result.lifecycle.trusted_key.state, KeyLifecycleState.TRUSTED)
        self.assertEqual(result.lifecycle.retired_key.effective_checkpoint_digest, self.boundary)
        self.assertEqual(result.lifecycle.trusted_key.effective_checkpoint_digest, self.boundary)
        self.assertEqual(self.old.state, KeyLifecycleState.TRUSTED)
        self.assertEqual(self.new.state, KeyLifecycleState.PENDING_ENROLLMENT)

    def test_stale_generation_or_prior_digest_fails_before_handoff(self):
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "expected old-key state"):
            self.coordinate(expected_generation=2)
        self.assertEqual(self.store.read().generation, 1)
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "expected old-key state"):
            self.coordinate(expected_anchor_digest="sha256:" + "c" * 64)
        self.assertEqual(self.store.read().key_id, self.old.key_id)

    def test_old_or_new_public_key_substitution_is_rejected(self):
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "old anchor public key"):
            self.coordinate(old_public_key_b64=public_key(64))
        self.assertEqual(self.store.read().key_id, self.old.key_id)
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "successor public key"):
            self.coordinate(new_public_key_b64=public_key(96))
        self.assertEqual(self.store.read().key_id, self.old.key_id)

    def test_unverified_proof_assertions_fail_before_anchor_mutation(self):
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "both rotation proofs"):
            self.coordinate(new_key_possession_verified=False)
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "independently verified"):
            self.coordinate(transition_checkpoint_verified=False)
        self.assertEqual(self.store.read().generation, 1)
        self.assertEqual(self.store.read().key_id, self.old.key_id)

    def test_recovery_recognizes_exact_prior_state_as_not_committed(self):
        result = recover_evidence_key_rotation(
            self.store, self.proposal, self.old, self.new,
            expected_generation=1, expected_anchor_digest=self.prior,
            old_public_key_b64=self.old_public, new_public_key_b64=self.new_public,
            old_key_authorization_verified=True, new_key_possession_verified=True,
            transition_checkpoint_verified=True, rotation_authorization_verified=True,
            verified_transition_checkpoint_digest=self.boundary,
        )
        self.assertEqual(result.status, RotationRecoveryStatus.NOT_COMMITTED)
        self.assertIsNone(result.lifecycle)
        self.assertEqual(result.anchor.key_id, self.old.key_id)

    def test_recovery_reconstructs_lifecycle_after_anchor_handoff(self):
        self.store.rotate_key(
            expected_generation=1, expected_key_id=self.old.key_id,
            expected_public_key_b64=self.old_public, expected_digest=self.prior,
            new_key_id=self.new.key_id, new_public_key_b64=self.new_public,
            transition_checkpoint_digest=self.boundary,
        )
        result = recover_evidence_key_rotation(
            self.store, self.proposal, self.old, self.new,
            expected_generation=1, expected_anchor_digest=self.prior,
            old_public_key_b64=self.old_public, new_public_key_b64=self.new_public,
            old_key_authorization_verified=True, new_key_possession_verified=True,
            transition_checkpoint_verified=True, rotation_authorization_verified=True,
            verified_transition_checkpoint_digest=self.boundary,
        )
        self.assertEqual(result.status, RotationRecoveryStatus.COMMITTED)
        self.assertEqual(result.lifecycle.retired_key.state, KeyLifecycleState.RETIRED)
        self.assertEqual(result.lifecycle.trusted_key.state, KeyLifecycleState.TRUSTED)
        self.assertEqual(result.anchor.generation, 2)
        self.assertEqual(self.store.read(), result.anchor)

    def test_recovery_rejects_ambiguous_anchor_state(self):
        self.store.advance(expected_digest=self.prior, new_digest="sha256:" + "c" * 64)
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "neither the exact prior"):
            recover_evidence_key_rotation(
                self.store, self.proposal, self.old, self.new,
                expected_generation=1, expected_anchor_digest=self.prior,
                old_public_key_b64=self.old_public, new_public_key_b64=self.new_public,
                old_key_authorization_verified=True, new_key_possession_verified=True,
                transition_checkpoint_verified=True, rotation_authorization_verified=True,
                verified_transition_checkpoint_digest=self.boundary,
            )

    def test_recovery_requires_all_verification_assertions(self):
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "all independent"):
            recover_evidence_key_rotation(
                self.store, self.proposal, self.old, self.new,
                expected_generation=1, expected_anchor_digest=self.prior,
                old_public_key_b64=self.old_public, new_public_key_b64=self.new_public,
                old_key_authorization_verified=True, new_key_possession_verified=True,
                transition_checkpoint_verified=True, rotation_authorization_verified=False,
                verified_transition_checkpoint_digest=self.boundary,
            )
        self.assertEqual(self.store.read().key_id, self.old.key_id)

    def test_missing_anchor_fails_closed(self):
        empty = InMemoryCheckpointAnchorStore()
        with self.assertRaisesRegex(EvidenceKeyRotationCoordinatorError, "not enrolled"):
            self.coordinate(anchor_store=empty)


if __name__ == "__main__":
    unittest.main()
