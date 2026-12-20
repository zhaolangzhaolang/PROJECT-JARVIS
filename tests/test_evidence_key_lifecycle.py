"""Tests for the pure evidence-signing key lifecycle state model."""
import unittest

from jarvis_core.evidence_key_lifecycle import (
    EvidenceKeyRecord,
    KeyLifecycleError,
    KeyLifecycleState as State,
    transition_evidence_key,
)


class EvidenceKeyLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.pending = EvidenceKeyRecord("evidence-key-1", "sha256:" + "a" * 64, State.PENDING_ENROLLMENT)
        self.boundary = "sha256:" + "b" * 64

    def transition(self, record, target, kind, *, verified=True, boundary=None):
        return transition_evidence_key(
            record, target, authorization_kind=kind,
            authorization_verified=verified, effective_checkpoint_digest=boundary,
        )

    def test_pending_key_requires_verified_enrollment_authorization(self):
        with self.assertRaisesRegex(KeyLifecycleError, "authorization"):
            self.transition(self.pending, State.TRUSTED, "enrollment", verified=False)
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        self.assertEqual(trusted.state, State.TRUSTED)
        self.assertIsNone(trusted.effective_checkpoint_digest)
        self.assertEqual(self.pending.state, State.PENDING_ENROLLMENT)

    def test_wrong_authorization_kind_is_rejected(self):
        with self.assertRaisesRegex(KeyLifecycleError, "authorization"):
            self.transition(self.pending, State.TRUSTED, "rotation")

    def test_rotation_retirement_requires_checkpoint_boundary(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        with self.assertRaisesRegex(KeyLifecycleError, "checkpoint digest"):
            self.transition(trusted, State.RETIRED, "rotation")
        retired = self.transition(trusted, State.RETIRED, "rotation", boundary=self.boundary)
        self.assertEqual(retired.state, State.RETIRED)
        self.assertEqual(retired.effective_checkpoint_digest, self.boundary)

    def test_revocation_requires_independent_authorization_and_boundary(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        with self.assertRaisesRegex(KeyLifecycleError, "authorization"):
            self.transition(trusted, State.REVOKED, "revocation", verified=False, boundary=self.boundary)
        revoked = self.transition(trusted, State.REVOKED, "revocation", boundary=self.boundary)
        self.assertEqual(revoked.state, State.REVOKED)
        self.assertEqual(revoked.key_fingerprint, trusted.key_fingerprint)

    def test_compromise_is_explicit_and_requires_boundary(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        compromised = self.transition(trusted, State.COMPROMISED, "compromise", boundary=self.boundary)
        self.assertEqual(compromised.state, State.COMPROMISED)

    def test_terminal_or_unsupported_transitions_are_rejected(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        revoked = self.transition(trusted, State.REVOKED, "revocation", boundary=self.boundary)
        with self.assertRaisesRegex(KeyLifecycleError, "not allowed"):
            self.transition(revoked, State.TRUSTED, "enrollment")
        with self.assertRaisesRegex(KeyLifecycleError, "not allowed"):
            self.transition(trusted, State.PENDING_ENROLLMENT, "enrollment")

    def test_malformed_checkpoint_boundary_is_rejected(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        with self.assertRaisesRegex(KeyLifecycleError, "checkpoint digest"):
            self.transition(trusted, State.REVOKED, "revocation", boundary="sha256:bad")

    def test_state_record_is_immutable(self):
        with self.assertRaises(Exception):
            self.pending.state = State.TRUSTED


if __name__ == "__main__":
    unittest.main()
