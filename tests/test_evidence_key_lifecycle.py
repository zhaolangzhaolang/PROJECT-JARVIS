"""Tests for the pure evidence-signing key lifecycle state model."""
import unittest

from jarvis_core.evidence_key_lifecycle import (
    EvidenceKeyRecord,
    KeyLifecycleError,
    KeyLifecycleState as State,
    HistoricalSignatureStatus as SignatureStatus,
    assess_historical_signature,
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

    def test_revoked_key_accepts_only_checkpoints_before_effective_boundary(self):
        revoked = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.REVOKED, "revocation", boundary=self.boundary,
        )
        self.assertEqual(
            assess_historical_signature(
                revoked, signed_checkpoint_sequence=4, revocation_effective_sequence=5,
            ),
            SignatureStatus.ACCEPTED_HISTORICAL,
        )
        self.assertEqual(
            assess_historical_signature(
                revoked, signed_checkpoint_sequence=5, revocation_effective_sequence=5,
            ),
            SignatureStatus.REJECTED_AFTER_REVOCATION,
        )

    def test_unknown_compromise_timing_marks_history_disputed(self):
        compromised = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.COMPROMISED, "compromise", boundary=self.boundary,
        )
        self.assertEqual(
            assess_historical_signature(compromised, signed_checkpoint_sequence=2),
            SignatureStatus.DISPUTED_COMPROMISE,
        )

    def test_known_compromise_boundary_distinguishes_prior_and_later_signatures(self):
        compromised = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.COMPROMISED, "compromise", boundary=self.boundary,
        )
        self.assertEqual(
            assess_historical_signature(
                compromised, signed_checkpoint_sequence=3, compromise_from_sequence=4,
            ),
            SignatureStatus.ACCEPTED_HISTORICAL,
        )
        self.assertEqual(
            assess_historical_signature(
                compromised, signed_checkpoint_sequence=4, compromise_from_sequence=4,
            ),
            SignatureStatus.DISPUTED_COMPROMISE,
        )

    def test_revoked_key_requires_explicit_effective_sequence(self):
        revoked = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.REVOKED, "revocation", boundary=self.boundary,
        )
        with self.assertRaisesRegex(KeyLifecycleError, "effective sequence"):
            assess_historical_signature(revoked, signed_checkpoint_sequence=1)

    def test_historical_assessment_rejects_invalid_sequence(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        with self.assertRaisesRegex(KeyLifecycleError, "positive integer"):
            assess_historical_signature(trusted, signed_checkpoint_sequence=True)

    def test_state_record_is_immutable(self):
        with self.assertRaises(Exception):
            self.pending.state = State.TRUSTED


if __name__ == "__main__":
    unittest.main()
