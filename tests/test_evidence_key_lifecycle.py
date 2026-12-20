"""Tests for the pure evidence-signing key lifecycle state model."""
import unittest

from jarvis_core.evidence_key_lifecycle import (
    EvidenceKeyRecord,
    KeyLifecycleError,
    KeyLifecycleState as State,
    HistoricalSignatureStatus as SignatureStatus,
    assess_historical_signature,
    validate_evidence_key_rotation,
    commit_evidence_key_rotation,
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

    def test_key_record_rejects_invalid_identity_state_and_boundaries(self):
        invalid_records = (
            ("", "sha256:" + "a" * 64, State.PENDING_ENROLLMENT, None),
            ("key", "bad-fingerprint", State.PENDING_ENROLLMENT, None),
            ("key", "sha256:" + "a" * 64, "trusted", None),
            ("key", "sha256:" + "a" * 64, State.RETIRED, None),
            ("key", "sha256:" + "a" * 64, State.REVOKED, "bad-boundary"),
            ("key", "sha256:" + "a" * 64, State.COMPROMISED, None),
        )
        for values in invalid_records:
            with self.subTest(values=values):
                with self.assertRaises(KeyLifecycleError):
                    EvidenceKeyRecord(*values)

    def test_valid_terminal_key_records_require_and_keep_boundary(self):
        for state in (State.RETIRED, State.REVOKED, State.COMPROMISED):
            with self.subTest(state=state):
                record = EvidenceKeyRecord(
                    "key", "sha256:" + "a" * 64, state, self.boundary,
                )
                self.assertEqual(record.effective_checkpoint_digest, self.boundary)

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
                revocation_effective_checkpoint_digest=self.boundary,
            ),
            SignatureStatus.ACCEPTED_HISTORICAL,
        )
        self.assertEqual(
            assess_historical_signature(
                revoked, signed_checkpoint_sequence=5, revocation_effective_sequence=5,
                revocation_effective_checkpoint_digest=self.boundary,
            ),
            SignatureStatus.REJECTED_AFTER_REVOCATION,
        )

    def test_unknown_compromise_timing_marks_history_disputed(self):
        compromised = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.COMPROMISED, "compromise", boundary=self.boundary,
        )
        self.assertEqual(
            assess_historical_signature(
                compromised, signed_checkpoint_sequence=2,
                compromise_effective_checkpoint_digest=self.boundary,
            ),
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
                compromise_effective_checkpoint_digest=self.boundary,
            ),
            SignatureStatus.ACCEPTED_HISTORICAL,
        )
        self.assertEqual(
            assess_historical_signature(
                compromised, signed_checkpoint_sequence=4, compromise_from_sequence=4,
                compromise_effective_checkpoint_digest=self.boundary,
            ),
            SignatureStatus.DISPUTED_COMPROMISE,
        )

    def test_retired_key_accepts_only_signatures_before_retirement_boundary(self):
        retired = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.RETIRED, "rotation", boundary=self.boundary,
        )
        self.assertEqual(
            assess_historical_signature(
                retired, signed_checkpoint_sequence=4,
                retirement_effective_sequence=5,
                retirement_effective_checkpoint_digest=self.boundary,
            ),
            SignatureStatus.ACCEPTED_HISTORICAL,
        )
        self.assertEqual(
            assess_historical_signature(
                retired, signed_checkpoint_sequence=5,
                retirement_effective_sequence=5,
                retirement_effective_checkpoint_digest=self.boundary,
            ),
            SignatureStatus.NOT_CURRENTLY_AUTHORIZED,
        )
        with self.assertRaisesRegex(KeyLifecycleError, "retirement effective sequence"):
            assess_historical_signature(
                retired, signed_checkpoint_sequence=4,
                retirement_effective_checkpoint_digest=self.boundary,
            )

    def test_revoked_key_requires_explicit_effective_sequence(self):
        revoked = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.REVOKED, "revocation", boundary=self.boundary,
        )
        with self.assertRaisesRegex(KeyLifecycleError, "effective sequence"):
            assess_historical_signature(
                revoked, signed_checkpoint_sequence=1,
                revocation_effective_checkpoint_digest=self.boundary,
            )

    def test_historical_assessment_rejects_boundary_digest_mismatch(self):
        revoked = self.transition(
            self.transition(self.pending, State.TRUSTED, "enrollment"),
            State.REVOKED, "revocation", boundary=self.boundary,
        )
        with self.assertRaisesRegex(KeyLifecycleError, "boundary digest"):
            assess_historical_signature(
                revoked, signed_checkpoint_sequence=4,
                revocation_effective_sequence=5,
                revocation_effective_checkpoint_digest="sha256:" + "c" * 64,
            )

    def test_historical_assessment_rejects_invalid_sequence(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        with self.assertRaisesRegex(KeyLifecycleError, "positive integer"):
            assess_historical_signature(trusted, signed_checkpoint_sequence=True)

    def test_rotation_requires_old_key_authorization_and_new_key_possession(self):
        old = self.transition(self.pending, State.TRUSTED, "enrollment")
        new = EvidenceKeyRecord("evidence-key-2", "sha256:" + "c" * 64, State.PENDING_ENROLLMENT)
        with self.assertRaisesRegex(KeyLifecycleError, "old key"):
            validate_evidence_key_rotation(
                old, new, old_key_authorization_verified=False,
                new_key_possession_verified=True, transition_checkpoint_digest=self.boundary,
            )
        with self.assertRaisesRegex(KeyLifecycleError, "possession"):
            validate_evidence_key_rotation(
                old, new, old_key_authorization_verified=True,
                new_key_possession_verified=False, transition_checkpoint_digest=self.boundary,
            )
        proposal = validate_evidence_key_rotation(
            old, new, old_key_authorization_verified=True,
            new_key_possession_verified=True, transition_checkpoint_digest=self.boundary,
        )
        self.assertEqual(proposal.old_key_id, old.key_id)
        self.assertEqual(proposal.new_key_id, new.key_id)
        self.assertEqual(proposal.transition_checkpoint_digest, self.boundary)
        self.assertEqual(old.state, State.TRUSTED)
        self.assertEqual(new.state, State.PENDING_ENROLLMENT)

    def test_rotation_rejects_same_identity_or_invalid_boundary(self):
        old = self.transition(self.pending, State.TRUSTED, "enrollment")
        same = EvidenceKeyRecord(old.key_id, "sha256:" + "c" * 64, State.PENDING_ENROLLMENT)
        with self.assertRaisesRegex(KeyLifecycleError, "distinct key ID"):
            validate_evidence_key_rotation(
                old, same, old_key_authorization_verified=True,
                new_key_possession_verified=True, transition_checkpoint_digest=self.boundary,
            )
        new = EvidenceKeyRecord("evidence-key-2", "sha256:" + "c" * 64, State.PENDING_ENROLLMENT)
        with self.assertRaisesRegex(KeyLifecycleError, "transition checkpoint"):
            validate_evidence_key_rotation(
                old, new, old_key_authorization_verified=True,
                new_key_possession_verified=True, transition_checkpoint_digest="bad",
            )

    def test_rotation_rejects_compromised_old_key_on_normal_bilateral_path(self):
        trusted = self.transition(self.pending, State.TRUSTED, "enrollment")
        compromised = self.transition(
            trusted, State.COMPROMISED, "compromise", boundary=self.boundary,
        )
        new = EvidenceKeyRecord("evidence-key-2", "sha256:" + "c" * 64, State.PENDING_ENROLLMENT)
        with self.assertRaisesRegex(KeyLifecycleError, "old rotation key must be trusted"):
            validate_evidence_key_rotation(
                compromised, new, old_key_authorization_verified=True,
                new_key_possession_verified=True, transition_checkpoint_digest=self.boundary,
            )

    def _rotation_fixture(self):
        old = self.transition(self.pending, State.TRUSTED, "enrollment")
        new = EvidenceKeyRecord("evidence-key-2", "sha256:" + "c" * 64, State.PENDING_ENROLLMENT)
        proposal = validate_evidence_key_rotation(
            old, new, old_key_authorization_verified=True,
            new_key_possession_verified=True, transition_checkpoint_digest=self.boundary,
        )
        return old, new, proposal

    def test_rotation_commit_returns_both_states_at_one_boundary(self):
        old, new, proposal = self._rotation_fixture()
        result = commit_evidence_key_rotation(
            proposal, old, new, transition_checkpoint_verified=True,
            rotation_authorization_verified=True,
            verified_transition_checkpoint_digest=self.boundary,
        )
        self.assertEqual(result.retired_key.state, State.RETIRED)
        self.assertEqual(result.trusted_key.state, State.TRUSTED)
        self.assertEqual(result.retired_key.effective_checkpoint_digest, self.boundary)
        self.assertEqual(result.trusted_key.effective_checkpoint_digest, self.boundary)
        self.assertEqual(result.transition_checkpoint_digest, self.boundary)
        self.assertEqual(old.state, State.TRUSTED)
        self.assertEqual(new.state, State.PENDING_ENROLLMENT)

    def test_rotation_commit_fails_closed_without_verified_checkpoint_or_authorization(self):
        old, new, proposal = self._rotation_fixture()
        with self.assertRaisesRegex(KeyLifecycleError, "checkpoint"):
            commit_evidence_key_rotation(
                proposal, old, new, transition_checkpoint_verified=False,
                rotation_authorization_verified=True,
                verified_transition_checkpoint_digest=self.boundary,
            )
        with self.assertRaisesRegex(KeyLifecycleError, "authorization"):
            commit_evidence_key_rotation(
                proposal, old, new, transition_checkpoint_verified=True,
                rotation_authorization_verified=False,
                verified_transition_checkpoint_digest=self.boundary,
            )
        self.assertEqual(old.state, State.TRUSTED)
        self.assertEqual(new.state, State.PENDING_ENROLLMENT)

    def test_rotation_commit_rejects_stale_or_mismatched_records(self):
        old, new, proposal = self._rotation_fixture()
        stale_old = EvidenceKeyRecord(old.key_id, old.key_fingerprint, State.REVOKED, self.boundary)
        with self.assertRaisesRegex(KeyLifecycleError, "still be trusted"):
            commit_evidence_key_rotation(
                proposal, stale_old, new, transition_checkpoint_verified=True,
                rotation_authorization_verified=True,
                verified_transition_checkpoint_digest=self.boundary,
            )
        substituted = EvidenceKeyRecord("different-key", new.key_fingerprint, State.PENDING_ENROLLMENT)
        with self.assertRaisesRegex(KeyLifecycleError, "does not match"):
            commit_evidence_key_rotation(
                proposal, old, substituted, transition_checkpoint_verified=True,
                rotation_authorization_verified=True,
                verified_transition_checkpoint_digest=self.boundary,
            )

    def test_rotation_commit_rejects_forged_proposal_digest(self):
        from dataclasses import replace
        old, new, proposal = self._rotation_fixture()
        forged = replace(proposal, transition_checkpoint_digest="sha256:" + "d" * 64)
        with self.assertRaisesRegex(KeyLifecycleError, "does not match"):
            commit_evidence_key_rotation(
                forged, old, new, transition_checkpoint_verified=True,
                rotation_authorization_verified=True,
                verified_transition_checkpoint_digest=self.boundary,
            )

    def test_rotation_commit_requires_exact_boolean_assertions(self):
        old, new, proposal = self._rotation_fixture()
        with self.assertRaisesRegex(KeyLifecycleError, "checkpoint"):
            commit_evidence_key_rotation(
                proposal, old, new, transition_checkpoint_verified=1,
                rotation_authorization_verified=True,
                verified_transition_checkpoint_digest=self.boundary,
            )
        with self.assertRaisesRegex(KeyLifecycleError, "authorization"):
            commit_evidence_key_rotation(
                proposal, old, new, transition_checkpoint_verified=True,
                rotation_authorization_verified="yes",
                verified_transition_checkpoint_digest=self.boundary,
            )

    def test_state_record_is_immutable(self):
        with self.assertRaises(Exception):
            self.pending.state = State.TRUSTED


if __name__ == "__main__":
    unittest.main()
