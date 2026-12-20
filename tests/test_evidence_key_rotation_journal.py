"""Tests for the test-only evidence-key rotation journal."""
import unittest

from jarvis_core.evidence_key_rotation_journal import (
    InMemoryEvidenceKeyRotationJournal,
    PendingRotation,
    RotationJournalError,
    RotationJournalState,
)


class EvidenceKeyRotationJournalTests(unittest.TestCase):
    def setUp(self):
        self.journal = InMemoryEvidenceKeyRotationJournal()
        self.record = PendingRotation(
            transition_id="transition-001",
            old_key_id="old-key",
            old_key_fingerprint="sha256:" + "a" * 64,
            new_key_id="new-key",
            new_key_fingerprint="sha256:" + "b" * 64,
            prior_anchor_generation=3,
            prior_checkpoint_digest="sha256:" + "c" * 64,
            transition_checkpoint_digest="sha256:" + "d" * 64,
        )

    def test_prepare_is_idempotent_and_readable(self):
        self.assertEqual(self.journal.prepare(self.record), self.record)
        self.assertEqual(self.journal.prepare(self.record), self.record)
        self.assertEqual(self.journal.read("transition-001"), self.record)

    def test_conflicting_transition_id_is_rejected(self):
        self.journal.prepare(self.record)
        conflict = PendingRotation(**{
            **self.record.__dict__, "transition_checkpoint_digest": "sha256:" + "e" * 64
        })
        with self.assertRaisesRegex(RotationJournalError, "conflicting"):
            self.journal.prepare(conflict)

    def test_finalize_is_idempotent_and_terminal(self):
        self.journal.prepare(self.record)
        final = self.journal.finalize("transition-001")
        self.assertEqual(final.state, RotationJournalState.FINALIZED)
        self.assertEqual(self.journal.finalize("transition-001"), final)
        with self.assertRaisesRegex(RotationJournalError, "only PREPARED"):
            self.journal.abort("transition-001")

    def test_abort_is_idempotent_and_terminal(self):
        self.journal.prepare(self.record)
        aborted = self.journal.abort("transition-001")
        self.assertEqual(aborted.state, RotationJournalState.ABORTED)
        self.assertEqual(self.journal.abort("transition-001"), aborted)
        with self.assertRaisesRegex(RotationJournalError, "only PREPARED"):
            self.journal.finalize("transition-001")

    def test_unknown_transition_cannot_finalize(self):
        with self.assertRaisesRegex(RotationJournalError, "does not exist"):
            self.journal.finalize("missing")

    def test_invalid_generation_and_digest_are_rejected(self):
        with self.assertRaisesRegex(RotationJournalError, "positive integer"):
            PendingRotation(**{**self.record.__dict__, "prior_anchor_generation": True})
        with self.assertRaisesRegex(RotationJournalError, "SHA-256"):
            PendingRotation(**{**self.record.__dict__, "transition_checkpoint_digest": "bad"})


if __name__ == "__main__":
    unittest.main()
