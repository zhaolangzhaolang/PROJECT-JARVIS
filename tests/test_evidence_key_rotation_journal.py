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


    def test_event_chain_records_prepare_and_finalize(self):
        self.journal.prepare(self.record)
        self.journal.finalize("transition-001")
        events = self.journal.events()
        self.assertEqual([event.sequence for event in events], [1, 2])
        self.assertIsNone(events[0].previous_digest)
        self.assertEqual(events[1].previous_digest, events[0].event_digest)
        self.assertEqual(events[1].state, RotationJournalState.FINALIZED)

    def test_event_mutation_is_detected(self):
        self.journal.prepare(self.record)
        event = self.journal._events[0]
        self.journal._events[0] = type(event)(
            event.sequence, event.transition_id, event.state, event.record,
            event.previous_digest, "sha256:" + "f" * 64,
        )
        with self.assertRaisesRegex(RotationJournalError, "digest mismatch"):
            self.journal.read("transition-001")

    def test_event_deletion_is_detected(self):
        self.journal.prepare(self.record)
        self.journal.finalize("transition-001")
        self.journal._events.pop(0)
        with self.assertRaisesRegex(RotationJournalError, "sequence"):
            self.journal.events()

    def test_materialized_record_tampering_is_detected(self):
        self.journal.prepare(self.record)
        self.journal._records["transition-001"] = PendingRotation(**{
            **self.record.__dict__, "transition_checkpoint_digest": "sha256:" + "e" * 64
        })
        with self.assertRaisesRegex(RotationJournalError, "materialized state"):
            self.journal.read("transition-001")


    def test_abort_is_recorded_in_verified_event_history(self):
        self.journal.prepare(self.record)
        aborted = self.journal.abort("transition-001")
        events = self.journal.events()
        self.assertEqual(aborted.state, RotationJournalState.ABORTED)
        self.assertEqual([event.state for event in events], [
            RotationJournalState.PREPARED, RotationJournalState.ABORTED,
        ])
        self.assertEqual(self.journal.abort("transition-001"), aborted)
        self.assertEqual(len(self.journal.events()), 2)


    def test_verified_head_can_be_checked_against_external_pin(self):
        empty = self.journal.head()
        self.assertEqual((empty.sequence, empty.digest), (0, None))
        self.journal.verify_head(expected_sequence=0, expected_digest=None)
        self.journal.prepare(self.record)
        head = self.journal.head()
        self.assertEqual(head.sequence, 1)
        self.assertTrue(head.digest.startswith("sha256:"))
        self.journal.verify_head(expected_sequence=head.sequence, expected_digest=head.digest)
        with self.assertRaisesRegex(RotationJournalError, "independently retained"):
            self.journal.verify_head(expected_sequence=0, expected_digest=None)

    def test_invalid_external_head_pin_is_rejected(self):
        with self.assertRaisesRegex(RotationJournalError, "non-negative integer"):
            self.journal.verify_head(expected_sequence=True, expected_digest=None)
        with self.assertRaisesRegex(RotationJournalError, "SHA-256"):
            self.journal.verify_head(expected_sequence=0, expected_digest="bad")

    def test_invalid_generation_and_digest_are_rejected(self):
        with self.assertRaisesRegex(RotationJournalError, "positive integer"):
            PendingRotation(**{**self.record.__dict__, "prior_anchor_generation": True})
        with self.assertRaisesRegex(RotationJournalError, "SHA-256"):
            PendingRotation(**{**self.record.__dict__, "transition_checkpoint_digest": "bad"})


if __name__ == "__main__":
    unittest.main()
