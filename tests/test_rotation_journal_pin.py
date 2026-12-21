"""Tests for independently retained rotation journal head pins."""
import unittest

from jarvis_core.evidence_key_rotation_journal import (
    InMemoryEvidenceKeyRotationJournal, PendingRotation,
)
from jarvis_core.evidence_key_rotation_journal import RotationJournalError
from jarvis_core.evidence_key_rotation_journal import RotationJournalState
from jarvis_core.rotation_journal_pin import (
    InMemoryRotationJournalPinStore, JournalPinError, RotationJournalPin,
    verify_rotation_journal_pin,
    reconcile_rotation_journal_pin,
)


class RotationJournalPinTests(unittest.TestCase):
    def setUp(self):
        self.journal = InMemoryEvidenceKeyRotationJournal()
        self.pin_store = InMemoryRotationJournalPinStore()
        self.empty = RotationJournalPin(0, None)
        self.pin_store.enroll(self.empty)

    def prepare(self):
        self.journal.prepare(PendingRotation(
            transition_id="transition-1",
            old_key_id="old",
            old_key_fingerprint="sha256:" + "1" * 64,
            new_key_id="new",
            new_key_fingerprint="sha256:" + "2" * 64,
            prior_anchor_generation=1,
            prior_checkpoint_digest=None,
            transition_checkpoint_digest="sha256:" + "3" * 64,
            state=RotationJournalState.PREPARED,
        ))

    def test_empty_journal_matches_initial_independent_pin(self):
        self.assertEqual(verify_rotation_journal_pin(self.journal, self.pin_store), self.empty)

    def test_advanced_journal_requires_pin_cas(self):
        self.prepare()
        head = self.journal.head()
        updated = RotationJournalPin(head.sequence, head.digest)
        self.pin_store.advance(expected=self.empty, new=updated)
        self.assertEqual(verify_rotation_journal_pin(self.journal, self.pin_store), updated)

    def test_old_pin_detects_journal_advance(self):
        self.prepare()
        with self.assertRaisesRegex(JournalPinError, "differs"):
            verify_rotation_journal_pin(self.journal, self.pin_store)

    def test_stale_or_conflicting_pin_cas_is_rejected(self):
        self.prepare()
        head = self.journal.head()
        updated = RotationJournalPin(head.sequence, head.digest)
        self.pin_store.advance(expected=self.empty, new=updated)
        with self.assertRaisesRegex(JournalPinError, "conflict"):
            self.pin_store.advance(expected=self.empty, new=RotationJournalPin(2, "sha256:" + "4" * 64))

    def test_pin_cannot_move_backwards_or_repeat_sequence(self):
        self.prepare()
        head = self.journal.head()
        updated = RotationJournalPin(head.sequence, head.digest)
        self.pin_store.advance(expected=self.empty, new=updated)
        with self.assertRaisesRegex(JournalPinError, "monotonically"):
            self.pin_store.advance(expected=updated, new=self.empty)


    def test_recovery_adopts_exactly_one_journal_first_append(self):
        self.prepare()
        adopted = reconcile_rotation_journal_pin(self.journal, self.pin_store)
        self.assertEqual(adopted.sequence, 1)
        self.assertEqual(adopted.digest, self.journal.head().digest)
        self.assertEqual(reconcile_rotation_journal_pin(self.journal, self.pin_store), adopted)

    def test_reconciliation_retries_when_journal_changes_between_reads(self):
        self.prepare()
        prepared_head = self.journal.head()
        prepared_pin = RotationJournalPin(
            prepared_head.sequence, prepared_head.digest)
        self.pin_store.advance(expected=self.empty, new=prepared_pin)
        prepared_events = self.journal.events()
        self.journal.finalize("transition-1")
        finalized_head = self.journal.head()
        finalized_events = self.journal.events()

        class RacingJournal:
            def __init__(self):
                self.event_reads = 0

            def events(self):
                self.event_reads += 1
                if self.event_reads == 1:
                    return prepared_events
                return finalized_events

            def head(self):
                return finalized_head

        adopted = reconcile_rotation_journal_pin(
            RacingJournal(), self.pin_store)
        self.assertEqual(adopted.sequence, finalized_head.sequence)
        self.assertEqual(adopted.digest, finalized_head.digest)

    def test_recovery_rejects_multiple_unpinned_events_as_ambiguous(self):
        self.prepare()
        self.journal.finalize("transition-1")
        with self.assertRaisesRegex(JournalPinError, "ambiguous"):
            reconcile_rotation_journal_pin(self.journal, self.pin_store)

    def test_recovery_rejects_pin_ahead_of_journal(self):
        ahead = RotationJournalPin(1, "sha256:" + "9" * 64)
        self.pin_store.advance(expected=self.empty, new=ahead)
        with self.assertRaisesRegex(JournalPinError, "ahead"):
            reconcile_rotation_journal_pin(self.journal, self.pin_store)

    def test_recovery_rejects_new_event_with_wrong_previous_digest(self):
        self.prepare()
        event = self.journal._events[-1]
        self.journal._events[-1] = type(event)(
            event.sequence, event.transition_id, event.state, event.record,
            "sha256:" + "8" * 64, event.event_digest,
        )
        with self.assertRaises(JournalPinError):
            reconcile_rotation_journal_pin(self.journal, self.pin_store)

    def test_invalid_pin_shapes_are_rejected(self):
        with self.assertRaises(JournalPinError):
            RotationJournalPin(True, None)
        with self.assertRaises(JournalPinError):
            RotationJournalPin(1, None)
        with self.assertRaises(JournalPinError):
            RotationJournalPin(0, "sha256:" + "a" * 64)


if __name__ == "__main__":
    unittest.main()
