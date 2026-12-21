"""Tests for journal + anchor evidence-key rotation workflow."""
import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from jarvis_core.checkpoint_anchor import InMemoryCheckpointAnchorStore
from jarvis_core.evidence_key_lifecycle import EvidenceKeyRecord, KeyLifecycleState, validate_evidence_key_rotation
from jarvis_core.evidence_key_rotation_journal import InMemoryEvidenceKeyRotationJournal, RotationJournalState
from jarvis_core.sqlite_evidence_key_rotation_journal import SQLiteEvidenceKeyRotationJournal
from jarvis_core.sqlite_rotation_journal_pin import SQLiteRotationJournalPinStore
from jarvis_core.rotation_journal_pin import InMemoryRotationJournalPinStore, RotationJournalPin
from jarvis_core.evidence_key_rotation_workflow import (
    EvidenceKeyRotationWorkflowError,
    execute_journaled_evidence_key_rotation,
    recover_journaled_evidence_key_rotation,
    verify_rotation_consistency,
)


def pub(seed):
    return base64.b64encode(bytes((seed + i) % 256 for i in range(32))).decode("ascii")


def fp(value):
    return "sha256:" + hashlib.sha256(base64.b64decode(value)).hexdigest()


class JournaledRotationWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.old_pub, self.new_pub = pub(0), pub(32)
        self.old = EvidenceKeyRecord("old", fp(self.old_pub), KeyLifecycleState.TRUSTED)
        self.new = EvidenceKeyRecord("new", fp(self.new_pub), KeyLifecycleState.PENDING_ENROLLMENT)
        self.boundary, self.prior = "sha256:" + "b" * 64, "sha256:" + "a" * 64
        self.proposal = validate_evidence_key_rotation(
            self.old, self.new, old_key_authorization_verified=True,
            new_key_possession_verified=True, transition_checkpoint_digest=self.boundary,
        )
        self.anchor = InMemoryCheckpointAnchorStore()
        self.anchor.enroll(key_id="old", public_key_b64=self.old_pub)
        self.anchor.advance(expected_digest=None, new_digest=self.prior)
        self.journal = InMemoryEvidenceKeyRotationJournal()
        self.journal_pin = InMemoryRotationJournalPinStore()
        self.journal_pin.enroll(RotationJournalPin(0, None))
        self.inputs = dict(
            expected_generation=1, expected_anchor_digest=self.prior,
            old_public_key_b64=self.old_pub, new_public_key_b64=self.new_pub,
            old_key_authorization_verified=True, new_key_possession_verified=True,
            transition_checkpoint_verified=True, rotation_authorization_verified=True,
            verified_transition_checkpoint_digest=self.boundary,
        )

    def execute(self, **overrides):
        args = dict(self.inputs)
        args.update(overrides)
        return execute_journaled_evidence_key_rotation(
            self.journal, self.anchor, "rotation-1", self.proposal,
            self.old, self.new, **args,
        )

    def recover(self, **overrides):
        args = dict(self.inputs)
        args.update(overrides)
        return recover_journaled_evidence_key_rotation(
            self.journal, self.anchor, "rotation-1", self.proposal,
            self.old, self.new, **args,
        )

    def test_success_orders_prepare_anchor_and_finalize(self):
        result = self.execute()
        self.assertEqual(result.pending.state, RotationJournalState.FINALIZED)
        self.assertEqual(self.anchor.read().generation, 2)
        self.assertEqual(self.anchor.read().key_id, "new")

    def test_failure_before_handoff_leaves_prepared_and_recoverable(self):
        with self.assertRaises(EvidenceKeyRotationWorkflowError):
            self.execute(new_key_possession_verified=False)
        self.assertEqual(self.journal.read("rotation-1").state, RotationJournalState.PREPARED)
        self.assertEqual(self.anchor.read().key_id, "old")
        recovered = self.recover(new_key_possession_verified=True)
        self.assertEqual(recovered.recovery.status.value, "not_committed")
        self.assertEqual(recovered.pending.state, RotationJournalState.PREPARED)

    def test_crash_after_handoff_is_reconciled_and_finalized(self):
        self.journal.prepare(__import__(
            "jarvis_core.evidence_key_rotation_workflow", fromlist=["_pending_record"]
        )._pending_record("rotation-1", self.proposal, self.old, self.new, 1, self.prior))
        self.anchor.rotate_key(
            expected_generation=1, expected_key_id="old",
            expected_public_key_b64=self.old_pub, expected_digest=self.prior,
            new_key_id="new", new_public_key_b64=self.new_pub,
            transition_checkpoint_digest=self.boundary,
        )
        recovered = self.recover()
        self.assertEqual(recovered.recovery.status.value, "committed")
        self.assertEqual(recovered.pending.state, RotationJournalState.FINALIZED)
        self.assertEqual(self.anchor.read().generation, 2)

    def test_unknown_anchor_state_keeps_journal_prepared(self):
        self.journal.prepare(__import__(
            "jarvis_core.evidence_key_rotation_workflow", fromlist=["_pending_record"]
        )._pending_record("rotation-1", self.proposal, self.old, self.new, 1, self.prior))
        self.anchor.advance(expected_digest=self.prior, new_digest="sha256:" + "c" * 64)
        with self.assertRaises(EvidenceKeyRotationWorkflowError):
            self.recover()
        self.assertEqual(self.journal.read("rotation-1").state, RotationJournalState.PREPARED)


    def test_prepared_journal_matches_prior_anchor_tuple(self):
        self.journal.prepare(__import__(
            "jarvis_core.evidence_key_rotation_workflow", fromlist=["_pending_record"]
        )._pending_record("rotation-1", self.proposal, self.old, self.new, 1, self.prior))
        evidence = verify_rotation_consistency(self.journal, self.anchor, "rotation-1")
        self.assertEqual(evidence.journal_state, RotationJournalState.PREPARED)
        self.assertEqual(evidence.anchor_generation, 1)
        self.assertEqual(evidence.anchor_key_id, "old")
        self.assertEqual(evidence.journal_sequence, 1)

    def test_finalized_journal_matches_successor_anchor_tuple(self):
        self.execute()
        evidence = verify_rotation_consistency(self.journal, self.anchor, "rotation-1")
        self.assertEqual(evidence.journal_state, RotationJournalState.FINALIZED)
        self.assertEqual(evidence.anchor_generation, 2)
        self.assertEqual(evidence.anchor_key_id, "new")
        self.assertEqual(evidence.anchor_checkpoint_digest, self.boundary)
        self.assertEqual(evidence.journal_sequence, 2)

    def test_prepared_journal_with_advanced_anchor_fails_consistency_check(self):
        self.journal.prepare(__import__(
            "jarvis_core.evidence_key_rotation_workflow", fromlist=["_pending_record"]
        )._pending_record("rotation-1", self.proposal, self.old, self.new, 1, self.prior))
        self.anchor.advance(expected_digest=self.prior, new_digest="sha256:" + "c" * 64)
        with self.assertRaisesRegex(EvidenceKeyRotationWorkflowError, "inconsistent"):
            verify_rotation_consistency(self.journal, self.anchor, "rotation-1")


    def test_complete_rotation_advances_independent_journal_pin_twice(self):
        result = execute_journaled_evidence_key_rotation(
            self.journal, self.anchor, "rotation-1", self.proposal,
            self.old, self.new, journal_pin_store=self.journal_pin, **self.inputs,
        )
        self.assertEqual(result.pending.state, RotationJournalState.FINALIZED)
        self.assertEqual(self.journal_pin.read().sequence, 2)
        self.assertEqual(self.journal_pin.read().digest, self.journal.head().digest)

    def test_recovery_after_anchor_handoff_finalizes_and_pins_head(self):
        from jarvis_core.evidence_key_rotation_workflow import _pending_record
        from jarvis_core.rotation_journal_pin import reconcile_rotation_journal_pin

        self.journal.prepare(_pending_record(
            "rotation-1", self.proposal, self.old, self.new, 1, self.prior,
        ))
        reconcile_rotation_journal_pin(self.journal, self.journal_pin)
        self.anchor.rotate_key(
            expected_generation=1, expected_key_id="old",
            expected_public_key_b64=self.old_pub, expected_digest=self.prior,
            new_key_id="new", new_public_key_b64=self.new_pub,
            transition_checkpoint_digest=self.boundary,
        )
        recovered = recover_journaled_evidence_key_rotation(
            self.journal, self.anchor, "rotation-1", self.proposal,
            self.old, self.new, journal_pin_store=self.journal_pin, **self.inputs,
        )
        self.assertEqual(recovered.pending.state, RotationJournalState.FINALIZED)
        self.assertEqual(self.journal_pin.read().sequence, 2)
        self.assertEqual(self.journal_pin.read().digest, self.journal.head().digest)

    def test_recovery_rejects_pin_ahead_without_mutating_rotation_state(self):
        self.journal_pin.advance(
            expected=RotationJournalPin(0, None),
            new=RotationJournalPin(1, "sha256:" + "9" * 64),
        )
        with self.assertRaisesRegex(EvidenceKeyRotationWorkflowError, "pin reconciliation"):
            recover_journaled_evidence_key_rotation(
                self.journal, self.anchor, "rotation-1", self.proposal,
                self.old, self.new, journal_pin_store=self.journal_pin, **self.inputs,
            )
        self.assertEqual(self.anchor.read().key_id, "old")
        self.assertIsNone(self.journal.read("rotation-1"))


    def test_concurrent_same_transition_id_has_exactly_one_success(self):
        def attempt():
            try:
                execute_journaled_evidence_key_rotation(
                    self.journal, self.anchor, "rotation-1", self.proposal,
                    self.old, self.new, journal_pin_store=self.journal_pin, **self.inputs,
                )
                return "success"
            except EvidenceKeyRotationWorkflowError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: attempt(), range(2)))

        self.assertEqual(outcomes.count("success"), 1)
        self.assertEqual(outcomes.count("rejected"), 1)
        self.assertEqual(self.anchor.read().generation, 2)
        self.assertEqual(self.anchor.read().key_id, "new")
        self.assertEqual(self.journal.read("rotation-1").state, RotationJournalState.FINALIZED)
        self.assertEqual(self.journal.head().sequence, 2)
        self.assertEqual(self.journal_pin.read().sequence, 2)
        self.assertEqual(self.journal_pin.read().digest, self.journal.head().digest)

    def test_repeated_execution_after_finalization_is_idempotently_rejected(self):
        self.execute(journal_pin_store=self.journal_pin)
        with self.assertRaises(EvidenceKeyRotationWorkflowError):
            self.execute(journal_pin_store=self.journal_pin)
        self.assertEqual(self.anchor.read().generation, 2)
        self.assertEqual(self.journal.head().sequence, 2)
        self.assertEqual(self.journal_pin.read().sequence, 2)


    def test_sqlite_journal_executes_and_recovers_through_existing_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow-journal.sqlite3"
            journal = SQLiteEvidenceKeyRotationJournal(path)
            with self.assertRaises(EvidenceKeyRotationWorkflowError):
                execute_journaled_evidence_key_rotation(
                    journal, self.anchor, "sqlite-rotation", self.proposal,
                    self.old, self.new, journal_pin_store=self.journal_pin,
                    **{**self.inputs, "new_key_possession_verified": False},
                )
            self.assertEqual(
                SQLiteEvidenceKeyRotationJournal(path).read("sqlite-rotation").state,
                RotationJournalState.PREPARED,
            )
            recovered = recover_journaled_evidence_key_rotation(
                SQLiteEvidenceKeyRotationJournal(path), self.anchor,
                "sqlite-rotation", self.proposal, self.old, self.new,
                journal_pin_store=self.journal_pin, **self.inputs,
            )
            self.assertEqual(recovered.pending.state, RotationJournalState.PREPARED)
            self.assertEqual(recovered.recovery.status.value, "not_committed")
            completed = execute_journaled_evidence_key_rotation(
                SQLiteEvidenceKeyRotationJournal(path), self.anchor,
                "sqlite-rotation", self.proposal, self.old, self.new,
                journal_pin_store=self.journal_pin, **self.inputs,
            )
            self.assertEqual(completed.pending.state, RotationJournalState.FINALIZED)
            reopened = SQLiteEvidenceKeyRotationJournal(path)
            self.assertEqual(reopened.head().sequence, 2)
            self.assertEqual(reopened.read("sqlite-rotation").state, RotationJournalState.FINALIZED)
            self.assertEqual(self.journal_pin.read().digest, reopened.head().digest)

    def test_sqlite_journal_and_pin_work_together_across_reopen_and_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            journal_path = Path(directory) / "rotation-journal.sqlite3"
            pin_path = Path(directory) / "rotation-pin.sqlite3"
            journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            pin = SQLiteRotationJournalPinStore(pin_path)
            pin.enroll(RotationJournalPin(0, None))

            with self.assertRaises(EvidenceKeyRotationWorkflowError):
                execute_journaled_evidence_key_rotation(
                    journal, self.anchor, "sqlite-pinned-rotation",
                    self.proposal, self.old, self.new, journal_pin_store=pin,
                    **{**self.inputs, "new_key_possession_verified": False},
                )
            reopened_journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            reopened_pin = SQLiteRotationJournalPinStore(pin_path)
            self.assertEqual(
                reopened_journal.read("sqlite-pinned-rotation").state,
                RotationJournalState.PREPARED,
            )
            self.assertEqual(reopened_pin.read().sequence, 1)
            self.assertEqual(reopened_pin.read().digest, reopened_journal.head().digest)

            recovered = recover_journaled_evidence_key_rotation(
                reopened_journal, self.anchor, "sqlite-pinned-rotation",
                self.proposal, self.old, self.new, journal_pin_store=reopened_pin,
                **self.inputs,
            )
            self.assertEqual(recovered.recovery.status.value, "not_committed")
            completed = execute_journaled_evidence_key_rotation(
                SQLiteEvidenceKeyRotationJournal(journal_path), self.anchor,
                "sqlite-pinned-rotation", self.proposal, self.old, self.new,
                journal_pin_store=SQLiteRotationJournalPinStore(pin_path),
                **self.inputs,
            )
            final_journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            final_pin = SQLiteRotationJournalPinStore(pin_path)
            self.assertEqual(completed.pending.state, RotationJournalState.FINALIZED)
            self.assertEqual(final_journal.head().sequence, 2)
            self.assertEqual(final_pin.read().sequence, 2)
            self.assertEqual(final_pin.read().digest, final_journal.head().digest)

    def test_sqlite_recovery_reconciles_single_unpinned_prepared_event(self):
        from jarvis_core.rotation_journal_pin import JournalPinError

        class FailFirstAdvance:
            def __init__(self, store):
                self.store = store
                self.failed = False

            def read(self):
                return self.store.read()

            def enroll(self, pin):
                return self.store.enroll(pin)

            def advance(self, *, expected, new):
                if not self.failed:
                    self.failed = True
                    raise JournalPinError("simulated interruption before pin commit")
                return self.store.advance(expected=expected, new=new)

        with tempfile.TemporaryDirectory() as directory:
            journal_path = Path(directory) / "journal.sqlite3"
            pin_path = Path(directory) / "pin.sqlite3"
            journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            pin = SQLiteRotationJournalPinStore(pin_path)
            pin.enroll(RotationJournalPin(0, None))

            # Model a process interruption after PREPARED is committed but
            # before the independent Pin records that new journal head.
            with self.assertRaises(EvidenceKeyRotationWorkflowError):
                execute_journaled_evidence_key_rotation(
                    journal, self.anchor, "unpinned-prepared",
                    self.proposal, self.old, self.new,
                    journal_pin_store=FailFirstAdvance(pin), **self.inputs,
                )

            reopened_journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            reopened_pin = SQLiteRotationJournalPinStore(pin_path)
            self.assertEqual(reopened_journal.head().sequence, 1)
            self.assertEqual(reopened_pin.read(), RotationJournalPin(0, None))
            self.assertEqual(
                reopened_journal.read("unpinned-prepared").state,
                RotationJournalState.PREPARED,
            )

            recovered = recover_journaled_evidence_key_rotation(
                reopened_journal, self.anchor, "unpinned-prepared",
                self.proposal, self.old, self.new,
                journal_pin_store=reopened_pin, **self.inputs,
            )
            self.assertEqual(recovered.recovery.status.value, "not_committed")
            self.assertEqual(reopened_pin.read().sequence, 1)
            self.assertEqual(reopened_pin.read().digest, reopened_journal.head().digest)
            self.assertEqual(reopened_journal.events()[0].sequence, 1)
            self.assertEqual(reopened_journal.head().sequence, 1)

    def test_sqlite_recovery_reconciles_finalized_event_after_pin_interruption(self):
        from jarvis_core.rotation_journal_pin import JournalPinError

        class FailSecondAdvance:
            def __init__(self, store):
                self.store = store
                self.calls = 0

            def read(self):
                return self.store.read()

            def enroll(self, pin):
                return self.store.enroll(pin)

            def advance(self, *, expected, new):
                self.calls += 1
                if self.calls == 2:
                    raise JournalPinError("simulated interruption after journal finalize")
                return self.store.advance(expected=expected, new=new)

        with tempfile.TemporaryDirectory() as directory:
            journal_path = Path(directory) / "journal.sqlite3"
            pin_path = Path(directory) / "pin.sqlite3"
            journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            pin = SQLiteRotationJournalPinStore(pin_path)
            pin.enroll(RotationJournalPin(0, None))

            with self.assertRaises(EvidenceKeyRotationWorkflowError):
                execute_journaled_evidence_key_rotation(
                    journal, self.anchor, "finalized-unpinned",
                    self.proposal, self.old, self.new,
                    journal_pin_store=FailSecondAdvance(pin), **self.inputs,
                )

            reopened_journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            reopened_pin = SQLiteRotationJournalPinStore(pin_path)
            self.assertEqual(reopened_journal.head().sequence, 2)
            self.assertEqual(reopened_journal.read("finalized-unpinned").state,
                             RotationJournalState.FINALIZED)
            self.assertEqual(reopened_pin.read().sequence, 1)
            self.assertEqual(self.anchor.read().key_id, "new")

            recovered = recover_journaled_evidence_key_rotation(
                reopened_journal, self.anchor, "finalized-unpinned",
                self.proposal, self.old, self.new,
                journal_pin_store=reopened_pin, **self.inputs,
            )
            self.assertEqual(recovered.recovery.status.value, "committed")
            self.assertEqual(recovered.pending.state, RotationJournalState.FINALIZED)
            self.assertEqual(reopened_pin.read().sequence, 2)
            self.assertEqual(reopened_pin.read().digest, reopened_journal.head().digest)
            self.assertEqual(reopened_journal.head().sequence, 2)

    def test_repeated_recovery_of_finalized_rotation_is_idempotent(self):
        from jarvis_core.evidence_key_rotation_workflow import _pending_record

        self.journal.prepare(_pending_record(
            "rotation-1", self.proposal, self.old, self.new, 1, self.prior,
        ))
        self.anchor.rotate_key(
            expected_generation=1, expected_key_id="old",
            expected_public_key_b64=self.old_pub, expected_digest=self.prior,
            new_key_id="new", new_public_key_b64=self.new_pub,
            transition_checkpoint_digest=self.boundary,
        )
        first = self.recover()
        events_after_first = self.journal.events()
        second = self.recover()
        self.assertEqual(first.pending.state, RotationJournalState.FINALIZED)
        self.assertEqual(second.pending.state, RotationJournalState.FINALIZED)
        self.assertEqual(self.journal.events(), events_after_first)
        self.assertEqual(len(self.journal.events()), 2)

    def test_concurrent_sqlite_recovery_is_idempotent(self):
        from jarvis_core.evidence_key_rotation_workflow import _pending_record

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.sqlite3"
            first_journal = SQLiteEvidenceKeyRotationJournal(path)
            second_journal = SQLiteEvidenceKeyRotationJournal(path)
            first_journal.prepare(_pending_record(
                "rotation-1", self.proposal, self.old, self.new, 1, self.prior,
            ))
            self.anchor.rotate_key(
                expected_generation=1, expected_key_id="old",
                expected_public_key_b64=self.old_pub, expected_digest=self.prior,
                new_key_id="new", new_public_key_b64=self.new_pub,
                transition_checkpoint_digest=self.boundary,
            )

            def recover_with(journal):
                return recover_journaled_evidence_key_rotation(
                    journal, self.anchor, "rotation-1", self.proposal,
                    self.old, self.new, **self.inputs,
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(recover_with, (first_journal, second_journal)))
            self.assertTrue(all(item.recovery.status.value == "committed"
                                for item in results))
            reopened = SQLiteEvidenceKeyRotationJournal(path)
            self.assertEqual(reopened.read("rotation-1").state,
                             RotationJournalState.FINALIZED)
            self.assertEqual(reopened.head().sequence, 2)
            self.assertEqual(len(reopened.events()), 2)

    def test_concurrent_sqlite_recovery_advances_independent_pin_once(self):
        from jarvis_core.evidence_key_rotation_workflow import _pending_record
        from jarvis_core.rotation_journal_pin import reconcile_rotation_journal_pin

        with tempfile.TemporaryDirectory() as directory:
            journal_path = Path(directory) / "journal.sqlite3"
            pin_path = Path(directory) / "pin.sqlite3"
            journals = (
                SQLiteEvidenceKeyRotationJournal(journal_path),
                SQLiteEvidenceKeyRotationJournal(journal_path),
            )
            pins = (
                SQLiteRotationJournalPinStore(pin_path),
                SQLiteRotationJournalPinStore(pin_path),
            )
            pins[0].enroll(RotationJournalPin(0, None))
            journals[0].prepare(_pending_record(
                "rotation-1", self.proposal, self.old, self.new, 1, self.prior,
            ))
            reconcile_rotation_journal_pin(journals[0], pins[0])
            self.anchor.rotate_key(
                expected_generation=1, expected_key_id="old",
                expected_public_key_b64=self.old_pub, expected_digest=self.prior,
                new_key_id="new", new_public_key_b64=self.new_pub,
                transition_checkpoint_digest=self.boundary,
            )

            def recover_with(pair):
                journal, pin = pair
                return recover_journaled_evidence_key_rotation(
                    journal, self.anchor, "rotation-1", self.proposal,
                    self.old, self.new, journal_pin_store=pin, **self.inputs,
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(recover_with, zip(journals, pins)))
            self.assertTrue(all(item.recovery.status.value == "committed"
                                for item in results))
            reopened_journal = SQLiteEvidenceKeyRotationJournal(journal_path)
            reopened_pin = SQLiteRotationJournalPinStore(pin_path)
            self.assertEqual(reopened_journal.head().sequence, 2)
            self.assertEqual(reopened_journal.read("rotation-1").state,
                             RotationJournalState.FINALIZED)
            self.assertEqual(reopened_pin.read().sequence, 2)
            self.assertEqual(reopened_pin.read().digest, reopened_journal.head().digest)

    def test_finalized_journal_with_prior_anchor_fails_closed(self):
        from jarvis_core.evidence_key_rotation_workflow import _pending_record

        self.journal.prepare(_pending_record(
            "rotation-1", self.proposal, self.old, self.new, 1, self.prior,
        ))
        self.journal.finalize("rotation-1")
        with self.assertRaisesRegex(EvidenceKeyRotationWorkflowError, "conflicts"):
            self.recover()
        self.assertEqual(self.journal.read("rotation-1").state,
                         RotationJournalState.FINALIZED)
        self.assertEqual(self.anchor.read().key_id, "old")

    def test_repeated_transition_id_with_different_inputs_is_rejected(self):
        self.execute()
        with self.assertRaises(EvidenceKeyRotationWorkflowError):
            self.execute(expected_anchor_digest="sha256:" + "c" * 64)


if __name__ == "__main__":
    unittest.main()
