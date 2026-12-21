"""Durability and integrity tests for the SQLite rotation journal adapter."""
import multiprocessing
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from jarvis_core.evidence_key_rotation_journal import (
    PendingRotation, RotationJournalError, RotationJournalState, _event_digest,
)
from jarvis_core.rotation_journal_pin import JournalPinError, RotationJournalPin, verify_rotation_journal_pin
from jarvis_core.sqlite_rotation_journal_pin import SQLiteRotationJournalPinStore
from jarvis_core.sqlite_evidence_key_rotation_journal import (
    SQLiteEvidenceKeyRotationJournal, SQLiteEvidenceKeyRotationJournalError,
)


def _multiprocess_prepare(path, transition_id, barrier, result_queue):
    """Spawn-safe worker for cross-process SQLite writer contention."""
    try:
        record = PendingRotation(
            transition_id=transition_id,
            old_key_id="old-key",
            old_key_fingerprint="sha256:" + "a" * 64,
            new_key_id="new-key-" + transition_id,
            new_key_fingerprint="sha256:" + ("b" if transition_id.endswith("1") else "e") * 64,
            prior_anchor_generation=3,
            prior_checkpoint_digest="sha256:" + "c" * 64,
            transition_checkpoint_digest="sha256:" + ("d" if transition_id.endswith("1") else "f") * 64,
        )
        journal = SQLiteEvidenceKeyRotationJournal(path)
        barrier.wait(timeout=20)
        journal.prepare(record)
        result_queue.put((transition_id, "ok"))
    except BaseException as exc:
        result_queue.put((transition_id, "error", repr(exc)))
        raise


class SQLiteEvidenceKeyRotationJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "rotation-journal.sqlite3"
        self.journal = SQLiteEvidenceKeyRotationJournal(self.path)
        self.record = PendingRotation(
            transition_id="transition-001", old_key_id="old-key",
            old_key_fingerprint="sha256:" + "a" * 64,
            new_key_id="new-key", new_key_fingerprint="sha256:" + "b" * 64,
            prior_anchor_generation=3, prior_checkpoint_digest="sha256:" + "c" * 64,
            transition_checkpoint_digest="sha256:" + "d" * 64,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_writer_lock_timeout_fails_with_stable_journal_error(self):
        blocker = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        self.journal.busy_timeout_ms = 50
        try:
            blocker.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(
                    SQLiteEvidenceKeyRotationJournalError,
                    "SQLite journal prepare failed"):
                self.journal.prepare(self.record)
            self.assertEqual(self.journal.head().sequence, 0)
            self.assertEqual(self.journal.events(), ())
        finally:
            if blocker.in_transaction:
                blocker.rollback()
            blocker.close()

    def test_finalize_and_abort_lock_timeouts_fail_closed(self):
        self.journal.prepare(self.record)
        blocker = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        self.journal.busy_timeout_ms = 50
        try:
            blocker.execute("BEGIN IMMEDIATE")
            for operation in (self.journal.finalize, self.journal.abort):
                with self.subTest(operation=operation.__name__):
                    with self.assertRaisesRegex(
                            SQLiteEvidenceKeyRotationJournalError,
                            "SQLite journal transition failed"):
                        operation(self.record.transition_id)
            self.assertEqual(self.journal.head().sequence, 1)
            self.assertEqual(len(self.journal.events()), 1)
            self.assertEqual(
                self.journal.read(self.record.transition_id).state,
                RotationJournalState.PREPARED)
        finally:
            if blocker.in_transaction:
                blocker.rollback()
            blocker.close()

    def test_commit_lock_timeout_rolls_back_event_projection_and_head(self):
        # In DELETE journal mode a reader can allow the writer's RESERVED lock
        # but prevent the writer from obtaining the EXCLUSIVE lock at COMMIT.
        blocker = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        self.journal.busy_timeout_ms = 50
        try:
            blocker.execute("BEGIN")
            blocker.execute("SELECT * FROM rotation_journal_meta").fetchall()
            with self.assertRaisesRegex(
                    SQLiteEvidenceKeyRotationJournalError,
                    "SQLite journal prepare failed"):
                self.journal.prepare(self.record)
            self.assertEqual(self.journal.head().sequence, 0)
            self.assertEqual(self.journal.events(), ())
            self.assertIsNone(self.journal.read(self.record.transition_id))
        finally:
            if blocker.in_transaction:
                blocker.rollback()
            blocker.close()

    def test_prepare_finalize_survive_close_and_reopen(self):
        self.journal.prepare(self.record)
        self.journal.finalize(self.record.transition_id)
        reopened = SQLiteEvidenceKeyRotationJournal(self.path)
        result = reopened.read(self.record.transition_id)
        self.assertEqual(result.state, RotationJournalState.FINALIZED)
        self.assertEqual(reopened.head().sequence, 2)
        self.assertEqual([e.state for e in reopened.events()], [
            RotationJournalState.PREPARED, RotationJournalState.FINALIZED])

    def test_prepare_is_idempotent_but_conflict_is_rejected(self):
        self.journal.prepare(self.record)
        self.assertEqual(self.journal.prepare(self.record), self.record)
        conflict = PendingRotation(**{
            **self.record.__dict__, "transition_checkpoint_digest": "sha256:" + "e" * 64})
        with self.assertRaisesRegex(RotationJournalError, "conflicting"):
            self.journal.prepare(conflict)
        self.assertEqual(self.journal.head().sequence, 1)

    def test_abort_is_durable_and_terminal(self):
        self.journal.prepare(self.record)
        aborted = self.journal.abort(self.record.transition_id)
        self.assertEqual(aborted.state, RotationJournalState.ABORTED)
        self.assertEqual(SQLiteEvidenceKeyRotationJournal(self.path).read(
            self.record.transition_id).state, RotationJournalState.ABORTED)
        with self.assertRaisesRegex(RotationJournalError, "only PREPARED"):
            self.journal.finalize(self.record.transition_id)

    def test_concurrent_prepare_same_transition_has_one_event(self):
        def prepare():
            return SQLiteEvidenceKeyRotationJournal(self.path).prepare(self.record)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: prepare(), range(2)))
        self.assertEqual(results, [self.record, self.record])
        self.assertEqual(self.journal.head().sequence, 1)


    def test_concurrent_distinct_transitions_allocate_unique_sequences(self):
        second = PendingRotation(**{
            **self.record.__dict__, "transition_id": "transition-002",
            "new_key_id": "new-key-2",
            "new_key_fingerprint": "sha256:" + "e" * 64,
            "transition_checkpoint_digest": "sha256:" + "f" * 64,
        })

        def prepare(record):
            return SQLiteEvidenceKeyRotationJournal(self.path).prepare(record)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(prepare, (self.record, second)))

        self.assertEqual(set(results), {self.record, second})
        events = self.journal.events()
        self.assertEqual([event.sequence for event in events], [1, 2])
        self.assertEqual(self.journal.head().sequence, 2)
        self.assertEqual(self.journal.read(self.record.transition_id), self.record)
        self.assertEqual(self.journal.read(second.transition_id), second)

    def test_two_processes_prepare_distinct_transitions_without_lost_updates(self):
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(2)
        result_queue = context.Queue()
        processes = [
            context.Process(target=_multiprocess_prepare,
                            args=(str(self.path), "process-transition-1", barrier, result_queue)),
            context.Process(target=_multiprocess_prepare,
                            args=(str(self.path), "process-transition-2", barrier, result_queue)),
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=40)
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
                self.fail("SQLite writer process did not finish")
            self.assertEqual(process.exitcode, 0)

        results = [result_queue.get(timeout=5) for _ in processes]
        self.assertEqual({item[0] for item in results},
                         {"process-transition-1", "process-transition-2"})
        self.assertTrue(all(item[1] == "ok" for item in results), results)
        events = self.journal.events()
        self.assertEqual([event.sequence for event in events], [1, 2])
        self.assertEqual(self.journal.head().sequence, 2)
        self.assertIsNotNone(self.journal.read("process-transition-1"))
        self.assertIsNotNone(self.journal.read("process-transition-2"))

    def test_failed_append_rolls_back_event_projection_and_head(self):
        original_append = self.journal._append

        def append_then_fail(conn, record):
            original_append(conn, record)
            raise RuntimeError("injected failure before commit")

        self.journal._append = append_then_fail
        try:
            with self.assertRaisesRegex(RuntimeError, "injected failure"):
                self.journal.prepare(self.record)
        finally:
            self.journal._append = original_append

        self.assertEqual(self.journal.head().sequence, 0)
        self.assertEqual(self.journal.events(), ())
        self.assertIsNone(self.journal.read(self.record.transition_id))

    def test_disk_full_during_append_fails_closed_without_partial_state(self):
        original_append = self.journal._append

        def append_then_disk_full(conn, record):
            original_append(conn, record)
            raise sqlite3.OperationalError("database or disk is full")

        self.journal._append = append_then_disk_full
        try:
            with self.assertRaisesRegex(
                    SQLiteEvidenceKeyRotationJournalError,
                    "SQLite journal prepare failed"):
                self.journal.prepare(self.record)
        finally:
            self.journal._append = original_append

        self.assertEqual(self.journal.head().sequence, 0)
        self.assertEqual(self.journal.events(), ())
        self.assertIsNone(self.journal.read(self.record.transition_id))

    def test_disk_full_during_finalize_and_abort_preserves_prepared_state(self):
        self.journal.prepare(self.record)
        original_append = self.journal._append

        def append_then_disk_full(conn, record):
            original_append(conn, record)
            raise sqlite3.OperationalError("database or disk is full")

        self.journal._append = append_then_disk_full
        try:
            for operation in (self.journal.finalize, self.journal.abort):
                with self.subTest(operation=operation.__name__):
                    with self.assertRaisesRegex(
                            SQLiteEvidenceKeyRotationJournalError,
                            "SQLite journal transition failed"):
                        operation(self.record.transition_id)
        finally:
            self.journal._append = original_append

        self.assertEqual(self.journal.head().sequence, 1)
        self.assertEqual(len(self.journal.events()), 1)
        self.assertEqual(
            self.journal.read(self.record.transition_id).state,
            RotationJournalState.PREPARED)

    def test_process_crash_during_uncommitted_append_recovers_old_state(self):
        script = r"""
import os
import sys
from pathlib import Path
from jarvis_core.evidence_key_rotation_journal import PendingRotation
from jarvis_core.sqlite_evidence_key_rotation_journal import SQLiteEvidenceKeyRotationJournal

path = Path(sys.argv[1])
journal = SQLiteEvidenceKeyRotationJournal(path)
record = PendingRotation(
    transition_id="crash-transition", old_key_id="old-key",
    old_key_fingerprint="sha256:" + "a" * 64,
    new_key_id="new-key", new_key_fingerprint="sha256:" + "b" * 64,
    prior_anchor_generation=3, prior_checkpoint_digest="sha256:" + "c" * 64,
    transition_checkpoint_digest="sha256:" + "d" * 64,
)
append = journal._append
def append_then_crash(conn, value):
    append(conn, value)
    os._exit(73)
journal._append = append_then_crash
journal.prepare(record)
"""
        child = subprocess.run(
            [sys.executable, "-c", script, str(self.path)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(child.returncode, 73, child.stderr)

        recovered = SQLiteEvidenceKeyRotationJournal(self.path)
        self.assertEqual(recovered.head().sequence, 0)
        self.assertEqual(recovered.events(), ())
        self.assertIsNone(recovered.read("crash-transition"))

    def test_process_crash_after_commit_preserves_committed_record(self):
        script = r"""
import os
import sys
from pathlib import Path
from jarvis_core.evidence_key_rotation_journal import PendingRotation
from jarvis_core.sqlite_evidence_key_rotation_journal import SQLiteEvidenceKeyRotationJournal

path = Path(sys.argv[1])
journal = SQLiteEvidenceKeyRotationJournal(path)
record = PendingRotation(
    transition_id="committed-crash-transition", old_key_id="old-key",
    old_key_fingerprint="sha256:" + "a" * 64,
    new_key_id="new-key", new_key_fingerprint="sha256:" + "b" * 64,
    prior_anchor_generation=3, prior_checkpoint_digest="sha256:" + "c" * 64,
    transition_checkpoint_digest="sha256:" + "d" * 64,
)
prepare = journal.prepare
def prepare_then_crash(value):
    prepare(value)
    os._exit(74)
journal.prepare = prepare_then_crash
journal.prepare(record)
"""
        child = subprocess.run(
            [sys.executable, "-c", script, str(self.path)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(child.returncode, 74, child.stderr)

        recovered = SQLiteEvidenceKeyRotationJournal(self.path)
        self.assertEqual(recovered.head().sequence, 1)
        self.assertEqual(recovered.read("committed-crash-transition"), PendingRotation(
            transition_id="committed-crash-transition", old_key_id="old-key",
            old_key_fingerprint="sha256:" + "a" * 64,
            new_key_id="new-key", new_key_fingerprint="sha256:" + "b" * 64,
            prior_anchor_generation=3, prior_checkpoint_digest="sha256:" + "c" * 64,
            transition_checkpoint_digest="sha256:" + "d" * 64,
        ))

    def _restore_append_only_triggers(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("""CREATE TRIGGER IF NOT EXISTS rotation_journal_events_no_update
                BEFORE UPDATE ON rotation_journal_events BEGIN
                SELECT RAISE(ABORT,'rotation journal events are append-only'); END""")
            conn.execute("""CREATE TRIGGER IF NOT EXISTS rotation_journal_events_no_delete
                BEFORE DELETE ON rotation_journal_events BEGIN
                SELECT RAISE(ABORT,'rotation journal events are append-only'); END""")
            conn.commit()
        finally:
            conn.close()

    def test_event_tampering_is_detected(self):
        self.journal.prepare(self.record)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_update")
            conn.execute("UPDATE rotation_journal_events SET event_digest=? WHERE sequence=1",
                         ("sha256:" + "f" * 64,))
            conn.commit()
        finally:
            conn.close()
        self._restore_append_only_triggers()
        with self.assertRaisesRegex(RotationJournalError, "digest mismatch"):
            self.journal.events()

    def test_append_only_trigger_rejects_event_delete(self):
        self.journal.prepare(self.record)
        conn = sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM rotation_journal_events")
        finally:
            conn.close()

    def test_local_head_or_projection_tampering_is_detected(self):
        self.journal.prepare(self.record)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("UPDATE rotation_journal_meta SET head_sequence=0")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(RotationJournalError, "projection or head"):
            self.journal.head()

    def test_duplicate_or_noncanonical_record_json_is_rejected(self):
        self.journal.prepare(self.record)
        canonical = self.journal._record_json(self.record)
        duplicate = canonical.replace('"transition_id":"transition-001"',
                                      '"transition_id":"transition-001","transition_id":"transition-001"')
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_update")
            conn.execute("UPDATE rotation_journal_events SET record_json=? WHERE sequence=1",
                         (duplicate,))
            conn.commit()
        finally:
            conn.close()
        self._restore_append_only_triggers()
        with self.assertRaisesRegex(RotationJournalError, "malformed"):
            self.journal.events()

    def test_rehashed_terminal_event_cannot_change_rotation_identity(self):
        self.journal.prepare(self.record)
        self.journal.finalize(self.record.transition_id)
        forged = PendingRotation(**{
            **self.record.__dict__,
            "new_key_id": "substituted-key",
            "new_key_fingerprint": "sha256:" + "e" * 64,
            "state": RotationJournalState.FINALIZED,
        })
        previous = self.journal.events()[0].event_digest
        forged_digest = _event_digest(
            2, forged.transition_id, RotationJournalState.FINALIZED, forged, previous)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_update")
            conn.execute("""UPDATE rotation_journal_events
                SET record_json=?,state=?,event_digest=? WHERE sequence=2""",
                (self.journal._record_json(forged), "finalized", forged_digest))
            conn.execute("UPDATE rotation_journal_records SET record_json=? WHERE transition_id=?",
                         (self.journal._record_json(forged), forged.transition_id))
            conn.execute("UPDATE rotation_journal_meta SET head_digest=? WHERE singleton=1",
                         (forged_digest,))
            conn.commit()
        finally:
            conn.close()
        self._restore_append_only_triggers()
        with self.assertRaisesRegex(RotationJournalError, "identity changed"):
            self.journal.events()

    def test_rehashed_duplicate_prepared_event_is_rejected(self):
        self.journal.prepare(self.record)
        previous = self.journal.events()[0].event_digest
        duplicate = PendingRotation(**self.record.__dict__)
        duplicate_digest = _event_digest(
            2, duplicate.transition_id, RotationJournalState.PREPARED,
            duplicate, previous)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_update")
            conn.execute("""INSERT INTO rotation_journal_events
                (sequence,transition_id,state,record_json,previous_digest,event_digest)
                VALUES(?,?,?,?,?,?)""",
                (2, duplicate.transition_id, "prepared",
                 self.journal._record_json(duplicate), previous, duplicate_digest))
            conn.execute("UPDATE rotation_journal_meta SET head_sequence=2,head_digest=? WHERE singleton=1",
                         (duplicate_digest,))
            conn.commit()
        finally:
            conn.close()
        self._restore_append_only_triggers()
        with self.assertRaisesRegex(RotationJournalError, "PREPARED may transition only"):
            self.journal.events()

    def test_independent_pin_detects_fully_rehashed_journal_rewrite(self):
        self.journal.prepare(self.record)
        original_head = self.journal.head()
        pin_path = Path(self.temp.name) / "independent-pin.sqlite3"
        pin_store = SQLiteRotationJournalPinStore(pin_path)
        pin_store.enroll(RotationJournalPin(original_head.sequence, original_head.digest))

        # Model an editor with full write access to the journal database:
        # rewrite the event payload, recompute its hash, projection and head.
        forged = PendingRotation(**{
            **self.record.__dict__,
            "new_key_id": "rewritten-key",
            "new_key_fingerprint": "sha256:" + "e" * 64,
        })
        forged_digest = _event_digest(
            1, forged.transition_id, forged.state, forged, None)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE rotation_journal_events SET record_json=?,event_digest=? "
                "WHERE sequence=1",
                (self.journal._record_json(forged), forged_digest),
            )
            conn.execute(
                "UPDATE rotation_journal_records SET record_json=? WHERE transition_id=?",
                (self.journal._record_json(forged), forged.transition_id),
            )
            conn.execute(
                "UPDATE rotation_journal_meta SET head_digest=? WHERE singleton=1",
                (forged_digest,),
            )
            conn.commit()
        finally:
            conn.close()

        # A local hash chain cannot authenticate itself against a privileged
        # rewrite: its internally consistent replacement history is readable.
        self.assertEqual(self.journal.read(self.record.transition_id), forged)
        # The separately retained pin still commits to the original head.
        with self.assertRaisesRegex(JournalPinError, "differs from independently retained pin"):
            verify_rotation_journal_pin(self.journal, pin_store)


        self.journal.prepare(self.record)
        forged = PendingRotation(**{
            **self.record.__dict__,
            "new_key_id": "substituted-projection-key",
            "new_key_fingerprint": "sha256:" + "e" * 64,
        })
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE rotation_journal_records SET record_json=? WHERE transition_id=?",
                (self.journal._record_json(forged), self.record.transition_id),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(
                RotationJournalError, "projection or head"):
            self.journal.read(self.record.transition_id)

    def test_orphan_projection_record_is_rejected(self):
        self.journal.prepare(self.record)
        orphan = PendingRotation(**{
            **self.record.__dict__,
            "transition_id": "orphan-transition",
            "new_key_id": "orphan-key",
            "new_key_fingerprint": "sha256:" + "e" * 64,
            "transition_checkpoint_digest": "sha256:" + "f" * 64,
        })
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "INSERT INTO rotation_journal_records(transition_id,record_json) VALUES(?,?)",
                (orphan.transition_id, self.journal._record_json(orphan)),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(
                RotationJournalError, "projection or head"):
            self.journal.read(self.record.transition_id)

    def test_missing_projection_record_is_rejected(self):
        self.journal.prepare(self.record)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "DELETE FROM rotation_journal_records WHERE transition_id=?",
                (self.record.transition_id,),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(
                RotationJournalError, "projection or head"):
            self.journal.read(self.record.transition_id)

    def test_reads_validate_projection_from_a_consistent_snapshot(self):
        self.journal.prepare(self.record)
        self.assertEqual(self.journal.read(self.record.transition_id), self.record)
        self.assertEqual(self.journal.head().sequence, 1)
        self.assertEqual(len(self.journal.events()), 1)

    def test_corrupt_database_file_fails_closed_with_journal_error(self):
        self.journal.prepare(self.record)
        self.path.write_bytes(b"not a valid SQLite database")

        with self.assertRaisesRegex(
                SQLiteEvidenceKeyRotationJournalError,
                "SQLite journal initialization failed"):
            SQLiteEvidenceKeyRotationJournal(self.path)

    def test_read_only_database_initialization_fails_closed(self):
        self.journal.prepare(self.record)
        before = self.journal.head()
        original_connect = sqlite3.connect

        def connect_read_only(_path, *, timeout, isolation_level):
            uri = self.path.resolve().as_uri() + "?mode=ro"
            return original_connect(uri, timeout=timeout,
                                    isolation_level=isolation_level, uri=True)

        from unittest.mock import patch
        with patch(
                "jarvis_core.sqlite_evidence_key_rotation_journal.sqlite3.connect",
                side_effect=connect_read_only):
            with self.assertRaisesRegex(
                    SQLiteEvidenceKeyRotationJournalError,
                    "SQLite journal initialization failed"):
                SQLiteEvidenceKeyRotationJournal(self.path)

        self.assertEqual(self.journal.head(), before)
        self.assertEqual(self.journal.read(self.record.transition_id), self.record)

    def test_parent_path_permission_or_type_failure_is_normalized(self):
        blocking_file = Path(self.temp.name) / "not-a-directory"
        blocking_file.write_text("occupied", encoding="utf-8")
        invalid_database_path = blocking_file / "rotation-journal.sqlite3"

        with self.assertRaisesRegex(
                SQLiteEvidenceKeyRotationJournalError,
                "SQLite journal initialization failed"):
            SQLiteEvidenceKeyRotationJournal(invalid_database_path)

        self.assertEqual(blocking_file.read_text(encoding="utf-8"), "occupied")

    def test_database_path_that_is_a_directory_fails_closed(self):
        directory_path = Path(self.temp.name) / "database-directory"
        directory_path.mkdir()

        with self.assertRaisesRegex(
                SQLiteEvidenceKeyRotationJournalError,
                "SQLite journal initialization failed"):
            SQLiteEvidenceKeyRotationJournal(directory_path)

        self.assertTrue(directory_path.is_dir())
        self.assertEqual(list(directory_path.iterdir()), [])

    def test_relative_database_path_is_stable_after_working_directory_change(self):
        original_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as first_dir, tempfile.TemporaryDirectory() as second_dir:
            try:
                os.chdir(first_dir)
                relative_path = Path("state") / "rotation-journal.sqlite3"
                journal = SQLiteEvidenceKeyRotationJournal(relative_path)
                pinned_path = Path(journal.path)
                self.assertTrue(pinned_path.is_absolute())

                os.chdir(second_dir)
                journal.prepare(self.record)
                self.assertEqual(journal.read(self.record.transition_id), self.record)
                self.assertTrue(pinned_path.is_file())
                self.assertFalse((Path(second_dir) / relative_path).exists())
            finally:
                os.chdir(original_cwd)

    def test_symlink_database_path_resolves_to_same_journal(self):
        alias = Path(self.temp.name) / "rotation-journal-alias.sqlite3"
        try:
            alias.symlink_to(self.path)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"filesystem symlink creation unavailable: {exc}")

        aliased_journal = SQLiteEvidenceKeyRotationJournal(alias)
        aliased_journal.prepare(self.record)

        self.assertEqual(self.journal.read(self.record.transition_id), self.record)
        self.assertEqual(self.journal.head(), aliased_journal.head())
        self.assertTrue(alias.is_symlink())
        self.assertTrue(self.path.is_file())

    def test_existing_instance_rejects_runtime_schema_shape_drift(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_records")
            conn.execute("""CREATE TABLE rotation_journal_records(
                transition_id TEXT PRIMARY KEY,
                record_json BLOB NOT NULL
            )""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(RotationJournalError, "schema shape mismatch"):
            self.journal.read(self.record.transition_id)

    def test_initialization_rejects_existing_schema_shape_drift(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_records")
            conn.execute("""CREATE TABLE rotation_journal_records(
                transition_id TEXT PRIMARY KEY,
                record_json BLOB NOT NULL
            )""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(RotationJournalError, "schema shape mismatch"):
            SQLiteEvidenceKeyRotationJournal(self.path)

    def test_existing_instance_rejects_missing_append_only_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_delete")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(RotationJournalError, "append-only trigger missing"):
            self.journal.events()

    def test_existing_instance_rejects_weakened_append_only_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_update")
            conn.execute("""CREATE TRIGGER rotation_journal_events_no_update
                BEFORE UPDATE ON rotation_journal_events BEGIN SELECT 1; END""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                RotationJournalError, "append-only trigger definition mismatch"):
            self.journal.events()

    def test_initialization_rejects_weakened_append_only_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_delete")
            conn.execute("""CREATE TRIGGER rotation_journal_events_no_delete
                BEFORE DELETE ON rotation_journal_events BEGIN SELECT 1; END""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                RotationJournalError, "append-only trigger definition mismatch"):
            SQLiteEvidenceKeyRotationJournal(self.path)

    def test_schema_version_mismatch_fails_closed(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("UPDATE rotation_journal_meta SET schema_version=99")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(RotationJournalError, "schema version"):
            SQLiteEvidenceKeyRotationJournal(self.path)


if __name__ == "__main__":
    unittest.main()

        self.journal.prepare(self.record)
        forged = PendingRotation(**{
            **self.record.__dict__,
            "new_key_id": "substituted-projection-key",
            "new_key_fingerprint": "sha256:" + "e" * 64,
        })
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE rotation_journal_records SET record_json=? WHERE transition_id=?",
                (self.journal._record_json(forged), self.record.transition_id),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(
                RotationJournalError, "projection or head"):
            self.journal.read(self.record.transition_id)

    def test_orphan_projection_record_is_rejected(self):
        self.journal.prepare(self.record)
        orphan = PendingRotation(**{
            **self.record.__dict__,
            "transition_id": "orphan-transition",
            "new_key_id": "orphan-key",
            "new_key_fingerprint": "sha256:" + "e" * 64,
            "transition_checkpoint_digest": "sha256:" + "f" * 64,
        })
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "INSERT INTO rotation_journal_records(transition_id,record_json) VALUES(?,?)",
                (orphan.transition_id, self.journal._record_json(orphan)),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(
                RotationJournalError, "projection or head"):
            self.journal.read(self.record.transition_id)

    def test_missing_projection_record_is_rejected(self):
        self.journal.prepare(self.record)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "DELETE FROM rotation_journal_records WHERE transition_id=?",
                (self.record.transition_id,),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(
                RotationJournalError, "projection or head"):
            self.journal.read(self.record.transition_id)

    def test_reads_validate_projection_from_a_consistent_snapshot(self):
        self.journal.prepare(self.record)
        self.assertEqual(self.journal.read(self.record.transition_id), self.record)
        self.assertEqual(self.journal.head().sequence, 1)
        self.assertEqual(len(self.journal.events()), 1)

    def test_corrupt_database_file_fails_closed_with_journal_error(self):
        self.journal.prepare(self.record)
        self.path.write_bytes(b"not a valid SQLite database")

        with self.assertRaisesRegex(
                SQLiteEvidenceKeyRotationJournalError,
                "SQLite journal initialization failed"):
            SQLiteEvidenceKeyRotationJournal(self.path)

    def test_read_only_database_initialization_fails_closed(self):
        self.journal.prepare(self.record)
        before = self.journal.head()
        original_connect = sqlite3.connect

        def connect_read_only(_path, *, timeout, isolation_level):
            uri = self.path.resolve().as_uri() + "?mode=ro"
            return original_connect(uri, timeout=timeout,
                                    isolation_level=isolation_level, uri=True)

        from unittest.mock import patch
        with patch(
                "jarvis_core.sqlite_evidence_key_rotation_journal.sqlite3.connect",
                side_effect=connect_read_only):
            with self.assertRaisesRegex(
                    SQLiteEvidenceKeyRotationJournalError,
                    "SQLite journal initialization failed"):
                SQLiteEvidenceKeyRotationJournal(self.path)

        self.assertEqual(self.journal.head(), before)
        self.assertEqual(self.journal.read(self.record.transition_id), self.record)

    def test_parent_path_permission_or_type_failure_is_normalized(self):
        blocking_file = Path(self.temp.name) / "not-a-directory"
        blocking_file.write_text("occupied", encoding="utf-8")
        invalid_database_path = blocking_file / "rotation-journal.sqlite3"

        with self.assertRaisesRegex(
                SQLiteEvidenceKeyRotationJournalError,
                "SQLite journal initialization failed"):
            SQLiteEvidenceKeyRotationJournal(invalid_database_path)

        self.assertEqual(blocking_file.read_text(encoding="utf-8"), "occupied")

    def test_database_path_that_is_a_directory_fails_closed(self):
        directory_path = Path(self.temp.name) / "database-directory"
        directory_path.mkdir()

        with self.assertRaisesRegex(
                SQLiteEvidenceKeyRotationJournalError,
                "SQLite journal initialization failed"):
            SQLiteEvidenceKeyRotationJournal(directory_path)

        self.assertTrue(directory_path.is_dir())
        self.assertEqual(list(directory_path.iterdir()), [])

    def test_relative_database_path_is_stable_after_working_directory_change(self):
        original_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as first_dir, tempfile.TemporaryDirectory() as second_dir:
            try:
                os.chdir(first_dir)
                relative_path = Path("state") / "rotation-journal.sqlite3"
                journal = SQLiteEvidenceKeyRotationJournal(relative_path)
                pinned_path = Path(journal.path)
                self.assertTrue(pinned_path.is_absolute())

                os.chdir(second_dir)
                journal.prepare(self.record)
                self.assertEqual(journal.read(self.record.transition_id), self.record)
                self.assertTrue(pinned_path.is_file())
                self.assertFalse((Path(second_dir) / relative_path).exists())
            finally:
                os.chdir(original_cwd)

    def test_symlink_database_path_resolves_to_same_journal(self):
        alias = Path(self.temp.name) / "rotation-journal-alias.sqlite3"
        try:
            alias.symlink_to(self.path)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"filesystem symlink creation unavailable: {exc}")

        aliased_journal = SQLiteEvidenceKeyRotationJournal(alias)
        aliased_journal.prepare(self.record)

        self.assertEqual(self.journal.read(self.record.transition_id), self.record)
        self.assertEqual(self.journal.head(), aliased_journal.head())
        self.assertTrue(alias.is_symlink())
        self.assertTrue(self.path.is_file())

    def test_existing_instance_rejects_runtime_schema_shape_drift(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_records")
            conn.execute("""CREATE TABLE rotation_journal_records(
                transition_id TEXT PRIMARY KEY,
                record_json BLOB NOT NULL
            )""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(RotationJournalError, "schema shape mismatch"):
            self.journal.read(self.record.transition_id)

    def test_initialization_rejects_existing_schema_shape_drift(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_records")
            conn.execute("""CREATE TABLE rotation_journal_records(
                transition_id TEXT PRIMARY KEY,
                record_json BLOB NOT NULL
            )""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(RotationJournalError, "schema shape mismatch"):
            SQLiteEvidenceKeyRotationJournal(self.path)

    def test_existing_instance_rejects_missing_append_only_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_delete")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(RotationJournalError, "append-only trigger missing"):
            self.journal.events()

    def test_existing_instance_rejects_weakened_append_only_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_update")
            conn.execute("""CREATE TRIGGER rotation_journal_events_no_update
                BEFORE UPDATE ON rotation_journal_events BEGIN SELECT 1; END""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                RotationJournalError, "append-only trigger definition mismatch"):
            self.journal.events()

    def test_initialization_rejects_weakened_append_only_trigger(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TRIGGER rotation_journal_events_no_delete")
            conn.execute("""CREATE TRIGGER rotation_journal_events_no_delete
                BEFORE DELETE ON rotation_journal_events BEGIN SELECT 1; END""")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                RotationJournalError, "append-only trigger definition mismatch"):
            SQLiteEvidenceKeyRotationJournal(self.path)

    def test_schema_version_mismatch_fails_closed(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("UPDATE rotation_journal_meta SET schema_version=99")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaisesRegex(RotationJournalError, "schema version"):
            SQLiteEvidenceKeyRotationJournal(self.path)


if __name__ == "__main__":
    unittest.main()
