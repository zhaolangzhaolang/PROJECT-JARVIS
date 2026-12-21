"""Tests for the local SQLite rotation journal pin store."""
import tempfile
import multiprocessing
import subprocess
import sqlite3
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from jarvis_core.rotation_journal_pin import JournalPinError, RotationJournalPin
from jarvis_core.sqlite_rotation_journal_pin import (
    SQLiteRotationJournalPinStore, SQLiteRotationJournalPinStoreError,
)


def _multiprocess_pin_advance(path, target_digest, barrier, result_queue):
    """Spawn-safe worker for cross-process Pin CAS contention."""
    try:
        store = SQLiteRotationJournalPinStore(path)
        expected = RotationJournalPin(0, None)
        target = RotationJournalPin(1, target_digest)
        barrier.wait(timeout=20)
        store.advance(expected=expected, new=target)
        result_queue.put(("won", target.digest))
    except JournalPinError:
        result_queue.put(("lost", target_digest))
    except BaseException as exc:
        result_queue.put(("error", repr(exc)))
        raise


class SQLiteRotationJournalPinStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "independent-pin.sqlite3"
        self.store = SQLiteRotationJournalPinStore(self.path)
        self.empty = RotationJournalPin(0, None)
        self.first = RotationJournalPin(1, "sha256:" + "a" * 64)
        self.second = RotationJournalPin(2, "sha256:" + "b" * 64)

    def tearDown(self):
        self.temp.cleanup()

    def test_enrollment_survives_reopen_and_is_one_time(self):
        self.assertEqual(self.store.enroll(self.empty), self.empty)
        reopened = SQLiteRotationJournalPinStore(self.path)
        self.assertEqual(reopened.read(), self.empty)
        with self.assertRaisesRegex(JournalPinError, "already enrolled"):
            reopened.enroll(self.empty)

    def test_compare_and_swap_survives_reopen(self):
        self.store.enroll(self.empty)
        self.assertEqual(
            self.store.advance(expected=self.empty, new=self.first), self.first)
        self.assertEqual(SQLiteRotationJournalPinStore(self.path).read(), self.first)

    def test_stale_compare_and_swap_fails_without_mutation(self):
        self.store.enroll(self.empty)
        self.store.advance(expected=self.empty, new=self.first)
        with self.assertRaisesRegex(JournalPinError, "conflict"):
            self.store.advance(expected=self.empty, new=self.second)
        self.assertEqual(self.store.read(), self.first)

    def test_read_uses_explicit_snapshot_transaction(self):
        self.store.enroll(self.empty)
        connection = sqlite3.connect(
            self.path, isolation_level=None)
        connection.row_factory = sqlite3.Row
        statements = []
        connection.set_trace_callback(statements.append)
        original_connect = self.store._connect
        self.store._connect = lambda: connection
        try:
            self.assertEqual(self.store.read(), self.empty)
        finally:
            self.store._connect = original_connect

        normalized = [statement.strip().upper() for statement in statements]
        self.assertIn("BEGIN", normalized)
        self.assertIn("COMMIT", normalized)
        self.assertLess(normalized.index("BEGIN"), normalized.index("COMMIT"))

    def test_read_rolls_back_snapshot_when_row_decoding_fails(self):
        self.store.enroll(self.empty)
        connection = sqlite3.connect(
            self.path, isolation_level=None)
        connection.row_factory = sqlite3.Row
        statements = []
        connection.set_trace_callback(statements.append)
        original_connect = self.store._connect
        original_decode = self.store._decode
        self.store._connect = lambda: connection
        self.store._decode = lambda row: (_ for _ in ()).throw(
            ValueError("injected decode failure"))
        try:
            with self.assertRaisesRegex(ValueError, "injected decode failure"):
                self.store.read()
        finally:
            self.store._connect = original_connect
            self.store._decode = original_decode

        normalized = [statement.strip().upper() for statement in statements]
        self.assertIn("BEGIN", normalized)
        self.assertIn("ROLLBACK", normalized)
        self.assertNotIn("COMMIT", normalized)
        self.assertFalse(connection.in_transaction)
        connection.close()

    def test_unenrolled_store_cannot_advance(self):
        with self.assertRaisesRegex(JournalPinError, "not enrolled"):
            self.store.advance(expected=self.empty, new=self.first)
        self.assertIsNone(self.store.read())

    def test_two_connections_racing_same_expected_pin_have_one_winner(self):
        self.store.enroll(self.empty)
        stores = [SQLiteRotationJournalPinStore(self.path) for _ in range(2)]
        targets = [
            self.first,
            RotationJournalPin(1, "sha256:" + "c" * 64),
        ]

        def advance(args):
            store, target = args
            try:
                store.advance(expected=self.empty, new=target)
                return "won"
            except JournalPinError:
                return "lost"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(advance, zip(stores, targets)))
        self.assertEqual(outcomes.count("won"), 1)
        self.assertEqual(outcomes.count("lost"), 1)
        self.assertIn(self.store.read(), targets)


    def test_two_processes_racing_same_expected_pin_have_one_winner(self):
        self.store.enroll(self.empty)
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(2)
        result_queue = context.Queue()
        digests = ["sha256:" + "d" * 64, "sha256:" + "e" * 64]
        processes = [
            context.Process(target=_multiprocess_pin_advance,
                            args=(str(self.path), digest, barrier, result_queue))
            for digest in digests
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=40)
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
                self.fail("SQLite Pin writer process did not finish")
            self.assertEqual(process.exitcode, 0)
        results = [result_queue.get(timeout=5) for _ in processes]
        self.assertEqual([item[0] for item in results].count("won"), 1, results)
        self.assertEqual([item[0] for item in results].count("lost"), 1, results)
        self.assertIn(self.store.read(), [RotationJournalPin(1, d) for d in digests])

    def test_process_crash_during_uncommitted_advance_preserves_old_pin(self):
        self.store.enroll(self.empty)
        script = r"""
import os
import sqlite3
import sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute("BEGIN IMMEDIATE")
conn.execute(
    "UPDATE rotation_journal_pin SET sequence=1,digest=? WHERE singleton=1",
    ("sha256:" + "a" * 64,),
)
os._exit(73)
"""
        result = subprocess.run(
            [sys.executable, "-c", script, str(self.path)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 73, result.stderr)
        reopened = SQLiteRotationJournalPinStore(self.path)
        self.assertEqual(reopened.read(), self.empty)

    def test_process_crash_after_committed_advance_preserves_pin(self):
        script = r"""
import os
import sys
from jarvis_core.rotation_journal_pin import RotationJournalPin
from jarvis_core.sqlite_rotation_journal_pin import SQLiteRotationJournalPinStore
store = SQLiteRotationJournalPinStore(sys.argv[1])
empty = RotationJournalPin(0, None)
first = RotationJournalPin(1, "sha256:" + "a" * 64)
store.enroll(empty)
store.advance(expected=empty, new=first)
os._exit(74)
"""
        result = subprocess.run(
            [sys.executable, "-c", script, str(self.path)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 74, result.stderr)
        reopened = SQLiteRotationJournalPinStore(self.path)
        self.assertEqual(
            reopened.read(), RotationJournalPin(1, "sha256:" + "a" * 64))

    def test_enroll_and_advance_lock_timeouts_are_normalized(self):
        short = SQLiteRotationJournalPinStore(self.path, busy_timeout_ms=50)
        locker = sqlite3.connect(self.path, isolation_level=None)
        try:
            locker.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(
                    SQLiteRotationJournalPinStoreError,
                    "SQLite pin enrollment failed"):
                short.enroll(self.empty)
            locker.rollback()
        finally:
            locker.close()

        short.enroll(self.empty)
        locker = sqlite3.connect(self.path, isolation_level=None)
        try:
            locker.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(
                    SQLiteRotationJournalPinStoreError,
                    "SQLite pin advance failed"):
                short.advance(expected=self.empty, new=self.first)
            locker.rollback()
        finally:
            locker.close()
        self.assertEqual(short.read(), self.empty)

    def test_corrupt_database_file_fails_closed(self):
        self.path.write_bytes(b"not a valid SQLite database")
        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "SQLite pin connection failed"):
            SQLiteRotationJournalPinStore(self.path)

    def test_read_only_database_initialization_fails_closed(self):
        self.store.enroll(self.empty)
        before = self.store.read()
        original_connect = sqlite3.connect

        def connect_read_only(_path, *, timeout, isolation_level):
            uri = self.path.resolve().as_uri() + "?mode=ro"
            return original_connect(uri, timeout=timeout,
                                    isolation_level=isolation_level, uri=True)

        from unittest.mock import patch
        with patch(
                "jarvis_core.sqlite_rotation_journal_pin.sqlite3.connect",
                side_effect=connect_read_only):
            with self.assertRaisesRegex(
                    SQLiteRotationJournalPinStoreError,
                    "SQLite pin initialization failed"):
                SQLiteRotationJournalPinStore(self.path)

        self.assertEqual(self.store.read(), before)

    def test_disk_full_at_commit_rolls_back_pin_advance(self):
        self.store.enroll(self.empty)
        real_connect = self.store._connect

        class CommitFailureConnection:
            def __init__(self, connection):
                self.connection = connection
                self.failed = False

            @property
            def in_transaction(self):
                return self.connection.in_transaction

            def execute(self, *args, **kwargs):
                return self.connection.execute(*args, **kwargs)

            def commit(self):
                if not self.failed:
                    self.failed = True
                    raise sqlite3.OperationalError("database or disk is full")
                return self.connection.commit()

            def rollback(self):
                return self.connection.rollback()

            def close(self):
                return self.connection.close()

        self.store._connect = lambda: CommitFailureConnection(real_connect())
        try:
            with self.assertRaisesRegex(
                    SQLiteRotationJournalPinStoreError,
                    "SQLite pin advance failed"):
                self.store.advance(expected=self.empty, new=self.first)
        finally:
            self.store._connect = real_connect

        self.assertEqual(self.store.read(), self.empty)

    def test_database_path_directory_fails_closed(self):
        directory_path = Path(self.temp.name) / "pin-as-directory"
        directory_path.mkdir()
        marker = directory_path / "preserve.txt"
        marker.write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "SQLite pin initialization failed"):
            SQLiteRotationJournalPinStore(directory_path)
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_parent_path_component_file_fails_closed(self):
        blocker = Path(self.temp.name) / "not-a-directory"
        blocker.write_text("keep", encoding="utf-8")
        database_path = blocker / "pin.sqlite3"
        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "SQLite pin initialization failed"):
            SQLiteRotationJournalPinStore(database_path)
        self.assertEqual(blocker.read_text(encoding="utf-8"), "keep")

    def test_malformed_persisted_pin_fails_closed(self):
        self.store.enroll(self.empty)
        # The schema CHECK constraint rejects negative sequences before
        # they can be persisted; exercise malformed values that can exist
        # in a tampered row after bypassing application-level validation.
        cases = [
            ("sequence", 1, "not-a-digest"),
            ("sequence", 1, None),
        ]
        for column, sequence, digest in cases:
            with self.subTest(sequence=sequence, digest=digest):
                conn = sqlite3.connect(self.path)
                try:
                    conn.execute(
                        "UPDATE rotation_journal_pin SET sequence=?,digest=? WHERE singleton=1",
                        (sequence, digest))
                    conn.commit()
                finally:
                    conn.close()
                with self.assertRaisesRegex(
                        SQLiteRotationJournalPinStoreError,
                        "stored SQLite pin is malformed"):
                    self.store.read()
                # Restore a valid row so the next independent corruption case
                # starts from a known enrolled state.
                conn = sqlite3.connect(self.path)
                try:
                    conn.execute(
                        "UPDATE rotation_journal_pin SET sequence=0,digest=NULL WHERE singleton=1")
                    conn.commit()
                finally:
                    conn.close()

    def test_existing_store_rejects_pin_table_shape_drift(self):
        self.store.enroll(self.empty)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_pin")
            conn.execute(
                "CREATE TABLE rotation_journal_pin(singleton INTEGER PRIMARY KEY, payload TEXT)")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "SQLite pin schema shape is invalid"):
            self.store.read()

    def test_existing_store_rejects_nullable_sequence_column(self):
        self.store.enroll(self.empty)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_pin")
            conn.execute(
                "CREATE TABLE rotation_journal_pin("
                "singleton INTEGER PRIMARY KEY, sequence INTEGER, digest TEXT)")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "SQLite pin schema shape is invalid"):
            self.store.read()

    def test_existing_store_rejects_extra_rows_after_check_constraint_removal(self):
        self.store.enroll(self.empty)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_pin")
            # Same visible columns and nullability, but intentionally omit
            # the singleton CHECK constraint and insert an extra row.
            conn.execute(
                "CREATE TABLE rotation_journal_pin("
                "singleton INTEGER PRIMARY KEY, sequence INTEGER NOT NULL, digest TEXT)")
            conn.execute(
                "INSERT INTO rotation_journal_pin VALUES(1,0,NULL)")
            conn.execute(
                "INSERT INTO rotation_journal_pin VALUES(2,0,NULL)")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "singleton cardinality is invalid"):
            self.store.read()

    def test_existing_store_rejects_duplicate_metadata_rows(self):
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_pin_meta")
            conn.execute(
                "CREATE TABLE rotation_journal_pin_meta("
                "singleton INTEGER PRIMARY KEY, schema_version INTEGER NOT NULL)")
            conn.execute(
                "INSERT INTO rotation_journal_pin_meta VALUES(1,1)")
            conn.execute(
                "INSERT INTO rotation_journal_pin_meta VALUES(2,1)")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "singleton cardinality is invalid"):
            self.store.read()

    def test_existing_store_rejects_pin_row_with_wrong_singleton_id(self):
        self.store.enroll(self.empty)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute("DROP TABLE rotation_journal_pin")
            # Remove the CHECK constraint to model a structurally weakened DB.
            conn.execute(
                "CREATE TABLE rotation_journal_pin("
                "singleton INTEGER PRIMARY KEY, sequence INTEGER NOT NULL, digest TEXT)")
            conn.execute("INSERT INTO rotation_journal_pin VALUES(2,0,NULL)")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "SQLite pin singleton row is invalid"):
            self.store.read()

    def test_existing_store_rejects_schema_version_drift(self):
        self.store.enroll(self.empty)
        conn = sqlite3.connect(self.path)
        try:
            conn.execute(
                "UPDATE rotation_journal_pin_meta SET schema_version=999 WHERE singleton=1")
            conn.commit()
        finally:
            conn.close()

        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "unsupported SQLite pin schema version"):
            self.store.read()
        with self.assertRaisesRegex(
                SQLiteRotationJournalPinStoreError,
                "unsupported SQLite pin schema version"):
            self.store.advance(expected=self.empty, new=self.first)

    def test_invalid_pin_cannot_be_enrolled(self):
        with self.assertRaises(JournalPinError):
            self.store.enroll("not-a-pin")
        self.assertIsNone(self.store.read())


if __name__ == "__main__":
    unittest.main()
