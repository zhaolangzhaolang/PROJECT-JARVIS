"""Tests for the local SQLite rotation journal pin store."""
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from jarvis_core.rotation_journal_pin import JournalPinError, RotationJournalPin
from jarvis_core.sqlite_rotation_journal_pin import (
    SQLiteRotationJournalPinStore, SQLiteRotationJournalPinStoreError,
)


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

    def test_invalid_pin_cannot_be_enrolled(self):
        with self.assertRaises(JournalPinError):
            self.store.enroll("not-a-pin")
        self.assertIsNone(self.store.read())


if __name__ == "__main__":
    unittest.main()
