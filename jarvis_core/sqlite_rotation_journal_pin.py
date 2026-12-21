"""Local durable SQLite implementation of the rotation journal head pin.

This store is separate from the rotation journal database, but it is NOT an
independent anti-rollback trust boundary: restoring both files, or an older
copy of this pin database, can roll the pair back together. Production use
requires a separately administered monotonic store.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from jarvis_core.rotation_journal_pin import (
    JournalPinError, RotationJournalPin, RotationJournalPinStore,
)


class SQLiteRotationJournalPinStoreError(JournalPinError):
    """SQLite pin persistence, integrity, or concurrency failure."""


class SQLiteRotationJournalPinStore(RotationJournalPinStore):
    """A separate local SQLite file with durable, transactional pin CAS."""

    SCHEMA_VERSION = 1

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        if type(busy_timeout_ms) is not int or not 1 <= busy_timeout_ms <= 60000:
            raise SQLiteRotationJournalPinStoreError("busy timeout must be 1..60000 ms")
        self.path = str(Path(path).expanduser().absolute())
        self.busy_timeout_ms = busy_timeout_ms
        try:
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            raise SQLiteRotationJournalPinStoreError(
                "SQLite pin initialization failed") from exc

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=self.busy_timeout_ms / 1000,
                               isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            conn.execute("PRAGMA synchronous=FULL")
            if conn.execute("PRAGMA synchronous").fetchone()[0] != 2:
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite FULL synchronous mode unavailable")
            return conn
        except Exception as exc:
            conn.close()
            if isinstance(exc, sqlite3.Error):
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite pin connection failed") from exc
            raise

    def _initialize(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if str(mode).lower() != "delete":
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite DELETE journal mode unavailable")
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("""CREATE TABLE IF NOT EXISTS rotation_journal_pin_meta(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    schema_version INTEGER NOT NULL
                )""")
                conn.execute("""CREATE TABLE IF NOT EXISTS rotation_journal_pin(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    sequence INTEGER NOT NULL CHECK(sequence>=0),
                    digest TEXT
                )""")
                row = conn.execute(
                    "SELECT schema_version FROM rotation_journal_pin_meta WHERE singleton=1"
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO rotation_journal_pin_meta VALUES(1,?)",
                        (self.SCHEMA_VERSION,))
                elif row[0] != self.SCHEMA_VERSION:
                    raise SQLiteRotationJournalPinStoreError(
                        "unsupported SQLite pin schema version")
                conn.execute("""UPDATE rotation_journal_pin_meta
                    SET schema_version=schema_version WHERE singleton=1""")
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        finally:
            conn.close()

    def _verify_schema(self, conn: sqlite3.Connection) -> None:
        row = conn.execute(
            "SELECT schema_version FROM rotation_journal_pin_meta WHERE singleton=1"
        ).fetchone()
        if row is None or row[0] != self.SCHEMA_VERSION:
            raise SQLiteRotationJournalPinStoreError(
                "unsupported SQLite pin schema version")

        expected = {
            "rotation_journal_pin_meta": {
                ("singleton", "INTEGER", 0, 1),
                ("schema_version", "INTEGER", 1, 0),
            },
            "rotation_journal_pin": {
                ("singleton", "INTEGER", 0, 1),
                ("sequence", "INTEGER", 1, 0),
                ("digest", "TEXT", 0, 0),
            },
        }
        for table, columns in expected.items():
            actual = {
                (item["name"], str(item["type"]).upper(),
                 item["notnull"], item["pk"])
                for item in conn.execute(f"PRAGMA table_info({table})")
            }
            if actual != columns:
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite pin schema shape is invalid")

        # The singleton CHECK constraints are part of the logical schema.
        # Validate row cardinality as well, so a rebuilt table with the same
        # columns but weakened CHECK constraints cannot hide extra records.
        meta_count = conn.execute(
            "SELECT COUNT(*) FROM rotation_journal_pin_meta").fetchone()[0]
        pin_count = conn.execute(
            "SELECT COUNT(*) FROM rotation_journal_pin").fetchone()[0]
        if meta_count != 1 or pin_count > 1:
            raise SQLiteRotationJournalPinStoreError(
                "SQLite pin singleton cardinality is invalid")
        meta_singleton = conn.execute(
            "SELECT singleton FROM rotation_journal_pin_meta").fetchone()[0]
        if meta_singleton != 1:
            raise SQLiteRotationJournalPinStoreError(
                "SQLite pin metadata singleton is invalid")
        if pin_count:
            pin_singleton = conn.execute(
                "SELECT singleton FROM rotation_journal_pin").fetchone()[0]
            if pin_singleton != 1:
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite pin singleton row is invalid")

    @staticmethod
    def _decode(row) -> RotationJournalPin | None:
        if row is None:
            return None
        try:
            return RotationJournalPin(row["sequence"], row["digest"])
        except (TypeError, ValueError, JournalPinError) as exc:
            raise SQLiteRotationJournalPinStoreError(
                "stored SQLite pin is malformed") from exc

    def read(self) -> RotationJournalPin | None:
        conn = self._connect()
        try:
            # Schema metadata and the pin row must be observed from one
            # SQLite read snapshot; otherwise concurrent DDL or tampering
            # could make validation and decoding refer to different states.
            conn.execute("BEGIN")
            try:
                self._verify_schema(conn)
                row = conn.execute(
                    "SELECT sequence,digest FROM rotation_journal_pin WHERE singleton=1"
                ).fetchone()
                pin = self._decode(row)
                conn.commit()
                return pin
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        except sqlite3.Error as exc:
            raise SQLiteRotationJournalPinStoreError("SQLite pin read failed") from exc
        finally:
            conn.close()

    def enroll(self, pin: RotationJournalPin) -> RotationJournalPin:
        if not isinstance(pin, RotationJournalPin):
            raise SQLiteRotationJournalPinStoreError("pin must be a RotationJournalPin")
        conn = self._connect()
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._verify_schema(conn)
                if conn.execute(
                    "SELECT 1 FROM rotation_journal_pin WHERE singleton=1"
                ).fetchone() is not None:
                    raise SQLiteRotationJournalPinStoreError(
                        "journal pin is already enrolled")
                conn.execute(
                    "INSERT INTO rotation_journal_pin VALUES(1,?,?)",
                    (pin.sequence, pin.digest))
                conn.commit()
                return pin
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite pin enrollment failed") from exc
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        finally:
            conn.close()

    def advance(self, *, expected: RotationJournalPin,
                new: RotationJournalPin) -> RotationJournalPin:
        if not isinstance(expected, RotationJournalPin) or not isinstance(
                new, RotationJournalPin):
            raise SQLiteRotationJournalPinStoreError(
                "expected and new values must be valid journal pins")
        if new.sequence <= expected.sequence:
            raise SQLiteRotationJournalPinStoreError(
                "journal pin sequence must advance monotonically")
        conn = self._connect()
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._verify_schema(conn)
                current = self._decode(conn.execute(
                    "SELECT sequence,digest FROM rotation_journal_pin WHERE singleton=1"
                ).fetchone())
                if current is None:
                    raise SQLiteRotationJournalPinStoreError(
                        "journal pin is not enrolled")
                if current != expected:
                    raise SQLiteRotationJournalPinStoreError(
                        "journal pin compare-and-swap conflict")
                conn.execute(
                    "UPDATE rotation_journal_pin SET sequence=?,digest=? WHERE singleton=1",
                    (new.sequence, new.digest))
                conn.commit()
                return new
            except sqlite3.Error as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise SQLiteRotationJournalPinStoreError(
                    "SQLite pin advance failed") from exc
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
        finally:
            conn.close()
