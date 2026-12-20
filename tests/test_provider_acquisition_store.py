"""Durable provider acquisition ledger tests; no network or transport is used."""
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from jarvis_core.sqlite_store import Migration, apply_migrations
from jarvis_core.provider_acquisition_store import (
    ProviderAcquisitionIntent, ProviderAcquisitionReceipt,
    ProviderAcquisitionStoreError, SQLiteProviderAcquisitionStore,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = sorted((ROOT / "database").glob("[0-9][0-9][0-9]_*.sql"))
NOW = "2026-12-20T12:00:00Z"
HEX = "a" * 64
REF = "sha256:" + HEX


def make_intent(request_id="acq_0001", idem="idem_0001"):
    return ProviderAcquisitionIntent(
        request_id=request_id, idempotency_key=idem,
        provider_id="provider.test", endpoint_id="endpoint.test",
        endpoint_revision=1, endpoint_identity_digest=REF,
        endpoint_trust_revision=1, evidence_id="evidence.test",
        evidence_revision=1, evidence_digest=REF, evidence_trust_revision=1,
        source_locator_digest=REF, request_plan_digest=REF,
        expected_source_sha256=HEX, expected_media_type="text/plain",
        method="GET", created_at=NOW,
    )


def make_receipt(request_id="acq_0001", **changes):
    values = dict(
        request_id=request_id, provider_id="provider.test",
        endpoint_id="endpoint.test", endpoint_revision=1,
        endpoint_identity_digest=REF, source_locator_digest=REF,
        request_plan_digest=REF, artifact_sha256=HEX,
        media_type="text/plain", byte_size=12,
    )
    values.update(changes)
    return ProviderAcquisitionReceipt(**values)


class ProviderAcquisitionStoreTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None, timeout=5)
        self.conn.execute("PRAGMA foreign_keys=ON")
        apply_migrations(self.conn, [
            Migration(int(p.name[:3]), p.name, p.read_text(encoding="utf-8"))
            for p in MIGRATIONS
        ])
        self.store = SQLiteProviderAcquisitionStore(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_reservation_and_audit_are_atomic_and_metadata_only(self):
        row = self.store.reserve(make_intent())
        self.assertEqual(row["status"], "reserved")
        events = self.store.list_events("acq_0001")
        self.assertEqual([e["event_type"] for e in events], ["intent_reserved"])
        self.assertEqual(events[0]["outcome_code"], "reserved")
        columns = {r[1] for r in self.conn.execute("PRAGMA table_info(provider_acquisition_intents)")}
        self.assertNotIn("url", columns)
        self.assertNotIn("body", columns)
        self.assertNotIn("response_bytes", columns)

    def test_audit_failure_rolls_back_intent(self):
        self.conn.execute("""CREATE TRIGGER reject_reserved_event
            BEFORE INSERT ON provider_acquisition_events
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(ProviderAcquisitionStoreError):
            self.store.reserve(make_intent())
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM provider_acquisition_intents").fetchone()[0], 0)

    def test_duplicate_request_and_idempotency_are_rejected(self):
        self.store.reserve(make_intent())
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "UNRESOLVED_INTENT"):
            self.store.reserve(make_intent("acq_0002", "idem_0002"))
        self.store.reconcile_interrupted("acq_0001", finished_at=NOW)
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "IDEMPOTENCY_OR_REQUEST_DUPLICATE"):
            self.store.reserve(make_intent("acq_0002", "idem_0001"))
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "IDEMPOTENCY_OR_REQUEST_DUPLICATE"):
            self.store.reserve(make_intent("acq_0001", "idem_0003"))

    def test_capacity_is_bounded_and_never_pruned(self):
        store = SQLiteProviderAcquisitionStore(self.conn, max_intents=1)
        store.reserve(make_intent())
        store.reconcile_interrupted("acq_0001", finished_at=NOW)
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "LEDGER_CAPACITY_EXHAUSTED"):
            store.reserve(make_intent("acq_0002", "idem_0002"))

    def test_exact_receipt_completes_and_audits(self):
        self.store.reserve(make_intent())
        row = self.store.complete(make_receipt(), finished_at=NOW)
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["artifact_sha256"], HEX)
        events = self.store.list_events("acq_0001")
        self.assertEqual([e["event_type"] for e in events],
                         ["intent_reserved", "acquisition_completed"])
        self.assertEqual(events[1]["artifact_size"], 12)

    def test_receipt_mismatch_rolls_back_without_terminal_event(self):
        self.store.reserve(make_intent())
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "RECEIPT_BINDING_MISMATCH"):
            self.store.complete(make_receipt(artifact_sha256="b" * 64), finished_at=NOW)
        self.assertEqual(self.store.get_intent("acq_0001")["status"], "reserved")
        self.assertEqual(len(self.store.list_events("acq_0001")), 1)

    def test_failed_event_has_no_artifact_fields(self):
        self.store.reserve(make_intent())
        row = self.store.finish("acq_0001", status="failed",
                                outcome_code="transport_failed", finished_at=NOW)
        self.assertEqual(row["status"], "failed")
        event = self.store.list_events("acq_0001")[-1]
        self.assertIsNone(event["artifact_sha256"])
        self.assertIsNone(event["artifact_size"])

    def test_unresolved_intent_blocks_new_reservation_until_explicit_reconcile(self):
        self.store.reserve(make_intent())
        reopened = SQLiteProviderAcquisitionStore(self.conn)
        self.assertEqual(len(reopened.list_unresolved()), 1)
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "UNRESOLVED_INTENT"):
            reopened.reserve(make_intent("acq_0002", "idem_0002"))
        reopened.reconcile_interrupted("acq_0001", finished_at=NOW)
        self.assertEqual(reopened.get_intent("acq_0001")["status"], "interrupted")
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "IDEMPOTENCY_OR_REQUEST_DUPLICATE"):
            reopened.reserve(make_intent("acq_0002", "idem_0001"))

    def test_terminal_state_and_identity_are_immutable(self):
        self.store.reserve(make_intent())
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE provider_acquisition_intents SET provider_id='other' WHERE request_id='acq_0001'")
        self.store.reconcile_interrupted("acq_0001", finished_at=NOW)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "state transition is invalid"):
            self.conn.execute("UPDATE provider_acquisition_intents SET outcome_code='changed' WHERE request_id='acq_0001'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "retained for audit"):
            self.conn.execute("DELETE FROM provider_acquisition_intents WHERE request_id='acq_0001'")

    def test_events_are_append_only(self):
        self.store.reserve(make_intent())
        event_id = self.store.list_events("acq_0001")[0]["event_id"]
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
            self.conn.execute("UPDATE provider_acquisition_events SET outcome_code='x' WHERE event_id=?", (event_id,))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
            self.conn.execute("DELETE FROM provider_acquisition_events WHERE event_id=?", (event_id,))

    def test_terminal_audit_failure_rolls_back_status(self):
        self.store.reserve(make_intent())
        self.conn.execute("""CREATE TRIGGER reject_terminal_event
            BEFORE INSERT ON provider_acquisition_events
            WHEN NEW.event_type='acquisition_interrupted'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(ProviderAcquisitionStoreError):
            self.store.reconcile_interrupted("acq_0001", finished_at=NOW)
        self.assertEqual(self.store.get_intent("acq_0001")["status"], "reserved")
        self.assertEqual(len(self.store.list_events("acq_0001")), 1)

    def test_invalid_intent_is_rejected_before_transaction(self):
        bad = make_intent()
        from dataclasses import replace
        with self.assertRaisesRegex(ProviderAcquisitionStoreError, "INTENT_INVALID"):
            self.store.reserve(replace(bad, method="POST"))
        self.assertFalse(self.conn.in_transaction)


    def test_concurrent_reservations_are_serialized_by_begin_immediate(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "acquisition.db"
            setup = sqlite3.connect(database, isolation_level=None)
            setup.execute("PRAGMA foreign_keys=ON")
            apply_migrations(setup, [
                Migration(int(p.name[:3]), p.name, p.read_text(encoding="utf-8"))
                for p in MIGRATIONS
            ])
            setup.close()

            barrier = threading.Barrier(2)
            outcomes = []
            lock = threading.Lock()

            def reserve(request_id, idem):
                conn = sqlite3.connect(database, isolation_level=None, timeout=5)
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA busy_timeout=5000")
                store = SQLiteProviderAcquisitionStore(conn)
                barrier.wait(timeout=5)
                try:
                    store.reserve(make_intent(request_id, idem))
                    outcome = "reserved"
                except ProviderAcquisitionStoreError as exc:
                    outcome = exc.code
                finally:
                    conn.close()
                with lock:
                    outcomes.append(outcome)

            threads = [
                threading.Thread(target=reserve, args=("acq_thread_1", "idem_thread_1")),
                threading.Thread(target=reserve, args=("acq_thread_2", "idem_thread_2")),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(outcomes.count("reserved"), 1)
            self.assertEqual(
                outcomes.count("UNRESOLVED_INTENT_REQUIRES_RECONCILIATION"), 1
            )
            check = sqlite3.connect(database)
            self.assertEqual(
                check.execute("SELECT count(*) FROM provider_acquisition_intents").fetchone()[0],
                1,
            )
            check.close()


if __name__ == "__main__":
    unittest.main()
