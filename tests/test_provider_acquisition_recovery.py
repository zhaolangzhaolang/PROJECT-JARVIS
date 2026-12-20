"""Tests for read-only provider acquisition recovery projection."""
import sqlite3
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from jarvis_core.sqlite_store import Migration, apply_migrations
from jarvis_core.provider_acquisition_store import (
    ProviderAcquisitionIntent, SQLiteProviderAcquisitionStore,
)
from jarvis_core.provider_acquisition_recovery import (
    ProviderAcquisitionRecoveryProjectionError,
    build_provider_acquisition_recovery_snapshot,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = sorted((ROOT / "database").glob("[0-9][0-9][0-9]_*.sql"))
NOW = "2026-12-20T12:00:00Z"
HEX = "a" * 64
REF = "sha256:" + HEX


def make_intent(request_id="recover_1", idem="recover_idem_1"):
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


class ProviderAcquisitionRecoveryProjectionTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.execute("PRAGMA foreign_keys=ON")
        apply_migrations(self.conn, [
            Migration(int(p.name[:3]), p.name, p.read_text(encoding="utf-8"))
            for p in MIGRATIONS
        ])
        self.store = SQLiteProviderAcquisitionStore(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_projection_is_read_only_bounded_and_metadata_minimal(self):
        self.store.reserve(make_intent())
        before = self.conn.total_changes
        snapshot = build_provider_acquisition_recovery_snapshot(self.store, limit=10)
        self.assertEqual(self.conn.total_changes, before)
        self.assertTrue(snapshot.has_unresolved)
        self.assertEqual(snapshot.unresolved_count, 1)
        self.assertFalse(snapshot.truncated)
        item = snapshot.items[0]
        self.assertEqual(item.request_id, "recover_1")
        self.assertEqual(item.status, "reserved")
        self.assertFalse(hasattr(item, "idempotency_key"))
        self.assertFalse(hasattr(item, "source_locator_digest"))
        self.assertFalse(hasattr(item, "url"))
        with self.assertRaises(FrozenInstanceError):
            item.status = "completed"

    def test_projection_reports_truncation_without_exposing_extra_rows(self):
        self.store.reserve(make_intent())
        self.conn.execute(
            """INSERT INTO provider_acquisition_intents(
                request_id,idempotency_key,provider_id,endpoint_id,endpoint_revision,
                endpoint_identity_digest,endpoint_trust_revision,evidence_id,evidence_revision,
                evidence_digest,evidence_trust_revision,source_locator_digest,request_plan_digest,
                expected_source_sha256,expected_media_type,method,status,created_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("recover_2","recover_idem_2","provider.test","endpoint.test",1,REF,1,
             "evidence.test",1,REF,1,REF,REF,HEX,"text/plain","GET","reserved",NOW),
        )
        self.conn.execute(
            """INSERT INTO provider_acquisition_events(
                event_id,request_id,event_type,occurred_at,outcome_code
            ) VALUES('recovery_event_2','recover_2','intent_reserved',?,'reserved')""",
            (NOW,),
        )
        snapshot = build_provider_acquisition_recovery_snapshot(self.store, limit=1)
        self.assertEqual(snapshot.unresolved_count, 1)
        self.assertTrue(snapshot.truncated)

    def test_invalid_limit_and_foreign_store_fail_closed(self):
        for limit in (0, -1, 4096, True):
            with self.subTest(limit=limit), self.assertRaises(ProviderAcquisitionRecoveryProjectionError):
                build_provider_acquisition_recovery_snapshot(self.store, limit=limit)
        with self.assertRaises(ProviderAcquisitionRecoveryProjectionError):
            build_provider_acquisition_recovery_snapshot(object())

    def test_empty_projection_does_not_mutate_or_reconcile(self):
        before = self.conn.total_changes
        snapshot = build_provider_acquisition_recovery_snapshot(self.store)
        self.assertFalse(snapshot.has_unresolved)
        self.assertEqual(snapshot.items, ())
        self.assertEqual(self.conn.total_changes, before)


if __name__ == "__main__":
    unittest.main()
