import sqlite3
import tempfile
import unittest
from pathlib import Path

from jarvis_core.recovery_evidence_inventory_decision_bundle import (
    build_inventory_recovery_decision_bundle,
    export_inventory_recovery_decision_bundle,
)
from jarvis_core.sqlite_recovery_evidence_governance import (
    GovernanceStoreError,
    SQLiteInventoryEvidenceGovernanceStore,
)
from test_recovery_evidence_inventory_decision_bundle import _histories


class SQLiteInventoryEvidenceGovernanceStoreTests(unittest.TestCase):
    def _payload(self, root):
        history = _histories(root)
        bundle = build_inventory_recovery_decision_bundle(
            history,
            repository_instance_id="decision-bundle-test",
            expected_head_digest=history[-1]["lifecycle_digest"],
            expected_generation=2,
            backup_records=history,
        )
        return export_inventory_recovery_decision_bundle(bundle)

    def test_append_reopen_and_verify_hash_chain(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = self._payload(root)
            store = SQLiteInventoryEvidenceGovernanceStore(root / "governance.sqlite")
            first = store.append(
                "primary", [payload], expected_generation=0,
                created_at="2026-12-21T20:00:00+00:00",
            )
            second = store.append(
                "primary", [payload], expected_generation=1,
                created_at="2026-12-21T20:01:00+00:00",
            )
            reopened = SQLiteInventoryEvidenceGovernanceStore(root / "governance.sqlite")
            history = reopened.read_history("primary")
            self.assertEqual(len(history), 2)
            self.assertEqual(history[0]["event"], first["event"])
            self.assertEqual(history[1]["event"], second["event"])
            self.assertTrue(reopened.audit_history("primary")["complete"])

    def test_generation_compare_and_swap_rejects_stale_writer(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = self._payload(root)
            store = SQLiteInventoryEvidenceGovernanceStore(root / "governance.sqlite")
            store.append(
                "primary", [payload], expected_generation=0,
                created_at="2026-12-21T20:00:00+00:00",
            )
            with self.assertRaises(GovernanceStoreError):
                store.append(
                    "primary", [payload], expected_generation=0,
                    created_at="2026-12-21T20:01:00+00:00",
                )

    def test_append_only_triggers_reject_update_and_delete(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = self._payload(root)
            path = root / "governance.sqlite"
            store = SQLiteInventoryEvidenceGovernanceStore(path)
            store.append(
                "primary", [payload], expected_generation=0,
                created_at="2026-12-21T20:00:00+00:00",
            )
            conn = sqlite3.connect(path)
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE governance_events SET report_json='{}'")
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("DELETE FROM governance_events")
            finally:
                conn.close()

    def test_rejects_invalid_timestamp_and_generation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = self._payload(root)
            store = SQLiteInventoryEvidenceGovernanceStore(root / "governance.sqlite")
            with self.assertRaises(ValueError):
                store.append(
                    "primary", [payload], expected_generation=True,
                    created_at="2026-12-21T20:00:00",
                )


if __name__ == "__main__":
    unittest.main()
