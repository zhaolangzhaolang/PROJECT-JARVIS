import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jarvis_core.provenance import canonical_json, sha256_digest
import jarvis_core.sqlite_recovery_evidence_governance as governance_store
from jarvis_core.sqlite_recovery_evidence_governance import (
    GovernanceStoreError, SQLiteInventoryEvidenceGovernanceStore,
)


def _report():
    body = {
        "format": "jarvis-recovery-evidence-inventory-governance",
        "schema_version": "0.1",
        "overall_state": "ACCEPTED_FOR_REVIEW",
        "source_count": 0,
        "sources": [],
        "policy_actions": {},
        "external_reference_authenticated": False,
        "freshness_established": False,
        "recovery_authorized": False,
        "recovery_executed": False,
    }
    digest = "sha256:" + sha256_digest(canonical_json(body).encode("utf-8"))
    return {**body, "governance_digest": digest}


class SQLiteInventoryEvidenceGovernanceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.patcher = patch.object(
            governance_store, "govern_inventory_recovery_evidence",
            return_value=_report(),
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def tearDown(self):
        self.temp.cleanup()

    def _append(self, store, expected_generation):
        return store.append(
            "primary", [b"test-decision-bundle"],
            expected_generation=expected_generation,
            created_at=f"2026-12-21T20:0{expected_generation}:00+00:00",
        )

    def test_append_reopen_and_verify_hash_chain(self):
        path = self.root / "governance.sqlite"
        store = SQLiteInventoryEvidenceGovernanceStore(path)
        first = self._append(store, 0)
        second = self._append(store, 1)
        reopened = SQLiteInventoryEvidenceGovernanceStore(path)
        history = reopened.read_history("primary")
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["event"], first["event"])
        self.assertEqual(history[1]["event"], second["event"])
        self.assertTrue(reopened.audit_history("primary")["complete"])

    def test_generation_compare_and_swap_rejects_stale_writer(self):
        store = SQLiteInventoryEvidenceGovernanceStore(self.root / "governance.sqlite")
        self._append(store, 0)
        with self.assertRaises(GovernanceStoreError):
            self._append(store, 0)

    def test_append_only_triggers_reject_update_and_delete(self):
        path = self.root / "governance.sqlite"
        store = SQLiteInventoryEvidenceGovernanceStore(path)
        self._append(store, 0)
        conn = sqlite3.connect(path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE governance_events SET report_json='{}'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM governance_events")
        finally:
            conn.close()

    def test_rejects_invalid_timestamp_and_generation(self):
        store = SQLiteInventoryEvidenceGovernanceStore(self.root / "governance.sqlite")
        with self.assertRaises(ValueError):
            store.append(
                "primary", [b"test"], expected_generation=True,
                created_at="2026-12-21T20:00:00",
            )


if __name__ == "__main__":
    unittest.main()
