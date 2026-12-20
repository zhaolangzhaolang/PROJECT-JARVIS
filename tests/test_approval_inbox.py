"""Read-only approval inbox projection tests."""
import json
import sqlite3
import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.approval_inbox import build_approval_inbox_snapshot
from jarvis_core.sqlite_store import StorageError
from jarvis_core.policy import sha256_digest

NOW = "2026-12-20T12:00:00Z"


class FakeRepository:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE action_snapshots(
                 snapshot_id TEXT PRIMARY KEY, snapshot_json TEXT NOT NULL,
                task_id TEXT NOT NULL, step_id TEXT NOT NULL, skill_id TEXT NOT NULL,
                skill_version TEXT NOT NULL, manifest_digest TEXT NOT NULL
            );
            CREATE TABLE approvals(
                approval_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                step_id TEXT, skill_id TEXT NOT NULL, operation TEXT NOT NULL,
                target_ref TEXT NOT NULL, target_digest TEXT NOT NULL,
                parameters_digest TEXT NOT NULL, data_scope_digest TEXT NOT NULL,
                expires_at TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
                snapshot_id TEXT, snapshot_digest TEXT
            );
        """)
        self.verified = []

    def _verify_bound_approval_snapshot(self, row):
        self.verified.append(row["approval_id"])
        if row["snapshot_json"] is None:
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Missing snapshot.")

    def close(self):
        self.conn.close()


class ApprovalInboxTests(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepository()

    def tearDown(self):
        self.repo.close()

    def add(self, approval_id, risk="L1", status="pending", expires="2026-12-21T12:00:00Z",
            legacy=False, reversible="reversible"):
        snapshot_id = None if legacy else f"snap_{approval_id}"
        payload = {
            "task_id": "task_1", "step_id": "step_1", "skill_id": "demo.skill",
            "skill_version": "1.0", "manifest_digest": "sha256:" + "a" * 64,
            "operation": "read", "target_ref": "workspace:/safe",
            "parameters_digest": "sha256:" + "b" * 64,
            "data_scope_digest": "sha256:" + "c" * 64, "privacy": "standard",
            "risk_level": risk, "reversibility": reversible,
            "policy_decision": "approval_required", "created_at": NOW,
        }
        digest = sha256_digest(payload)
        if snapshot_id:
            self.repo.conn.execute(
                "INSERT INTO action_snapshots VALUES(?,?,?,?,?,?,?)",
                (snapshot_id, json.dumps({**payload, "snapshot_digest": digest}),
                 payload["task_id"], payload["step_id"], payload["skill_id"],
                 payload["skill_version"], payload["manifest_digest"]),
            )
        self.repo.conn.execute(
            """INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (approval_id, "task_1", "step_1", "demo.skill", "read",
             "workspace:/safe", sha256_digest("workspace:/safe"),
             payload["parameters_digest"], payload["data_scope_digest"], expires,
             status, NOW, snapshot_id, digest if snapshot_id else None),
        )

    def test_projection_is_immutable_metadata_only_and_side_effect_free(self):
        self.add("low", risk="L1")
        self.add("high", risk="L3", reversible="irreversible")
        self.add("legacy", legacy=True)
        before = self.repo.conn.total_changes
        rows_before = self.repo.conn.execute("SELECT * FROM approvals ORDER BY approval_id").fetchall()
        result = build_approval_inbox_snapshot(self.repo, now=NOW, limit=10)
        self.assertEqual(self.repo.conn.total_changes, before)
        self.assertEqual([r["approval_id"] for r in rows_before],
                         [r[0] for r in self.repo.conn.execute("SELECT * FROM approvals ORDER BY approval_id").fetchall()])
        self.assertEqual([item.approval_id for item in result.items], ["high", "low", "legacy"])
        self.assertEqual(result.items[0].snapshot_integrity, "v01_integrity_verified")
        self.assertIn("irreversible_action", result.items[0].warnings)
        self.assertIn("v01_integrity_only_not_provenance_verified", result.items[0].warnings)
        self.assertEqual(result.items[-1].snapshot_integrity, "legacy_unbound")
        self.assertEqual(result.items[-1].warnings, ("legacy_ticket_without_action_snapshot",))
        with self.assertRaises(FrozenInstanceError):
            result.items[0].status = "approved"
        forbidden = {"snapshot_json", "parameters", "data_scope", "prompt", "credential", "capability"}
        self.assertTrue(forbidden.isdisjoint(set(result.items[0].__dataclass_fields__)))

    def test_expiry_is_derived_without_mutating_status(self):
        self.add("expired", expires="2026-12-20T11:59:59Z")
        result = build_approval_inbox_snapshot(self.repo, now=NOW)
        self.assertEqual(result.items[0].status, "pending")
        self.assertEqual(result.items[0].display_state, "expired")
        self.assertEqual(self.repo.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='expired'").fetchone()[0], "pending")

    def test_fixed_bounds_and_status_filter(self):
        self.add("one")
        for value in (True, 0, 257):
            with self.assertRaises(StorageError):
                build_approval_inbox_snapshot(self.repo, now=NOW, limit=value)
        for values in (["pending"], ("unknown",), ("pending", "pending"), ()):
            with self.assertRaises(StorageError):
                build_approval_inbox_snapshot(self.repo, now=NOW, statuses=values)
        self.assertEqual(len(build_approval_inbox_snapshot(
            self.repo, now=NOW, statuses=("pending",)).items), 1)

    def test_limit_is_bounded_and_reports_more(self):
        self.add("a")
        self.add("b")
        result = build_approval_inbox_snapshot(self.repo, now=NOW, limit=1)
        self.assertEqual(len(result.items), 1)
        self.assertTrue(result.has_more)

    def test_snapshot_verifier_is_required_for_every_bound_ticket(self):
        self.add("valid")
        result = build_approval_inbox_snapshot(self.repo, now=NOW)
        self.assertEqual(self.repo.verified, ["valid"])
        self.assertEqual(result.items[0].snapshot_integrity, "v01_integrity_verified")

    def test_snapshot_row_identity_mismatch_fails_closed(self):
        self.add("tampered")
        self.repo.conn.execute(
            "UPDATE action_snapshots SET skill_version='9.9' WHERE snapshot_id='snap_tampered'")
        with self.assertRaises(StorageError):
            build_approval_inbox_snapshot(self.repo, now=NOW)

    def test_naive_now_rejected(self):
        with self.assertRaises(StorageError):
            build_approval_inbox_snapshot(self.repo, now="2026-12-20T12:00:00")


if __name__ == "__main__":
    unittest.main()
