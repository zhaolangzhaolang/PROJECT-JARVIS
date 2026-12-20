"""Read-only fixture-only approval review envelope tests."""
import json
import sqlite3
import unittest
from dataclasses import replace

from jarvis_core.action_snapshot import create_action_snapshot
from jarvis_core.approval_review import (
    build_echo_approval_review_envelope, verify_echo_approval_review_envelope,
    verify_echo_approval_review_is_current,
)
from jarvis_core.canonical_action_input import build_canonical_action_input
from jarvis_core.policy import sha256_digest
from jarvis_core.sqlite_store import StorageError
from jarvis_core.validation import CoreValidationError

NOW = "2026-12-20T12:00:00Z"
EXPIRES = "2026-12-20T13:00:00Z"


class FakeRepository:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE action_snapshots(
                snapshot_id TEXT PRIMARY KEY, snapshot_json TEXT NOT NULL,
                snapshot_digest TEXT NOT NULL, task_id TEXT NOT NULL,
                step_id TEXT NOT NULL, session_id TEXT NOT NULL,
                skill_id TEXT NOT NULL, skill_version TEXT NOT NULL,
                manifest_digest TEXT NOT NULL
            );
            CREATE TABLE approvals(
                approval_id TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                step_id TEXT NOT NULL, skill_id TEXT NOT NULL, operation TEXT NOT NULL,
                target_ref TEXT NOT NULL, target_digest TEXT NOT NULL,
                parameters_digest TEXT NOT NULL, data_scope_digest TEXT NOT NULL,
                expires_at TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
                snapshot_id TEXT, snapshot_digest TEXT
            );
        """)

    def _verify_bound_approval_snapshot(self, row):
        snap = self.conn.execute(
            "SELECT * FROM action_snapshots WHERE snapshot_id=?", (row["snapshot_id"],)
        ).fetchone()
        if snap is None or snap["snapshot_digest"] != row["snapshot_digest"]:
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Snapshot reference mismatch.")
        payload = json.loads(snap["snapshot_json"])
        digest = payload.pop("snapshot_digest", None)
        if digest != snap["snapshot_digest"] or sha256_digest(payload) != digest:
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Snapshot integrity mismatch.")
        expected = {
            "task_id": payload["task_id"], "step_id": payload["step_id"],
            "skill_id": payload["skill_id"], "operation": payload["operation"],
            "target_ref": payload["target_ref"],
            "target_digest": sha256_digest(payload["target_ref"]),
            "parameters_digest": payload["parameters_digest"],
            "data_scope_digest": payload["data_scope_digest"],
        }
        if any(row[key] != value for key, value in expected.items()):
            raise StorageError("APPROVAL_SNAPSHOT_MISMATCH", "Approval binding mismatch.")

    def close(self):
        self.conn.close()


class ApprovalReviewTests(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepository()
        self.canonical = build_canonical_action_input(
            parameters={"message": "Review this test message"},
            permissions=[], network_access=False,
            sends_data_to_external_services=False, external_services=[],
            privacy="local_only",
        )
        self.snapshot = create_action_snapshot(
            task_id="task_review", step_id="step_review", session_id="session_review",
            manifest={"skill_id": "jarvis.test.echo", "skill_version": "0.1"},
            manifest_digest="sha256:" + "a" * 64,
            operation="jarvis.test.echo", target_ref="dry-run://echo",
            canonical_input=self.canonical, privacy="local_only", risk_level="L1",
            reversibility="reversible", policy_decision="approval_required",
            created_at=NOW,
        )
        payload = {**self.snapshot.payload(), "snapshot_digest": self.snapshot.snapshot_digest}
        snapshot_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.repo.conn.execute(
            "INSERT INTO action_snapshots VALUES(?,?,?,?,?,?,?,?,?)",
            ("snapshot_review", snapshot_json, self.snapshot.snapshot_digest,
             self.snapshot.task_id, self.snapshot.step_id, self.snapshot.session_id,
             self.snapshot.skill_id, self.snapshot.skill_version, self.snapshot.manifest_digest),
        )
        self.repo.conn.execute(
            """INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("approval_review", self.snapshot.task_id, self.snapshot.step_id,
             self.snapshot.skill_id, self.snapshot.operation, self.snapshot.target_ref,
             sha256_digest(self.snapshot.target_ref), self.snapshot.parameters_digest,
             self.snapshot.data_scope_digest, EXPIRES, "pending", NOW,
             "snapshot_review", self.snapshot.snapshot_digest),
        )

    def tearDown(self):
        self.repo.close()

    def build(self, now=NOW, canonical=None):
        return build_echo_approval_review_envelope(
            self.repo, approval_id="approval_review",
            canonical_input=canonical or self.canonical, now=now,
        )

    def test_snapshot_verification_runs_inside_one_read_transaction(self):
        original = self.repo._verify_bound_approval_snapshot
        observed = []

        def verify_inside_transaction(row):
            observed.append(self.repo.conn.in_transaction)
            return original(row)

        self.repo._verify_bound_approval_snapshot = verify_inside_transaction
        envelope = self.build()
        self.assertEqual(envelope.approval_id, "approval_review")
        self.assertEqual(observed, [True])
        self.assertFalse(self.repo.conn.in_transaction)

    def test_existing_transaction_is_not_taken_over(self):
        self.repo.conn.execute("BEGIN")
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_TRANSACTION_ACTIVE"):
            self.build()
        self.assertTrue(self.repo.conn.in_transaction)
        self.repo.conn.rollback()

    def test_valid_envelope_is_exact_immutable_and_read_only(self):
        before = self.repo.conn.total_changes
        rows_before = self.repo.conn.execute("SELECT * FROM approvals").fetchall()
        envelope = self.build()
        verify_echo_approval_review_envelope(envelope)
        self.assertEqual(envelope.approval_id, "approval_review")
        self.assertEqual(envelope.preview.message, "Review this test message")
        self.assertEqual(envelope.preview.policy_decision, "approval_required")
        self.assertEqual(self.repo.conn.total_changes, before)
        self.assertEqual(self.repo.conn.execute("SELECT * FROM approvals").fetchall(), rows_before)
        with self.assertRaises(AttributeError):
            envelope.approval_status = "approved"

    def test_expired_nonpending_and_missing_approvals_fail_closed(self):
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_EXPIRED"):
            self.build("2026-12-20T13:00:00Z")
        self.repo.conn.execute("UPDATE approvals SET status='approved'")
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_NOT_PENDING"):
            self.build()
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_NOT_FOUND"):
            build_echo_approval_review_envelope(
                self.repo, approval_id="missing", canonical_input=self.canonical, now=NOW)

    def test_legacy_unbound_ticket_is_not_reviewable(self):
        self.repo.conn.execute(
            "UPDATE approvals SET snapshot_id=NULL, snapshot_digest=NULL")
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_UNBOUND"):
            self.build()

    def test_canonical_input_must_match_exact_snapshot(self):
        other = build_canonical_action_input(
            parameters={"message": "Different message"}, permissions=[],
            network_access=False, sends_data_to_external_services=False,
            external_services=[], privacy="local_only")
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_NOT_REVIEWABLE"):
            self.build(canonical=other)

    def test_snapshot_corruption_fails_closed(self):
        self.repo.conn.execute(
            "UPDATE action_snapshots SET snapshot_json='{}'")
        with self.assertRaises(StorageError):
            self.build()

    def test_approval_binding_mismatch_fails_closed(self):
        self.repo.conn.execute("UPDATE approvals SET target_ref='dry-run://other'")
        with self.assertRaises(StorageError):
            self.build()

    def test_snapshot_database_row_identity_must_match_payload(self):
        self.repo.conn.execute(
            "UPDATE action_snapshots SET session_id='session_other'")
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_UNSUPPORTED"):
            self.build()

    def test_envelope_tampering_is_rejected(self):
        envelope = self.build()
        altered = replace(envelope, expires_at="2026-12-20T14:00:00Z")
        with self.assertRaises(CoreValidationError):
            verify_echo_approval_review_envelope(altered)
        altered_preview = replace(envelope.preview, message="Altered message")
        altered = replace(envelope, preview=altered_preview)
        with self.assertRaises(CoreValidationError):
            verify_echo_approval_review_envelope(altered)

    def test_review_cannot_be_generated_before_approval_creation(self):
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_NOT_YET_VALID"):
            self.build("2026-12-20T11:59:59Z")

        envelope = self.build()
        altered = replace(envelope, generated_at="2026-12-20T11:59:59Z")
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_REVIEW_NOT_YET_VALID"):
            verify_echo_approval_review_envelope(altered)

    def test_freshness_check_accepts_unchanged_review_after_time_advances(self):
        envelope = self.build()
        verify_echo_approval_review_is_current(
            self.repo, envelope=envelope,
            canonical_input=self.canonical, now="2026-12-20T12:30:00Z",
        )

    def test_freshness_check_accepts_unchanged_review(self):
        envelope = self.build()
        verify_echo_approval_review_is_current(
            self.repo, envelope=envelope,
            canonical_input=self.canonical, now=NOW,
        )

    def test_freshness_check_rejects_changed_approval_state_and_expiry(self):
        envelope = self.build()
        self.repo.conn.execute("UPDATE approvals SET status='approved'")
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_REVIEW_STALE"):
            verify_echo_approval_review_is_current(
                self.repo, envelope=envelope,
                canonical_input=self.canonical, now=NOW,
            )

        self.repo.conn.execute(
            "UPDATE approvals SET status='pending', expires_at='2026-12-20T14:00:00Z'"
        )
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_REVIEW_STALE"):
            verify_echo_approval_review_is_current(
                self.repo, envelope=envelope,
                canonical_input=self.canonical, now=NOW,
            )

    def test_freshness_check_rejects_changed_snapshot(self):
        envelope = self.build()
        self.repo.conn.execute(
            "UPDATE action_snapshots SET session_id='session_changed'"
        )
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_REVIEW_STALE"):
            verify_echo_approval_review_is_current(
                self.repo, envelope=envelope,
                canonical_input=self.canonical, now=NOW,
            )

    def test_naive_time_is_rejected(self):
        with self.assertRaises(StorageError):
            self.build("2026-12-20T12:00:00")

    def test_verifier_normalizes_all_malformed_timestamp_failures(self):
        envelope = self.build()
        for field in ("created_at", "expires_at", "generated_at"):
            for value in ("not-a-time", "2026-12-20T12:00:00"):
                with self.subTest(field=field, value=value):
                    altered = replace(envelope, **{field: value})
                    with self.assertRaisesRegex(
                        CoreValidationError, "APPROVAL_REVIEW_TIMESTAMP_INVALID"
                    ):
                        verify_echo_approval_review_envelope(altered)


if __name__ == "__main__":
    unittest.main()
