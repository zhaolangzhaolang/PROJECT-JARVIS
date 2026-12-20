"""Tests for snapshots derived from strict Trust Root evidence reads."""
import sqlite3
import unittest

from jarvis_core.trust_root_snapshot import (
    TrustRootSnapshotError,
    build_verified_trust_root_heads,
    build_trust_root_checkpoint_statement,
)


class FakeVerifiedRepository:
    def __init__(self, roots):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE skill_trust_roots (key_id TEXT PRIMARY KEY)")
        self.conn.executemany(
            "INSERT INTO skill_trust_roots(key_id) VALUES(?)",
            [(key,) for key in roots],
        )
        self.conn.commit()
        self.evidence = roots

    def get_skill_trust_root_evidence_v02(self, *, key_id):
        value = self.evidence[key_id]
        if isinstance(value, Exception):
            raise value
        return value


class TrustRootSnapshotTests(unittest.TestCase):
    def event(self, event_id, revision):
        return {
            "event_id": event_id,
            "event_type": "trust_root.added" if revision == 1 else "trust_root.revoked",
            "actor_id": "jarvis-core",
            "occurred_at": "2026-12-20T12:00:00Z",
            "root_revision": revision,
            "evidence": {"reason": "fixture"},
        }

    def evidence(self, key_id, revision=1):
        events = [self.event(f"{key_id}-r1", 1)]
        if revision == 2:
            events.append(self.event(f"{key_id}-r2", 2))
        return {"key_id": key_id, "root_revision": revision,
                "status": "trusted" if revision == 1 else "revoked",
                "events": events}

    def test_heads_are_sorted_and_derived_from_reader_events(self):
        repo = FakeVerifiedRepository({
            "key-b": self.evidence("key-b", 2),
            "key-a": self.evidence("key-a", 1),
        })
        heads = build_verified_trust_root_heads(repo)
        self.assertEqual([head["key_id"] for head in heads], ["key-a", "key-b"])
        self.assertEqual(heads[1]["revision"], 2)
        self.assertTrue(heads[0]["event_digest"].startswith("sha256:"))

    def test_checkpoint_statement_uses_verified_heads(self):
        repo = FakeVerifiedRepository({"key-a": self.evidence("key-a")})
        statement = build_trust_root_checkpoint_statement(
            repo, checkpoint_id="cp-1", created_at="2026-12-20T12:00:00Z",
            repository_instance_id="instance-1", previous_checkpoint_digest=None,
        )
        self.assertEqual(statement["trust_root_revision_heads"][0]["key_id"], "key-a")

    def test_incomplete_or_unsupported_history_fails_closed(self):
        repo = FakeVerifiedRepository({"key-a": {
            "key_id": "key-a", "root_revision": 2, "events": [self.event("only-r1", 1)]
        }})
        with self.assertRaisesRegex(TrustRootSnapshotError, "incomplete"):
            build_verified_trust_root_heads(repo)

    def test_reader_identity_mismatch_fails_closed(self):
        repo = FakeVerifiedRepository({"key-a": self.evidence("key-b")})
        with self.assertRaisesRegex(TrustRootSnapshotError, "mismatched identity"):
            build_verified_trust_root_heads(repo)

    def test_snapshot_uses_read_transaction_without_dml(self):
        repo = FakeVerifiedRepository({"key-a": self.evidence("key-a")})
        statements = []
        repo.conn.set_trace_callback(statements.append)
        build_verified_trust_root_heads(repo)
        normalized = [statement.strip().upper() for statement in statements]
        self.assertTrue(any(statement == "BEGIN" for statement in normalized))
        self.assertTrue(any(statement == "COMMIT" for statement in normalized))
        self.assertFalse(any(statement.startswith(("INSERT ", "UPDATE ", "DELETE ", "REPLACE ")) for statement in normalized))

    def test_active_repository_transaction_is_rejected(self):
        repo = FakeVerifiedRepository({"key-a": self.evidence("key-a")})
        repo.conn.execute("BEGIN")
        with self.assertRaisesRegex(TrustRootSnapshotError, "active transaction"):
            build_verified_trust_root_heads(repo)
        repo.conn.rollback()

    def test_reader_rejection_fails_closed(self):
        repo = FakeVerifiedRepository({"key-a": RuntimeError("reader rejected evidence")})
        with self.assertRaisesRegex(TrustRootSnapshotError, "evidence rejected"):
            build_verified_trust_root_heads(repo)


if __name__ == "__main__":
    unittest.main()
