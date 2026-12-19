"""Tests for the Core-internal first-owner enrollment transaction."""
import base64
import sqlite3
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.key_vault import InMemoryKeyVault, KeyVaultError
from jarvis_core.owner_enrollment import (
    OwnerEnrollmentCoordinator, OwnerEnrollmentError,
)
from jarvis_core.owner_identity import owner_key_fingerprint
from jarvis_core.sqlite_store import (
    Migration, SQLiteTaskRepository, StorageError, apply_migrations,
)


class ConfirmingLocalGate:
    def __init__(self, confirmed=True):
        self.confirmed = confirmed
        self.seen_fingerprints = []

    def confirm_owner_fingerprint(self, fingerprint):
        self.seen_fingerprints.append(fingerprint)
        return self.confirmed


class CorruptReadbackVault(InMemoryKeyVault):
    def load_private_key(self, owner_fingerprint):
        super().load_private_key(owner_fingerprint)
        return b"\x00" * 32


class FailingWriteVault(InMemoryKeyVault):
    def store_private_key(self, owner_fingerprint, private_key):
        raise KeyVaultError("KEY_VAULT_API_FAILURE:write:5")


class OwnerEnrollmentTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        names = [
            "001_initial_schema", "002_execution_outbox", "003_core_registry",
            "004_action_snapshots", "005_execution_capabilities",
            "006_skill_provenance", "007_trust_root_revocation",
            "008_skill_owner_reviews", "009_owner_identity",
        ]
        migrations = [
            Migration(i, f"{name}.sql",
                      (root / "database" / f"{name}.sql").read_text(encoding="utf-8"))
            for i, name in enumerate(names, 1)
        ]
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        apply_migrations(self.conn, migrations)
        self.repo = SQLiteTaskRepository(self.conn)

    def tearDown(self):
        self.conn.close()

    def make_coordinator(self, vault=None, gate=None):
        return OwnerEnrollmentCoordinator(
            repository=self.repo,
            key_vault=vault or InMemoryKeyVault(),
            local_gate=gate or ConfirmingLocalGate(),
            clock=lambda: "2026-12-20T12:00:00Z",
        )

    def test_first_owner_enrollment_stores_private_key_and_audits_only_public_identity(self):
        vault = InMemoryKeyVault()
        gate = ConfirmingLocalGate()
        result = self.make_coordinator(vault, gate).enroll_first_owner()

        self.assertTrue(result.owner_id.startswith("owner-"))
        self.assertRegex(result.key_fingerprint, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(gate.seen_fingerprints, [result.key_fingerprint])
        private_key = vault.load_private_key(result.key_fingerprint)
        self.assertEqual(len(private_key), 32)

        owner = self.conn.execute(
            "SELECT * FROM core_owner_identities WHERE owner_id=?",
            (result.owner_id,),
        ).fetchone()
        self.assertEqual(owner["key_fingerprint"], result.key_fingerprint)
        self.assertEqual(owner["status"], "active")
        self.assertNotIn(base64.b64encode(private_key).decode("ascii"), str(dict(owner)))

        audit = self.conn.execute(
            "SELECT * FROM audit_events WHERE action='owner.identity.enroll'"
        ).fetchone()
        self.assertIsNotNone(audit)
        self.assertEqual(audit["actor_type"], "core")
        self.assertEqual(audit["actor_id"], "jarvis-core")
        self.assertEqual(audit["target_ref"],
                         f"owner:{result.owner_id}#fingerprint:{result.key_fingerprint}")
        self.assertNotIn(base64.b64encode(private_key).decode("ascii"), str(dict(audit)))

    def test_local_confirmation_rejection_cleans_vault_and_registers_nothing(self):
        vault = InMemoryKeyVault()
        gate = ConfirmingLocalGate(confirmed=False)
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_ENROLLMENT_NOT_CONFIRMED"):
            self.make_coordinator(vault, gate).enroll_first_owner()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM core_owner_identities"
        ).fetchone()[0], 0)
        self.assertEqual(vault._items, {})

    def test_vault_readback_mismatch_cleans_credential_and_fails_closed(self):
        vault = CorruptReadbackVault()
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_KEY_VAULT_READBACK_MISMATCH"):
            self.make_coordinator(vault).enroll_first_owner()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM core_owner_identities"
        ).fetchone()[0], 0)
        self.assertEqual(vault._items, {})

    def test_vault_write_failure_never_registers_identity(self):
        vault = FailingWriteVault()
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_API_FAILURE"):
            self.make_coordinator(vault).enroll_first_owner()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM core_owner_identities"
        ).fetchone()[0], 0)

    def test_audit_failure_rolls_back_identity_and_compensates_vault(self):
        vault = InMemoryKeyVault()
        def fail_audit(_audit):
            raise RuntimeError("simulated audit storage failure")
        self.repo._insert_audit = fail_audit
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_ENROLLMENT_FAILED"):
            self.make_coordinator(vault).enroll_first_owner()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM core_owner_identities"
        ).fetchone()[0], 0)
        self.assertEqual(vault._items, {})

    def test_existing_revoked_owner_permanently_blocks_first_run_enrollment(self):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        public_b64 = base64.b64encode(public).decode("ascii")
        fingerprint = owner_key_fingerprint(public_b64)
        self.conn.execute(
            """INSERT INTO core_owner_identities
               (owner_id,algorithm,public_key_b64,key_fingerprint,status,
                created_at,created_by,revoked_at,revoked_by)
               VALUES('old-owner','ed25519',?,?,'revoked',
                      '2026-12-20T10:00:00Z','bootstrap',
                      '2026-12-20T11:00:00Z','recovery')""",
            (public_b64, fingerprint),
        )
        vault = InMemoryKeyVault()
        with self.assertRaisesRegex(StorageError, "OWNER_ALREADY_INITIALIZED"):
            self.make_coordinator(vault).enroll_first_owner()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM core_owner_identities"
        ).fetchone()[0], 1)
        self.assertEqual(vault._items, {})

    def test_failed_vault_cleanup_is_reported_with_fingerprint(self):
        class CleanupFailVault(InMemoryKeyVault):
            def delete_private_key(self, owner_fingerprint):
                raise KeyVaultError("KEY_VAULT_API_FAILURE:delete:5")
        vault = CleanupFailVault()
        gate = ConfirmingLocalGate(confirmed=False)
        with self.assertRaisesRegex(OwnerEnrollmentError, "OWNER_ENROLLMENT_CLEANUP_REQUIRED"):
            self.make_coordinator(vault, gate).enroll_first_owner()
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM core_owner_identities"
        ).fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
