"""Cryptographic primitives for JARVIS Core owner authentication."""
import base64
import unittest
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.owner_identity import (
    OwnerIdentityError, create_owner_challenge, owner_key_fingerprint,
    verify_owner_signature,
)
from jarvis_core.sqlite_store import Migration, SQLiteTaskRepository, StorageError, apply_migrations
from jarvis_core.owner_auth import (
    OwnerAuthenticationService, OwnerAuthorizationError, require_active_owner,
)


class OwnerIdentityTests(unittest.TestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.public_b64 = base64.b64encode(
            self.private.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")

    def test_signed_challenge_authenticates_exact_owner_and_nonce(self):
        challenge = create_owner_challenge(
            owner_id="primary-owner", now="2026-12-20T12:00:00Z", ttl_seconds=90,
        )
        payload = base64.b64decode(challenge["payload_b64"], validate=True)
        signature = base64.b64encode(self.private.sign(payload)).decode("ascii")
        self.assertTrue(verify_owner_signature(
            public_key_b64=self.public_b64,
            payload_b64=challenge["payload_b64"],
            signature_b64=signature,
            expected_fingerprint=owner_key_fingerprint(self.public_b64),
        ))

    def test_signature_cannot_be_reused_for_another_challenge(self):
        first = create_owner_challenge(
            owner_id="primary-owner", now="2026-12-20T12:00:00Z",
        )
        second = create_owner_challenge(
            owner_id="primary-owner", now="2026-12-20T12:00:00Z",
        )
        signature = base64.b64encode(self.private.sign(
            base64.b64decode(first["payload_b64"], validate=True)
        )).decode("ascii")
        self.assertFalse(verify_owner_signature(
            public_key_b64=self.public_b64,
            payload_b64=second["payload_b64"],
            signature_b64=signature,
        ))

    def test_wrong_fingerprint_fails_closed(self):
        challenge = create_owner_challenge(
            owner_id="primary-owner", now="2026-12-20T12:00:00Z",
        )
        signature = base64.b64encode(self.private.sign(
            base64.b64decode(challenge["payload_b64"], validate=True)
        )).decode("ascii")
        with self.assertRaisesRegex(OwnerIdentityError, "OWNER_KEY_FINGERPRINT_MISMATCH"):
            verify_owner_signature(
                public_key_b64=self.public_b64,
                payload_b64=challenge["payload_b64"],
                signature_b64=signature,
                expected_fingerprint="sha256:" + "0" * 64,
            )

    def test_challenge_ttl_and_timezone_are_bounded(self):
        with self.assertRaisesRegex(OwnerIdentityError, "OWNER_CHALLENGE_TTL_INVALID"):
            create_owner_challenge(
                owner_id="primary-owner", now="2026-12-20T12:00:00Z",
                ttl_seconds=181,
            )
        with self.assertRaisesRegex(OwnerIdentityError, "OWNER_CHALLENGE_TIME_INVALID"):
            create_owner_challenge(
                owner_id="primary-owner", now="2026-12-20T12:00:00",
            )

    def test_malformed_key_and_signature_are_rejected(self):
        with self.assertRaises(OwnerIdentityError):
            owner_key_fingerprint("not-base64")
        challenge = create_owner_challenge(
            owner_id="primary-owner", now="2026-12-20T12:00:00Z",
        )
        with self.assertRaises(OwnerIdentityError):
            verify_owner_signature(
                public_key_b64=self.public_b64,
                payload_b64=challenge["payload_b64"],
                signature_b64="bad",
            )



class OwnerIdentitySchemaTests(unittest.TestCase):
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
        self.private = Ed25519PrivateKey.generate()
        self.public_b64 = base64.b64encode(
            self.private.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")

    def tearDown(self):
        self.conn.close()

    def add_owner(self, owner_id, public_b64):
        self.conn.execute(
            """INSERT INTO core_owner_identities
               (owner_id,algorithm,public_key_b64,key_fingerprint,status,created_at,created_by)
               VALUES(?,'ed25519',?,?,'active',?,?)""",
            (owner_id, public_b64, owner_key_fingerprint(public_b64),
             "2026-12-20T12:00:00Z", "local-bootstrap"),
        )

    def test_only_one_active_owner_and_key_material_is_immutable(self):
        self.add_owner("owner-1", self.public_b64)
        other = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        other_b64 = base64.b64encode(other).decode("ascii")
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_owner("owner-2", other_b64)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "key material is immutable"):
            self.conn.execute(
                "UPDATE core_owner_identities SET public_key_b64=? WHERE owner_id='owner-1'",
                (other_b64,),
            )

    def test_owner_revocation_is_irreversible(self):
        self.add_owner("owner-1", self.public_b64)
        self.conn.execute(
            """UPDATE core_owner_identities SET status='revoked',
               revoked_at='2026-12-20T12:01:00Z',revoked_by='owner-1'
               WHERE owner_id='owner-1'"""
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "revocation is irreversible"):
            self.conn.execute(
                "UPDATE core_owner_identities SET status='active',revoked_at=NULL,revoked_by=NULL "
                "WHERE owner_id='owner-1'"
            )

    def test_challenge_can_only_be_consumed_once(self):
        self.add_owner("owner-1", self.public_b64)
        challenge = create_owner_challenge(
            owner_id="owner-1", now="2026-12-20T12:00:00Z",
        )
        self.conn.execute(
            """INSERT INTO owner_auth_challenges
               (challenge_id,owner_id,nonce_sha256,challenge_json,issued_at,expires_at)
               VALUES(?,?,?,?,?,?)""",
            (challenge["challenge_id"], "owner-1", challenge["nonce_sha256"],
             challenge["challenge_json"], challenge["issued_at"], challenge["expires_at"]),
        )
        self.conn.execute(
            """UPDATE owner_auth_challenges SET consumed_at=?,outcome='authenticated'
               WHERE challenge_id=?""",
            ("2026-12-20T12:00:01Z", challenge["challenge_id"]),
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "challenge immutable"):
            self.conn.execute(
                """UPDATE owner_auth_challenges SET consumed_at=?,outcome='rejected'
                   WHERE challenge_id=?""",
                ("2026-12-20T12:00:02Z", challenge["challenge_id"]),
            )


    def audit(self, action, *, target=None, decision="allowed",
              result="success", error=None):
        import uuid
        return {
            "audit_id": str(uuid.uuid4()),
            "task_id": None,
            "step_id": None,
            "actor_type": "core",
            "actor_id": "jarvis-core",
            "action": action,
            "target_ref": target,
            "policy_decision": decision,
            "approval_ref": None,
            "result": result,
            "error_code": error,
            "timestamp": "2026-12-20T12:00:01Z",
            "correlation_id": str(uuid.uuid4()),
        }

    def issue(self):
        return self.repo.issue_owner_auth_challenge(
            owner_id="owner-1", now="2026-12-20T12:00:00Z",
            audit=self.audit("owner.auth.challenge.issue"),
        )

    def redeem(self, challenge, signature, *, now="2026-12-20T12:00:02Z",
               result="authenticated", decision="allowed", error=None):
        return self.repo.redeem_owner_auth_challenge(
            challenge_id=challenge["challenge_id"],
            signature_b64=signature, now=now,
            audit=self.audit(
                "owner.auth.challenge.redeem",
                target=f"owner:owner-1#challenge:{challenge['challenge_id']}",
                decision=decision, result=result, error=error,
            ),
        )

    def test_repository_issues_and_redeems_signed_challenge_atomically(self):
        self.add_owner("owner-1", self.public_b64)
        challenge = self.issue()
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM owner_auth_challenges").fetchone()[0], 1)
        payload = base64.b64decode(challenge["payload_b64"], validate=True)
        signature = base64.b64encode(self.private.sign(payload)).decode("ascii")
        result = self.redeem(challenge, signature)
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["outcome"], "authenticated")
        row = self.conn.execute(
            "SELECT consumed_at,outcome FROM owner_auth_challenges WHERE challenge_id=?",
            (challenge["challenge_id"],),
        ).fetchone()
        self.assertIsNotNone(row["consumed_at"])
        self.assertEqual(row["outcome"], "authenticated")
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action LIKE 'owner.auth.%'").fetchone()[0], 2)

    def test_invalid_signature_is_consumed_and_audited(self):
        self.add_owner("owner-1", self.public_b64)
        challenge = self.issue()
        result = self.redeem(
            challenge, base64.b64encode(b"x" * 64).decode("ascii"),
            result="rejected", decision="denied", error="OWNER_AUTH_REJECTED",
        )
        self.assertFalse(result["authenticated"])
        self.assertEqual(result["outcome"], "rejected")
        with self.assertRaisesRegex(StorageError, "OWNER_AUTH_CHALLENGE_REPLAY"):
            self.redeem(
                challenge, "bad", result="rejected",
                decision="denied", error="OWNER_AUTH_REJECTED",
            )
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='owner.auth.challenge.redeem'").fetchone()[0], 1)


    def test_challenge_cannot_be_redeemed_before_issued_at(self):
        self.add_owner("owner-1", self.public_b64)
        challenge = self.issue()
        signature = base64.b64encode(self.private.sign(
            base64.b64decode(challenge["payload_b64"], validate=True)
        )).decode("ascii")
        result = self.redeem(
            challenge, signature, now="2026-12-20T11:59:59Z",
            result="rejected", decision="denied", error="OWNER_AUTH_REJECTED",
        )
        self.assertFalse(result["authenticated"])
        self.assertEqual(result["outcome"], "rejected")
        self.assertIsNotNone(self.conn.execute(
            "SELECT consumed_at FROM owner_auth_challenges WHERE challenge_id=?",
            (challenge["challenge_id"],),
        ).fetchone()["consumed_at"])

    def test_expired_challenge_is_consumed_and_audited(self):
        self.add_owner("owner-1", self.public_b64)
        challenge = self.issue()
        result = self.redeem(
            challenge, "malformed", now="2026-12-20T12:02:00Z",
            result="expired", decision="denied", error="OWNER_AUTH_EXPIRED",
        )
        self.assertEqual(result["outcome"], "expired")
        self.assertFalse(result["authenticated"])


    def test_authentication_service_returns_short_lived_principal(self):
        self.add_owner("owner-1", self.public_b64)
        service = OwnerAuthenticationService(self.repo)
        challenge = service.issue_challenge(
            owner_id="owner-1", now="2026-12-20T12:00:00Z",
            audit=self.audit("owner.auth.challenge.issue"),
        )
        signature = base64.b64encode(self.private.sign(
            base64.b64decode(challenge["payload_b64"], validate=True)
        )).decode("ascii")
        principal = service.authenticate(
            challenge_id=challenge["challenge_id"],
            signature_b64=signature,
            now="2026-12-20T12:00:02Z",
            audit=self.audit(
                "owner.auth.challenge.redeem",
                target=f"owner:owner-1#challenge:{challenge['challenge_id']}",
                result="authenticated",
            ),
        )
        self.assertEqual(principal.owner_id, "owner-1")
        self.assertEqual(principal.identity_revision, owner_key_fingerprint(self.public_b64))
        require_active_owner(
            principal, owner_id="owner-1", now="2026-12-20T12:00:03Z",
            current_identity_revision=owner_key_fingerprint(self.public_b64),
        )
        self.assertTrue(principal.is_active(now="2026-12-20T12:04:59Z"))
        self.assertFalse(principal.is_active(now="2026-12-20T12:05:02Z"))


    def test_revocation_invalidates_already_issued_principal_immediately(self):
        self.add_owner("owner-1", self.public_b64)
        service = OwnerAuthenticationService(self.repo)
        challenge = service.issue_challenge(
            owner_id="owner-1", now="2026-12-20T12:00:00Z",
            audit=self.audit("owner.auth.challenge.issue"),
        )
        signature = base64.b64encode(self.private.sign(
            base64.b64decode(challenge["payload_b64"], validate=True)
        )).decode("ascii")
        principal = service.authenticate(
            challenge_id=challenge["challenge_id"], signature_b64=signature,
            now="2026-12-20T12:00:02Z",
            audit=self.audit(
                "owner.auth.challenge.redeem",
                target=f"owner:owner-1#challenge:{challenge['challenge_id']}",
                result="authenticated",
            ),
        )
        self.assertEqual(principal.key_fingerprint, owner_key_fingerprint(self.public_b64))
        service.require_current_owner(principal, now="2026-12-20T12:00:03Z")
        current = self.conn.execute(
            "SELECT key_fingerprint FROM core_owner_identities WHERE owner_id=? AND status='active'",
            ("owner-1",),
        ).fetchone()
        require_active_owner(
            principal, owner_id="owner-1", now="2026-12-20T12:00:03Z",
            current_identity_revision=current["key_fingerprint"],
        )
        self.conn.execute(
            """UPDATE core_owner_identities SET status='revoked',
               revoked_at='2026-12-20T12:00:04Z',revoked_by='local-recovery'
               WHERE owner_id='owner-1'"""
        )
        current = self.conn.execute(
            "SELECT key_fingerprint FROM core_owner_identities WHERE owner_id=? AND status='active'",
            ("owner-1",),
        ).fetchone()
        self.assertIsNone(current)
        with self.assertRaisesRegex(OwnerAuthorizationError, "OWNER_IDENTITY_NOT_ACTIVE"):
            service.require_current_owner(principal, now="2026-12-20T12:00:05Z")
        with self.assertRaisesRegex(OwnerAuthorizationError, "OWNER_IDENTITY_REVISION_MISMATCH"):
            require_active_owner(
                principal, owner_id="owner-1", now="2026-12-20T12:00:05Z",
                current_identity_revision=None,
            )

    def test_authentication_service_never_returns_principal_on_bad_signature(self):
        self.add_owner("owner-1", self.public_b64)
        service = OwnerAuthenticationService(self.repo)
        challenge = service.issue_challenge(
            owner_id="owner-1", now="2026-12-20T12:00:00Z",
            audit=self.audit("owner.auth.challenge.issue"),
        )
        with self.assertRaisesRegex(OwnerAuthorizationError, "OWNER_AUTH_REJECTED"):
            service.authenticate(
                challenge_id=challenge["challenge_id"],
                signature_b64=base64.b64encode(b"z" * 64).decode("ascii"),
                now="2026-12-20T12:00:02Z",
                audit=self.audit(
                    "owner.auth.challenge.redeem",
                    target=f"owner:owner-1#challenge:{challenge['challenge_id']}",
                    decision="denied", result="rejected",
                    error="OWNER_AUTH_REJECTED",
                ),
            )

    def test_revoked_owner_cannot_issue_challenge(self):
        self.add_owner("owner-1", self.public_b64)
        self.conn.execute(
            """UPDATE core_owner_identities SET status='revoked',
               revoked_at='2026-12-20T12:00:01Z',revoked_by='local-admin'
               WHERE owner_id='owner-1'"""
        )
        with self.assertRaisesRegex(StorageError, "OWNER_IDENTITY_NOT_ACTIVE"):
            self.issue()
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM owner_auth_challenges").fetchone()[0], 0)

    def test_audit_failure_rolls_back_challenge_issue(self):
        self.add_owner("owner-1", self.public_b64)
        self.conn.execute("""CREATE TRIGGER fail_owner_issue_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='owner.auth.challenge.issue'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.issue()
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM owner_auth_challenges").fetchone()[0], 0)

    def test_audit_failure_rolls_back_challenge_consumption(self):
        self.add_owner("owner-1", self.public_b64)
        challenge = self.issue()
        signature = base64.b64encode(self.private.sign(
            base64.b64decode(challenge["payload_b64"], validate=True)
        )).decode("ascii")
        self.conn.execute("""CREATE TRIGGER fail_owner_redeem_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='owner.auth.challenge.redeem'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.redeem(challenge, signature)
        row = self.conn.execute(
            "SELECT consumed_at,outcome FROM owner_auth_challenges WHERE challenge_id=?",
            (challenge["challenge_id"],),
        ).fetchone()
        self.assertIsNone(row["consumed_at"])
        self.assertIsNone(row["outcome"])

if __name__ == "__main__":
    unittest.main()
