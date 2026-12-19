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
from jarvis_core.sqlite_store import Migration, apply_migrations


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

if __name__ == "__main__":
    unittest.main()
