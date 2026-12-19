"""Cryptographic primitives for JARVIS Core owner authentication."""
import base64
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.owner_identity import (
    OwnerIdentityError, create_owner_challenge, owner_key_fingerprint,
    verify_owner_signature,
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


if __name__ == "__main__":
    unittest.main()
