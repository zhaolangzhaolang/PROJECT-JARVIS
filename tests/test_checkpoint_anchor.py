"""Tests for independent checkpoint anchor contract."""
import base64
import unittest

from jarvis_core.checkpoint_anchor import (
    CheckpointAnchorError,
    CheckpointAnchorStore,
    InMemoryCheckpointAnchorStore,
)


class CheckpointAnchorTests(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryCheckpointAnchorStore()
        self.public_key_b64 = base64.b64encode(bytes(range(32))).decode("ascii")

    def test_test_adapter_implements_store_contract(self):
        self.assertIsInstance(self.store, CheckpointAnchorStore)

    def test_enrollment_is_explicit_and_one_time(self):
        anchor = self.store.enroll(key_id="pinned-key", public_key_b64=self.public_key_b64)
        self.assertEqual(anchor.checkpoint_digest, None)
        with self.assertRaisesRegex(CheckpointAnchorError, "already enrolled"):
            self.store.enroll(key_id="other", public_key_b64=self.public_key_b64)


    def test_enrollment_rejects_malformed_or_wrong_length_public_key(self):
        with self.assertRaisesRegex(CheckpointAnchorError, "valid Base64"):
            self.store.enroll(key_id="pinned-key", public_key_b64="not-base64!")
        with self.assertRaisesRegex(CheckpointAnchorError, "32-byte Ed25519"):
            self.store.enroll(
                key_id="pinned-key",
                public_key_b64=base64.b64encode(b"short").decode("ascii"),
            )

    def test_advance_uses_compare_and_swap(self):
        self.store.enroll(key_id="pinned-key", public_key_b64=self.public_key_b64)
        first = "sha256:" + "a" * 64
        second = "sha256:" + "b" * 64
        self.store.advance(expected_digest=None, new_digest=first)
        with self.assertRaisesRegex(CheckpointAnchorError, "conflict"):
            self.store.advance(expected_digest=None, new_digest=second)
        current = self.store.advance(expected_digest=first, new_digest=second)
        self.assertEqual(current.checkpoint_digest, second)

    def test_advance_fails_closed_without_enrollment(self):
        with self.assertRaisesRegex(CheckpointAnchorError, "not enrolled"):
            self.store.advance(expected_digest=None, new_digest="sha256:" + "a" * 64)

    def test_malformed_digest_is_rejected(self):
        self.store.enroll(key_id="pinned-key", public_key_b64=self.public_key_b64)
        with self.assertRaisesRegex(CheckpointAnchorError, "SHA-256"):
            self.store.advance(expected_digest=None, new_digest="sha256:bad")


if __name__ == "__main__":
    unittest.main()
