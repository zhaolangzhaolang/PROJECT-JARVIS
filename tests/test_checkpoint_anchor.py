"""Tests for independent checkpoint anchor contract."""
import unittest

from jarvis_core.checkpoint_anchor import (
    CheckpointAnchorError,
    CheckpointAnchorStore,
    InMemoryCheckpointAnchorStore,
)


class CheckpointAnchorTests(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryCheckpointAnchorStore()

    def test_test_adapter_implements_store_contract(self):
        self.assertIsInstance(self.store, CheckpointAnchorStore)

    def test_enrollment_is_explicit_and_one_time(self):
        anchor = self.store.enroll(key_id="pinned-key", public_key_b64="cHVibGlj")
        self.assertEqual(anchor.checkpoint_digest, None)
        with self.assertRaisesRegex(CheckpointAnchorError, "already enrolled"):
            self.store.enroll(key_id="other", public_key_b64="b3RoZXI")

    def test_advance_uses_compare_and_swap(self):
        self.store.enroll(key_id="pinned-key", public_key_b64="cHVibGlj")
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
        self.store.enroll(key_id="pinned-key", public_key_b64="cHVibGlj")
        with self.assertRaisesRegex(CheckpointAnchorError, "SHA-256"):
            self.store.advance(expected_digest=None, new_digest="sha256:bad")


if __name__ == "__main__":
    unittest.main()
