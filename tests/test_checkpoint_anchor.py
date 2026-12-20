"""Tests for independent checkpoint anchor contract."""
import base64
import threading
import unittest

from jarvis_core.checkpoint_anchor import (
    CheckpointAnchorError,
    CheckpointAnchorStore,
    InMemoryCheckpointAnchorStore,
)


    def test_anchor_record_rejects_invalid_generation_values(self):
        from jarvis_core.checkpoint_anchor import CheckpointAnchor

        for generation in (0, -1, True, False, 1.0, "1", None):
            with self.subTest(generation=generation):
                with self.assertRaisesRegex(CheckpointAnchorError, "positive integer"):
                    CheckpointAnchor(
                        key_id="pinned-key",
                        public_key_b64=self.public_key_b64,
                        checkpoint_digest=None,
                        generation=generation,
                    )

    def test_anchor_record_rejects_malformed_checkpoint_digest(self):
        from jarvis_core.checkpoint_anchor import CheckpointAnchor

        with self.assertRaisesRegex(CheckpointAnchorError, "SHA-256"):
            CheckpointAnchor(
                key_id="pinned-key",
                public_key_b64=self.public_key_b64,
                checkpoint_digest="not-a-digest",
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
        self.assertEqual(self.store.read(), anchor)
        replacement_key = base64.b64encode(bytes(reversed(range(32)))).decode("ascii")
        with self.assertRaisesRegex(CheckpointAnchorError, "already enrolled"):
            self.store.enroll(key_id="pinned-key", public_key_b64=replacement_key)
        self.assertEqual(self.store.read(), anchor)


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


    def test_concurrent_compare_and_swap_allows_exactly_one_writer(self):
        self.store.enroll(key_id="pinned-key", public_key_b64=self.public_key_b64)
        first = "sha256:" + "a" * 64
        candidates = ["sha256:" + "b" * 64, "sha256:" + "c" * 64]
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()

        def advance(candidate):
            barrier.wait()
            try:
                self.store.advance(expected_digest=first, new_digest=candidate)
                result = "success"
            except CheckpointAnchorError:
                result = "conflict"
            with outcome_lock:
                outcomes.append((result, candidate))

        self.store.advance(expected_digest=None, new_digest=first)
        threads = [threading.Thread(target=advance, args=(candidate,)) for candidate in candidates]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual([result for result, _ in outcomes].count("success"), 1)
        self.assertEqual([result for result, _ in outcomes].count("conflict"), 1)
        winning_digest = next(candidate for result, candidate in outcomes if result == "success")
        self.assertEqual(self.store.read().checkpoint_digest, winning_digest)

    def test_failed_advance_preserves_anchor_state(self):
        enrolled = self.store.enroll(key_id="pinned-key", public_key_b64=self.public_key_b64)
        first = "sha256:" + "a" * 64
        self.store.advance(expected_digest=None, new_digest=first)
        before = self.store.read()
        with self.assertRaisesRegex(CheckpointAnchorError, "conflict"):
            self.store.advance(expected_digest=None, new_digest="sha256:" + "b" * 64)
        self.assertEqual(self.store.read(), before)
        with self.assertRaisesRegex(CheckpointAnchorError, "SHA-256"):
            self.store.advance(expected_digest=first, new_digest="invalid")
        self.assertEqual(self.store.read(), before)
        self.assertEqual(enrolled.key_id, self.store.read().key_id)

    def test_advance_fails_closed_without_enrollment(self):
        with self.assertRaisesRegex(CheckpointAnchorError, "not enrolled"):
            self.store.advance(expected_digest=None, new_digest="sha256:" + "a" * 64)

    def test_malformed_digest_is_rejected(self):
        self.store.enroll(key_id="pinned-key", public_key_b64=self.public_key_b64)
        with self.assertRaisesRegex(CheckpointAnchorError, "SHA-256"):
            self.store.advance(expected_digest=None, new_digest="sha256:bad")
        with self.assertRaisesRegex(CheckpointAnchorError, "expected_digest"):
            self.store.advance(expected_digest="sha256:bad", new_digest="sha256:" + "a" * 64)
        self.assertIsNone(self.store.read().checkpoint_digest)


    def test_generation_bound_rotation_replaces_pin_and_advances_generation(self):
        old = self.store.enroll(key_id="old-key", public_key_b64=self.public_key_b64)
        prior = "sha256:" + "a" * 64
        transition = "sha256:" + "b" * 64
        self.store.advance(expected_digest=None, new_digest=prior)
        successor_key = base64.b64encode(bytes(reversed(range(32)))).decode("ascii")
        rotated = self.store.rotate_key(
            expected_generation=old.generation,
            expected_key_id=old.key_id,
            expected_public_key_b64=old.public_key_b64,
            expected_digest=prior,
            new_key_id="new-key",
            new_public_key_b64=successor_key,
            transition_checkpoint_digest=transition,
        )
        self.assertEqual(rotated.generation, old.generation + 1)
        self.assertEqual(rotated.key_id, "new-key")
        self.assertEqual(rotated.public_key_b64, successor_key)
        self.assertEqual(rotated.checkpoint_digest, transition)
        advanced = self.store.advance(expected_digest=transition, new_digest="sha256:" + "c" * 64)
        self.assertEqual(advanced.generation, rotated.generation)

    def test_generation_bound_rotation_rejects_stale_or_substituted_anchor_without_mutation(self):
        old = self.store.enroll(key_id="old-key", public_key_b64=self.public_key_b64)
        prior = "sha256:" + "a" * 64
        self.store.advance(expected_digest=None, new_digest=prior)
        successor_key = base64.b64encode(bytes(reversed(range(32)))).decode("ascii")
        before = self.store.read()
        with self.assertRaisesRegex(CheckpointAnchorError, "generation-bound"):
            self.store.rotate_key(
                expected_generation=old.generation + 1,
                expected_key_id=old.key_id,
                expected_public_key_b64=old.public_key_b64,
                expected_digest=prior,
                new_key_id="new-key",
                new_public_key_b64=successor_key,
                transition_checkpoint_digest="sha256:" + "b" * 64,
            )
        with self.assertRaisesRegex(CheckpointAnchorError, "generation-bound"):
            self.store.rotate_key(
                expected_generation=old.generation,
                expected_key_id=old.key_id,
                expected_public_key_b64=old.public_key_b64,
                expected_digest="sha256:" + "d" * 64,
                new_key_id="new-key",
                new_public_key_b64=successor_key,
                transition_checkpoint_digest="sha256:" + "b" * 64,
            )
        self.assertEqual(self.store.read(), before)

    def test_generation_bound_rotation_rejects_same_key_or_invalid_successor(self):
        old = self.store.enroll(key_id="old-key", public_key_b64=self.public_key_b64)
        with self.assertRaisesRegex(CheckpointAnchorError, "distinct key ID"):
            self.store.rotate_key(
                expected_generation=old.generation,
                expected_key_id=old.key_id,
                expected_public_key_b64=old.public_key_b64,
                expected_digest=None,
                new_key_id=old.key_id,
                new_public_key_b64=base64.b64encode(bytes(reversed(range(32)))).decode("ascii"),
                transition_checkpoint_digest="sha256:" + "b" * 64,
            )
        with self.assertRaisesRegex(CheckpointAnchorError, "canonical 32-byte"):
            self.store.rotate_key(
                expected_generation=old.generation,
                expected_key_id=old.key_id,
                expected_public_key_b64=old.public_key_b64,
                expected_digest=None,
                new_key_id="new-key",
                new_public_key_b64=base64.b64encode(b"short").decode("ascii"),
                transition_checkpoint_digest="sha256:" + "b" * 64,
            )
        self.assertEqual(self.store.read(), old)


    def test_concurrent_rotation_from_same_generation_allows_exactly_one_handoff(self):
        old = self.store.enroll(key_id="old-key", public_key_b64=self.public_key_b64)
        prior = "sha256:" + "a" * 64
        self.store.advance(expected_digest=None, new_digest=prior)
        candidates = [
            ("new-key-a", base64.b64encode(bytes(range(32, 64))).decode("ascii"),
             "sha256:" + "b" * 64),
            ("new-key-b", base64.b64encode(bytes(range(64, 96))).decode("ascii"),
             "sha256:" + "c" * 64),
        ]
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()

        def rotate(candidate):
            key_id, public_key, digest = candidate
            barrier.wait()
            try:
                self.store.rotate_key(
                    expected_generation=old.generation,
                    expected_key_id=old.key_id,
                    expected_public_key_b64=old.public_key_b64,
                    expected_digest=prior,
                    new_key_id=key_id,
                    new_public_key_b64=public_key,
                    transition_checkpoint_digest=digest,
                )
                result = "success"
            except CheckpointAnchorError:
                result = "conflict"
            with outcome_lock:
                outcomes.append((result, candidate))

        threads = [threading.Thread(target=rotate, args=(candidate,)) for candidate in candidates]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual([result for result, _ in outcomes].count("success"), 1)
        self.assertEqual([result for result, _ in outcomes].count("conflict"), 1)
        winner = next(candidate for result, candidate in outcomes if result == "success")
        anchor = self.store.read()
        self.assertEqual(anchor.generation, old.generation + 1)
        self.assertEqual(anchor.key_id, winner[0])
        self.assertEqual(anchor.public_key_b64, winner[1])
        self.assertEqual(anchor.checkpoint_digest, winner[2])

    def test_rotation_and_checkpoint_advance_racing_on_same_anchor_cannot_mix_state(self):
        old = self.store.enroll(key_id="old-key", public_key_b64=self.public_key_b64)
        prior = "sha256:" + "a" * 64
        self.store.advance(expected_digest=None, new_digest=prior)
        successor_key = base64.b64encode(bytes(reversed(range(32)))).decode("ascii")
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()
        rotated_digest = "sha256:" + "b" * 64
        advanced_digest = "sha256:" + "c" * 64

        def rotate():
            barrier.wait()
            try:
                self.store.rotate_key(
                    expected_generation=old.generation,
                    expected_key_id=old.key_id,
                    expected_public_key_b64=old.public_key_b64,
                    expected_digest=prior,
                    new_key_id="new-key",
                    new_public_key_b64=successor_key,
                    transition_checkpoint_digest=rotated_digest,
                )
                result = "rotation-success"
            except CheckpointAnchorError:
                result = "rotation-conflict"
            with outcome_lock:
                outcomes.append(result)

        def advance():
            barrier.wait()
            try:
                self.store.advance(expected_digest=prior, new_digest=advanced_digest)
                result = "advance-success"
            except CheckpointAnchorError:
                result = "advance-conflict"
            with outcome_lock:
                outcomes.append(result)

        threads = [threading.Thread(target=rotate), threading.Thread(target=advance)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sum(item.endswith("success") for item in outcomes), 1)
        anchor = self.store.read()
        if "rotation-success" in outcomes:
            self.assertEqual(anchor.generation, old.generation + 1)
            self.assertEqual(anchor.key_id, "new-key")
            self.assertEqual(anchor.public_key_b64, successor_key)
            self.assertEqual(anchor.checkpoint_digest, rotated_digest)
        else:
            self.assertIn("advance-success", outcomes)
            self.assertEqual(anchor.generation, old.generation)
            self.assertEqual(anchor.key_id, old.key_id)
            self.assertEqual(anchor.public_key_b64, old.public_key_b64)
            self.assertEqual(anchor.checkpoint_digest, advanced_digest)


if __name__ == "__main__":
    unittest.main()
