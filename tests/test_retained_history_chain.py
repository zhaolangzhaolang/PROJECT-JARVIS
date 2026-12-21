import unittest

from jarvis_core.retained_history_chain import (
    RetainedHistoryChainError,
    build_retained_history_chain,
    retained_history_chain_head,
    verify_retained_history_chain,
)


class RetainedHistoryChainTests(unittest.TestCase):
    def setUp(self):
        self.payloads = [
            {"operation_id": "op-1", "status": "UNKNOWN"},
            {"operation_id": "op-1", "status": "COMMITTED"},
            {"operation_id": "op-2", "status": "NOT_SUBMITTED"},
        ]
        self.chain = build_retained_history_chain(self.payloads)

    def test_round_trip_is_deterministic(self):
        self.assertEqual(self.chain, build_retained_history_chain(self.payloads))
        self.assertTrue(verify_retained_history_chain(self.chain))

    def test_middle_deletion_is_rejected(self):
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain([self.chain[0], self.chain[2]])

    def test_reordering_is_rejected(self):
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain([self.chain[1], self.chain[0], self.chain[2]])

    def test_payload_mutation_is_rejected(self):
        changed = [dict(entry) for entry in self.chain]
        changed[1]["payload"] = {"operation_id": "op-1", "status": "CONFLICT"}
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(changed)

    def test_link_mutation_is_rejected(self):
        changed = [dict(entry) for entry in self.chain]
        changed[2]["previous_entry_digest"] = changed[0]["entry_digest"]
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(changed)

    def test_strict_sequence_types(self):
        changed = [dict(entry) for entry in self.chain]
        changed[0]["sequence"] = True
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(changed)

    def test_invalid_payloads_are_rejected(self):
        with self.assertRaises(RetainedHistoryChainError):
            build_retained_history_chain([{"not_json": float("nan")}])
        with self.assertRaises(RetainedHistoryChainError):
            build_retained_history_chain([None])

    def test_independently_pinned_head_detects_truncated_prefix(self):
        pinned_head = retained_history_chain_head(self.chain)
        self.assertTrue(verify_retained_history_chain(
            self.chain, expected_head_digest=pinned_head,
        ))
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(
                self.chain[:-1], expected_head_digest=pinned_head,
            )

    def test_wrong_pinned_head_is_rejected(self):
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(
                self.chain, expected_head_digest="sha256:" + "0" * 64,
            )

    def test_empty_chain(self):
        self.assertTrue(verify_retained_history_chain([]))

    def test_explicit_empty_pinned_head_rejects_nonempty_chain(self):
        self.assertTrue(verify_retained_history_chain([], expected_head_digest=None))
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(self.chain, expected_head_digest=None)

    def test_malformed_pinned_head_is_rejected(self):
        with self.assertRaises(RetainedHistoryChainError):
            verify_retained_history_chain(self.chain, expected_head_digest="not-a-digest")


if __name__ == "__main__":
    unittest.main()
