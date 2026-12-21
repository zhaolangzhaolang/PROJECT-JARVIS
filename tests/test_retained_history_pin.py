import unittest

from jarvis_core.monotonic_reference import (
    MonotonicReference,
    ReferenceConflict,
    reference_record_digest,
)
from jarvis_core.retained_history_chain import build_retained_history_chain, retained_history_chain_head
from jarvis_core.retained_history_pin import (
    plan_retained_history_pin_advance,
    retained_history_reference_scope_id,
)


class RetainedHistoryPinPlanTests(unittest.TestCase):
    def setUp(self):
        self.reference = MonotonicReference(
            repository_instance_id=retained_history_reference_scope_id("repo-1", "op-1"),
            generation=4,
            head_sequence=0,
            head_digest=None,
            key_id="anchor-key",
            key_fingerprint="anchor-fingerprint",
        )
        self.chain = build_retained_history_chain([
            {"operation_id": "op-1", "status": "UNKNOWN"},
            {"operation_id": "op-1", "status": "COMMITTED"},
        ])
        self.export = {
            "schema_version": "0.1",
            "repository_instance_id": "repo-1",
            "operation_id": "op-1",
            "request_digest": "sha256:" + "a" * 64,
            "chain": self.chain,
            "head_digest": retained_history_chain_head(self.chain),
        }

    def test_plan_can_advance_from_explicit_empty_external_pin(self):
        plan = plan_retained_history_pin_advance(
            self.reference, self.export, operation_id="pin-op-initial",
        )
        self.assertEqual(plan.replacement_reference.head_sequence, 2)
        self.assertEqual(plan.replacement_reference.head_digest, self.chain[-1]["entry_digest"])

    def test_plan_advances_only_to_validated_chain_head(self):
        expected = MonotonicReference(
            repository_instance_id=retained_history_reference_scope_id("repo-1", "op-1"),
            generation=4,
            head_sequence=1,
            head_digest=self.chain[0]["entry_digest"],
            key_id="anchor-key",
            key_fingerprint="anchor-fingerprint",
        )
        plan = plan_retained_history_pin_advance(
            expected, self.export, operation_id="pin-op-2",
        )
        self.assertEqual(plan.expected_reference, expected)
        self.assertEqual(plan.replacement_reference.generation, 5)
        self.assertEqual(plan.replacement_reference.head_sequence, 2)
        self.assertEqual(plan.replacement_reference.head_digest, self.chain[1]["entry_digest"])
        self.assertEqual(plan.operation_request.operation, "compare_and_swap")
        self.assertEqual(plan.operation_request.operation_id, "pin-op-2")
        self.assertEqual(plan.operation_request.expected_record_digest, reference_record_digest(expected))
        self.assertEqual(
            plan.operation_request.resulting_record_digest,
            reference_record_digest(plan.replacement_reference),
        )

    def test_plan_returns_none_when_external_pin_is_already_current(self):
        current = MonotonicReference(
            repository_instance_id=retained_history_reference_scope_id("repo-1", "op-1"),
            generation=5,
            head_sequence=2,
            head_digest=self.chain[1]["entry_digest"],
            key_id="anchor-key",
            key_fingerprint="anchor-fingerprint",
        )
        self.assertIsNone(plan_retained_history_pin_advance(
            current, self.export, operation_id="unused",
        ))

    def test_plan_rejects_middle_history_fork(self):
        forked = build_retained_history_chain([
            {"operation_id": "op-1", "status": "CONFLICT"},
            {"operation_id": "op-x", "status": "CONFLICT"},
        ])
        changed = dict(self.export, chain=forked, head_digest=retained_history_chain_head(forked))
        pinned_middle = MonotonicReference(
            repository_instance_id=retained_history_reference_scope_id("repo-1", "op-1"),
            generation=4,
            head_sequence=1,
            head_digest=self.chain[0]["entry_digest"],
            key_id="anchor-key",
            key_fingerprint="anchor-fingerprint",
        )
        with self.assertRaises(ReferenceConflict):
            plan_retained_history_pin_advance(pinned_middle, changed, operation_id="pin-op")

    def test_plan_rejects_external_pin_ahead_of_local_history(self):
        ahead = MonotonicReference(
            repository_instance_id=retained_history_reference_scope_id("repo-1", "op-1"),
            generation=4,
            head_sequence=3,
            head_digest="sha256:" + "b" * 64,
            key_id="anchor-key",
            key_fingerprint="anchor-fingerprint",
        )
        with self.assertRaises(ReferenceConflict):
            plan_retained_history_pin_advance(ahead, self.export, operation_id="pin-op")

    def test_plan_rejects_repository_scope_mismatch(self):
        wrong_scope = dict(self.export, repository_instance_id="other-repo")
        with self.assertRaises(ReferenceConflict):
            plan_retained_history_pin_advance(
                self.reference, wrong_scope, operation_id="pin-op",
            )

    def test_plan_rejects_export_head_substitution(self):
        changed = dict(self.export, head_digest="sha256:" + "0" * 64)
        with self.assertRaises(ReferenceConflict):
            plan_retained_history_pin_advance(
                self.reference, changed, operation_id="pin-op",
            )

    def test_plan_rejects_malformed_chain(self):
        malformed = [dict(entry) for entry in self.chain]
        malformed[1]["sequence"] = 4
        changed = dict(self.export, chain=malformed)
        with self.assertRaises(ReferenceConflict):
            plan_retained_history_pin_advance(
                self.reference, changed, operation_id="pin-op",
            )


if __name__ == "__main__":
    unittest.main()
