"""Tests for immutable Core action snapshot and approval binding."""
import unittest
from dataclasses import replace

from jarvis_core.action_snapshot import (
    approval_binding, create_action_snapshot, verify_action_snapshot,
    verify_approval_binding,
)
from jarvis_core.validation import CoreValidationError


class ActionSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"skill_id": "jarvis.files.read", "skill_version": "0.1"}
        self.kwargs = dict(
            task_id="task_1", step_id="step_1", session_id="session_1",
            manifest=self.manifest, manifest_digest="sha256:" + "a" * 64,
            operation="read", target_ref="workspace:/reports/a.txt",
            parameters={"limit": 1024}, data_scope=[{"type": "filesystem.read", "scope": "workspace:/reports"}],
            privacy="local_only", risk_level="L1", reversibility="reversible",
            policy_decision="allowed", created_at="2026-12-19T12:00:00Z",
        )

    def test_snapshot_is_deterministic_and_verifiable(self):
        first = create_action_snapshot(**self.kwargs)
        second = create_action_snapshot(**self.kwargs)
        self.assertEqual(first, second)
        verify_action_snapshot(first)

    def test_denied_action_cannot_be_snapshotted(self):
        with self.assertRaises(CoreValidationError) as raised:
            create_action_snapshot(**{**self.kwargs, "policy_decision": "denied"})
        self.assertEqual(raised.exception.code, "ACTION_SNAPSHOT_DENIED")

    def test_mutated_snapshot_is_rejected(self):
        snapshot = create_action_snapshot(**self.kwargs)
        altered = replace(snapshot, target_ref="workspace:/private/secret.txt")
        with self.assertRaises(CoreValidationError) as raised:
            verify_action_snapshot(altered)
        self.assertEqual(raised.exception.code, "ACTION_SNAPSHOT_MISMATCH")

    def test_approval_binding_covers_exact_snapshot(self):
        snapshot = create_action_snapshot(**self.kwargs)
        binding = approval_binding(snapshot)
        verify_approval_binding(snapshot, binding)
        altered = dict(binding)
        altered["target_ref"] = "workspace:/reports/other.txt"
        with self.assertRaises(CoreValidationError) as raised:
            verify_approval_binding(snapshot, altered)
        self.assertEqual(raised.exception.code, "APPROVAL_SNAPSHOT_MISMATCH")

    def test_approval_binding_rejects_missing_or_extra_fields(self):
        snapshot = create_action_snapshot(**self.kwargs)
        binding = approval_binding(snapshot)
        with self.assertRaises(CoreValidationError):
            verify_approval_binding(snapshot, {**binding, "unexpected": "value"})
        with self.assertRaises(CoreValidationError):
            verify_approval_binding(snapshot, {})

    def test_naive_timestamp_is_rejected(self):
        with self.assertRaises(CoreValidationError):
            create_action_snapshot(**{**self.kwargs, "created_at": "2026-12-19T12:00:00"})


if __name__ == "__main__":
    unittest.main()
