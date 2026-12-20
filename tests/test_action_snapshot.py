"""Tests for immutable Core action snapshot and approval binding."""
import unittest
import json
from dataclasses import replace

from jarvis_core.action_snapshot import (
    approval_binding, create_action_snapshot, verify_action_snapshot,
    verify_approval_binding,
)
from jarvis_core.validation import CoreValidationError
from jarvis_core.canonical_action_input import build_canonical_action_input, sha256_digest, verify_canonical_action_input


class ActionSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"skill_id": "jarvis.files.read", "skill_version": "0.1"}
        self.canonical_input = build_canonical_action_input(
            parameters={"limit": 1024},
            permissions=[{"type": "filesystem.read", "scope": "workspace:/reports"}],
            network_access=False,
            sends_data_to_external_services=False,
            external_services=[],
            privacy="local_only",
        )
        self.kwargs = dict(
            task_id="task_1", step_id="step_1", session_id="session_1",
            manifest=self.manifest, manifest_digest="sha256:" + "a" * 64,
            operation="read", target_ref="workspace:/reports/a.txt",
            canonical_input=self.canonical_input,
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

    def test_snapshot_requires_core_canonical_input(self):
        altered = dict(self.kwargs)
        altered["canonical_input"] = {"parameters_digest": "sha256:" + "0" * 64,
                                      "data_scope_digest": "sha256:" + "0" * 64}
        with self.assertRaisesRegex(CoreValidationError, "ACTION_SNAPSHOT_INVALID"):
            create_action_snapshot(**altered)

    def test_canonical_input_verifier_rejects_non_boolean_scope_flags(self):
        scope = json.loads(self.canonical_input.data_scope_json)
        scope["network_access"] = 1
        altered = replace(
            self.canonical_input,
            data_scope_json=json.dumps(scope, sort_keys=True, separators=(",", ":")),
            data_scope_digest=sha256_digest(scope),
        )
        with self.assertRaisesRegex(CoreValidationError, "CANONICAL_ACTION_INPUT_INVALID"):
            verify_canonical_action_input(altered)

    def test_snapshot_rejects_tampered_canonical_input(self):
        altered = replace(
            self.canonical_input,
            parameters_digest="sha256:" + "0" * 64,
        )
        with self.assertRaisesRegex(CoreValidationError, "ACTION_SNAPSHOT_INVALID"):
            create_action_snapshot(**{**self.kwargs, "canonical_input": altered})

    def test_snapshot_digests_are_exact_canonical_input_digests(self):
        snapshot = create_action_snapshot(**self.kwargs)
        self.assertEqual(snapshot.parameters_digest, self.canonical_input.parameters_digest)
        self.assertEqual(snapshot.data_scope_digest, self.canonical_input.data_scope_digest)

    def test_naive_timestamp_is_rejected(self):
        with self.assertRaises(CoreValidationError):
            create_action_snapshot(**{**self.kwargs, "created_at": "2026-12-19T12:00:00"})


if __name__ == "__main__":
    unittest.main()
