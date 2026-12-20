"""Tests for the inert fixture-only safe preview projection."""
import unittest
from dataclasses import replace

from jarvis_core.action_snapshot import create_action_snapshot
from jarvis_core.canonical_action_input import build_canonical_action_input
from jarvis_core.safe_preview import (
    build_echo_safe_preview, verify_echo_safe_preview,
)
from jarvis_core.validation import CoreValidationError


class SafePreviewTests(unittest.TestCase):
    def make_preview(self, message="你好 JARVIS"):
        canonical = build_canonical_action_input(
            parameters={"message": message},
            permissions=[],
            network_access=False,
            sends_data_to_external_services=False,
            external_services=[],
            privacy="local_only",
        )
        manifest = {"skill_id": "jarvis.test.echo", "skill_version": "0.1"}
        snapshot = create_action_snapshot(
            task_id="task_preview", step_id="step_preview", session_id="session_preview",
            manifest=manifest, manifest_digest="sha256:" + "a" * 64,
            operation="jarvis.test.echo", target_ref="dry-run://echo",
            canonical_input=canonical, privacy="local_only", risk_level="L1",
            reversibility="reversible", policy_decision="allowed",
            created_at="2026-12-20T12:00:00Z",
        )
        return canonical, snapshot, build_echo_safe_preview(
            canonical_input=canonical, snapshot=snapshot,
        )

    def test_valid_preview_is_exact_immutable_and_deterministic(self):
        canonical, snapshot, preview = self.make_preview()
        second = build_echo_safe_preview(canonical_input=canonical, snapshot=snapshot)
        self.assertEqual(preview, second)
        self.assertEqual(preview.message, "你好 JARVIS")
        self.assertEqual(preview.operation_label, "Display test message (no external effect)")
        self.assertEqual(preview.target_label, "In-memory test sink")
        self.assertEqual(preview.parameters_digest, snapshot.parameters_digest)
        self.assertEqual(preview.data_scope_digest, snapshot.data_scope_digest)
        verify_echo_safe_preview(preview)

    def test_empty_or_edge_whitespace_message_is_rejected(self):
        for message in ("", " leading", "trailing "):
            with self.subTest(message=message):
                with self.assertRaises(CoreValidationError):
                    self.make_preview(message)

    def test_message_byte_limit_is_enforced(self):
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_MESSAGE_TOO_LARGE"):
            self.make_preview("界" * 86)

    def test_control_and_bidi_characters_are_rejected(self):
        for message in ("hello\nworld", "safe\u202Etext", "safe\u2066text"):
            with self.subTest(message=repr(message)):
                with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_MESSAGE_INVALID"):
                    self.make_preview(message)

    def test_secret_like_message_is_not_reviewable(self):
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_NOT_REVIEWABLE"):
            self.make_preview("api_key=example-secret-value")

    def test_snapshot_must_be_exact_fixture(self):
        canonical, snapshot, _ = self.make_preview()
        other = replace(snapshot, target_ref="workspace:/secret")
        # Re-signing is not available to callers; a modified snapshot fails integrity first.
        with self.assertRaises(CoreValidationError):
            build_echo_safe_preview(canonical_input=canonical, snapshot=other)

    def test_snapshot_digest_must_match_canonical_input(self):
        canonical, snapshot, _ = self.make_preview()
        other, _, _ = self.make_preview("different")
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_BINDING_MISMATCH"):
            build_echo_safe_preview(canonical_input=other, snapshot=snapshot)

    def test_unknown_parameter_fields_are_rejected(self):
        canonical = build_canonical_action_input(
            parameters={"message": "hello", "extra": "not allowed"},
            permissions=[], network_access=False,
            sends_data_to_external_services=False,
            external_services=[], privacy="local_only",
        )
        manifest = {"skill_id": "jarvis.test.echo", "skill_version": "0.1"}
        snapshot = create_action_snapshot(
            task_id="task_preview", step_id="step_preview", session_id="session_preview",
            manifest=manifest, manifest_digest="sha256:" + "a" * 64,
            operation="jarvis.test.echo", target_ref="dry-run://echo",
            canonical_input=canonical, privacy="local_only", risk_level="L1",
            reversibility="reversible", policy_decision="allowed",
            created_at="2026-12-20T12:00:00Z",
        )
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_INPUT_INVALID"):
            build_echo_safe_preview(canonical_input=canonical, snapshot=snapshot)

    def test_nonempty_resource_scope_is_rejected(self):
        canonical = build_canonical_action_input(
            parameters={"message": "hello"},
            permissions=[{"type": "filesystem.read", "scope": "workspace:/"}],
            network_access=False, sends_data_to_external_services=False,
            external_services=[], privacy="local_only",
        )
        manifest = {"skill_id": "jarvis.test.echo", "skill_version": "0.1"}
        snapshot = create_action_snapshot(
            task_id="task_preview", step_id="step_preview", session_id="session_preview",
            manifest=manifest, manifest_digest="sha256:" + "a" * 64,
            operation="jarvis.test.echo", target_ref="dry-run://echo",
            canonical_input=canonical, privacy="local_only", risk_level="L1",
            reversibility="reversible", policy_decision="allowed",
            created_at="2026-12-20T12:00:00Z",
        )
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_SCOPE_INVALID"):
            build_echo_safe_preview(canonical_input=canonical, snapshot=snapshot)

    def test_tampered_projection_is_rejected(self):
        _, _, preview = self.make_preview()
        altered = replace(preview, message="1234567890123")
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_MISMATCH"):
            verify_echo_safe_preview(altered)

    def test_preview_byte_count_rejects_boolean_integer_alias(self):
        _, _, preview = self.make_preview("x")
        altered = replace(preview, message_utf8_bytes=True)
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_INVALID"):
            verify_echo_safe_preview(altered)

    def test_projection_cannot_change_core_authored_labels(self):
        _, _, preview = self.make_preview()
        altered = replace(preview, operation_label="Run arbitrary action")
        with self.assertRaisesRegex(CoreValidationError, "SAFE_PREVIEW_INVALID"):
            verify_echo_safe_preview(altered)


if __name__ == "__main__":
    unittest.main()
