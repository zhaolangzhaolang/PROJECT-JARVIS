"""Adversarial structural tests for Action Snapshot V0.2 evidence.

Grant-set fixtures compute the digest from canonical records, not placeholders.
"""
import unittest

from jarvis_core.action_snapshot_v02 import (
    validate_action_snapshot_v02, verify_action_snapshot_v02_bytes,
)
from jarvis_core.action_snapshot_v02_canonical import canonical_snapshot_v02_bytes
from jarvis_core.action_snapshot_v02_canonical import action_snapshot_v02_digest
from jarvis_core.validation import CoreValidationError


def fixture():
    digest = "sha256:" + "a" * 64
    payload = {
        "schema_version": "0.2",
        "action": {
            "request_id": "request-1", "task_id": "task-1", "step_id": "step-1", "session_id": "session-1",
            "skill_id": "skill.echo", "skill_version": "1.0.0",
            "manifest_digest": digest, "operation_id": "echo",
            "target_ref": "local:fixture", "parameters_digest": digest,
            "data_scope_digest": digest, "privacy_mode": "local_only",
            "risk_level": "L1", "reversibility": "reversible",
            "policy_decision": "allowed", "created_at": "2026-12-20T12:00:00Z",
        },
        "evidence": {
            "source": {"request_id": "request-1", "task_id": "task-1", "task_version": 1,
                       "step_id": "step-1", "step_version": 1, "step_input_digest": digest,
                       "resolver_id": "core.source", "resolver_version": "1"},
            "session": {"session_id": "session-1", "lifecycle_version": 1,
                        "status": "active", "privacy_mode": "local_only"},
            "catalogue": {"schema_version": "1", "revision": 1, "digest": digest,
                          "operation_id": "echo", "entry_digest": digest,
                          "input_schema_digest": digest, "target_resolver_id": "core.target",
                          "target_resolver_version": "1", "preview_renderer_id": "core.preview",
                          "preview_renderer_version": "1"},
            "provenance": {"skill_id": "skill.echo", "skill_version": "1.0.0",
                           "manifest_digest": digest, "artifact_digest": digest,
                           "provenance_record_id": "prov-1", "provenance_evidence_digest": digest,
                           "publisher_key_fingerprint": "key-1", "trust_root_id": "root-1",
                           "trust_root_revision": 1, "trust_evidence_digest": digest,
                           "owner_review_id": "review-1", "owner_review_digest": digest,
                           "owner_review_decision": "approved"},
            "grants": {"revision": 1, "digest": action_snapshot_v02_digest({
                "schema_version": "0.2", "active_grants": []
            }), "active_grants": []},
            "policy": {"schema_version": "1", "revision": 1, "config_digest": digest,
                       "engine_id": "core.policy", "engine_version": "1",
                       "decision": "allowed", "reason_codes": []},
            "clock": {"clock_id": "core.clock", "epoch_id": "epoch-1",
                      "wall_time_utc": "2026-12-20T12:00:00Z", "health": "healthy",
                      "observation_sequence": 1},
        },
    }
    payload["evidence"]["section_digests"] = {
        name: action_snapshot_v02_digest({
            "schema_version": "0.2", "section": name, "record": record,
        })
        for name, record in payload["evidence"].items()
    }
    return payload


def refresh_section_digests(value):
    value["evidence"]["section_digests"] = {
        name: action_snapshot_v02_digest({
            "schema_version": "0.2", "section": name, "record": record,
        })
        for name, record in value["evidence"].items()
        if name != "section_digests"
    }


class ActionSnapshotV02SchemaTests(unittest.TestCase):
    def test_valid_envelope_is_typed_and_integrity_digested(self):
        result = validate_action_snapshot_v02(fixture())
        self.assertRegex(result.snapshot_digest, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(result.evidence.section("session")["status"], "active")
        self.assertIsInstance(result.evidence.section("grants")["active_grants"], tuple)
        with self.assertRaises(TypeError):
            result.payload["action"]["task_id"] = "tampered"

    def test_pure_byte_verifier_accepts_canonical_and_rejects_tampered_bytes(self):
        value = fixture()
        raw = canonical_snapshot_v02_bytes(value)
        verified = verify_action_snapshot_v02_bytes(raw)
        self.assertEqual(verified.snapshot_digest, validate_action_snapshot_v02(value).snapshot_digest)
        tampered = raw.replace(b'"active"', b'"closed"')
        with self.assertRaises(CoreValidationError):
            verify_action_snapshot_v02_bytes(tampered)

    def test_unknown_or_missing_root_and_section_fields_rejected(self):
        value = fixture()
        value["surprise"] = True
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)
        value = fixture()
        del value["evidence"]["clock"]["health"]
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_source_request_identity_must_match_action(self):
        value = fixture()
        value["evidence"]["source"]["request_id"] = "request-other"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_cross_section_identity_and_privacy_mismatch_rejected(self):
        value = fixture()
        value["evidence"]["source"]["task_id"] = "task-other"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)
        value = fixture()
        value["evidence"]["session"]["privacy_mode"] = "standard"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_action_timestamp_must_match_clock_observation(self):
        value = fixture()
        value["evidence"]["clock"]["wall_time_utc"] = "2026-12-20T12:00:01Z"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_terminal_session_and_unhealthy_clock_rejected(self):
        value = fixture()
        value["evidence"]["session"]["status"] = "closed"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)
        value = fixture()
        value["evidence"]["clock"]["health"] = "rollback_suspected"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_boolean_revision_and_bad_digest_rejected(self):
        value = fixture()
        value["evidence"]["session"]["lifecycle_version"] = True
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)
        value = fixture()
        value["action"]["manifest_digest"] = "SHA256:" + "A" * 64
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_duplicate_or_unsorted_grants_rejected(self):
        value = fixture()
        grant = {"grant_id": "grant-b", "revision": 1, "permission_type": "read",
                 "scope_digest": "sha256:" + "b" * 64,
                 "granted_at": "2026-12-20T12:00:00Z", "expires_at": None}
        value["evidence"]["grants"]["active_grants"] = [grant, dict(grant)]
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_section_digest_must_match_exact_evidence_record(self):
        value = fixture()
        value["evidence"]["section_digests"]["session"] = "sha256:" + "d" * 64
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_section_digest_map_rejects_unknown_and_missing_sections(self):
        value = fixture()
        value["evidence"]["section_digests"]["unexpected"] = "sha256:" + "e" * 64
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)
        value = fixture()
        del value["evidence"]["section_digests"]["clock"]
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_expired_or_future_grant_cannot_be_active_at_preparation(self):
        for granted_at, expires_at in (
            ("2026-12-21T12:00:00Z", None),
            ("2026-12-19T12:00:00Z", "2026-12-20T12:00:00Z"),
        ):
            value = fixture()
            grant = {"grant_id": "grant-a", "revision": 1, "permission_type": "read",
                     "scope_digest": "sha256:" + "b" * 64,
                     "granted_at": granted_at, "expires_at": expires_at}
            value["evidence"]["grants"]["active_grants"] = [grant]
            value["evidence"]["grants"]["digest"] = action_snapshot_v02_digest({
                "schema_version": "0.2", "active_grants": [grant],
            })
            refresh_section_digests(value)
            with self.assertRaises(CoreValidationError):
                validate_action_snapshot_v02(value)

    def test_grant_set_digest_must_match_canonical_records(self):
        value = fixture()
        value["evidence"]["grants"]["digest"] = "sha256:" + "c" * 64
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)

    def test_policy_and_catalogue_cross_references_rejected(self):
        value = fixture()
        value["evidence"]["policy"]["decision"] = "approval_required"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)
        value = fixture()
        value["evidence"]["catalogue"]["operation_id"] = "different"
        refresh_section_digests(value)
        with self.assertRaises(CoreValidationError):
            validate_action_snapshot_v02(value)


if __name__ == "__main__":
    unittest.main()
