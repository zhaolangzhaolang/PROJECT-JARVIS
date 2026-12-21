import unittest
from unittest.mock import patch

from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.governance_history_bundle import (
    GovernanceHistoryVerificationError,
    build_governance_history_bundle,
    verify_governance_history_bundle,
)


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _fixture():
    report_body = {
        "format": "jarvis-recovery-evidence-inventory-governance",
        "schema_version": "0.1",
        "overall_state": "ACCEPTED_FOR_REVIEW",
    }
    report = {**report_body, "governance_digest": _digest(report_body)}
    event_body = {
        "format": "jarvis-inventory-evidence-governance-event",
        "schema_version": "0.1",
        "stream_id": "review-a",
        "generation": 1,
        "previous_event_digest": None,
        "governance_digest": report["governance_digest"],
        "overall_state": report["overall_state"],
        "created_at": "2026-12-21T20:00:00+00:00",
    }
    event = {**event_body, "event_digest": _digest(event_body)}
    return [{"event": event, "report": report}]


class GovernanceHistoryBundleTests(unittest.TestCase):
    def test_build_and_offline_replay(self):
        history = _fixture()
        payload = build_governance_history_bundle(
            history, {1: [b"source-bundle-bytes"]},
        )
        with patch(
            "jarvis_core.governance_history_bundle."
            "verify_inventory_recovery_evidence_governance",
            return_value=True,
        ):
            result = verify_governance_history_bundle(payload)
        self.assertTrue(result["event_chains_verified"])
        self.assertTrue(result["source_report_replay_verified"])
        self.assertFalse(result["external_custody_authenticated"])

    def test_rejects_outer_bundle_digest_tampering(self):
        payload = build_governance_history_bundle(
            _fixture(), {1: [b"source-bundle-bytes"]},
        )
        tampered = payload.replace(b"ACCEPTED_FOR_REVIEW", b"QUARANTINED____")
        with self.assertRaises(GovernanceHistoryVerificationError):
            verify_governance_history_bundle(tampered)

    def test_requires_source_bytes_for_every_generation(self):
        with self.assertRaises(GovernanceHistoryVerificationError):
            build_governance_history_bundle(_fixture(), {})

    def test_rejects_noncanonical_payload(self):
        payload = build_governance_history_bundle(
            _fixture(), {1: [b"source-bundle-bytes"]},
        )
        with self.assertRaises(GovernanceHistoryVerificationError):
            verify_governance_history_bundle(payload + b" ")

    def test_rejects_report_replay_mismatch(self):
        payload = build_governance_history_bundle(
            _fixture(), {1: [b"source-bundle-bytes"]},
        )
        with patch(
            "jarvis_core.governance_history_bundle."
            "verify_inventory_recovery_evidence_governance",
            return_value=False,
        ):
            with self.assertRaises(GovernanceHistoryVerificationError):
                verify_governance_history_bundle(payload)


if __name__ == "__main__":
    unittest.main()
