import base64
import json
import unittest
from unittest.mock import patch

from jarvis_core.checkpoint_anchor import CheckpointAnchor
from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.governance_checkpoint import (
    build_governance_checkpoint_statement, create_signed_governance_checkpoint,
)
from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.governance_trust_report import (
    GovernanceTrustReportError, build_governance_trust_report,
    verify_governance_trust_report,
)
from jarvis_core.provenance import canonical_json, sha256_digest


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _history_payload(stream="review-a"):
    body = {"format": "jarvis-recovery-evidence-inventory-governance",
            "schema_version": "0.1", "overall_state": "ACCEPTED_FOR_REVIEW"}
    report = {**body, "governance_digest": _digest(body)}
    event_body = {"format": "jarvis-inventory-evidence-governance-event",
        "schema_version": "0.1", "stream_id": stream, "generation": 1,
        "previous_event_digest": None, "governance_digest": report["governance_digest"],
        "overall_state": report["overall_state"], "created_at": "2026-12-21T20:00:00+00:00"}
    event = {**event_body, "event_digest": _digest(event_body)}
    return build_governance_history_bundle(
        [{"event": event, "report": report}], {1: [b"source-decision-bundle"]}
    )


class GovernanceTrustReportTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch(
            "jarvis_core.governance_history_bundle.verify_inventory_recovery_evidence_governance",
            return_value=True,
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.history = _history_payload()
        self.signer = EphemeralEd25519TestSigner(key_id="report-test")
        self.statement = build_governance_checkpoint_statement(
            checkpoint_id="report-cp", scope_id="repo-scope",
            created_at="2026-12-21T20:30:00+00:00",
            history_bundle_payload=self.history, previous_checkpoint_digest=None,
        )
        self.checkpoint = create_signed_governance_checkpoint(
            self.statement, EvidenceSigningService(self.signer)
        )
        self.anchor = CheckpointAnchor(
            self.signer.key_id, self.signer.public_key_b64, None, 1
        )

    def test_report_build_and_offline_replay(self):
        payload = build_governance_trust_report(
            self.history, signed_checkpoint=self.checkpoint, anchor=self.anchor,
            expected_scope_id="repo-scope",
        )
        result = verify_governance_trust_report(payload)
        self.assertTrue(result["verified"])
        self.assertEqual(result["trust_disposition"], "TRUSTED_RELATIVE_TO_SUPPLIED_PIN")
        self.assertFalse(result["external_anchor_authenticated"])
        self.assertFalse(result["recovery_authorized"])

    def test_history_only_report_is_insufficient_trust(self):
        payload = build_governance_trust_report(
            self.history, expected_scope_id="repo-scope"
        )
        result = verify_governance_trust_report(payload)
        self.assertEqual(result["trust_disposition"], "INSUFFICIENT_TRUST")
        self.assertIsNone(result["anchor_disposition"])

    def test_report_rejects_tampering(self):
        payload = build_governance_trust_report(
            self.history, signed_checkpoint=self.checkpoint, anchor=self.anchor,
            expected_scope_id="repo-scope",
        )
        changed = payload.replace(b"report-test", b"report-fake")
        with self.assertRaises(GovernanceTrustReportError):
            verify_governance_trust_report(changed)

    def test_report_rejects_noncanonical_json(self):
        payload = build_governance_trust_report(
            self.history, expected_scope_id="repo-scope"
        )
        obj = json.loads(payload)
        noncanonical = json.dumps(obj, indent=2).encode()
        with self.assertRaises(GovernanceTrustReportError):
            verify_governance_trust_report(noncanonical)

    def test_signed_checkpoint_requires_anchor_snapshot(self):
        with self.assertRaises(GovernanceTrustReportError):
            build_governance_trust_report(
                self.history, signed_checkpoint=self.checkpoint,
                expected_scope_id="repo-scope",
            )

    def test_peer_anchor_conflict_is_retained_in_report(self):
        peer = CheckpointAnchor(
            self.signer.key_id, self.signer.public_key_b64, "sha256:" + "f" * 64, 2
        )
        payload = build_governance_trust_report(
            self.history, signed_checkpoint=self.checkpoint, anchor=self.anchor,
            peer_anchor=peer, expected_scope_id="repo-scope",
        )
        result = verify_governance_trust_report(payload)
        self.assertEqual(result["anchor_disposition"], "ANCHOR_MISMATCH")


if __name__ == "__main__":
    unittest.main()
