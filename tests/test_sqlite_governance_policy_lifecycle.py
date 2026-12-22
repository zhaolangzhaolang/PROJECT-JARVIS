import ast
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jarvis_core.checkpoint_anchor import CheckpointAnchor
from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.governance_checkpoint import build_governance_checkpoint_statement, create_signed_governance_checkpoint
from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.governance_trust_policy import build_governance_trust_policy_decision
from jarvis_core.governance_trust_report import build_governance_trust_report
from jarvis_core.governance_policy_lifecycle_bundle import (
    GovernancePolicyLifecycleBundleError, build_governance_policy_lifecycle_bundle,
    verify_governance_policy_lifecycle_bundle,
)
from jarvis_core.governance_policy_lifecycle_comparison import (
    GovernancePolicyLifecycleComparisonError,
    build_governance_policy_lifecycle_comparison,
    verify_governance_policy_lifecycle_comparison,
)
from jarvis_core.governance_policy_lifecycle_audit import (
    GovernancePolicyLifecycleAuditError,
    build_governance_policy_lifecycle_audit,
    verify_governance_policy_lifecycle_audit,
)
from jarvis_core.governance_policy_lifecycle_audit_history import (
    GovernancePolicyLifecycleAuditHistoryError,
    build_governance_policy_lifecycle_audit_history,
    verify_governance_policy_lifecycle_audit_history,
)
from jarvis_core.sqlite_governance_policy_lifecycle_audit_history import (
    SQLiteGovernancePolicyLifecycleAuditHistoryError,
    SQLiteGovernancePolicyLifecycleAuditHistoryStore,
)
from jarvis_core.governance_policy_lifecycle_audit_reconciliation import (
    GovernancePolicyLifecycleAuditReconciliationError,
    build_governance_policy_lifecycle_audit_reconciliation,
    verify_governance_policy_lifecycle_audit_reconciliation,
)
from jarvis_core.governance_policy_lifecycle_audit_conflict_plan import (
    GovernancePolicyLifecycleAuditConflictPlanError,
    build_governance_policy_lifecycle_audit_conflict_plan,
    verify_governance_policy_lifecycle_audit_conflict_plan,
)
from jarvis_core.governance_audit_history_resolution_workflow import (
    GovernanceAuditHistoryResolutionWorkflowError,
    build_governance_audit_history_resolution_workflow,
    verify_governance_audit_history_resolution_workflow,
)
from jarvis_core.sqlite_governance_audit_resolution_lifecycle import (
    GovernanceAuditResolutionLifecycleError,
    SQLiteGovernanceAuditResolutionLifecycleStore,
)
from jarvis_core.governance_audit_resolution_lifecycle_bundle import (
    GovernanceAuditResolutionLifecycleBundleError,
    build_governance_audit_resolution_lifecycle_bundle,
    verify_governance_audit_resolution_lifecycle_bundle,
)
from jarvis_core.governance_audit_resolution_lifecycle_comparison import (
    GovernanceAuditResolutionLifecycleComparisonError,
    build_governance_audit_resolution_lifecycle_comparison,
    verify_governance_audit_resolution_lifecycle_comparison,
)
from jarvis_core.governance_audit_resolution_lifecycle_audit import (
    GovernanceAuditResolutionLifecycleAuditError,
    build_governance_audit_resolution_lifecycle_audit,
    verify_governance_audit_resolution_lifecycle_audit,
)
from jarvis_core.governance_audit_resolution_decision import (
    GovernanceAuditResolutionDecisionError,
    build_governance_audit_resolution_decision,
    verify_governance_audit_resolution_decision,
)









from jarvis_core.sqlite_governance_policy_lifecycle import (
    GovernancePolicyLifecycleError, SQLiteGovernancePolicyLifecycleStore,
)
from jarvis_core.provenance import canonical_json, sha256_digest


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode())


def _history():
    body={"format":"jarvis-recovery-evidence-inventory-governance","schema_version":"0.1","overall_state":"ACCEPTED_FOR_REVIEW"}
    report={**body,"governance_digest":_digest(body)}
    eb={"format":"jarvis-inventory-evidence-governance-event","schema_version":"0.1","stream_id":"life","generation":1,"previous_event_digest":None,"governance_digest":report["governance_digest"],"overall_state":report["overall_state"],"created_at":"2026-12-21T20:00:00+00:00"}
    event={**eb,"event_digest":_digest(eb)}
    return build_governance_history_bundle([{"event":event,"report":report}],{1:[b"source"]})


class GovernancePolicyLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.patcher=patch("jarvis_core.governance_history_bundle.verify_inventory_recovery_evidence_governance",return_value=True)
        self.patcher.start(); self.addCleanup(self.patcher.stop)
        history=_history()
        signer=EphemeralEd25519TestSigner(key_id="life-test")
        statement=build_governance_checkpoint_statement(checkpoint_id="life-cp",scope_id="scope",created_at="2026-12-21T20:30:00+00:00",history_bundle_payload=history,previous_checkpoint_digest=None)
        checkpoint=create_signed_governance_checkpoint(statement,EvidenceSigningService(signer))
        anchor=CheckpointAnchor(signer.key_id,signer.public_key_b64,None,1)
        report=build_governance_trust_report(history,signed_checkpoint=checkpoint,anchor=anchor,expected_scope_id="scope")
        self.payload=build_governance_trust_policy_decision(report)
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store=SQLiteGovernancePolicyLifecycleStore(Path(self.tmp.name)/"policy.db")

    def test_register_and_idempotent_reopen(self):
        record=self.store.register(self.payload,created_at="2026-12-21T21:00:00+00:00",actor="reviewer")
        again=self.store.register(self.payload,created_at="2026-12-21T22:00:00+00:00")
        self.assertEqual(record["lifecycle_id"],again["lifecycle_id"])
        self.assertEqual(record["state"],"pending_review")
        self.assertTrue(self.store.verify_event_history(record["decision_digest"]))

    def test_human_review_transition_and_audit(self):
        record=self.store.register(self.payload,created_at="2026-12-21T21:00:00+00:00")
        updated=self.store.transition(record["decision_digest"],expected_version=1,target_state="reviewed",occurred_at="2026-12-21T21:10:00+00:00",actor="human-reviewer",note="Evidence reviewed; no recovery authorization.")
        self.assertEqual(updated["state"],"reviewed")
        self.assertEqual(updated["state_version"],2)
        self.assertTrue(self.store.audit(record["decision_digest"])["history_valid"])
        self.assertEqual(len(self.store.read_history(record["decision_digest"])),2)

    def test_terminal_state_rejects_second_transition(self):
        record=self.store.register(self.payload,created_at="2026-12-21T21:00:00+00:00")
        self.store.transition(record["decision_digest"],expected_version=1,target_state="dismissed",occurred_at="2026-12-21T21:10:00+00:00",actor="reviewer",note="Closed after review.")
        with self.assertRaises(GovernancePolicyLifecycleError):
            self.store.transition(record["decision_digest"],expected_version=2,target_state="reviewed",occurred_at="2026-12-21T21:20:00+00:00",actor="reviewer",note="retry")

    def test_stale_version_rejected(self):
        record=self.store.register(self.payload,created_at="2026-12-21T21:00:00+00:00")
        with self.assertRaises(GovernancePolicyLifecycleError):
            self.store.transition(record["decision_digest"],expected_version=9,target_state="reviewed",occurred_at="2026-12-21T21:10:00+00:00",actor="reviewer",note="reviewed")

    def test_invalid_policy_payload_rejected(self):
        with self.assertRaises(ValueError):
            self.store.register(b'{"not":"a decision"}',created_at="2026-12-21T21:00:00+00:00")

    def test_event_history_tampering_detected(self):
        record=self.store.register(self.payload,created_at="2026-12-21T21:00:00+00:00")
        import sqlite3
        conn=sqlite3.connect(self.store.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE governance_policy_lifecycle_events SET event_json='{}'")
        finally:
            conn.close()


class GovernancePolicyLifecycleBundleTests(GovernancePolicyLifecycleTests):
    def test_export_and_offline_verify_roundtrip(self):
        record = self.store.register(
            self.payload, created_at="2026-12-21T21:00:00+00:00", actor="reviewer"
        )
        self.store.transition(
            record["decision_digest"], expected_version=1, target_state="reviewed",
            occurred_at="2026-12-21T21:10:00+00:00", actor="human-reviewer",
            note="Reviewed evidence; no recovery authorization.",
        )
        payload = build_governance_policy_lifecycle_bundle(
            self.store, record["decision_digest"]
        )
        result = verify_governance_policy_lifecycle_bundle(payload)
        self.assertTrue(result["verified"])
        self.assertEqual(result["state"], "reviewed")
        self.assertEqual(result["event_count"], 2)
        self.assertFalse(result["recovery_authorized"])

    def test_export_pending_review_snapshot(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        result = verify_governance_policy_lifecycle_bundle(
            build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        )
        self.assertEqual(result["state"], "pending_review")
        self.assertEqual(result["event_count"], 1)

    def test_noncanonical_or_tampered_bundle_rejected(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        payload = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        with self.assertRaises(GovernancePolicyLifecycleBundleError):
            verify_governance_policy_lifecycle_bundle(payload + b" ")



class GovernancePolicyLifecycleComparisonTests(GovernancePolicyLifecycleTests):
    def test_identical_portable_histories_compare_identical(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        report = build_governance_policy_lifecycle_comparison(bundle, bundle)
        result = verify_governance_policy_lifecycle_comparison(report)
        self.assertTrue(result["verified"])
        self.assertEqual(result["disposition"], "IDENTICAL")
        self.assertEqual(result["common_prefix_events"], 1)
        self.assertFalse(result["authoritative_copy_selected"])

    def test_cross_device_lifecycle_ids_are_not_scope_identity(self):
        left_record = self.store.register(
            self.payload, created_at="2026-12-21T21:00:00+00:00", actor="reviewer"
        )
        left_bundle = build_governance_policy_lifecycle_bundle(
            self.store, left_record["decision_digest"]
        )
        right_store = SQLiteGovernancePolicyLifecycleStore(Path(self.tmp.name) / "peer.db")
        right_record = right_store.register(
            self.payload, created_at="2026-12-21T21:00:00+00:00", actor="reviewer"
        )
        right_store.transition(
            right_record["decision_digest"], expected_version=1, target_state="reviewed",
            occurred_at="2026-12-21T21:10:00+00:00", actor="human-reviewer", note="Reviewed.",
        )
        right_bundle = build_governance_policy_lifecycle_bundle(
            right_store, right_record["decision_digest"]
        )
        result = verify_governance_policy_lifecycle_comparison(
            build_governance_policy_lifecycle_comparison(left_bundle, right_bundle)
        )
        self.assertEqual(result["disposition"], "RIGHT_AHEAD")
        self.assertEqual(result["common_prefix_events"], 1)
        self.assertNotEqual(left_record["lifecycle_id"], right_record["lifecycle_id"])

    def test_comparison_report_tampering_rejected(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        report = build_governance_policy_lifecycle_comparison(bundle, bundle)
        with self.assertRaises(GovernancePolicyLifecycleComparisonError):
            verify_governance_policy_lifecycle_comparison(report + b" ")



class GovernancePolicyLifecycleAuditTests(GovernancePolicyLifecycleTests):
    def test_audit_progression_requires_review(self):
        left = self.store.register(
            self.payload, created_at="2026-12-21T21:00:00+00:00", actor="reviewer"
        )
        left_bundle = build_governance_policy_lifecycle_bundle(
            self.store, left["decision_digest"]
        )
        peer = SQLiteGovernancePolicyLifecycleStore(Path(self.tmp.name) / "peer-audit.db")
        right = peer.register(
            self.payload, created_at="2026-12-21T21:00:00+00:00", actor="reviewer"
        )
        peer.transition(
            right["decision_digest"], expected_version=1, target_state="reviewed",
            occurred_at="2026-12-21T21:10:00+00:00", actor="human-reviewer",
            note="Reviewed; not an execution authorization.",
        )
        right_bundle = build_governance_policy_lifecycle_bundle(
            peer, right["decision_digest"]
        )
        comparison = build_governance_policy_lifecycle_comparison(left_bundle, right_bundle)
        audit = build_governance_policy_lifecycle_audit(
            [left_bundle, right_bundle], [comparison]
        )
        result = verify_governance_policy_lifecycle_audit(audit)
        self.assertEqual(result["disposition"], "PROGRESSION_REQUIRES_REVIEW")
        self.assertTrue(result["human_review_recorded"])
        self.assertFalse(result["authoritative_device_selected"])
        self.assertFalse(result["recovery_authorized"])

    def test_audit_rejects_comparison_outside_inventory(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        peer = SQLiteGovernancePolicyLifecycleStore(Path(self.tmp.name) / "peer-outside.db")
        peer_record = peer.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        other = build_governance_policy_lifecycle_bundle(peer, peer_record["decision_digest"])
        comparison = build_governance_policy_lifecycle_comparison(bundle, other)
        with self.assertRaises(GovernancePolicyLifecycleAuditError):
            build_governance_policy_lifecycle_audit([bundle], [comparison])

    def test_audit_tampering_rejected(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        audit = build_governance_policy_lifecycle_audit([bundle])
        with self.assertRaises(GovernancePolicyLifecycleAuditError):
            verify_governance_policy_lifecycle_audit(audit + b" ")



class GovernancePolicyLifecycleAuditHistoryTests(GovernancePolicyLifecycleTests):
    def _audit(self):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        return build_governance_policy_lifecycle_audit([bundle])

    def test_portable_audit_history_round_trip_and_hash_link(self):
        first = self._audit()
        second = self._audit()
        payload = build_governance_policy_lifecycle_audit_history(
            [first, second], stream_id="device-audit-stream",
            created_at=["2026-12-21T21:01:00+00:00", "2026-12-21T21:02:00+00:00"],
        )
        result = verify_governance_policy_lifecycle_audit_history(payload)
        self.assertTrue(result["verified"])
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][1]["generation"], 2)
        self.assertFalse(result["history_completeness_established"])
        self.assertFalse(result["external_custody_authenticated"])

    def test_portable_audit_history_rejects_mutation_and_invalid_order(self):
        audit = self._audit()
        payload = build_governance_policy_lifecycle_audit_history(
            [audit], stream_id="device-audit-stream",
            created_at=["2026-12-21T21:01:00+00:00"],
        )
        with self.assertRaises(GovernancePolicyLifecycleAuditHistoryError):
            verify_governance_policy_lifecycle_audit_history(payload + b" ")
        with self.assertRaises(GovernancePolicyLifecycleAuditHistoryError):
            build_governance_policy_lifecycle_audit_history(
                [audit], stream_id="device-audit-stream", created_at=[]
            )



class SQLiteGovernancePolicyLifecycleAuditHistoryTests(GovernancePolicyLifecycleTests):
    def _history_payload(self, count):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        audit = build_governance_policy_lifecycle_audit([bundle])
        return build_governance_policy_lifecycle_audit_history(
            [audit] * count, stream_id="persisted-audit-stream",
            created_at=[f"2026-12-21T21:0{i}:00+00:00" for i in range(1, count + 1)],
        )

    def test_sqlite_audit_history_append_cas_and_restart(self):
        path = Path(self.tmp.name) / "audit-history.db"
        store = SQLiteGovernancePolicyLifecycleAuditHistoryStore(path)
        first = self._history_payload(1)
        saved = store.append(first, expected_generation=0, updated_at="2026-12-21T21:10:00+00:00")
        self.assertEqual(saved["generation"], 1)
        with self.assertRaises(SQLiteGovernancePolicyLifecycleAuditHistoryError):
            store.append(first, expected_generation=0, updated_at="2026-12-21T21:11:00+00:00")
        second = self._history_payload(2)
        saved = store.append(second, expected_generation=1, updated_at="2026-12-21T21:12:00+00:00")
        self.assertEqual(saved["generation"], 2)
        reopened = SQLiteGovernancePolicyLifecycleAuditHistoryStore(path)
        self.assertTrue(reopened.verify_event_history("persisted-audit-stream"))
        self.assertEqual(reopened.read_history("persisted-audit-stream")["entry_count"], 2)
        self.assertTrue(reopened.audit("persisted-audit-stream")["history_valid"])

    def test_sqlite_audit_history_rejects_non_prefix_replacement(self):
        path = Path(self.tmp.name) / "audit-history-prefix.db"
        store = SQLiteGovernancePolicyLifecycleAuditHistoryStore(path)
        first = self._history_payload(1)
        store.append(first, expected_generation=0, updated_at="2026-12-21T21:10:00+00:00")
        record = self.store.register(self.payload, created_at="2026-12-21T21:20:00+00:00")
        self.store.transition(
            record["decision_digest"], expected_version=1, target_state="reviewed",
            occurred_at="2026-12-21T21:21:00+00:00", actor="reviewer",
            note="Separate lifecycle state for prefix-replacement test.",
        )
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        another_audit = build_governance_policy_lifecycle_audit([bundle])
        replacement = build_governance_policy_lifecycle_audit_history(
            [another_audit, another_audit], stream_id="persisted-audit-stream",
            created_at=["2026-12-21T21:21:00+00:00", "2026-12-21T21:22:00+00:00"],
        )
        with self.assertRaises(SQLiteGovernancePolicyLifecycleAuditHistoryError):
            store.append(replacement, expected_generation=1, updated_at="2026-12-21T21:23:00+00:00")



class GovernancePolicyLifecycleAuditReconciliationTests(GovernancePolicyLifecycleTests):
    def _history(self, stream_id, count, state="pending_review"):
        record = self.store.register(self.payload, created_at="2026-12-21T21:00:00+00:00")
        if state == "reviewed":
            self.store.transition(
                record["decision_digest"], expected_version=1, target_state="reviewed",
                occurred_at="2026-12-21T21:10:00+00:00", actor="reviewer",
                note="Review state for cross-device reconciliation test.",
            )
        bundle = build_governance_policy_lifecycle_bundle(self.store, record["decision_digest"])
        audit = build_governance_policy_lifecycle_audit([bundle])
        return build_governance_policy_lifecycle_audit_history(
            [audit] * count, stream_id=stream_id,
            created_at=[f"2026-12-21T21:{i:02d}:00+00:00" for i in range(1, count + 1)],
        )

    def test_cross_device_audit_histories_identical_despite_local_stream_ids(self):
        left = self._history("device-a", 2)
        right = self._history("device-b", 2)
        result = verify_governance_policy_lifecycle_audit_reconciliation(
            build_governance_policy_lifecycle_audit_reconciliation(left, right)
        )
        self.assertEqual(result["disposition"], "IDENTICAL")
        self.assertTrue(result["same_decision_scope"])
        self.assertEqual(result["common_prefix_generations"], 2)
        self.assertFalse(result["authoritative_device_selected"])

    def test_cross_device_audit_history_progression(self):
        left = self._history("device-a", 1)
        right = self._history("device-b", 2)
        result = verify_governance_policy_lifecycle_audit_reconciliation(
            build_governance_policy_lifecycle_audit_reconciliation(left, right)
        )
        self.assertEqual(result["disposition"], "RIGHT_AHEAD")
        self.assertEqual(result["common_prefix_generations"], 1)
        self.assertFalse(result["automatic_merge_performed"])

    def test_cross_device_audit_history_divergence_and_tampering(self):
        left = self._history("device-a", 2)
        right = self._history("device-b", 2, state="reviewed")
        report = build_governance_policy_lifecycle_audit_reconciliation(left, right)
        result = verify_governance_policy_lifecycle_audit_reconciliation(report)
        self.assertEqual(result["disposition"], "DIVERGENT")
        with self.assertRaises(GovernancePolicyLifecycleAuditReconciliationError):
            verify_governance_policy_lifecycle_audit_reconciliation(report + b" ")



class GovernancePolicyLifecycleAuditConflictPlanTests(
    GovernancePolicyLifecycleAuditReconciliationTests
):
    def test_conflict_plan_for_divergent_histories(self):
        left = self._history("device-left", 2)
        right = self._history("device-right", 2, state="reviewed")
        reconciliation = build_governance_policy_lifecycle_audit_reconciliation(left, right)
        plan = build_governance_policy_lifecycle_audit_conflict_plan(reconciliation)
        result = verify_governance_policy_lifecycle_audit_conflict_plan(plan)
        self.assertEqual(result["disposition"], "DIVERGENCE_REVIEW_REQUIRED")
        self.assertEqual(result["recommendation"], "PRESERVE_BOTH_AND_REQUEST_HUMAN_REVIEW")
        self.assertFalse(result["automatic_source_selection"])
        self.assertFalse(result["recovery_authorized"])

    def test_conflict_plan_for_unpaired_generations(self):
        left = self._history("device-left", 1)
        right = self._history("device-right", 2)
        reconciliation = build_governance_policy_lifecycle_audit_reconciliation(left, right)
        result = verify_governance_policy_lifecycle_audit_conflict_plan(
            build_governance_policy_lifecycle_audit_conflict_plan(reconciliation)
        )
        self.assertEqual(result["disposition"], "HISTORY_LENGTH_REVIEW_REQUIRED")
        self.assertEqual(result["review_item_count"], 1)

    def test_conflict_plan_tampering_rejected(self):
        left = self._history("device-left", 1)
        right = self._history("device-right", 1)
        reconciliation = build_governance_policy_lifecycle_audit_reconciliation(left, right)
        plan = build_governance_policy_lifecycle_audit_conflict_plan(reconciliation)
        with self.assertRaises(GovernancePolicyLifecycleAuditConflictPlanError):
            verify_governance_policy_lifecycle_audit_conflict_plan(plan + b" ")



class GovernanceAuditHistoryResolutionWorkflowTests(
    GovernancePolicyLifecycleAuditConflictPlanTests
):
    def test_resolution_workflow_pending_review_and_replay(self):
        left = self._history("workflow-left", 2)
        right = self._history("workflow-right", 2, state="reviewed")
        workflow = build_governance_audit_history_resolution_workflow(left, right)
        result = verify_governance_audit_history_resolution_workflow(workflow)
        self.assertEqual(result["workflow_state"], "PENDING_HUMAN_REVIEW")
        self.assertTrue(result["verified"])
        self.assertFalse(result["recovery_authorized"])
        self.assertFalse(result["automatic_merge"])

    def test_resolution_workflow_records_but_does_not_authenticate_human_review(self):
        left = self._history("workflow-left", 1)
        right = self._history("workflow-right", 1)
        review = {
            "decision": "KEEP_SEPARATE",
            "reviewer_label": "operator-review",
            "reviewed_at": "2026-12-21T22:00:00+00:00",
            "note": "Retain both copies pending independent custody verification.",
        }
        workflow = build_governance_audit_history_resolution_workflow(
            left, right, human_review=review
        )
        result = verify_governance_audit_history_resolution_workflow(workflow)
        self.assertEqual(result["workflow_state"], "HUMAN_REVIEW_RECORDED")
        self.assertTrue(result["human_review_recorded"])
        self.assertFalse(result["reviewer_identity_authenticated"])
        self.assertFalse(result["recovery_authorized"])

    def test_resolution_workflow_rejects_naive_review_timestamp_and_tampering(self):
        left = self._history("workflow-left", 1)
        right = self._history("workflow-right", 1)
        review = {
            "decision": "ACKNOWLEDGE", "reviewer_label": "reviewer",
            "reviewed_at": "2026-12-21T22:00:00",
            "note": "Timestamp without timezone must be rejected.",
        }
        with self.assertRaises(GovernanceAuditHistoryResolutionWorkflowError):
            build_governance_audit_history_resolution_workflow(left, right, human_review=review)
        workflow = build_governance_audit_history_resolution_workflow(left, right)
        with self.assertRaises(GovernanceAuditHistoryResolutionWorkflowError):
            verify_governance_audit_history_resolution_workflow(workflow + b" ")



class GovernanceAuditResolutionLifecycleTests(
    GovernanceAuditHistoryResolutionWorkflowTests
):
    def _workflow(self):
        left = self._history("review-life-left", 1)
        right = self._history("review-life-right", 1)
        return build_governance_audit_history_resolution_workflow(left, right)

    def test_review_lifecycle_register_cas_reopen_and_audit(self):
        path = Path(self.tmp.name) / "resolution-lifecycle.db"
        store = SQLiteGovernanceAuditResolutionLifecycleStore(path)
        workflow = self._workflow()
        record = store.register(workflow, created_at="2026-12-21T22:10:00+00:00")
        self.assertEqual(record["state"], "pending_review")
        self.assertEqual(record["state_version"], 1)
        repeated = store.register(workflow, created_at="2026-12-21T22:11:00+00:00")
        self.assertEqual(repeated["lifecycle_id"], record["lifecycle_id"])
        with self.assertRaises(GovernanceAuditResolutionLifecycleError):
            store.record_review(
                record["workflow_digest"], expected_version=2, decision="KEEP_SEPARATE",
                reviewer_label="reviewer", reviewed_at="2026-12-21T22:12:00+00:00",
                note="CAS must reject stale version.",
            )
        saved = store.record_review(
            record["workflow_digest"], expected_version=1, decision="REQUEST_MORE_EVIDENCE",
            reviewer_label="reviewer", reviewed_at="2026-12-21T22:13:00+00:00",
            note="Need independently retained anchor evidence.",
        )
        self.assertEqual(saved["state"], "needs_evidence")
        self.assertEqual(saved["state_version"], 2)
        store.record_review(
            record["workflow_digest"], expected_version=2, decision="ESCALATE",
            reviewer_label="second-reviewer", reviewed_at="2026-12-21T22:14:00+00:00",
            note="Escalate for separate trust review.",
        )
        reopened = SQLiteGovernanceAuditResolutionLifecycleStore(path)
        self.assertTrue(reopened.verify_event_history(record["workflow_digest"]))
        self.assertEqual(len(reopened.read_history(record["workflow_digest"])), 3)
        self.assertTrue(reopened.audit(record["workflow_digest"])["history_valid"])

    def test_review_lifecycle_closed_is_terminal_and_rejects_invalid_review(self):
        store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-terminal.db"
        )
        record = store.register(self._workflow(), created_at="2026-12-21T22:20:00+00:00")
        with self.assertRaises(ValueError):
            store.record_review(
                record["workflow_digest"], expected_version=1, decision="ACKNOWLEDGE",
                reviewer_label="reviewer", reviewed_at="2026-12-21T22:21:00",
                note="Naive timestamp must fail.",
            )
        closed = store.record_review(
            record["workflow_digest"], expected_version=1,
            decision="CLOSE_WITHOUT_RESOLUTION", reviewer_label="reviewer",
            reviewed_at="2026-12-21T22:22:00+00:00", note="Close without resolution.",
        )
        self.assertEqual(closed["state"], "closed")
        with self.assertRaises(GovernanceAuditResolutionLifecycleError):
            store.record_review(
                record["workflow_digest"], expected_version=2, decision="ACKNOWLEDGE",
                reviewer_label="reviewer", reviewed_at="2026-12-21T22:23:00+00:00",
                note="Closed lifecycle must not reopen.",
            )
        self.assertTrue(store.audit(record["workflow_digest"])["history_valid"])



class GovernanceAuditResolutionLifecycleBundleTests(
    GovernanceAuditResolutionLifecycleTests
):
    def test_portable_review_lifecycle_bundle_replays_after_export(self):
        store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-bundle.db"
        )
        workflow = self._workflow()
        record = store.register(workflow, created_at="2026-12-21T22:30:00+00:00")
        store.record_review(
            record["workflow_digest"], expected_version=1, decision="KEEP_SEPARATE",
            reviewer_label="reviewer", reviewed_at="2026-12-21T22:31:00+00:00",
            note="Keep both histories pending external custody validation.",
        )
        payload = build_governance_audit_resolution_lifecycle_bundle(
            store, record["workflow_digest"]
        )
        result = verify_governance_audit_resolution_lifecycle_bundle(payload)
        self.assertTrue(result["verified"])
        self.assertEqual(result["state"], "kept_separate")
        self.assertEqual(result["event_count"], 2)
        self.assertFalse(result["reviewer_identity_authenticated"])
        self.assertFalse(result["recovery_authorized"])

    def test_portable_review_lifecycle_bundle_rejects_tampering(self):
        store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-bundle-tamper.db"
        )
        record = store.register(self._workflow(), created_at="2026-12-21T22:40:00+00:00")
        payload = build_governance_audit_resolution_lifecycle_bundle(
            store, record["workflow_digest"]
        )
        with self.assertRaises(GovernanceAuditResolutionLifecycleBundleError):
            verify_governance_audit_resolution_lifecycle_bundle(payload + b" ")



class GovernanceAuditResolutionLifecycleComparisonTests(
    GovernanceAuditResolutionLifecycleBundleTests
):
    def test_cross_device_review_lifecycle_identical_ignores_local_ids(self):
        workflow = self._workflow()
        left_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-left.db"
        )
        right_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-right.db"
        )
        left = left_store.register(workflow, created_at="2026-12-21T22:50:00+00:00")
        right = right_store.register(workflow, created_at="2026-12-21T22:50:00+00:00")
        self.assertNotEqual(left["lifecycle_id"], right["lifecycle_id"])
        left_bundle = build_governance_audit_resolution_lifecycle_bundle(
            left_store, left["workflow_digest"]
        )
        right_bundle = build_governance_audit_resolution_lifecycle_bundle(
            right_store, right["workflow_digest"]
        )
        result = verify_governance_audit_resolution_lifecycle_comparison(
            build_governance_audit_resolution_lifecycle_comparison(left_bundle, right_bundle)
        )
        self.assertEqual(result["disposition"], "IDENTICAL")
        self.assertTrue(result["same_workflow_scope"])
        self.assertFalse(result["authoritative_device_selected"])

    def test_cross_device_review_lifecycle_progression_and_divergence(self):
        workflow = self._workflow()
        left_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-progress-left.db"
        )
        right_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-progress-right.db"
        )
        left = left_store.register(workflow, created_at="2026-12-21T22:51:00+00:00")
        right = right_store.register(workflow, created_at="2026-12-21T22:51:00+00:00")
        left_store.record_review(
            left["workflow_digest"], expected_version=1, decision="KEEP_SEPARATE",
            reviewer_label="reviewer", reviewed_at="2026-12-21T22:52:00+00:00",
            note="Preserve both.",
        )
        left_bundle = build_governance_audit_resolution_lifecycle_bundle(
            left_store, left["workflow_digest"]
        )
        right_bundle = build_governance_audit_resolution_lifecycle_bundle(
            right_store, right["workflow_digest"]
        )
        result = verify_governance_audit_resolution_lifecycle_comparison(
            build_governance_audit_resolution_lifecycle_comparison(left_bundle, right_bundle)
        )
        self.assertEqual(result["disposition"], "LEFT_AHEAD")
        self.assertEqual(result["common_prefix_events"], 1)
        right_store.record_review(
            right["workflow_digest"], expected_version=1, decision="ESCALATE",
            reviewer_label="other-reviewer", reviewed_at="2026-12-21T22:52:00+00:00",
            note="Escalate separately.",
        )
        right_bundle = build_governance_audit_resolution_lifecycle_bundle(
            right_store, right["workflow_digest"]
        )
        divergent = verify_governance_audit_resolution_lifecycle_comparison(
            build_governance_audit_resolution_lifecycle_comparison(left_bundle, right_bundle)
        )
        self.assertEqual(divergent["disposition"], "DIVERGENT")

    def test_cross_device_review_lifecycle_scope_mismatch_and_tampering(self):
        workflow = self._workflow()
        store_a = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-scope-a.db"
        )
        store_b = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-scope-b.db"
        )
        a = store_a.register(workflow, created_at="2026-12-21T22:53:00+00:00")
        other_workflow = build_governance_audit_history_resolution_workflow(
            self._history("different-left", 1), self._history("different-right", 1)
        )
        b = store_b.register(other_workflow, created_at="2026-12-21T22:53:00+00:00")
        left_bundle = build_governance_audit_resolution_lifecycle_bundle(store_a, a["workflow_digest"])
        right_bundle = build_governance_audit_resolution_lifecycle_bundle(store_b, b["workflow_digest"])
        comparison = build_governance_audit_resolution_lifecycle_comparison(left_bundle, right_bundle)
        self.assertEqual(
            verify_governance_audit_resolution_lifecycle_comparison(comparison)["disposition"],
            "INCOMPARABLE_SCOPE",
        )
        with self.assertRaises(GovernanceAuditResolutionLifecycleComparisonError):
            verify_governance_audit_resolution_lifecycle_comparison(comparison + b" ")



class GovernanceAuditResolutionLifecycleAuditTests(
    GovernanceAuditResolutionLifecycleComparisonTests
):
    def test_aggregate_resolution_audit_requires_review_for_progression(self):
        workflow = self._workflow()
        left_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-audit-left.db"
        )
        right_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-audit-right.db"
        )
        left = left_store.register(workflow, created_at="2026-12-21T23:10:00+00:00")
        right = right_store.register(workflow, created_at="2026-12-21T23:10:00+00:00")
        left_store.record_review(
            left["workflow_digest"], expected_version=1, decision="KEEP_SEPARATE",
            reviewer_label="reviewer", reviewed_at="2026-12-21T23:11:00+00:00",
            note="Retain both records.",
        )
        left_bundle = build_governance_audit_resolution_lifecycle_bundle(
            left_store, left["workflow_digest"]
        )
        right_bundle = build_governance_audit_resolution_lifecycle_bundle(
            right_store, right["workflow_digest"]
        )
        comparison = build_governance_audit_resolution_lifecycle_comparison(
            left_bundle, right_bundle
        )
        report = build_governance_audit_resolution_lifecycle_audit(
            [left_bundle, right_bundle], [comparison]
        )
        result = verify_governance_audit_resolution_lifecycle_audit(report)
        self.assertEqual(result["disposition"], "PROGRESSION_REQUIRES_HUMAN_REVIEW")
        self.assertTrue(result["human_review_required"])
        self.assertFalse(result["authoritative_device_selected"])
        self.assertFalse(result["recovery_authorized"])

    def test_aggregate_resolution_audit_insufficient_and_rejects_unlisted_comparison(self):
        workflow = self._workflow()
        store_a = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-audit-a.db"
        )
        store_b = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "resolution-audit-b.db"
        )
        a = store_a.register(workflow, created_at="2026-12-21T23:12:00+00:00")
        b = store_b.register(workflow, created_at="2026-12-21T23:12:00+00:00")
        a_bundle = build_governance_audit_resolution_lifecycle_bundle(store_a, a["workflow_digest"])
        b_bundle = build_governance_audit_resolution_lifecycle_bundle(store_b, b["workflow_digest"])
        insufficient = verify_governance_audit_resolution_lifecycle_audit(
            build_governance_audit_resolution_lifecycle_audit([a_bundle])
        )
        self.assertEqual(insufficient["disposition"], "INSUFFICIENT_COMPARISON_EVIDENCE")
        comparison = build_governance_audit_resolution_lifecycle_comparison(a_bundle, b_bundle)
        with self.assertRaises(GovernanceAuditResolutionLifecycleAuditError):
            build_governance_audit_resolution_lifecycle_audit([a_bundle], [comparison])
        with self.assertRaises(GovernanceAuditResolutionLifecycleAuditError):
            verify_governance_audit_resolution_lifecycle_audit(
                build_governance_audit_resolution_lifecycle_audit([a_bundle]) + b" "
            )



class GovernanceAuditResolutionDecisionTests(GovernanceAuditResolutionLifecycleAuditTests):
    def test_portable_decision_record_replays_exact_audit_and_human_decision(self):
        workflow = self._workflow()
        left_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "decision-left.db"
        )
        right_store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "decision-right.db"
        )
        left = left_store.register(workflow, created_at="2026-12-21T23:20:00+00:00")
        right = right_store.register(workflow, created_at="2026-12-21T23:20:00+00:00")
        left_store.record_review(
            left["workflow_digest"], expected_version=1, decision="KEEP_SEPARATE",
            reviewer_label="reviewer", reviewed_at="2026-12-21T23:21:00+00:00",
            note="Retain both pending independent evidence.",
        )
        left_bundle = build_governance_audit_resolution_lifecycle_bundle(
            left_store, left["workflow_digest"]
        )
        right_bundle = build_governance_audit_resolution_lifecycle_bundle(
            right_store, right["workflow_digest"]
        )
        comparison = build_governance_audit_resolution_lifecycle_comparison(
            left_bundle, right_bundle
        )
        audit = build_governance_audit_resolution_lifecycle_audit(
            [left_bundle, right_bundle], [comparison]
        )
        record = build_governance_audit_resolution_decision(
            audit, decision="RETAIN_BOTH_AND_ESCALATE",
            reviewer_label="decision reviewer",
            decided_at="2026-12-21T23:22:00+00:00",
            rationale="The histories are not independently anchored; preserve both and request external review.",
        )
        result = verify_governance_audit_resolution_decision(record)
        self.assertTrue(result["verified"])
        self.assertEqual(result["decision"], "RETAIN_BOTH_AND_ESCALATE")
        self.assertEqual(result["audit_disposition"], "PROGRESSION_REQUIRES_HUMAN_REVIEW")
        self.assertFalse(result["decision_authority_authenticated"])
        self.assertFalse(result["recovery_authorized"])

    def test_portable_decision_record_rejects_invalid_time_decision_and_tampering(self):
        audit = build_governance_audit_resolution_lifecycle_audit(
            [build_governance_audit_resolution_lifecycle_bundle(
                (store := SQLiteGovernanceAuditResolutionLifecycleStore(
                    Path(self.tmp.name) / "decision-invalid.db"
                )),
                (record := store.register(
                    self._workflow(), created_at="2026-12-21T23:30:00+00:00"
                ))["workflow_digest"],
            )]
        )
        args = dict(
            audit_payload=audit, decision="ACKNOWLEDGE_FINDINGS",
            reviewer_label="reviewer", decided_at="2026-12-21T23:31:00+00:00",
            rationale="Reviewed the supplied evidence.",
        )
        with self.assertRaises(GovernanceAuditResolutionDecisionError):
            build_governance_audit_resolution_decision(**{**args, "decided_at":"2026-12-21T23:31:00"})
        with self.assertRaises(GovernanceAuditResolutionDecisionError):
            build_governance_audit_resolution_decision(**{**args, "decision":"AUTHORIZE_RECOVERY"})
        payload = build_governance_audit_resolution_decision(**args)
        with self.assertRaises(GovernanceAuditResolutionDecisionError):
            verify_governance_audit_resolution_decision(payload + b" ")



from jarvis_core.governance_audit_resolution_decision_history import (
    GovernanceAuditResolutionDecisionHistoryError,
    build_governance_audit_resolution_decision_history,
    verify_governance_audit_resolution_decision_history,
)


class GovernanceAuditResolutionDecisionHistoryTests(GovernanceAuditResolutionDecisionTests):
    def test_portable_decision_history_replays_order_and_chain(self):
        workflow = self._workflow()
        store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "decision-history.db"
        )
        record = store.register(workflow, created_at="2026-12-21T23:40:00+00:00")
        bundle = build_governance_audit_resolution_lifecycle_bundle(
            store, record["workflow_digest"]
        )
        comparison = build_governance_audit_resolution_lifecycle_audit([bundle])
        decision = build_governance_audit_resolution_decision(
            comparison, decision="ACKNOWLEDGE_FINDINGS",
            reviewer_label="history reviewer",
            decided_at="2026-12-21T23:41:00+00:00",
            rationale="Reviewed this exact supplied lifecycle audit.",
        )
        history = build_governance_audit_resolution_decision_history(
            [decision, decision], stream_id="device-a",
            created_at="2026-12-21T23:42:00+00:00",
        )
        verified = verify_governance_audit_resolution_decision_history(history)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["generation_count"], 2)
        self.assertEqual(verified["decisions"], ["ACKNOWLEDGE_FINDINGS"] * 2)
        self.assertFalse(verified["history_completeness_established"])

    def test_portable_decision_history_rejects_tampering_and_bad_scope(self):
        workflow = self._workflow()
        store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / "decision-history-invalid.db"
        )
        record = store.register(workflow, created_at="2026-12-21T23:50:00+00:00")
        bundle = build_governance_audit_resolution_lifecycle_bundle(
            store, record["workflow_digest"]
        )
        audit = build_governance_audit_resolution_lifecycle_audit([bundle])
        decision = build_governance_audit_resolution_decision(
            audit, decision="KEEP_HISTORIES_SEPARATE", reviewer_label="reviewer",
            decided_at="2026-12-21T23:51:00+00:00",
            rationale="Keep supplied histories separate pending independent custody.",
        )
        with self.assertRaises(GovernanceAuditResolutionDecisionHistoryError):
            build_governance_audit_resolution_decision_history(
                [decision], stream_id=" ", created_at="2026-12-21T23:52:00+00:00"
            )
        history = build_governance_audit_resolution_decision_history(
            [decision], stream_id="device-b", created_at="2026-12-21T23:52:00+00:00"
        )
        with self.assertRaises(GovernanceAuditResolutionDecisionHistoryError):
            verify_governance_audit_resolution_decision_history(history + b" ")



from jarvis_core.governance_audit_resolution_decision_comparison import (
    GovernanceAuditResolutionDecisionComparisonError,
    build_governance_audit_resolution_decision_comparison,
    verify_governance_audit_resolution_decision_comparison,
)


class GovernanceAuditResolutionDecisionComparisonTests(GovernanceAuditResolutionDecisionHistoryTests):
    def _decision_history(self, filename, stream_id, rationale):
        workflow = self._workflow()
        store = SQLiteGovernanceAuditResolutionLifecycleStore(
            Path(self.tmp.name) / filename
        )
        record = store.register(workflow, created_at="2026-12-21T23:55:00+00:00")
        bundle = build_governance_audit_resolution_lifecycle_bundle(
            store, record["workflow_digest"]
        )
        audit = build_governance_audit_resolution_lifecycle_audit([bundle])
        decision = build_governance_audit_resolution_decision(
            audit, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer",
            decided_at="2026-12-21T23:56:00+00:00", rationale=rationale,
        )
        return build_governance_audit_resolution_decision_history(
            [decision], stream_id=stream_id,
            created_at="2026-12-21T23:57:00+00:00",
        )

    def test_cross_device_decision_histories_identical_semantics(self):
        left = self._decision_history("comparison-left.db", "device-left", "Reviewed supplied evidence.")
        right = self._decision_history("comparison-right.db", "device-right", "Reviewed supplied evidence.")
        report = build_governance_audit_resolution_decision_comparison(left, right)
        result = verify_governance_audit_resolution_decision_comparison(report)
        self.assertEqual(result["disposition"], "IDENTICAL")
        self.assertEqual(result["common_semantic_prefix"], 1)
        self.assertFalse(result["authoritative_history_selected"])

    def test_cross_device_decision_histories_diverge_and_tampering_rejected(self):
        left = self._decision_history("comparison-div-left.db", "device-left", "Retain current findings.")
        right = self._decision_history("comparison-div-right.db", "device-right", "Request additional evidence.")
        report = build_governance_audit_resolution_decision_comparison(left, right)
        self.assertEqual(
            verify_governance_audit_resolution_decision_comparison(report)["disposition"],
            "DIVERGENT",
        )
        with self.assertRaises(GovernanceAuditResolutionDecisionComparisonError):
            verify_governance_audit_resolution_decision_comparison(report + b" ")
        with self.assertRaises(GovernanceAuditResolutionDecisionComparisonError):
            build_governance_audit_resolution_decision_comparison(left, left)



from jarvis_core.governance_audit_resolution_decision_reconciliation import (
    GovernanceAuditResolutionDecisionReconciliationError,
    build_governance_audit_resolution_decision_reconciliation,
    verify_governance_audit_resolution_decision_reconciliation,
)


class GovernanceAuditResolutionDecisionReconciliationTests(GovernanceAuditResolutionDecisionComparisonTests):
    def test_multi_device_reconciliation_consistent_and_read_only(self):
        left = self._decision_history("recon-left.db", "recon-left", "Reviewed supplied evidence.")
        right = self._decision_history("recon-right.db", "recon-right", "Reviewed supplied evidence.")
        payload = build_governance_audit_resolution_decision_reconciliation([left, right])
        result = verify_governance_audit_resolution_decision_reconciliation(payload)
        self.assertEqual(result["overall_disposition"], "CONSISTENT_WITH_SUPPLIED_HISTORIES")
        self.assertEqual(result["pairwise_comparison_count"], 1)
        self.assertFalse(result["authoritative_history_selected"])
        self.assertFalse(result["histories_merged"])

    def test_multi_device_reconciliation_detects_divergence_and_rejects_invalid_inventory(self):
        left = self._decision_history("recon-div-left.db", "recon-div-left", "Retain current findings.")
        right = self._decision_history("recon-div-right.db", "recon-div-right", "Request more evidence.")
        third = self._decision_history("recon-div-third.db", "recon-div-third", "Retain current findings.")
        payload = build_governance_audit_resolution_decision_reconciliation([left, right, third])
        result = verify_governance_audit_resolution_decision_reconciliation(payload)
        self.assertEqual(result["overall_disposition"], "DIVERGENCE_REQUIRES_HUMAN_REVIEW")
        self.assertEqual(result["pairwise_comparison_count"], 3)
        with self.assertRaises(GovernanceAuditResolutionDecisionReconciliationError):
            build_governance_audit_resolution_decision_reconciliation([left, left])
        with self.assertRaises(GovernanceAuditResolutionDecisionReconciliationError):
            verify_governance_audit_resolution_decision_reconciliation(payload + b" ")


from jarvis_core.sqlite_governance_decision_reconciliation_lifecycle import (
    GovernanceDecisionReconciliationLifecycleError,
    SQLiteGovernanceDecisionReconciliationLifecycleStore,
)
from jarvis_core.governance_audit_resolution_decision_reconciliation import (
    verify_governance_audit_resolution_decision_reconciliation,
)


class GovernanceDecisionReconciliationLifecycleTests(
    GovernanceAuditResolutionDecisionReconciliationTests
):
    def test_reconciliation_lifecycle_register_cas_reopen_and_audit(self):
        left = self._decision_history(
            "reconciliation-lifecycle-left.db", "recon-lifecycle-left",
            "Reviewed the same supplied evidence.",
        )
        right = self._decision_history(
            "reconciliation-lifecycle-right.db", "recon-lifecycle-right",
            "Reviewed the same supplied evidence.",
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left, right]
        )
        path = Path(self.tmp.name) / "decision-reconciliation-lifecycle.db"
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(path)
        record = store.register(
            reconciliation, created_at="2026-12-21T23:58:00+00:00"
        )
        self.assertEqual(record["state"], "pending_review")
        self.assertEqual(record["state_version"], 1)
        self.assertEqual(
            store.register(reconciliation, created_at="2026-12-21T23:59:00+00:00"),
            record,
        )
        reviewed = store.record_review(
            record["reconciliation_digest"], expected_version=1,
            decision="KEEP_HISTORIES_SEPARATE", reviewer_label="reviewer",
            reviewed_at="2026-12-22T00:01:00+00:00",
            note="Preserve all supplied histories pending independent review.",
        )
        self.assertEqual(reviewed["state"], "kept_separate")
        self.assertEqual(reviewed["state_version"], 2)
        self.assertTrue(store.verify_event_history(record["reconciliation_digest"]))
        self.assertEqual(len(store.read_history(record["reconciliation_digest"])), 2)
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(path)
        self.assertTrue(store.audit(record["reconciliation_digest"])["history_valid"])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleError):
            store.record_review(
                record["reconciliation_digest"], expected_version=1,
                decision="ESCALATE", reviewer_label="reviewer",
                reviewed_at="2026-12-22T00:02:00+00:00", note="Stale version.",
            )

    def _registered_reconciliation_for_read_tests(self, prefix):
        left = self._decision_history(
            f"{prefix}-left.db", f"{prefix}-left", "Same supplied decision."
        )
        right = self._decision_history(
            f"{prefix}-right.db", f"{prefix}-right", "Same supplied decision."
        )
        payload = build_governance_audit_resolution_decision_reconciliation(
            [left, right]
        )
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(
            Path(self.tmp.name) / f"{prefix}-lifecycle.db"
        )
        record = store.register(
            payload, created_at="2026-12-22T00:02:00+00:00"
        )
        return store, record

    def test_read_history_verifies_embedded_reconciliation_once(self):
        store, record = self._registered_reconciliation_for_read_tests(
            "read-history-single-validation"
        )
        with patch(
            "jarvis_core.sqlite_governance_decision_reconciliation_lifecycle.verify_governance_audit_resolution_decision_reconciliation",
            wraps=verify_governance_audit_resolution_decision_reconciliation,
        ) as verify:
            events = store.read_history(record["reconciliation_digest"])
        self.assertEqual(len(events), 1)
        self.assertEqual(verify.call_count, 1)

    def test_audit_verifies_embedded_reconciliation_once(self):
        store, record = self._registered_reconciliation_for_read_tests(
            "audit-single-validation"
        )
        with patch(
            "jarvis_core.sqlite_governance_decision_reconciliation_lifecycle.verify_governance_audit_resolution_decision_reconciliation",
            wraps=verify_governance_audit_resolution_decision_reconciliation,
        ) as verify:
            result = store.audit(record["reconciliation_digest"])
        self.assertTrue(result["history_valid"])
        self.assertEqual(verify.call_count, 1)

    def test_reconciliation_lifecycle_terminal_close_and_input_validation(self):
        left = self._decision_history(
            "reconciliation-close-left.db", "recon-close-left", "Same decision."
        )
        right = self._decision_history(
            "reconciliation-close-right.db", "recon-close-right", "Same decision."
        )
        payload = build_governance_audit_resolution_decision_reconciliation([left, right])
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(
            Path(self.tmp.name) / "decision-reconciliation-close.db"
        )
        record = store.register(payload, created_at="2026-12-22T00:03:00+00:00")
        with self.assertRaises(ValueError):
            store.record_review(
                record["reconciliation_digest"], expected_version=True,
                decision="CLOSE_WITHOUT_RESOLUTION", reviewer_label="reviewer",
                reviewed_at="2026-12-22T00:04:00+00:00", note="Invalid bool version.",
            )
        closed = store.record_review(
            record["reconciliation_digest"], expected_version=1,
            decision="CLOSE_WITHOUT_RESOLUTION", reviewer_label="reviewer",
            reviewed_at="2026-12-22T00:04:00+00:00", note="Close without resolution.",
        )
        self.assertEqual(closed["state"], "closed")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleError):
            store.record_review(
                record["reconciliation_digest"], expected_version=2,
                decision="ESCALATE", reviewer_label="reviewer",
                reviewed_at="2026-12-22T00:05:00+00:00", note="Must remain terminal.",
            )


from jarvis_core.governance_decision_reconciliation_lifecycle_bundle import (
    GovernanceDecisionReconciliationLifecycleBundleError,
    build_governance_decision_reconciliation_lifecycle_bundle,
    verify_governance_decision_reconciliation_lifecycle_bundle,
)


class GovernanceDecisionReconciliationLifecycleBundleTests(
    GovernanceDecisionReconciliationLifecycleTests
):
    def test_portable_reconciliation_lifecycle_bundle_replays_source_and_events(self):
        left = self._decision_history(
            "reconciliation-bundle-left.db", "recon-bundle-left", "Same supplied decision."
        )
        right = self._decision_history(
            "reconciliation-bundle-right.db", "recon-bundle-right", "Same supplied decision."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left, right]
        )
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(
            Path(self.tmp.name) / "reconciliation-bundle.db"
        )
        record = store.register(reconciliation, created_at="2026-12-22T00:10:00+00:00")
        store.record_review(
            record["reconciliation_digest"], expected_version=1,
            decision="ACKNOWLEDGE_RECONCILIATION", reviewer_label="reviewer",
            reviewed_at="2026-12-22T00:11:00+00:00",
            note="The supplied histories are semantically consistent.",
        )
        bundle = build_governance_decision_reconciliation_lifecycle_bundle(
            store, record["reconciliation_digest"]
        )
        verified = verify_governance_decision_reconciliation_lifecycle_bundle(bundle)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["state"], "acknowledged")
        self.assertEqual(verified["event_count"], 2)
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["recovery_authorized"])

    def test_portable_reconciliation_lifecycle_bundle_rejects_tampering(self):
        left = self._decision_history(
            "reconciliation-bundle-tamper-left.db", "recon-bundle-tamper-left", "Same."
        )
        right = self._decision_history(
            "reconciliation-bundle-tamper-right.db", "recon-bundle-tamper-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left, right]
        )
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(
            Path(self.tmp.name) / "reconciliation-bundle-tamper.db"
        )
        record = store.register(reconciliation, created_at="2026-12-22T00:12:00+00:00")
        bundle = build_governance_decision_reconciliation_lifecycle_bundle(
            store, record["reconciliation_digest"]
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleBundleError):
            verify_governance_decision_reconciliation_lifecycle_bundle(bundle + b" ")


from jarvis_core.governance_decision_reconciliation_lifecycle_comparison import (
    GovernanceDecisionReconciliationLifecycleComparisonError,
    build_governance_decision_reconciliation_lifecycle_comparison,
    verify_governance_decision_reconciliation_lifecycle_comparison,
)


class GovernanceDecisionReconciliationLifecycleComparisonTests(
    GovernanceDecisionReconciliationLifecycleBundleTests
):
    def _reconciliation_bundle(self, filename, reconciliation, *, review=False):
        store = SQLiteGovernanceDecisionReconciliationLifecycleStore(
            Path(self.tmp.name) / filename
        )
        record = store.register(
            reconciliation, created_at="2026-12-22T00:20:00+00:00"
        )
        if review:
            store.record_review(
                record["reconciliation_digest"], expected_version=1,
                decision="KEEP_HISTORIES_SEPARATE", reviewer_label="reviewer",
                reviewed_at="2026-12-22T00:21:00+00:00",
                note="Preserve the evidence independently.",
            )
        return build_governance_decision_reconciliation_lifecycle_bundle(
            store, record["reconciliation_digest"]
        )

    def test_cross_device_reconciliation_lifecycle_identical_and_progression(self):
        left_history = self._decision_history(
            "recon-compare-left-history.db", "recon-compare-left", "Same."
        )
        right_history = self._decision_history(
            "recon-compare-right-history.db", "recon-compare-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left_history, right_history]
        )
        left = self._reconciliation_bundle("recon-compare-device-a.db", reconciliation)
        right = self._reconciliation_bundle("recon-compare-device-b.db", reconciliation)
        result = verify_governance_decision_reconciliation_lifecycle_comparison(
            build_governance_decision_reconciliation_lifecycle_comparison(left, right)
        )
        self.assertEqual(result["disposition"], "IDENTICAL")
        self.assertEqual(result["common_prefix_events"], 1)
        right_reviewed = self._reconciliation_bundle(
            "recon-compare-device-c.db", reconciliation, review=True
        )
        result = verify_governance_decision_reconciliation_lifecycle_comparison(
            build_governance_decision_reconciliation_lifecycle_comparison(left, right_reviewed)
        )
        self.assertEqual(result["disposition"], "RIGHT_AHEAD")
        self.assertEqual(result["common_prefix_events"], 1)

    def test_cross_device_reconciliation_lifecycle_scope_and_tamper_rejected(self):
        left_histories = [
            self._decision_history("recon-scope-a.db", "recon-scope-a", "Same."),
            self._decision_history("recon-scope-b.db", "recon-scope-b", "Same."),
        ]
        right_histories = [
            self._decision_history("recon-scope-c.db", "recon-scope-c", "Different."),
            self._decision_history("recon-scope-d.db", "recon-scope-d", "Different."),
        ]
        left_rec = build_governance_audit_resolution_decision_reconciliation(left_histories)
        right_rec = build_governance_audit_resolution_decision_reconciliation(right_histories)
        left = self._reconciliation_bundle("recon-scope-device-a.db", left_rec)
        right = self._reconciliation_bundle("recon-scope-device-b.db", right_rec)
        report = build_governance_decision_reconciliation_lifecycle_comparison(left, right)
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_comparison(report)["disposition"],
            "INCOMPARABLE_SCOPE",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleComparisonError):
            verify_governance_decision_reconciliation_lifecycle_comparison(report + b" ")


from jarvis_core.governance_decision_reconciliation_lifecycle_audit import (
    AUDIT_SCHEMA_VERSION,
    LEGACY_AUDIT_SCHEMA_VERSION,
    GovernanceDecisionReconciliationLifecycleAuditError,
    _build as _build_governance_lifecycle_audit,
    _reconstruct_comparisons,
    build_governance_decision_reconciliation_lifecycle_audit,
    verify_governance_decision_reconciliation_lifecycle_audit,
)


class GovernanceDecisionReconciliationLifecycleAuditTests(
    GovernanceDecisionReconciliationLifecycleComparisonTests
):
    def test_lifecycle_governance_audit_requires_complete_pairwise_evidence(self):
        left_history = self._decision_history(
            "recon-audit-history-left.db", "recon-audit-left", "Same."
        )
        right_history = self._decision_history(
            "recon-audit-history-right.db", "recon-audit-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left_history, right_history]
        )
        left = self._reconciliation_bundle("recon-audit-device-left.db", reconciliation)
        right = self._reconciliation_bundle("recon-audit-device-right.db", reconciliation)
        comparison = build_governance_decision_reconciliation_lifecycle_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit(
            [left, right], [comparison]
        )
        result = verify_governance_decision_reconciliation_lifecycle_audit(report)
        raw_audit = json.loads(report.decode("utf-8"))
        self.assertEqual(raw_audit["schema_version"], "0.2")
        self.assertNotIn("comparison_payloads_b64", raw_audit)
        self.assertEqual(len(raw_audit["comparison_inventory"]), 1)
        replay = _reconstruct_comparisons(
            [left, right], raw_audit["comparison_inventory"]
        )
        self.assertTrue(hasattr(replay, "__next__"))
        self.assertEqual(next(replay), comparison)
        self.assertEqual(result["disposition"], "CONSISTENT_WITH_SUPPLIED_EVIDENCE")
        self.assertEqual(result["bundle_count"], 2)
        self.assertEqual(result["comparison_count"], 1)
        self.assertFalse(result["authoritative_device_selected"])
        incomplete = build_governance_decision_reconciliation_lifecycle_audit(
            [left, right], []
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit(incomplete)[
                "disposition"
            ],
            "INSUFFICIENT_COMPARISON_EVIDENCE",
        )

    def test_lifecycle_governance_audit_detects_divergence_and_tampering(self):
        left_history = self._decision_history(
            "recon-audit-div-left.db", "recon-audit-div-left", "Same."
        )
        right_history = self._decision_history(
            "recon-audit-div-right.db", "recon-audit-div-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left_history, right_history]
        )
        left = self._reconciliation_bundle(
            "recon-audit-div-device-left.db", reconciliation, review=True
        )
        other_store = SQLiteGovernanceDecisionReconciliationLifecycleStore(
            Path(self.tmp.name) / "recon-audit-div-device-right.db"
        )
        record = other_store.register(
            reconciliation, created_at="2026-12-22T00:20:00+00:00"
        )
        other_store.record_review(
            record["reconciliation_digest"], expected_version=1,
            decision="ESCALATE", reviewer_label="reviewer",
            reviewed_at="2026-12-22T00:21:00+00:00",
            note="Escalate the conflicting review outcome.",
        )
        right = build_governance_decision_reconciliation_lifecycle_bundle(
            other_store, record["reconciliation_digest"]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit(
            [left, right], [comparison]
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit(report)[
                "disposition"
            ],
            "DIVERGENCE_REQUIRES_HUMAN_REVIEW",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditError):
            verify_governance_decision_reconciliation_lifecycle_audit(report + b" ")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditError):
            build_governance_decision_reconciliation_lifecycle_audit(
                [left, right], [comparison, comparison]
            )


    def test_lifecycle_governance_audit_preserves_legacy_schema_01(self):
        left_history = self._decision_history(
            "recon-audit-legacy-left.db", "recon-audit-legacy-left", "Same."
        )
        right_history = self._decision_history(
            "recon-audit-legacy-right.db", "recon-audit-legacy-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left_history, right_history]
        )
        left = self._reconciliation_bundle("recon-audit-legacy-device-left.db", reconciliation)
        right = self._reconciliation_bundle("recon-audit-legacy-device-right.db", reconciliation)
        comparison = build_governance_decision_reconciliation_lifecycle_comparison(
            left, right
        )
        legacy_report = _build_governance_lifecycle_audit(
            [left, right], [comparison],
            schema_version=LEGACY_AUDIT_SCHEMA_VERSION,
            comparison_count=1,
        )
        legacy_payload = json.dumps(
            legacy_report, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        raw = json.loads(legacy_payload.decode("utf-8"))
        self.assertEqual(raw["schema_version"], LEGACY_AUDIT_SCHEMA_VERSION)
        self.assertIn("comparison_payloads_b64", raw)
        verified = verify_governance_decision_reconciliation_lifecycle_audit(
            legacy_payload
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["bundle_count"], 2)
        self.assertEqual(verified["comparison_count"], 1)

    def test_lifecycle_governance_audit_preflights_encoded_bundle_budget(self):
        with (
            patch(
                "jarvis_core.governance_decision_reconciliation_lifecycle_audit.MAX_AUDIT_BYTES",
                64,
            ),
            patch(
                "jarvis_core.governance_decision_reconciliation_lifecycle_audit.verify_governance_decision_reconciliation_lifecycle_bundle"
            ) as verify_bundle,
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditError):
                _build_governance_lifecycle_audit(
                    [b"x" * 49, b"small"],
                    [],
                    schema_version=AUDIT_SCHEMA_VERSION,
                    comparison_count=0,
                )
            verify_bundle.assert_not_called()


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history,
    verify_governance_decision_reconciliation_lifecycle_audit_history,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryTests(
    GovernanceDecisionReconciliationLifecycleAuditTests
):
    def _audit_history_report(self, suffix, *, reviewed=False):
        left_history = self._decision_history(
            f"audit-history-source-left-{suffix}.db",
            f"audit-history-left-{suffix}", "Same decision.",
        )
        right_history = self._decision_history(
            f"audit-history-source-right-{suffix}.db",
            f"audit-history-right-{suffix}", "Same decision.",
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [left_history, right_history]
        )
        left = self._reconciliation_bundle(
            f"audit-history-device-left-{suffix}.db", reconciliation,
            review=reviewed,
        )
        right = self._reconciliation_bundle(
            f"audit-history-device-right-{suffix}.db", reconciliation,
        )
        comparison = build_governance_decision_reconciliation_lifecycle_comparison(
            left, right
        )
        return build_governance_decision_reconciliation_lifecycle_audit(
            [left, right], [comparison]
        )

    def test_portable_audit_history_generation_chain_and_replay(self):
        first = self._audit_history_report("first")
        second = self._audit_history_report("second", reviewed=True)
        history = build_governance_decision_reconciliation_lifecycle_audit_history(
            [first, second],
            stream_id="decision-reconciliation-audit-stream",
            created_at=[
                "2026-12-22T01:00:00+00:00",
                "2026-12-22T01:05:00+00:00",
            ],
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history(
            history
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["entry_count"], 2)
        self.assertEqual(
            [item["generation"] for item in verified["entries"]], [1, 2]
        )
        self.assertEqual(
            verified["entries"][0]["disposition"],
            "CONSISTENT_WITH_SUPPLIED_EVIDENCE",
        )
        self.assertFalse(verified["external_custody_authenticated"])
        self.assertFalse(verified["history_completeness_established"])

    def test_portable_audit_history_rejects_bad_inputs_and_tampering(self):
        first = self._audit_history_report("tamper-first")
        second = self._audit_history_report("tamper-second")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history(
                [first, second], stream_id="stream", created_at=["not-a-time", "2026-12-22T01:00:00+00:00"]
            )
        history = build_governance_decision_reconciliation_lifecycle_audit_history(
            [first, second], stream_id="stream",
            created_at=[
                "2026-12-22T01:00:00+00:00",
                "2026-12-22T01:01:00+00:00",
            ],
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history(
                history + b" "
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history(
                history.replace(b'"generation":2', b'"generation":3')
            )


    def test_portable_audit_history_preflights_encoded_payload_budget(self):
        with (
            patch(
                "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history.MAX_HISTORY_BYTES",
                64,
            ),
            patch(
                "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history.verify_governance_decision_reconciliation_lifecycle_audit"
            ) as verify_audit,
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history(
                    [b"x" * 49],
                    stream_id="preflight-stream",
                    created_at=["2026-12-22T01:00:00+00:00"],
                )
            verify_audit.assert_not_called()


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_comparison import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_comparison,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryTests
):
    def _audit_for_shared_reconciliation(self, reconciliation, suffix, *, left_review=False):
        left = self._reconciliation_bundle(
            f"audit-history-compare-left-{suffix}.db", reconciliation,
            review=left_review,
        )
        right = self._reconciliation_bundle(
            f"audit-history-compare-right-{suffix}.db", reconciliation,
        )
        comparison = build_governance_decision_reconciliation_lifecycle_comparison(
            left, right
        )
        return build_governance_decision_reconciliation_lifecycle_audit(
            [left, right], [comparison]
        )

    def test_cross_device_audit_history_identical_and_progression(self):
        source_left = self._decision_history(
            "audit-history-shared-left.db", "audit-history-shared-left", "Same."
        )
        source_right = self._decision_history(
            "audit-history-shared-right.db", "audit-history-shared-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [source_left, source_right]
        )
        audit_one = self._audit_for_shared_reconciliation(
            reconciliation, "generation-one"
        )
        audit_two = self._audit_for_shared_reconciliation(
            reconciliation, "generation-two", left_review=True
        )
        left_history = build_governance_decision_reconciliation_lifecycle_audit_history(
            [audit_one, audit_two], stream_id="device-left",
            created_at=[
                "2026-12-22T02:00:00+00:00",
                "2026-12-22T02:05:00+00:00",
            ],
        )
        right_history = build_governance_decision_reconciliation_lifecycle_audit_history(
            [audit_one, audit_two], stream_id="device-right",
            created_at=[
                "2026-12-22T03:00:00+00:00",
                "2026-12-22T03:05:00+00:00",
            ],
        )
        identical = verify_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
                left_history, right_history
            )
        )
        self.assertEqual(identical["disposition"], "IDENTICAL")
        self.assertEqual(identical["common_prefix_generations"], 2)
        shorter = build_governance_decision_reconciliation_lifecycle_audit_history(
            [audit_one], stream_id="device-short",
            created_at=["2026-12-22T04:00:00+00:00"],
        )
        progression = verify_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
                shorter, left_history
            )
        )
        self.assertEqual(progression["disposition"], "RIGHT_AHEAD")
        self.assertEqual(progression["common_prefix_generations"], 1)

    def test_cross_device_audit_history_scope_and_tampering(self):
        first_left = self._decision_history(
            "audit-history-scope-left-a.db", "audit-history-scope-left-a", "Same."
        )
        first_right = self._decision_history(
            "audit-history-scope-left-b.db", "audit-history-scope-left-b", "Same."
        )
        second_left = self._decision_history(
            "audit-history-scope-right-a.db", "audit-history-scope-right-a", "Other."
        )
        second_right = self._decision_history(
            "audit-history-scope-right-b.db", "audit-history-scope-right-b", "Other."
        )
        first_rec = build_governance_audit_resolution_decision_reconciliation(
            [first_left, first_right]
        )
        second_rec = build_governance_audit_resolution_decision_reconciliation(
            [second_left, second_right]
        )
        first_audit = self._audit_for_shared_reconciliation(first_rec, "scope-first")
        second_audit = self._audit_for_shared_reconciliation(second_rec, "scope-second")
        left = build_governance_decision_reconciliation_lifecycle_audit_history(
            [first_audit], stream_id="scope-left",
            created_at=["2026-12-22T05:00:00+00:00"],
        )
        right = build_governance_decision_reconciliation_lifecycle_audit_history(
            [second_audit], stream_id="scope-right",
            created_at=["2026-12-22T05:01:00+00:00"],
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            left, right
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit_history_comparison(
                report
            )["disposition"],
            "INCOMPARABLE_SCOPE",
        )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_comparison(
                report + b" "
            )


from jarvis_core.sqlite_governance_decision_reconciliation_lifecycle_audit_history import (
    SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError,
    SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryStore,
)


class SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonTests
):
    def test_sqlite_audit_history_append_cas_reopen_and_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "decision-reconciliation-audit-history.db"
            first = self._audit_history_report("sqlite-first")
            second = self._audit_history_report("sqlite-second", reviewed=True)
            history_one = build_governance_decision_reconciliation_lifecycle_audit_history(
                [first], stream_id="sqlite-audit-stream",
                created_at=["2026-12-22T06:00:00+00:00"],
            )
            history_two = build_governance_decision_reconciliation_lifecycle_audit_history(
                [first, second], stream_id="sqlite-audit-stream",
                created_at=[
                    "2026-12-22T06:00:00+00:00",
                    "2026-12-22T06:05:00+00:00",
                ],
            )
            store = SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryStore(path)
            first_result = store.append(
                history_one, expected_generation=0,
                updated_at="2026-12-22T06:01:00+00:00",
            )
            self.assertEqual(first_result["generation"], 1)
            with self.assertRaises(SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError):
                store.append(
                    history_two, expected_generation=0,
                    updated_at="2026-12-22T06:06:00+00:00",
                )
            second_result = store.append(
                history_two, expected_generation=1,
                updated_at="2026-12-22T06:06:00+00:00",
            )
            self.assertEqual(second_result["generation"], 2)
            self.assertTrue(store.verify_event_history("sqlite-audit-stream"))
            store = SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryStore(path)
            record = store.get("sqlite-audit-stream")
            self.assertEqual(record["generation"], 2)
            self.assertEqual(record["history_payload"], history_two)
            self.assertTrue(store.audit("sqlite-audit-stream")["history_valid"])
            self.assertTrue(store.read_history("sqlite-audit-stream")["verified"])

    def test_sqlite_audit_history_rejects_non_prefix_and_protects_event_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "decision-reconciliation-audit-history.db"
            first = self._audit_history_report("sqlite-prefix-original")
            alternate = self._audit_history_report("sqlite-prefix-alternate")
            second = self._audit_history_report("sqlite-prefix-second")
            original = build_governance_decision_reconciliation_lifecycle_audit_history(
                [first], stream_id="prefix-stream",
                created_at=["2026-12-22T07:00:00+00:00"],
            )
            replacement = build_governance_decision_reconciliation_lifecycle_audit_history(
                [alternate, second], stream_id="prefix-stream",
                created_at=[
                    "2026-12-22T07:00:00+00:00",
                    "2026-12-22T07:05:00+00:00",
                ],
            )
            store = SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryStore(path)
            store.append(
                original, expected_generation=0,
                updated_at="2026-12-22T07:01:00+00:00",
            )
            with self.assertRaises(SQLiteGovernanceDecisionReconciliationLifecycleAuditHistoryError):
                store.append(
                    replacement, expected_generation=1,
                    updated_at="2026-12-22T07:06:00+00:00",
                )
            with sqlite3.connect(path) as connection:
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(
                        "UPDATE governance_decision_reconciliation_audit_history_events "
                        "SET event_digest='tampered'"
                    )
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(
                        "DELETE FROM governance_decision_reconciliation_audit_history_events"
                    )


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_audit import (
    AUDIT_SCHEMA_VERSION,
    LEGACY_AUDIT_SCHEMA_VERSION,
    GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError,
    _build as _build_governance_audit_history,
    build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit,
    verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryComparisonTests
):
    def _history_for_governance_audit(self, stream_id, audit_payloads, suffix):
        return build_governance_decision_reconciliation_lifecycle_audit_history(
            audit_payloads,
            stream_id=stream_id,
            created_at=[
                f"2026-12-22T08:{index:02d}:00+00:00"
                for index in range(len(audit_payloads))
            ],
        )

    def test_history_governance_audit_requires_complete_pairwise_comparisons(self):
        source_left = self._decision_history(
            "history-governance-source-left.db", "history-governance-left", "Same."
        )
        source_right = self._decision_history(
            "history-governance-source-right.db", "history-governance-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [source_left, source_right]
        )
        audit_one = self._audit_for_shared_reconciliation(
            reconciliation, "history-governance-one"
        )
        audit_two = self._audit_for_shared_reconciliation(
            reconciliation, "history-governance-two", left_review=True
        )
        left = self._history_for_governance_audit(
            "history-governance-device-left", [audit_one, audit_two], "left"
        )
        right = self._history_for_governance_audit(
            "history-governance-device-right", [audit_one, audit_two], "right"
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
            [left, right], [comparison]
        )
        raw_audit = json.loads(report.decode("utf-8"))
        self.assertEqual(raw_audit["schema_version"], AUDIT_SCHEMA_VERSION)
        self.assertNotIn("comparison_payloads_b64", raw_audit)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
            report
        )
        legacy = canonical_json(_build_governance_audit_history(
            [left, right], [comparison],
            schema_version=LEGACY_AUDIT_SCHEMA_VERSION,
        )).encode("utf-8")
        self.assertTrue(
            verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                legacy
            )["verified"]
        )
        self.assertEqual(verified["disposition"], "CONSISTENT_WITH_SUPPLIED_EVIDENCE")
        self.assertEqual(verified["history_count"], 2)
        self.assertEqual(verified["comparison_count"], 1)
        self.assertFalse(verified["authoritative_history_selected"])
        incomplete = build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
            [left, right], []
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                incomplete
            )["disposition"],
            "INSUFFICIENT_COMPARISON_EVIDENCE",
        )

    def test_history_governance_audit_detects_divergence_and_rejects_tampering(self):
        source_left = self._decision_history(
            "history-governance-div-source-left.db", "history-governance-div-left", "Same."
        )
        source_right = self._decision_history(
            "history-governance-div-source-right.db", "history-governance-div-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [source_left, source_right]
        )
        first = self._audit_for_shared_reconciliation(
            reconciliation, "history-governance-div-first"
        )
        divergent = self._audit_for_shared_reconciliation(
            reconciliation, "history-governance-div-second", left_review=True
        )
        left = self._history_for_governance_audit(
            "history-governance-div-device-left", [first, first], "left"
        )
        right = self._history_for_governance_audit(
            "history-governance-div-device-right", [first, divergent], "right"
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
            [left, right], [comparison]
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                report
            )["disposition"],
            "DIVERGENCE_REQUIRES_HUMAN_REVIEW",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                report + b" "
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError):
            build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                [left, right], [comparison, comparison]
            )


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditTests
):
    def _governance_audit_for_decision(self, suffix):
        source_left = self._decision_history(
            f"decision-record-source-left-{suffix}.db",
            f"decision-record-left-{suffix}", "Same.",
        )
        source_right = self._decision_history(
            f"decision-record-source-right-{suffix}.db",
            f"decision-record-right-{suffix}", "Same.",
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [source_left, source_right]
        )
        # This wrapper test needs one complete audit generation, not two.
        # Multi-generation progression is covered by the dedicated history tests.
        audit = self._audit_for_shared_reconciliation(
            reconciliation, f"decision-record-audit-{suffix}"
        )
        left = self._history_for_governance_audit(
            f"decision-record-device-left-{suffix}", [audit], "left"
        )
        right = self._history_for_governance_audit(
            f"decision-record-device-right-{suffix}", [audit], "right"
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            left, right
        )
        return build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
            [left, right], [comparison]
        )

    def test_audit_history_decision_record_replays_and_binds_audit(self):
        audit = self._governance_audit_for_decision("valid")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision(
            audit,
            decision="RETAIN_BOTH_AND_ESCALATE",
            reviewer_label="reviewer-a",
            decided_at="2026-12-22T09:00:00+00:00",
            rationale="The supplied evidence is consistent but is not an authority source.",
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision(
            record
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "RETAIN_BOTH_AND_ESCALATE")
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_audit_history_decision_record_rejects_invalid_fields_and_tampering(self):
        audit = self._governance_audit_for_decision("invalid")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision(
                audit, decision="SELECT_AUTHORITATIVE_HISTORY",
                reviewer_label="reviewer", decided_at="2026-12-22T09:00:00+00:00",
                rationale="Not an allowed decision.",
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision(
                audit, decision="ACKNOWLEDGE_FINDINGS",
                reviewer_label="reviewer", decided_at="2026-12-22T09:00:00",
                rationale="A timezone is required.",
            )
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision(
            audit, decision="REQUEST_MORE_EVIDENCE", reviewer_label="reviewer",
            decided_at="2026-12-22T09:01:00+00:00",
            rationale="Preserve both histories and request independent custody evidence.",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision(
                record + b" "
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision(
                record.replace(b'"decision":"REQUEST_MORE_EVIDENCE"',
                               b'"decision":"ACKNOWLEDGE_FINDINGS"')
            )


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_history import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_history,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionTests
):
    def test_portable_audit_history_decision_history_replays_chain(self):
        audit_one = self._governance_audit_for_decision("history-one")
        audit_two = self._governance_audit_for_decision("history-two")
        first = build_governance_decision_reconciliation_lifecycle_audit_history_decision(
            audit_one, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer-a",
            decided_at="2026-12-22T10:00:00+00:00",
            rationale="The supplied audit is internally consistent.",
        )
        second = build_governance_decision_reconciliation_lifecycle_audit_history_decision(
            audit_two, decision="REQUEST_MORE_EVIDENCE", reviewer_label="reviewer-b",
            decided_at="2026-12-22T10:05:00+00:00",
            rationale="Retain both histories pending independent custody evidence.",
        )
        history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
            [first, second], stream_id="audit-history-decision-stream",
            created_at=[
                "2026-12-22T10:01:00+00:00",
                "2026-12-22T10:06:00+00:00",
            ],
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
            history
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["entry_count"], 2)
        self.assertEqual(
            verified["decisions"],
            ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"],
        )
        self.assertFalse(verified["external_custody_authenticated"])
        self.assertFalse(verified["history_completeness_established"])

    def test_portable_audit_history_decision_history_rejects_bad_chain(self):
        audit = self._governance_audit_for_decision("history-invalid")
        decision = build_governance_decision_reconciliation_lifecycle_audit_history_decision(
            audit, decision="KEEP_HISTORIES_SEPARATE", reviewer_label="reviewer",
            decided_at="2026-12-22T11:00:00+00:00",
            rationale="Preserve each supplied history without merging.",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
                [decision], stream_id="bad-time",
                created_at=["2026-12-22T11:01:00"],
            )
        history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
            [decision], stream_id="history-stream",
            created_at=["2026-12-22T11:01:00+00:00"],
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
                history + b" "
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
                history.replace(b'"generation":1', b'"generation":2')
            )


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_comparison import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionHistoryTests
):
    def _decision_history_for_comparison(self, suffix, decisions):
        payloads = []
        for index, decision_name in enumerate(decisions):
            audit = self._governance_audit_for_decision(f"comparison-{suffix}-{index}")
            payloads.append(
                build_governance_decision_reconciliation_lifecycle_audit_history_decision(
                    audit, decision=decision_name, reviewer_label=f"reviewer-{suffix}",
                    decided_at=f"2026-12-22T12:{index:02d}:00+00:00",
                    rationale=f"Review entry {index} for comparison.",
                )
            )
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_history(
            payloads, stream_id=f"decision-comparison-{suffix}",
            created_at=[
                f"2026-12-22T12:{index:02d}:30+00:00"
                for index in range(len(payloads))
            ],
        )

    def test_cross_device_decision_history_identical_and_progression(self):
        left = self._decision_history_for_comparison(
            "left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._decision_history_for_comparison(
            "right", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        identical = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
                left, right
            )
        )
        self.assertEqual(identical["disposition"], "IDENTICAL")
        self.assertEqual(identical["common_semantic_prefix"], 2)
        shorter = self._decision_history_for_comparison(
            "short", ["ACKNOWLEDGE_FINDINGS"]
        )
        progression = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
                shorter, left
            )
        )
        self.assertEqual(progression["disposition"], "RIGHT_AHEAD")
        self.assertEqual(progression["common_semantic_prefix"], 1)

    def test_cross_device_decision_history_divergence_and_tampering(self):
        left = self._decision_history_for_comparison(
            "div-left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._decision_history_for_comparison(
            "div-right", ["ACKNOWLEDGE_FINDINGS", "KEEP_HISTORIES_SEPARATE"]
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            left, right
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            report
        )
        self.assertEqual(verified["disposition"], "DIVERGENT")
        self.assertEqual(verified["common_semantic_prefix"], 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
                report + b" "
            )



class GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditHardeningTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditTests
):
    def test_history_governance_audit_rejects_self_comparison(self):
        source_left = self._decision_history(
            "history-governance-self-source-left.db", "history-governance-self-left", "Same."
        )
        source_right = self._decision_history(
            "history-governance-self-source-right.db", "history-governance-self-right", "Same."
        )
        reconciliation = build_governance_audit_resolution_decision_reconciliation(
            [source_left, source_right]
        )
        first = self._audit_for_shared_reconciliation(
            reconciliation, "history-governance-self-first"
        )
        left = self._history_for_governance_audit(
            "history-governance-self-device-left", [first], "left"
        )
        right = self._history_for_governance_audit(
            "history-governance-self-device-right", [first], "right"
        )
        self_comparison = build_governance_decision_reconciliation_lifecycle_audit_history_comparison(
            left, left
        )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                [left, right], [self_comparison]
            )

    def test_history_governance_audit_rejects_non_bytes_inventory(self):
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                [b"valid-shape-is-not-enough", ""], []
            )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryGovernanceAuditError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_governance_audit(
                [], ""
            )


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionComparisonTests
):
    def test_decision_governance_audit_requires_all_pairwise_comparisons(self):
        left = self._decision_history_for_comparison(
            "gov-audit-left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._decision_history_for_comparison(
            "gov-audit-right", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            [left, right], [comparison]
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            report
        )
        self.assertEqual(verified["disposition"], "CONSISTENT_WITH_SUPPLIED_EVIDENCE")
        self.assertEqual(verified["history_count"], 2)
        self.assertEqual(verified["comparison_count"], 1)
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["reviewer_identity_authenticated"])
        incomplete = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            [left, right], []
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                incomplete
            )["disposition"],
            "INSUFFICIENT_COMPARISON_EVIDENCE",
        )

    def test_decision_governance_audit_reports_divergence_and_rejects_self_pair(self):
        left = self._decision_history_for_comparison(
            "gov-audit-div-left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._decision_history_for_comparison(
            "gov-audit-div-right", ["ACKNOWLEDGE_FINDINGS", "KEEP_HISTORIES_SEPARATE"]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            [left, right], [comparison]
        )
        self.assertEqual(
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                report
            )["disposition"],
            "DIVERGENCE_REQUIRES_HUMAN_REVIEW",
        )
        self_comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            left, left
        )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                [left, right], [self_comparison]
            )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                report + b" "
            )


    def test_decision_governance_audit_rejects_aggregate_input_over_limit(self):
        left = self._decision_history_for_comparison(
            "aggregate-limit-left", ["ACKNOWLEDGE_FINDINGS"]
        )
        right = self._decision_history_for_comparison(
            "aggregate-limit-right", ["ACKNOWLEDGE_FINDINGS"]
        )
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit.MAX_AUDIT_BYTES",
            1,
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                    [left, right], []
                )



    def test_decision_governance_audit_preflights_base64_expansion_before_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit.MAX_AUDIT_BYTES",
            6000,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_history",
            side_effect=AssertionError("history replay must not start"),
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                    [b"x" * 100, b"y" * 100], []
                )

    def test_decision_governance_audit_rejects_duplicate_json_keys_and_nonfinite_values(self):
        left = self._decision_history_for_comparison(
            "strict-json-left", ["ACKNOWLEDGE_FINDINGS"]
        )
        right = self._decision_history_for_comparison(
            "strict-json-right", ["ACKNOWLEDGE_FINDINGS"]
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            [left, right], []
        )
        duplicate_key = report.replace(
            b'"format":', b'"format":"shadow", "format":', 1
        )
        nonfinite = report.replace(
            b'"missing_pair_count":0',
            b'"missing_pair_count":NaN',
            1,
        )
        for malformed in (duplicate_key, nonfinite):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditError
            ):
                verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
                    malformed
                )



from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditTests
):
    def _decision_governance_audit(self, suffix, divergent=False):
        left_decisions = ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        right_decisions = (
            ["ACKNOWLEDGE_FINDINGS", "KEEP_HISTORIES_SEPARATE"]
            if divergent else left_decisions
        )
        left = self._decision_history_for_comparison(f"decision-record-audit-left-{suffix}", left_decisions)
        right = self._decision_history_for_comparison(f"decision-record-audit-right-{suffix}", right_decisions)
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_comparison(
            left, right
        )
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit(
            [left, right], [comparison]
        )

    def test_decision_history_governance_audit_decision_binds_and_replays(self):
        audit = self._decision_governance_audit("valid")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            audit,
            decision="RETAIN_DIVERGENT_HISTORIES",
            reviewer_label="reviewer-a",
            decided_at="2026-12-22T13:00:00+00:00",
            rationale="Preserve the supplied histories pending independently authenticated custody evidence.",
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            record
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "RETAIN_DIVERGENT_HISTORIES")
        self.assertEqual(verified["history_count"], 2)
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_decision_history_governance_audit_decision_rejects_invalid_and_tampered(self):
        audit = self._decision_governance_audit("invalid", divergent=True)
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                audit, decision="SELECT_AUTHORITATIVE_HISTORY", reviewer_label="reviewer",
                decided_at="2026-12-22T13:00:00+00:00", rationale="Not permitted.",
            )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                audit, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer",
                decided_at="2026-12-22T13:00:00", rationale="Timezone required.",
            )
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            audit, decision="REQUEST_MORE_EVIDENCE", reviewer_label="reviewer",
            decided_at="2026-12-22T13:01:00+00:00",
            rationale="Obtain independent custody and trusted-time evidence.",
        )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                record + b" "
            )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                record.replace(b'"decision":"REQUEST_MORE_EVIDENCE"',
                               b'"decision":"ACKNOWLEDGE_FINDINGS"')
            )


    def test_decision_record_rejects_oversized_timestamp_before_audit_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit",
            side_effect=AssertionError("audit replay must not start"),
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                    b"{}",
                    decision="ACKNOWLEDGE_FINDINGS",
                    reviewer_label="reviewer",
                    decided_at="2" * 65,
                    rationale="Timestamp length boundary.",
                )


    def test_decision_record_verifier_rejects_oversized_timestamp_before_audit_replay(self):
        audit = self._decision_governance_audit("oversized-verify-time")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            audit,
            decision="ACKNOWLEDGE_FINDINGS",
            reviewer_label="reviewer",
            decided_at="2026-12-22T13:01:00+00:00",
            rationale="Validate metadata before nested replay.",
        )
        malformed = record.replace(
            b'"decided_at":"2026-12-22T13:01:00+00:00"',
            b'"decided_at":"' + (b"2" * 65) + b'"',
        )
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit",
            side_effect=AssertionError("nested audit replay must not start"),
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionError
            ):
                verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                    malformed
                )


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionTests
):
    def test_decision_governance_audit_decision_history_replays_chain(self):
        first_audit = self._decision_governance_audit("chain-one")
        second_audit = self._decision_governance_audit("chain-two", divergent=True)
        first = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            first_audit, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer-a",
            decided_at="2026-12-22T14:00:00+00:00",
            rationale="The supplied comparison evidence has been reviewed.",
        )
        second = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            second_audit, decision="RETAIN_DIVERGENT_HISTORIES", reviewer_label="reviewer-b",
            decided_at="2026-12-22T14:05:00+00:00",
            rationale="Preserve the divergent histories without selecting a source.",
        )
        history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
            [first, second], stream_id="governance-audit-decision-stream",
            created_at=[
                "2026-12-22T14:01:00+00:00",
                "2026-12-22T14:06:00+00:00",
            ],
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
            history
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["entry_count"], 2)
        self.assertEqual(
            verified["decisions"],
            ["ACKNOWLEDGE_FINDINGS", "RETAIN_DIVERGENT_HISTORIES"],
        )
        self.assertFalse(verified["external_custody_authenticated"])
        self.assertFalse(verified["history_completeness_established"])

    def test_decision_governance_audit_decision_history_rejects_bad_chain(self):
        audit = self._decision_governance_audit("chain-invalid")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            audit, decision="KEEP_HISTORIES_SEPARATE", reviewer_label="reviewer",
            decided_at="2026-12-22T15:00:00+00:00",
            rationale="Keep each supplied history distinct.",
        )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
                [record], stream_id="bad-time", created_at=["2026-12-22T15:01:00"]
            )
        history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
            [record], stream_id="valid-stream",
            created_at=["2026-12-22T15:01:00+00:00"],
        )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
                history + b" "
            )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
                history.replace(b'"generation":1', b'"generation":2')
            )


    def test_decision_governance_audit_decision_history_rejects_aggregate_input_over_limit(self):
        audit = self._decision_governance_audit("aggregate-limit")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
            audit,
            decision="ACKNOWLEDGE_FINDINGS",
            reviewer_label="reviewer",
            decided_at="2026-12-22T17:00:00+00:00",
            rationale="Record the supplied findings.",
        )
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history.MAX_HISTORY_BYTES",
            len(record) * 2 - 1,
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
                    [record, record],
                    stream_id="aggregate-limit-stream",
                    created_at=[
                        "2026-12-22T17:01:00+00:00",
                        "2026-12-22T17:02:00+00:00",
                    ],
                )


    def test_decision_history_rejects_oversized_timestamp(self):
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
                [b"{}"],
                stream_id="oversized-time",
                created_at=["2" * 65],
            )



from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionHistoryTests
):
    def _governance_audit_decision_history(self, suffix, decisions):
        records = []
        for index, decision_name in enumerate(decisions):
            audit = self._decision_governance_audit(f"cross-device-{suffix}-{index}")
            records.append(
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision(
                    audit,
                    decision=decision_name,
                    reviewer_label=f"reviewer-{suffix}",
                    decided_at=f"2026-12-22T16:{index:02d}:00+00:00",
                    rationale=f"Shared rationale for review entry {index}.",
                )
            )
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history(
            records,
            stream_id=f"governance-decision-device-{suffix}",
            created_at=[
                f"2026-12-22T16:{index:02d}:30+00:00"
                for index in range(len(records))
            ],
        )

    def test_governance_audit_decision_history_cross_device_identical_and_progression(self):
        left = self._governance_audit_decision_history(
            "compare-left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._governance_audit_decision_history(
            "compare-right", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        identical = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                left, right
            )
        )
        self.assertEqual(identical["disposition"], "IDENTICAL")
        self.assertEqual(identical["common_semantic_prefix"], 2)
        shorter = self._governance_audit_decision_history(
            "compare-short", ["ACKNOWLEDGE_FINDINGS"]
        )
        progression = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                shorter, left
            )
        )
        self.assertEqual(progression["disposition"], "RIGHT_AHEAD")
        self.assertEqual(progression["common_semantic_prefix"], 1)

    def test_governance_audit_decision_history_cross_device_divergence_and_tampering(self):
        left = self._governance_audit_decision_history(
            "compare-div-left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._governance_audit_decision_history(
            "compare-div-right", ["ACKNOWLEDGE_FINDINGS", "KEEP_HISTORIES_SEPARATE"]
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
            left, right
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
            report
        )
        self.assertEqual(verified["disposition"], "DIVERGENT")
        self.assertEqual(verified["common_semantic_prefix"], 1)
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError
        ):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                report + b" "
            )
        with self.assertRaises(
            GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError
        ):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                left, left
            )


    def test_cross_device_decision_history_rejects_aggregate_input_over_limit(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison.MAX_COMPARISON_BYTES",
            1,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history",
            side_effect=AssertionError("nested history replay must not start"),
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                    b"x", b"y"
                )


    def test_cross_device_decision_history_preflights_base64_expansion_before_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison.MAX_COMPARISON_BYTES",
            200,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history",
            side_effect=AssertionError("nested history replay must not start"),
        ):
            with self.assertRaises(
                GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError
            ):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                    b"a" * 40, b"b" * 40
                )


    def test_cross_device_decision_history_rejects_duplicate_json_keys_and_nonfinite_values(self):
        malformed_payloads = (
            b'{"format":"shadow","format":"duplicate"}',
            b'{"format":NaN}',
        )
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison._build",
            side_effect=AssertionError("nested history replay must not start"),
        ):
            for malformed in malformed_payloads:
                with self.assertRaises(
                    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonError
                ):
                    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
                        malformed
                    )




from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review,
)


from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError,
    export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle,
    import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError,
    export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle,
    import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError,
    export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle,
    import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError,
    export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle,
    import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory_comparison import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError,
    export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle,
    import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle,
)
from jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory import (
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError,
    build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison,
    verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison,
)


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionGovernanceAuditDecisionComparisonTests
):
    def test_unified_review_replays_nested_evidence_and_surfaces_human_review(self):
        left = self._governance_audit_decision_history(
            "unified-review-left", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._governance_audit_decision_history(
            "unified-review-right", ["ACKNOWLEDGE_FINDINGS", "KEEP_HISTORIES_SEPARATE"]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
            comparison
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
            report
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["comparison_disposition"], "DIVERGENT")
        self.assertTrue(verified["human_review_required"])
        self.assertEqual(verified["left_review"]["generation_count"], 2)
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_unified_review_rejects_tampering_and_malformed_comparison(self):
        left = self._governance_audit_decision_history(
            "unified-review-tamper-left", ["ACKNOWLEDGE_FINDINGS"]
        )
        right = self._governance_audit_decision_history(
            "unified-review-tamper-right", ["ACKNOWLEDGE_FINDINGS"]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(
            left, right
        )
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
            comparison
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
                report + b" "
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
                b"not-json"
            )

    def test_unified_review_preflights_embedded_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review.MAX_REVIEW_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison",
            side_effect=AssertionError("nested comparison replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(
                    b"x" * 80
                )



class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewTests
):
    def _review_bundle_fixture(self, suffix):
        left = self._governance_audit_decision_history(
            f"review-bundle-left-{suffix}", ["ACKNOWLEDGE_FINDINGS", "REQUEST_MORE_EVIDENCE"]
        )
        right = self._governance_audit_decision_history(
            f"review-bundle-right-{suffix}", ["ACKNOWLEDGE_FINDINGS", "KEEP_HISTORIES_SEPARATE"]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(left, right)
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(comparison)

    def test_review_bundle_round_trip_and_offline_verification(self):
        review = self._review_bundle_fixture("round-trip")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(review)
        imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(bundle)
        self.assertEqual(imported, review)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(bundle)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["comparison_disposition"], "DIVERGENT")
        self.assertTrue(verified["human_review_required"])
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_review_bundle_rejects_duplicate_keys_tampering_and_noncanonical_json(self):
        review = self._review_bundle_fixture("strict")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(review)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(bundle + b" ")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(b'{"format":"x","format":"y"}')
        tampered = bundle.replace(b"DIVERGENT", b"IDENTICAL")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(tampered)

    def test_review_bundle_export_preflights_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle.MAX_BUNDLE_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review",
            side_effect=AssertionError("nested review replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleError):
                export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(b"x" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewBundleTests
):
    def _inventory_bundle(self, suffix, decisions):
        left = self._governance_audit_decision_history(
            f"review-inventory-left-{suffix}", ["ACKNOWLEDGE_FINDINGS", decisions[0]]
        )
        right = self._governance_audit_decision_history(
            f"review-inventory-right-{suffix}", ["ACKNOWLEDGE_FINDINGS", decisions[1]]
        )
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison(left, right)
        review = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review(comparison)
        return export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle(review)

    def test_review_inventory_replays_all_bundles_and_is_order_independent(self):
        first = self._inventory_bundle("one", ["REQUEST_MORE_EVIDENCE", "KEEP_HISTORIES_SEPARATE"])
        second = self._inventory_bundle("two", ["REQUEST_MORE_EVIDENCE", "CLOSE_REVIEW_WITHOUT_RESOLUTION"])
        manifest = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([first, second])
        reversed_manifest = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([second, first])
        self.assertEqual(manifest, reversed_manifest)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory(manifest)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["bundle_count"], 2)
        self.assertTrue(verified["any_human_review_required"])
        self.assertTrue(verified["all_bundles_offline_verified"])
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["bundles_merged"])

    def test_review_inventory_rejects_duplicate_bundle_and_tampering(self):
        bundle = self._inventory_bundle("duplicate", ["REQUEST_MORE_EVIDENCE", "KEEP_HISTORIES_SEPARATE"])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([bundle, bundle])
        manifest = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([bundle])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory(manifest + b" ")

    def test_review_inventory_size_preflight_precedes_nested_bundle_verification(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory.MAX_INVENTORY_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle",
            side_effect=AssertionError("nested bundle verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([b"x" * 80])




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryTests
):
    def test_inventory_comparison_detects_overlap_and_one_sided_membership(self):
        first = self._inventory_bundle("comparison-first", ["REQUEST_MORE_EVIDENCE", "KEEP_HISTORIES_SEPARATE"])
        second = self._inventory_bundle("comparison-second", ["REQUEST_MORE_EVIDENCE", "CLOSE_REVIEW_WITHOUT_RESOLUTION"])
        third = self._inventory_bundle("comparison-third", ["ACKNOWLEDGE_FINDINGS", "RETAIN_DIVERGENT_HISTORIES"])
        left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([first, second])
        right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([second, third])
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(left, right)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(report)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["disposition"], "OVERLAPPING_DIVERGENT")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["left_only_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        self.assertTrue(verified["human_review_required"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])

    def test_inventory_comparison_classifies_superset_and_identical_membership(self):
        first = self._inventory_bundle("comparison-subset-first", ["REQUEST_MORE_EVIDENCE", "KEEP_HISTORIES_SEPARATE"])
        second = self._inventory_bundle("comparison-subset-second", ["ACKNOWLEDGE_FINDINGS", "RETAIN_DIVERGENT_HISTORIES"])
        one = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([first])
        two = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([first, second])
        superset = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(one, two)
        self.assertEqual(verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(superset)["disposition"], "RIGHT_SUPERSET")
        same = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(one, one)
        self.assertEqual(verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(same)["disposition"], "SAME_MEMBERSHIP")

    def test_inventory_comparison_rejects_tampering_and_preflights_size(self):
        bundle = self._inventory_bundle("comparison-strict", ["REQUEST_MORE_EVIDENCE", "KEEP_HISTORIES_SEPARATE"])
        inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([bundle])
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(inventory, inventory)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(report + b" ")
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison.MAX_COMPARISON_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory",
            side_effect=AssertionError("nested inventory verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(b"x" * 80, b"y" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryComparisonTests
):
    def _inventory_review_comparison(self):
        first = self._inventory_bundle("review-record-first", ["REQUEST_MORE_EVIDENCE", "KEEP_HISTORIES_SEPARATE"])
        second = self._inventory_bundle("review-record-second", ["ACKNOWLEDGE_FINDINGS", "RETAIN_DIVERGENT_HISTORIES"])
        left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([first])
        right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory([first, second])
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison(left, right)

    def test_inventory_review_record_replays_comparison_and_binds_review_fields(self):
        comparison = self._inventory_review_comparison()
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
            comparison, decision="REQUEST_MORE_EVIDENCE", reviewer_label="reviewer-phase81",
            decided_at="2026-12-21T14:30:00+08:00",
            rationale="The inventories differ; retain both evidence sets and request provenance.",
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(record)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "REQUEST_MORE_EVIDENCE")
        self.assertEqual(verified["comparison_disposition"], "RIGHT_SUPERSET")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["recovery_authorized"])

    def test_inventory_review_record_rejects_tampering_and_invalid_metadata_before_replay(self):
        comparison = self._inventory_review_comparison()
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
            comparison, decision="KEEP_INVENTORIES_SEPARATE", reviewer_label="reviewer",
            decided_at="2026-12-21T14:30:00+08:00", rationale="Keep both submitted inventories separate.",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(record + b" ")
        malformed = json.loads(record.decode("utf-8"))
        malformed["decided_at"] = "x" * 65
        malformed_payload = json.dumps(malformed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison",
            side_effect=AssertionError("nested comparison verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError):
                verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(malformed_payload)

    def test_inventory_review_record_size_preflight_precedes_nested_verification(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record.MAX_REVIEW_RECORD_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison",
            side_effect=AssertionError("nested comparison verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
                    b"x" * 80, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer",
                    decided_at="2026-12-21T14:30:00+08:00", rationale="Review completed.",
                )




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordTests
):
    def _review_record_bundle_fixture(self, suffix):
        comparison = self._inventory_review_comparison()
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
            comparison, decision="REQUEST_MORE_EVIDENCE", reviewer_label=f"reviewer-{suffix}",
            decided_at="2026-12-21T14:30:00+08:00",
            rationale="Retain both submitted inventories and request independent provenance.",
        )
        return record

    def test_inventory_review_record_bundle_round_trip_and_offline_verification(self):
        record = self._review_record_bundle_fixture("bundle")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(record)
        imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(bundle)
        self.assertEqual(imported, record)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(bundle)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "REQUEST_MORE_EVIDENCE")
        self.assertEqual(verified["comparison_disposition"], "RIGHT_SUPERSET")
        self.assertTrue(verified["human_review_required"])
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["recovery_authorized"])

    def test_inventory_review_record_bundle_rejects_duplicate_keys_tampering_and_noncanonical_json(self):
        record = self._review_record_bundle_fixture("strict")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(record)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(bundle + b" ")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(b'{"format":"x","format":"y"}')
        tampered = bundle.replace(b"REQUEST_MORE_EVIDENCE", b"ACKNOWLEDGE_FINDINGS")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(tampered)

    def test_inventory_review_record_bundle_export_preflights_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle.MAX_BUNDLE_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record",
            side_effect=AssertionError("nested review record replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleError):
                export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(b"x" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleTests
):
    def _review_record_bundle_inventory_item(self, suffix, decision="REQUEST_MORE_EVIDENCE"):
        comparison = self._inventory_review_comparison()
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record(
            comparison, decision=decision, reviewer_label=f"inventory-reviewer-{suffix}",
            decided_at="2026-12-21T14:30:00+08:00",
            rationale="Preserve the supplied inventories and request additional evidence.",
        )
        return export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle(record)

    def test_review_record_bundle_inventory_replays_all_bundles_and_is_order_independent(self):
        first = self._review_record_bundle_inventory_item("one")
        second = self._review_record_bundle_inventory_item("two", "KEEP_INVENTORIES_SEPARATE")
        manifest = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([first, second])
        reversed_manifest = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([second, first])
        self.assertEqual(manifest, reversed_manifest)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(manifest)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["bundle_count"], 2)
        self.assertTrue(verified["any_human_review_required"])
        self.assertTrue(verified["all_bundles_offline_verified"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["bundles_merged"])
        self.assertFalse(verified["recovery_authorized"])

    def test_review_record_bundle_inventory_rejects_duplicates_and_tampering(self):
        bundle = self._review_record_bundle_inventory_item("duplicate")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([bundle, bundle])
        manifest = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([bundle])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(manifest + b" ")

    def test_review_record_bundle_inventory_rejects_excess_member_count_before_nested_verification(self):
        payload = json.dumps({
            "format": "jarvis-governance-inventory-review-record-bundle-inventory",
            "schema_version": "0.1",
            "bundle_count": 33,
            "bundle_inventory": [],
            "bundle_payloads_b64": ["eA=="] * 33,
            "all_bundles_offline_verified": True,
            "any_human_review_required": False,
            "authoritative_inventory_selected": False,
            "bundles_merged": False,
            "recovery_authorized": False,
            "recovery_executed": False,
            "limitations": [],
            "inventory_digest": "sha256:" + "0" * 64,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle",
            side_effect=AssertionError("nested bundle verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryError):
                verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(payload)

    def test_review_record_bundle_inventory_size_preflight_precedes_nested_verification(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory.MAX_INVENTORY_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle",
            side_effect=AssertionError("nested bundle verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([b"x" * 80])




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryTests
):
    def _record_bundle_inventory(self, suffixes):
        bundles = [self._review_record_bundle_inventory_item(suffix) for suffix in suffixes]
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(bundles)

    def test_review_record_bundle_inventory_comparison_classifies_membership(self):
        shared = self._review_record_bundle_inventory_item("cross-device-shared")
        left_only = self._review_record_bundle_inventory_item("cross-device-left")
        right_only = self._review_record_bundle_inventory_item("cross-device-right")
        left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([shared, left_only])
        right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([shared, right_only])
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(report)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["disposition"], "OVERLAPPING_DIVERGENT")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["left_only_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        self.assertTrue(verified["human_review_required"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])
        self.assertFalse(verified["recovery_authorized"])

        superset = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([shared, left_only, right_only]))
        self.assertEqual(verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(superset)["disposition"], "RIGHT_SUPERSET")
        same = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, left)
        self.assertEqual(verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(same)["disposition"], "SAME_MEMBERSHIP")

    def test_review_record_bundle_inventory_comparison_detects_disjoint_and_tampering(self):
        left = self._record_bundle_inventory(["disjoint-left"])
        right = self._record_bundle_inventory(["disjoint-right"])
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right)
        self.assertEqual(verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(report)["disposition"], "DISJOINT")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(report + b" ")

    def test_review_record_bundle_inventory_comparison_preflights_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory.MAX_COMPARISON_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory",
            side_effect=AssertionError("nested inventory verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(b"x" * 80, b"y" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonTests
):
    def _review_bundle_inventory_comparison(self):
        shared = self._review_record_bundle_inventory_item("phase85-shared")
        left_only = self._review_record_bundle_inventory_item("phase85-left")
        right_only = self._review_record_bundle_inventory_item("phase85-right")
        left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([shared, left_only])
        right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([shared, right_only])
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right)

    def test_bundle_inventory_comparison_decision_record_replays_and_binds_fields(self):
        comparison = self._review_bundle_inventory_comparison()
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(
            comparison, decision="RETAIN_BOTH_INVENTORIES", reviewer_label="reviewer-phase85",
            decided_at="2026-12-21T15:00:00+08:00",
            rationale="Retain both submitted inventories and request independent provenance.",
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(record)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "RETAIN_BOTH_INVENTORIES")
        self.assertEqual(verified["comparison_disposition"], "OVERLAPPING_DIVERGENT")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["left_only_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        self.assertTrue(verified["human_review_required"])
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])
        self.assertFalse(verified["recovery_authorized"])

    def test_bundle_inventory_comparison_decision_rejects_tampering_and_invalid_metadata_before_replay(self):
        comparison = self._review_bundle_inventory_comparison()
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(
            comparison, decision="KEEP_INVENTORIES_SEPARATE", reviewer_label="reviewer",
            decided_at="2026-12-21T15:00:00+08:00", rationale="Keep both supplied inventories separate.",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(record + b" ")
        malformed = json.loads(record.decode("utf-8"))
        malformed["decided_at"] = "x" * 65
        malformed_payload = json.dumps(malformed, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison",
            side_effect=AssertionError("nested comparison replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionError):
                verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(malformed_payload)

    def test_bundle_inventory_comparison_decision_size_preflight_precedes_nested_verification(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision.MAX_DECISION_RECORD_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison",
            side_effect=AssertionError("nested comparison replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(
                    b"x" * 80, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer",
                    decided_at="2026-12-21T15:00:00+08:00", rationale="Review completed.",
                )




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionTests
):
    def _comparison_decision_record_fixture(self, suffix):
        comparison = self._review_bundle_inventory_comparison()
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision(
            comparison, decision="RETAIN_BOTH_INVENTORIES", reviewer_label=f"reviewer-{suffix}",
            decided_at="2026-12-21T15:00:00+08:00",
            rationale="Retain both inventories pending independent provenance.",
        )

    def test_comparison_decision_bundle_roundtrip_and_offline_verification(self):
        record = self._comparison_decision_record_fixture("bundle")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(record)
        self.assertEqual(import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(bundle), record)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(bundle)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "RETAIN_BOTH_INVENTORIES")
        self.assertEqual(verified["comparison_disposition"], "OVERLAPPING_DIVERGENT")
        self.assertTrue(verified["human_review_required"])
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])
        self.assertFalse(verified["recovery_authorized"])

    def test_comparison_decision_bundle_rejects_duplicate_keys_tampering_and_noncanonical_json(self):
        record = self._comparison_decision_record_fixture("strict")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(record)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(bundle + b" ")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(b'{"format":"x","format":"y"}')
        tampered = bundle.replace(b"RETAIN_BOTH_INVENTORIES", b"KEEP_INVENTORIES_SEPARATE")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(tampered)

    def test_comparison_decision_bundle_export_preflights_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle.MAX_BUNDLE_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision",
            side_effect=AssertionError("nested decision record replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleError):
                export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(b"x" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionBundleTests
):
    def _history_decision_bundle(self, suffix):
        record = self._comparison_decision_record_fixture(suffix)
        return export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle(record)

    def test_comparison_decision_history_links_and_replays_ordered_bundles(self):
        first = self._history_decision_bundle("history-first")
        second = self._history_decision_bundle("history-second")
        history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([first, second])
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history(history)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["entry_count"], 2)
        self.assertTrue(verified["head_entry_digest"].startswith("sha256:"))
        self.assertFalse(verified["history_completeness_established"])
        self.assertFalse(verified["anti_rollback_protected"])
        self.assertFalse(verified["reviewer_identities_authenticated"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["recovery_authorized"])
        reversed_history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([second, first])
        self.assertNotEqual(history, reversed_history)

    def test_comparison_decision_history_rejects_duplicate_members_and_chain_tampering(self):
        first = self._history_decision_bundle("history-duplicate")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([first, first])
        second = self._history_decision_bundle("history-tamper")
        history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([first, second])
        changed = history.replace(b'"sequence":2', b'"sequence":3', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history(changed)

    def test_comparison_decision_history_preflights_count_and_size_before_nested_verification(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history.MAX_HISTORY_ENTRIES",
            1,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle",
            side_effect=AssertionError("nested bundle verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([b"a", b"b"])
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history.MAX_HISTORY_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle",
            side_effect=AssertionError("nested bundle verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([b"x" * 80])




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryTests
):
    def _decision_bundle_history(self, *suffixes):
        bundles = [self._history_decision_bundle(suffix) for suffix in suffixes]
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history(bundles)

    def test_decision_history_comparison_identifies_prefix_and_identical_histories(self):
        common = self._history_decision_bundle("compare-common")
        later = self._history_decision_bundle("compare-later")
        short_history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([common])
        long_history = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([common, later])
        prefix_report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(short_history, long_history)
        prefix = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(prefix_report)
        self.assertEqual(prefix["disposition"], "LEFT_PREFIX_OF_RIGHT")
        self.assertEqual(prefix["common_prefix_count"], 1)
        self.assertEqual(prefix["right_only_bundle_count"], 1)
        self.assertFalse(prefix["authoritative_history_selected"])
        self.assertFalse(prefix["histories_merged"])
        same_report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(short_history, short_history)
        same = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(same_report)
        self.assertEqual(same["disposition"], "IDENTICAL_HISTORY")
        self.assertFalse(same["human_review_required"])

    def test_decision_history_comparison_identifies_divergent_and_reordered_histories(self):
        common = self._history_decision_bundle("compare-branch-common")
        left_only = self._history_decision_bundle("compare-branch-left")
        right_only = self._history_decision_bundle("compare-branch-right")
        left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([common, left_only])
        right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([common, right_only])
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(left, right)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(report)
        self.assertEqual(verified["disposition"], "SHARED_DIVERGENT_BRANCH")
        self.assertEqual(verified["common_prefix_count"], 1)
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["left_only_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        reordered_left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([common, left_only])
        reordered_right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history([left_only, common])
        reordered_report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(reordered_left, reordered_right)
        reordered = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(reordered_report)
        self.assertEqual(reordered["disposition"], "SAME_MEMBERSHIP_DIFFERENT_ORDER")
        self.assertEqual(reordered["common_prefix_count"], 0)

    def test_decision_history_comparison_rejects_tampering_and_preflights_size(self):
        history = self._decision_bundle_history("compare-tamper")
        report = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(history, history)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(report + b" ")
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison.MAX_COMPARISON_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history",
            side_effect=AssertionError("nested history replay must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(b"x" * 80, b"y" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonTests
):
    def _history_comparison_fixture(self, suffix):
        history = self._decision_bundle_history("decision-" + suffix)
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison(history, history)

    def test_history_comparison_decision_record_binds_and_replays_comparison(self):
        comparison = self._history_comparison_fixture("valid")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
            comparison,
            decision="ACKNOWLEDGE_DIVERGENCE",
            reviewer_label="offline-reviewer",
            decided_at="2026-12-21T09:00:00+00:00",
            rationale="Both submitted histories were reviewed; no authority is inferred.",
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(record)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "ACKNOWLEDGE_DIVERGENCE")
        self.assertEqual(verified["comparison_disposition"], "IDENTICAL_HISTORY")
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["histories_merged"])
        self.assertFalse(verified["recovery_authorized"])

    def test_history_comparison_decision_record_rejects_invalid_fields_and_tampering(self):
        comparison = self._history_comparison_fixture("tamper")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
                comparison,
                decision="SELECT_AUTHORITATIVE_HISTORY",
                reviewer_label="reviewer",
                decided_at="2026-12-21T09:00:00+00:00",
                rationale="Invalid decision must be rejected.",
            )
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
            comparison,
            decision="KEEP_HISTORIES_SEPARATE",
            reviewer_label="reviewer",
            decided_at="2026-12-21T09:00:00+00:00",
            rationale="Keep both evidence histories separate pending independent review.",
        )
        changed = record.replace(b'"reviewer_label":"reviewer"', b'"reviewer_label":"forged"', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(changed)

    def test_history_comparison_decision_record_requires_timezone_and_bounded_rationale(self):
        comparison = self._history_comparison_fixture("bounds")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
                comparison,
                decision="REQUEST_MORE_EVIDENCE",
                reviewer_label="reviewer",
                decided_at="2026-12-21T09:00:00",
                rationale="Need independent custody evidence.",
            )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
                comparison,
                decision="REQUEST_MORE_EVIDENCE",
                reviewer_label="reviewer",
                decided_at="2026-12-21T09:00:00+00:00",
                rationale=" ",
            )




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionTests
):
    def _decision_record_fixture(self, suffix):
        comparison = self._history_comparison_fixture("bundle-" + suffix)
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision(
            comparison,
            decision="KEEP_HISTORIES_SEPARATE",
            reviewer_label="portable-reviewer",
            decided_at="2026-12-21T10:00:00+00:00",
            rationale="Preserve both submitted histories pending independent custody verification.",
        )

    def test_decision_history_review_bundle_round_trip_and_full_verification(self):
        record = self._decision_record_fixture("roundtrip")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(record)
        imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(bundle)
        self.assertTrue(imported["imported"])
        self.assertEqual(imported["decision_record_payload"], record)
        self.assertFalse(imported["nested_decision_record_verified"])
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(bundle)
        self.assertTrue(verified["verified"])
        self.assertTrue(verified["nested_decision_record_verified"])
        self.assertEqual(verified["decision"], "KEEP_HISTORIES_SEPARATE")
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["authoritative_history_selected"])
        self.assertFalse(verified["recovery_authorized"])

    def test_decision_history_review_bundle_import_is_transport_only(self):
        record = self._decision_record_fixture("transport")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(record)
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision",
            side_effect=AssertionError("transport import must not replay nested evidence"),
        ):
            imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(bundle)
            self.assertTrue(imported["imported"])

    def test_decision_history_review_bundle_rejects_tampering_and_noncanonical_json(self):
        record = self._decision_record_fixture("tamper")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(record)
        changed = bundle.replace(b'"reviewer_label":"portable-reviewer"', b'"reviewer_label":"forged-reviewer"', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(changed)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(bundle + b" ")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(b"")




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleTests
):
    def _portable_decision_bundle_fixture(self, suffix):
        record = self._decision_record_fixture("inventory-" + suffix)
        return export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle(record)

    def test_decision_history_review_bundle_inventory_is_deterministic_and_replays(self):
        first = self._portable_decision_bundle_fixture("first")
        second = self._portable_decision_bundle_fixture("second")
        inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([second, first])
        reversed_inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([first, second])
        self.assertEqual(inventory, reversed_inventory)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(inventory)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["bundle_count"], 2)
        self.assertTrue(verified["all_bundles_offline_verified"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["recovery_authorized"])

    def test_decision_history_review_bundle_inventory_rejects_duplicates_and_bad_inputs(self):
        bundle = self._portable_decision_bundle_fixture("duplicate")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([bundle, bundle])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([b"not-a-valid-bundle"])

    def test_decision_history_review_bundle_inventory_rejects_tampering_and_duplicate_json_keys(self):
        bundle = self._portable_decision_bundle_fixture("tamper")
        inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([bundle])
        changed = inventory.replace(b'"bundle_count":1', b'"bundle_count":2', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(changed)
        duplicate_key = inventory.replace(b'{"all_bundles_offline_verified":', b'{"all_bundles_offline_verified":false,"all_bundles_offline_verified":', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(duplicate_key)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionHistoryComparisonDecisionBundleInventoryTests
):
    def _phase96_inventory_fixture(self, suffixes):
        bundles = [self._portable_decision_bundle_fixture("compare-" + suffix) for suffix in suffixes]
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory(bundles)

    def test_decision_review_inventory_comparison_classifies_membership_and_replays(self):
        left = self._phase96_inventory_fixture(["shared", "left-only"])
        right = self._phase96_inventory_fixture(["shared", "right-only"])
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(comparison)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["disposition"], "SHARED_DIVERGENT_MEMBERSHIP")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["left_only_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])
        self.assertFalse(verified["recovery_authorized"])

    def test_decision_review_inventory_comparison_detects_subset_and_identical(self):
        shared = self._portable_decision_bundle_fixture("subset-shared")
        extra = self._portable_decision_bundle_fixture("subset-extra")
        left = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([shared])
        right = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory([shared, extra])
        subset = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right))
        self.assertEqual(subset["disposition"], "LEFT_STRICT_SUBSET_OF_RIGHT")
        identical = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, left))
        self.assertEqual(identical["disposition"], "IDENTICAL_INVENTORY")
        self.assertFalse(identical["human_review_required"])

    def test_decision_review_inventory_comparison_rejects_tampering_and_invalid_inputs(self):
        left = self._inventory_fixture(["tamper-left"])
        right = self._inventory_fixture(["tamper-right"])
        comparison = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right)
        changed = comparison.replace(b'"left_bundle_count":1', b'"left_bundle_count":2', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(changed)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(b"invalid", right)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(comparison + b" ")



class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonTests
):
    def _phase94_record_bundle(self, suffix):
        comparison = self._comparison_fixture("bundle-" + suffix)
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
            comparison, decision="RETAIN_BOTH_INVENTORIES",
            reviewer_label="reviewer-phase94",
            decided_at="2026-12-21T17:00:00+08:00",
            rationale="Preserve both submitted inventories pending independent trust review.",
        )
        return export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(record)

    def _inventory_fixture(self, suffixes):
        bundles = [self._phase94_record_bundle(suffix) for suffix in suffixes]
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(bundles)

    def _comparison_fixture(self, suffix):
        left = self._inventory_fixture(["decision-shared-" + suffix, "decision-left-" + suffix])
        right = self._inventory_fixture(["decision-shared-" + suffix, "decision-right-" + suffix])
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(left, right)

    def test_inventory_comparison_decision_record_replays_and_binds_evidence(self):
        comparison = self._comparison_fixture("valid")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
            comparison, decision="RETAIN_BOTH_INVENTORIES", reviewer_label="reviewer-phase93",
            decided_at="2026-12-21T16:00:00+08:00",
            rationale="Retain both inventories pending independent provenance and completeness review.",
        )
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(record)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["decision"], "RETAIN_BOTH_INVENTORIES")
        self.assertEqual(verified["comparison_disposition"], "SHARED_DIVERGENT_MEMBERSHIP")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertEqual(verified["left_only_bundle_count"], 1)
        self.assertEqual(verified["right_only_bundle_count"], 1)
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["trusted_time_established"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_inventory_comparison_decision_record_rejects_tampering_and_invalid_metadata(self):
        comparison = self._comparison_fixture("tamper")
        record = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
            comparison, decision="KEEP_INVENTORIES_SEPARATE", reviewer_label="reviewer",
            decided_at="2026-12-21T16:00:00+08:00", rationale="Keep both supplied inventories separate.",
        )
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(record + b" ")
        malformed = json.loads(record.decode("utf-8"))
        malformed["decided_at"] = "2026-12-21T16:00:00"
        malformed_payload = json.dumps(malformed, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(malformed_payload)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
                comparison, decision="AUTHORITATIVE_LEFT", reviewer_label="reviewer",
                decided_at="2026-12-21T16:00:00+08:00", rationale="Invalid authority selection.",
            )

    def test_inventory_comparison_decision_record_preflights_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record.MAX_DECISION_RECORD_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison",
            side_effect=AssertionError("nested comparison verification must not start"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
                    b"x" * 80, decision="ACKNOWLEDGE_FINDINGS", reviewer_label="reviewer",
                    decided_at="2026-12-21T16:00:00+08:00", rationale="Review completed.",
                )




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordTests
):
    def _phase94_decision_record_fixture(self, suffix):
        comparison = self._comparison_fixture("bundle-" + suffix)
        return build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record(
            comparison, decision="RETAIN_BOTH_INVENTORIES", reviewer_label="reviewer-phase94",
            decided_at="2026-12-21T17:00:00+08:00",
            rationale="Preserve both submitted inventories pending independent trust review.",
        )

    def test_portable_decision_record_bundle_roundtrip_and_full_replay(self):
        record = self._phase94_decision_record_fixture("roundtrip")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(record)
        imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(bundle)
        self.assertTrue(imported["imported"])
        self.assertFalse(imported["nested_decision_record_verified"])
        self.assertEqual(imported["decision_record_payload"], record)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(bundle)
        self.assertTrue(verified["verified"])
        self.assertTrue(verified["nested_decision_record_verified"])
        self.assertEqual(verified["decision"], "RETAIN_BOTH_INVENTORIES")
        self.assertEqual(verified["comparison_disposition"], "SHARED_DIVERGENT_MEMBERSHIP")
        self.assertEqual(verified["shared_bundle_count"], 1)
        self.assertFalse(verified["reviewer_identity_authenticated"])
        self.assertFalse(verified["decision_authority_authenticated"])
        self.assertFalse(verified["trusted_time_established"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["inventories_merged"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_portable_decision_record_bundle_import_is_transport_only(self):
        record = self._phase94_decision_record_fixture("transport")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(record)
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record",
            side_effect=AssertionError("transport import must not verify nested evidence"),
        ):
            imported = import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(bundle)
        self.assertTrue(imported["imported"])
        self.assertFalse(imported["nested_decision_record_verified"])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(bundle)

    def test_portable_decision_record_bundle_rejects_tampering_and_noncanonical_payload(self):
        record = self._phase94_decision_record_fixture("tamper")
        bundle = export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(record)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(bundle + b" ")
        value = json.loads(bundle.decode("utf-8"))
        value["reviewer_label"] = "forged-reviewer"
        forged = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(forged)
        duplicate_key = bundle.replace(b'{"authoritative_inventory_selected":', b'{"authoritative_inventory_selected":false,"authoritative_inventory_selected":', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError):
            import_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(duplicate_key)

    def test_portable_decision_record_bundle_export_preflights_size(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle.MAX_BUNDLE_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record",
            side_effect=AssertionError("nested verifier must not run"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleError):
                export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(b"x" * 80)




class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleTests
):
    def _decision_record_bundle_fixture(self, suffix):
        record = self._phase94_decision_record_fixture("inventory-" + suffix)
        return export_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle(record)

    def test_decision_record_bundle_inventory_is_deterministic_and_replays(self):
        first = self._decision_record_bundle_fixture("first")
        second = self._decision_record_bundle_fixture("second")
        inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([second, first])
        reversed_inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([first, second])
        self.assertEqual(inventory, reversed_inventory)
        verified = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(inventory)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["bundle_count"], 2)
        self.assertTrue(verified["all_bundles_offline_verified"])
        self.assertFalse(verified["authoritative_inventory_selected"])
        self.assertFalse(verified["bundles_merged"])
        self.assertFalse(verified["recovery_authorized"])
        self.assertFalse(verified["recovery_executed"])

    def test_decision_record_bundle_inventory_rejects_duplicates_and_bad_inputs(self):
        bundle = self._decision_record_bundle_fixture("duplicate")
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([bundle, bundle])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([])
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([b"not-a-valid-bundle"])

    def test_decision_record_bundle_inventory_rejects_tampering_and_duplicate_json_keys(self):
        bundle = self._decision_record_bundle_fixture("tamper")
        inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([bundle])
        changed = inventory.replace(b'"bundle_count":1', b'"bundle_count":2', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(changed)
        duplicate_key = inventory.replace(b'{"all_bundles_offline_verified":', b'{"all_bundles_offline_verified":false,"all_bundles_offline_verified":', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory(duplicate_key)

    def test_decision_record_bundle_inventory_preflights_aggregate_size_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory.MAX_INVENTORY_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle",
            side_effect=AssertionError("nested bundle verifier must not run"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory([b"x" * 80])




class GovernanceLifecycleTestStructureTests(unittest.TestCase):
    def test_testcase_class_names_and_private_fixture_helpers_are_unique(self):
        source = Path(__file__).read_text(encoding="utf-8")
        module = ast.parse(source, filename=__file__)
        classes = [node for node in module.body if isinstance(node, ast.ClassDef)]
        names = [node.name for node in classes]
        duplicate_classes = sorted(
            name for name in set(names) if names.count(name) > 1
        )
        self.assertEqual(duplicate_classes, [], "duplicate TestCase class names shadow earlier phases")

        helper_owners = {}
        for test_class in classes:
            for member in test_class.body:
                if (
                    isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and member.name.startswith("_")
                    and not member.name.startswith("__")
                ):
                    helper_owners.setdefault(member.name, []).append(test_class.name)
        duplicate_helpers = {
            name: owners
            for name, owners in helper_owners.items()
            if len(owners) > 1
        }
        self.assertEqual(
            duplicate_helpers,
            {},
            "private fixture helpers must be phase-specific to avoid inherited dynamic-dispatch cycles",
        )



def load_tests(loader, standard_tests, pattern):
    """Avoid re-running concrete parent TestCase methods in helper subclasses.

    Every concrete TestCase class in this module is discovered independently.
    Subclasses inherit earlier test methods only to reuse their fixtures/helpers;
    executing those inherited methods again multiplies the suite as phases grow.
    Keep only methods declared by each discovered class. Parent classes' tests
    remain covered by their own independently discovered TestCase instances.
    """
    selected = unittest.TestSuite()

    def collect(suite):
        for item in suite:
            if isinstance(item, unittest.TestSuite):
                collect(item)
                continue
            test_class = type(item)
            method_name = getattr(item, "_testMethodName", None)
            if test_class.__module__ != __name__ or method_name in test_class.__dict__:
                selected.addTest(item)

    collect(standard_tests)
    return selected


class GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryComparisonTests(
    GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryComparisonDecisionRecordBundleInventoryTests
):
    def _cross_device_inventory_pair(self, suffix):
        first = self._decision_record_bundle_fixture("compare-" + suffix + "-first")
        second = self._decision_record_bundle_fixture("compare-" + suffix + "-second")
        third = self._decision_record_bundle_fixture("compare-" + suffix + "-third")
        build = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory
        return build([first, second]), build([second, third]), build([first, second, third])

    def test_cross_device_inventory_comparison_classifies_membership_and_replays(self):
        left, right, superset = self._cross_device_inventory_pair("membership")
        compare = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison
        verify = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison
        report = compare(left, right)
        result = verify(report)
        self.assertTrue(result["verified"])
        self.assertEqual(result["disposition"], "SHARED_DIVERGENT_MEMBERSHIP")
        self.assertEqual(result["shared_bundle_count"], 1)
        self.assertEqual(result["left_only_bundle_count"], 1)
        self.assertEqual(result["right_only_bundle_count"], 1)
        self.assertFalse(result["authoritative_inventory_selected"])
        self.assertFalse(result["inventories_merged"])
        self.assertFalse(result["recovery_authorized"])
        self.assertEqual(verify(compare(left, left))["disposition"], "IDENTICAL_INVENTORY")
        self.assertEqual(verify(compare(left, superset))["disposition"], "LEFT_STRICT_SUBSET_OF_RIGHT")
        self.assertEqual(verify(compare(superset, left))["disposition"], "RIGHT_STRICT_SUBSET_OF_LEFT")
        self.assertEqual(verify(compare(left, right))["disposition"], "SHARED_DIVERGENT_MEMBERSHIP")

    def test_cross_device_inventory_comparison_detects_disjoint_membership(self):
        build_inventory = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory
        disjoint = build_inventory([self._decision_record_bundle_fixture("disjoint-a")])
        disjoint_right = build_inventory([self._decision_record_bundle_fixture("disjoint-b")])
        compare = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison
        verify = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison
        self.assertEqual(verify(compare(disjoint, disjoint_right))["disposition"], "DISJOINT_INVENTORIES")

    def test_cross_device_inventory_comparison_rejects_tampering_and_bad_inputs(self):
        left, right, _ = self._cross_device_inventory_pair("tamper")
        compare = build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison
        verify = verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison
        report = compare(left, right)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify(report + b" ")
        duplicate = report.replace(b'"authoritative_inventory_selected":false', b'"authoritative_inventory_selected":false,"authoritative_inventory_selected":false', 1)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            verify(duplicate)
        with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
            compare(b"", right)

    def test_cross_device_inventory_comparison_preflights_before_nested_replay(self):
        with patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory.MAX_COMPARISON_BYTES",
            100,
        ), patch(
            "jarvis_core.governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory.verify_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory",
            side_effect=AssertionError("nested inventory verifier must not run"),
        ):
            with self.assertRaises(GovernanceDecisionReconciliationLifecycleAuditHistoryDecisionReviewInventoryReviewRecordBundleInventoryDecisionRecordComparisonError):
                build_governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_decision_record_comparison(b"x" * 80, b"y" * 80)


