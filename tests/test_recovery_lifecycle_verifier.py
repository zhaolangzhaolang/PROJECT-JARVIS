import json

from jarvis_core.monotonic_reference import MonotonicReference
from jarvis_core.provenance import sha256_digest
from jarvis_core.recovery_plan_lifecycle_pin import recovery_plan_lifecycle_scope_id
from jarvis_core.recovery_lifecycle_evidence_snapshot import (
    build_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.recovery_lifecycle_verifier import (
    RecoveryLifecycleVerificationDisposition as Disposition,
    verify_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.sqlite_recovery_plan_lifecycle import SQLiteRecoveryPlanLifecycleStore
from test_sqlite_recovery_plan_lifecycle import _bundle


def _setup(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(
        _bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00",
    )
    export = store.export_event_history_chain(record.plan_digest)
    return store, record, export


def _reference(record, sequence, digest):
    return MonotonicReference(
        repository_instance_id=recovery_plan_lifecycle_scope_id(record.plan_digest),
        generation=sequence,
        head_sequence=sequence,
        head_digest=digest,
        key_id="provider-key",
        key_fingerprint="provider-fingerprint",
    )


def test_verifier_reports_valid_local_evidence_with_unknown_pin(tmp_path):
    store, record, _ = _setup(tmp_path)
    payload = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    report = verify_recovery_lifecycle_evidence_snapshot(payload)
    assert report.disposition is Disposition.LOCAL_EVIDENCE_VALID_PIN_UNVERIFIED
    assert report.evidence_valid is True
    assert report.pin_authenticated_by_engine is False
    assert report.lifecycle_state == "registered"


def test_verifier_reports_matching_pin_without_claiming_authentication(tmp_path):
    store, record, export = _setup(tmp_path)
    pin = _reference(record, 1, export["chain"][0]["entry_digest"])
    payload = build_recovery_lifecycle_evidence_snapshot(
        store, record.plan_digest, reference=pin,
    )
    report = verify_recovery_lifecycle_evidence_snapshot(payload)
    assert report.disposition is Disposition.LOCAL_EVIDENCE_VALID_PIN_MATCHED
    assert report.pin_authenticated_by_engine is False


def test_verifier_classifies_local_history_ahead_of_pin(tmp_path):
    store, record, export = _setup(tmp_path)
    store.consume(
        record.plan_digest, expected_version=1,
        current_plan_digest=record.plan_digest,
        consumed_at="2026-12-21T12:03:00+00:00",
    )
    pin = _reference(record, 1, export["chain"][0]["entry_digest"])
    payload = build_recovery_lifecycle_evidence_snapshot(
        store, record.plan_digest, reference=pin,
    )
    report = verify_recovery_lifecycle_evidence_snapshot(payload)
    assert report.disposition is Disposition.LOCAL_EVIDENCE_VALID_PIN_ADVANCE_CANDIDATE


def test_verifier_classifies_pin_ahead_as_conflict(tmp_path):
    store, record, _ = _setup(tmp_path)
    pin = _reference(record, 2, "sha256:" + "a" * 64)
    payload = build_recovery_lifecycle_evidence_snapshot(
        store, record.plan_digest, reference=pin,
    )
    report = verify_recovery_lifecycle_evidence_snapshot(payload)
    assert report.disposition is Disposition.LOCAL_EVIDENCE_VALID_PIN_CONFLICT


def test_verifier_reports_confirmed_absence_as_enrollment_candidate(tmp_path):
    store, record, _ = _setup(tmp_path)
    payload = build_recovery_lifecycle_evidence_snapshot(
        store, record.plan_digest, absence_authenticated=True,
    )
    report = verify_recovery_lifecycle_evidence_snapshot(payload)
    assert report.disposition is Disposition.LOCAL_EVIDENCE_VALID_ENROLLMENT_CANDIDATE


def test_verifier_rejects_corrupt_snapshot_and_malformed_input():
    report = verify_recovery_lifecycle_evidence_snapshot(b'{"bad":true}')
    assert report.disposition is Disposition.INVALID_EVIDENCE
    assert report.evidence_valid is False
