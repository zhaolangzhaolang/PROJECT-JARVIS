import pytest

from jarvis_core.monotonic_reference import MonotonicReference
from jarvis_core.recovery_plan_lifecycle_audit import (
    LifecyclePinAuditDisposition,
    audit_recovery_plan_lifecycle_pin,
)
from jarvis_core.recovery_plan_lifecycle_pin import recovery_plan_lifecycle_scope_id
from jarvis_core.sqlite_recovery_plan_lifecycle import SQLiteRecoveryPlanLifecycleStore
from test_sqlite_recovery_plan_lifecycle import _bundle


def _registered(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(
        _bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00",
    )
    return store, record, store.export_event_history_chain(record.plan_digest)


def _pin(export, *, sequence=None, digest=None, generation=1):
    sequence = len(export["chain"]) if sequence is None else sequence
    digest = export["chain"][sequence - 1]["entry_digest"] if digest is None else digest
    return MonotonicReference(
        repository_instance_id=recovery_plan_lifecycle_scope_id(export["plan_digest"]),
        generation=generation, head_sequence=sequence, head_digest=digest,
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )


def test_authenticated_absence_is_distinct_from_missing_reference(tmp_path):
    _, _, export = _registered(tmp_path)
    unknown = audit_recovery_plan_lifecycle_pin(None, export)
    assert unknown.disposition is LifecyclePinAuditDisposition.ABSENCE_NOT_AUTHENTICATED
    assert not unknown.requires_pin_advance

    absent = audit_recovery_plan_lifecycle_pin(None, export, absence_authenticated=True)
    assert absent.disposition is LifecyclePinAuditDisposition.UNPINNED_ABSENCE_CONFIRMED
    assert absent.requires_pin_advance


def test_matching_pin_is_reported_without_mutation(tmp_path):
    store, record, export = _registered(tmp_path)
    report = audit_recovery_plan_lifecycle_pin(_pin(export), export)
    assert report.disposition is LifecyclePinAuditDisposition.PIN_MATCHES_LOCAL_HEAD
    assert not report.requires_pin_advance
    assert store.get(record.plan_digest).state_version == 1


def test_local_history_ahead_is_reported_as_cas_candidate(tmp_path):
    store, record, first = _registered(tmp_path)
    pin = _pin(first)
    store.consume(
        record.plan_digest, expected_version=1,
        current_plan_digest=record.plan_digest,
        consumed_at="2026-12-21T12:03:00+00:00",
    )
    current = store.export_event_history_chain(record.plan_digest)
    report = audit_recovery_plan_lifecycle_pin(pin, current)
    assert report.disposition is LifecyclePinAuditDisposition.LOCAL_HISTORY_AHEAD
    assert report.requires_pin_advance
    assert report.local_sequence == 2
    assert report.pinned_sequence == 1


def test_local_history_behind_external_pin_detects_truncation(tmp_path):
    _, _, export = _registered(tmp_path)
    ahead = _pin(export, sequence=2, digest="sha256:" + "a" * 64)
    report = audit_recovery_plan_lifecycle_pin(ahead, export)
    assert report.disposition is LifecyclePinAuditDisposition.LOCAL_HISTORY_BEHIND_PIN
    assert not report.requires_pin_advance


def test_forked_prefix_and_wrong_scope_are_distinguished(tmp_path):
    _, _, export = _registered(tmp_path)
    fork = _pin(export, digest="sha256:" + "0" * 64)
    assert audit_recovery_plan_lifecycle_pin(fork, export).disposition is (
        LifecyclePinAuditDisposition.HISTORY_FORK_OR_REWRITE
    )
    wrong_scope = MonotonicReference(
        repository_instance_id="unrelated-scope", generation=1,
        head_sequence=1, head_digest=export["head_digest"],
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    assert audit_recovery_plan_lifecycle_pin(wrong_scope, export).disposition is (
        LifecyclePinAuditDisposition.SCOPE_MISMATCH
    )


def test_invalid_export_is_reported_without_raising(tmp_path):
    _, _, export = _registered(tmp_path)
    export["chain"][0]["payload"]["event_type"] = "consumed"
    report = audit_recovery_plan_lifecycle_pin(None, export, absence_authenticated=True)
    assert report.disposition is LifecyclePinAuditDisposition.INVALID_LOCAL_EXPORT


def test_lifecycle_event_semantics_are_checked_across_entire_chain(tmp_path):
    store, record, _ = _registered(tmp_path)
    store.consume(
        record.plan_digest, expected_version=1,
        current_plan_digest=record.plan_digest,
        consumed_at="2026-12-21T12:03:00+00:00",
    )
    export = store.export_event_history_chain(record.plan_digest)
    # The chain is structurally self-consistent but a caller cannot relabel the
    # first event as a terminal transition and retain a valid lifecycle story.
    export["chain"][0]["payload"]["event_type"] = "consumed"
    report = audit_recovery_plan_lifecycle_pin(None, export, absence_authenticated=True)
    assert report.disposition is LifecyclePinAuditDisposition.INVALID_LOCAL_EXPORT
