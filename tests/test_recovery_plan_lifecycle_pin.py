import pytest

from jarvis_core.monotonic_reference import MonotonicReference, ReferenceConflict
from jarvis_core.recovery_plan_lifecycle_pin import (
    plan_recovery_plan_lifecycle_pin_advance,
    recovery_plan_lifecycle_scope_id,
)
from jarvis_core.sqlite_recovery_plan_lifecycle import SQLiteRecoveryPlanLifecycleStore
from test_sqlite_recovery_plan_lifecycle import _bundle


def test_lifecycle_chain_export_is_deterministic_and_read_only(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    first = store.export_event_history_chain(record.plan_digest)
    second = store.export_event_history_chain(record.plan_digest)
    assert first == second
    assert first["state"] == "registered"
    assert first["state_version"] == 1
    assert len(first["chain"]) == 1
    assert store.get(record.plan_digest) == record


def test_external_pin_initial_enrollment_is_explicit_and_plan_bound(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    exported = store.export_event_history_chain(record.plan_digest)
    plan = plan_recovery_plan_lifecycle_pin_advance(
        None, exported, operation_id="lifecycle-pin-enroll",
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    assert plan.expected_reference is None
    assert plan.replacement_reference.repository_instance_id == recovery_plan_lifecycle_scope_id(record.plan_digest)
    assert plan.replacement_reference.head_digest == exported["head_digest"]
    assert plan.operation_request.operation_id == "lifecycle-pin-enroll"


def test_external_pin_matching_head_is_noop_and_extension_plans_cas(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    initial = store.export_event_history_chain(record.plan_digest)
    pin = MonotonicReference(
        repository_instance_id=recovery_plan_lifecycle_scope_id(record.plan_digest),
        generation=1, head_sequence=1, head_digest=initial["head_digest"],
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    assert plan_recovery_plan_lifecycle_pin_advance(
        pin, initial, operation_id="no-op",
    ) is None

    store.consume(
        record.plan_digest, expected_version=1,
        current_plan_digest=record.plan_digest,
        consumed_at="2026-12-21T12:03:00+00:00",
    )
    extended = store.export_event_history_chain(record.plan_digest)
    plan = plan_recovery_plan_lifecycle_pin_advance(
        pin, extended, operation_id="lifecycle-pin-advance",
    )
    assert plan.expected_reference == pin
    assert plan.replacement_reference.generation == 2
    assert plan.replacement_reference.head_sequence == 2
    assert plan.replacement_reference.head_digest == extended["head_digest"]
    assert plan.operation_request.operation_id == "lifecycle-pin-advance"


def test_external_pin_rejects_wrong_scope_ahead_or_forked_history(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    exported = store.export_event_history_chain(record.plan_digest)
    base = MonotonicReference(
        repository_instance_id=recovery_plan_lifecycle_scope_id(record.plan_digest),
        generation=1, head_sequence=1, head_digest=exported["head_digest"],
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    wrong_scope = MonotonicReference(
        repository_instance_id="another-scope", generation=1,
        head_sequence=1, head_digest=exported["head_digest"],
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    with pytest.raises(ReferenceConflict):
        plan_recovery_plan_lifecycle_pin_advance(wrong_scope, exported, operation_id="x")
    ahead = MonotonicReference(
        repository_instance_id=base.repository_instance_id, generation=2,
        head_sequence=2, head_digest="sha256:" + "0" * 64,
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    with pytest.raises(ReferenceConflict):
        plan_recovery_plan_lifecycle_pin_advance(ahead, exported, operation_id="x")
    fork = MonotonicReference(
        repository_instance_id=base.repository_instance_id, generation=1,
        head_sequence=1, head_digest="sha256:" + "0" * 64,
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    with pytest.raises(ReferenceConflict):
        plan_recovery_plan_lifecycle_pin_advance(fork, exported, operation_id="x")


def test_export_refuses_corrupted_local_event_history(tmp_path):
    import sqlite3

    path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryPlanLifecycleStore(path)
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TRIGGER lifecycle_events_no_update")
        conn.execute(
            "UPDATE recovery_plan_lifecycle_events SET event_json=? WHERE lifecycle_id=?",
            ('{"tampered":true}', record.lifecycle_id),
        )
    with pytest.raises(Exception):
        store.export_event_history_chain(record.plan_digest)


def test_exported_chain_tampering_is_rejected(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    exported = store.export_event_history_chain(record.plan_digest)
    exported["chain"][0]["payload"]["event_type"] = "consumed"
    with pytest.raises(ReferenceConflict):
        plan_recovery_plan_lifecycle_pin_advance(
            None, exported, operation_id="bad-export",
            key_id="anchor-key", key_fingerprint="anchor-fingerprint",
        )


def test_planner_rejects_empty_but_already_enrolled_lifecycle_reference(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(_bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00")
    exported = store.export_event_history_chain(record.plan_digest)
    empty_position = MonotonicReference(
        repository_instance_id=recovery_plan_lifecycle_scope_id(record.plan_digest),
        generation=1, head_sequence=0, head_digest=None,
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )
    with pytest.raises(ReferenceConflict):
        plan_recovery_plan_lifecycle_pin_advance(
            empty_position, exported, operation_id="empty-enrolled-pin",
        )
