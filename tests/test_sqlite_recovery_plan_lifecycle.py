from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest

from jarvis_core.monotonic_reference import (
    MonotonicReference, ReferenceConflict, build_enrollment_request,
)
from jarvis_core.monotonic_reference_recovery_coordinator import coordinate_startup_recovery
from jarvis_core.recovery_plan_bundle import export_recovery_plan_bundle
from jarvis_core.sqlite_monotonic_reference_operation_ledger import SQLiteMonotonicReferenceOperationLedger
from jarvis_core.sqlite_recovery_plan_lifecycle import (
    RecoveryPlanLifecycleState,
    SQLiteRecoveryPlanLifecycleStore,
)
from jarvis_core.sqlite_reference_operation_intent_journal import SQLiteReferenceOperationIntentJournal


def _bundle(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    record = MonotonicReference(
        repository_instance_id="lifecycle-scope", generation=1,
        head_sequence=0, head_digest=None, key_id="key", key_fingerprint="fingerprint",
    )
    request = build_enrollment_request(record, operation_id="lifecycle-operation")
    journal.prepare(
        request, expected_reference=None, replacement_reference=record,
        created_at="2026-12-21T12:00:00+00:00",
    )
    return export_recovery_plan_bundle(coordinate_startup_recovery(journal, ledger))


def test_register_is_idempotent_and_survives_reopen(tmp_path):
    bundle = _bundle(tmp_path)
    path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryPlanLifecycleStore(path)
    first = store.register(bundle, registered_at="2026-12-21T12:01:00+00:00")
    second = store.register(bundle, registered_at="2026-12-21T12:02:00+00:00")

    assert second == first
    assert first.state is RecoveryPlanLifecycleState.REGISTERED
    assert first.state_version == 1
    reopened = SQLiteRecoveryPlanLifecycleStore(path)
    assert reopened.get(first.plan_digest) == first
    assert reopened.verify_event_history(first.plan_digest)


def test_consume_is_one_shot_cas_and_does_not_execute_action(tmp_path):
    bundle = _bundle(tmp_path)
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    registered = store.register(bundle)
    consumed = store.consume(
        registered.plan_digest, expected_version=1,
        current_plan_digest=registered.plan_digest,
        consumed_at="2026-12-21T12:03:00+00:00",
    )
    assert consumed.state is RecoveryPlanLifecycleState.CONSUMED
    assert consumed.state_version == 2
    assert store.verify_event_history(registered.plan_digest)
    with pytest.raises(ReferenceConflict):
        store.consume(
            registered.plan_digest, expected_version=2,
            current_plan_digest=registered.plan_digest,
        )


def test_concurrent_consumption_has_exactly_one_winner(tmp_path):
    bundle = _bundle(tmp_path)
    path = tmp_path / "lifecycle.sqlite"
    registered = SQLiteRecoveryPlanLifecycleStore(path).register(bundle)

    def consume():
        try:
            return SQLiteRecoveryPlanLifecycleStore(path).consume(
                registered.plan_digest, expected_version=1,
                current_plan_digest=registered.plan_digest,
            )
        except ReferenceConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: consume(), range(2)))
    assert sum(item is not None for item in results) == 1
    final = SQLiteRecoveryPlanLifecycleStore(path).get(registered.plan_digest)
    assert final.state is RecoveryPlanLifecycleState.CONSUMED
    assert final.state_version == 2
    assert SQLiteRecoveryPlanLifecycleStore(path).verify_event_history(registered.plan_digest)


def test_stale_snapshot_and_wrong_version_are_rejected(tmp_path):
    bundle = _bundle(tmp_path)
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    registered = store.register(bundle)
    with pytest.raises(ReferenceConflict):
        store.consume(
            registered.plan_digest, expected_version=1,
            current_plan_digest="sha256:" + "0" * 64,
        )
    with pytest.raises(ReferenceConflict):
        store.consume(
            registered.plan_digest, expected_version=2,
            current_plan_digest=registered.plan_digest,
        )
    assert store.get(registered.plan_digest).state is RecoveryPlanLifecycleState.REGISTERED


def test_invalidation_is_terminal_and_audited(tmp_path):
    bundle = _bundle(tmp_path)
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    registered = store.register(bundle)
    invalidated = store.invalidate(
        registered.plan_digest, expected_version=1,
        current_plan_digest=registered.plan_digest,
        invalidated_at="2026-12-21T12:04:00+00:00",
    )
    assert invalidated.state is RecoveryPlanLifecycleState.INVALIDATED
    assert invalidated.state_version == 2
    assert store.verify_event_history(registered.plan_digest)
    with pytest.raises(ReferenceConflict):
        store.consume(
            registered.plan_digest, expected_version=2,
            current_plan_digest=registered.plan_digest,
        )


def test_malformed_bundle_cannot_be_registered(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    with pytest.raises(Exception):
        store.register(b'{"not":"a recovery plan"}')



def test_event_history_rejects_deleted_event_even_after_trigger_removal(tmp_path):
    bundle = _bundle(tmp_path)
    path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryPlanLifecycleStore(path)
    registered = store.register(bundle)
    store.consume(
        registered.plan_digest, expected_version=1,
        current_plan_digest=registered.plan_digest,
    )
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TRIGGER lifecycle_events_no_delete")
        conn.execute(
            "DELETE FROM recovery_plan_lifecycle_events WHERE lifecycle_id=? AND sequence=1",
            (registered.lifecycle_id,),
        )
    assert not SQLiteRecoveryPlanLifecycleStore(path).verify_event_history(
        registered.plan_digest,
    )


def test_event_history_rejects_state_snapshot_divergence(tmp_path):
    bundle = _bundle(tmp_path)
    path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryPlanLifecycleStore(path)
    registered = store.register(bundle)
    with sqlite3.connect(path) as conn:
        conn.execute(
            "UPDATE recovery_plan_lifecycle SET state='consumed', state_version=2 "
            "WHERE plan_digest=?",
            (registered.plan_digest,),
        )
    assert not SQLiteRecoveryPlanLifecycleStore(path).verify_event_history(
        registered.plan_digest,
    )


def test_event_history_rejects_noncanonical_or_modified_event_payload(tmp_path):
    bundle = _bundle(tmp_path)
    path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryPlanLifecycleStore(path)
    registered = store.register(bundle)
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TRIGGER lifecycle_events_no_update")
        conn.execute(
            "UPDATE recovery_plan_lifecycle_events SET event_json=? "
            "WHERE lifecycle_id=? AND sequence=1",
            ('{"event_type":"registered"}', registered.lifecycle_id),
        )
    assert not SQLiteRecoveryPlanLifecycleStore(path).verify_event_history(
        registered.plan_digest,
    )



def test_event_history_binds_initial_registration_timestamp(tmp_path):
    bundle = _bundle(tmp_path)
    path = tmp_path / "lifecycle.sqlite"
    store = SQLiteRecoveryPlanLifecycleStore(path)
    registered = store.register(
        bundle, registered_at="2026-12-21T12:01:00+00:00",
    )
    with sqlite3.connect(path) as conn:
        conn.execute(
            "UPDATE recovery_plan_lifecycle SET registered_at=? WHERE plan_digest=?",
            ("2026-12-21T12:02:00+00:00", registered.plan_digest),
        )
    assert not SQLiteRecoveryPlanLifecycleStore(path).verify_event_history(
        registered.plan_digest,
    )
