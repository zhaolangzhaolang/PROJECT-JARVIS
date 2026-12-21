import json

import pytest

from jarvis_core.monotonic_reference import MonotonicReference, ReferenceRejected
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_plan_lifecycle_pin import recovery_plan_lifecycle_scope_id
from jarvis_core.recovery_lifecycle_evidence_snapshot import (
    build_recovery_lifecycle_evidence_snapshot,
    import_recovery_lifecycle_evidence_snapshot,
    verify_recovery_lifecycle_snapshot_against_current,
)
from jarvis_core.sqlite_recovery_plan_lifecycle import SQLiteRecoveryPlanLifecycleStore
from test_sqlite_recovery_plan_lifecycle import _bundle


def _registered(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(
        _bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00",
    )
    return store, record


def _pin(record, *, sequence=1, digest=None):
    if digest is None:
        digest = None
    return MonotonicReference(
        repository_instance_id=recovery_plan_lifecycle_scope_id(record.plan_digest),
        generation=1, head_sequence=sequence, head_digest=digest,
        key_id="anchor-key", key_fingerprint="anchor-fingerprint",
    )


def test_snapshot_round_trip_is_deterministic_and_currently_bound(tmp_path):
    store, record = _registered(tmp_path)
    first = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    second = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    assert first == second

    imported = import_recovery_lifecycle_evidence_snapshot(first)
    assert imported.snapshot["plan_digest"] == record.plan_digest
    assert imported.snapshot["lifecycle"]["state"] == "registered"
    assert imported.snapshot["pin_audit"]["disposition"] == "absence_not_authenticated"
    assert verify_recovery_lifecycle_snapshot_against_current(
        first, store, record.plan_digest,
    )


def test_snapshot_binds_authenticated_external_pin_projection(tmp_path):
    store, record = _registered(tmp_path)
    export = store.export_event_history_chain(record.plan_digest)
    pin = _pin(record, digest=export["chain"][0]["entry_digest"])
    payload = build_recovery_lifecycle_evidence_snapshot(
        store, record.plan_digest, reference=pin,
    )
    imported = import_recovery_lifecycle_evidence_snapshot(payload)
    assert imported.snapshot["pin_audit"]["disposition"] == "pin_matches_local_head"
    assert imported.snapshot["external_reference"]["head_digest"] == pin.head_digest


def test_snapshot_distinguishes_confirmed_absence_from_unknown(tmp_path):
    store, record = _registered(tmp_path)
    payload = build_recovery_lifecycle_evidence_snapshot(
        store, record.plan_digest, absence_authenticated=True,
    )
    imported = import_recovery_lifecycle_evidence_snapshot(payload)
    assert imported.snapshot["pin_audit"]["disposition"] == "unpinned_absence_confirmed"


def test_snapshot_rejects_digest_tampering_and_duplicate_keys(tmp_path):
    store, record = _registered(tmp_path)
    payload = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    decoded = json.loads(payload)
    decoded["lifecycle"]["state"] = "consumed"
    tampered = canonical_json(decoded).encode()
    with pytest.raises(ReferenceRejected):
        import_recovery_lifecycle_evidence_snapshot(tampered)

    with pytest.raises(ReferenceRejected):
        import_recovery_lifecycle_evidence_snapshot(
            payload.replace(b'"format":', b'"format":"duplicate","format":', 1)
        )


def test_snapshot_rejects_self_consistent_digest_with_inconsistent_audit(tmp_path):
    store, record = _registered(tmp_path)
    decoded = json.loads(
        build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    )
    decoded["pin_audit"]["requires_pin_advance"] = True
    body = {key: value for key, value in decoded.items() if key != "snapshot_digest"}
    decoded["snapshot_digest"] = sha256_digest(canonical_json(body).encode())
    with pytest.raises(ReferenceRejected):
        import_recovery_lifecycle_evidence_snapshot(canonical_json(decoded).encode())


def test_snapshot_against_current_detects_lifecycle_transition(tmp_path):
    store, record = _registered(tmp_path)
    payload = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    store.consume(
        record.plan_digest, expected_version=1,
        current_plan_digest=record.plan_digest,
        consumed_at="2026-12-21T12:03:00+00:00",
    )
    assert not verify_recovery_lifecycle_snapshot_against_current(
        payload, store, record.plan_digest,
    )


def test_snapshot_rejects_invalid_local_history(tmp_path):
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
    with pytest.raises(ReferenceRejected):
        build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
