import json

import pytest

from jarvis_core.monotonic_reference import MonotonicReference, build_enrollment_request, ReferenceRejected
from jarvis_core.monotonic_reference_recovery_coordinator import coordinate_startup_recovery
from jarvis_core.recovery_plan_bundle import (
    BUNDLE_FORMAT,
    export_recovery_plan_bundle,
    import_recovery_plan_bundle,
    verify_recovery_plan_bundle_against_current,
)
from jarvis_core.sqlite_monotonic_reference_operation_ledger import SQLiteMonotonicReferenceOperationLedger
from jarvis_core.sqlite_reference_operation_intent_journal import SQLiteReferenceOperationIntentJournal


def _stores(tmp_path):
    journal = SQLiteReferenceOperationIntentJournal(tmp_path / "intent.sqlite")
    ledger = SQLiteMonotonicReferenceOperationLedger(tmp_path / "ledger.sqlite")
    record = MonotonicReference(
        repository_instance_id="bundle-scope",
        generation=1,
        head_sequence=0,
        head_digest=None,
        key_id="reference-key",
        key_fingerprint="reference-fingerprint",
    )
    request = build_enrollment_request(record, operation_id="bundle-operation")
    journal.prepare(
        request, expected_reference=None, replacement_reference=record,
        created_at="2026-12-21T12:00:00+00:00",
    )
    return journal, ledger, request


def test_recovery_plan_bundle_round_trip_is_deterministic_and_bound(tmp_path):
    journal, ledger, _ = _stores(tmp_path)
    plan = coordinate_startup_recovery(journal, ledger)
    first = export_recovery_plan_bundle(plan)
    second = export_recovery_plan_bundle(plan)

    assert first == second
    imported = import_recovery_plan_bundle(first)
    assert imported.plan == plan
    assert verify_recovery_plan_bundle_against_current(first, plan)


def test_recovery_plan_bundle_detects_digest_tampering(tmp_path):
    journal, ledger, _ = _stores(tmp_path)
    payload = export_recovery_plan_bundle(coordinate_startup_recovery(journal, ledger))
    decoded = json.loads(payload)
    decoded["plan"]["items"][0]["operation_id"] = "tampered-operation"
    tampered = json.dumps(decoded, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    with pytest.raises(ReferenceRejected):
        import_recovery_plan_bundle(tampered)


def test_recovery_plan_bundle_rejects_duplicate_keys_and_noncanonical_json(tmp_path):
    journal, ledger, _ = _stores(tmp_path)
    payload = export_recovery_plan_bundle(coordinate_startup_recovery(journal, ledger))
    with pytest.raises(ReferenceRejected):
        import_recovery_plan_bundle(payload.replace(b'"format":', b'"format":"duplicate","format":', 1))
    with pytest.raises(ReferenceRejected):
        import_recovery_plan_bundle(payload + b" ")


def test_recovery_plan_bundle_rejects_unknown_fields_and_bad_format(tmp_path):
    journal, ledger, _ = _stores(tmp_path)
    decoded = json.loads(export_recovery_plan_bundle(coordinate_startup_recovery(journal, ledger)))
    decoded["unexpected"] = True
    unknown = json.dumps(decoded, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ReferenceRejected):
        import_recovery_plan_bundle(unknown)

    decoded.pop("unexpected")
    decoded["format"] = "other-format"
    body = {key: value for key, value in decoded.items() if key != "plan_digest"}
    from jarvis_core.provenance import canonical_json, sha256_digest
    decoded["plan_digest"] = sha256_digest(canonical_json(body).encode())
    wrong_format = canonical_json(decoded).encode()
    with pytest.raises(ReferenceRejected):
        import_recovery_plan_bundle(wrong_format)


def test_recovery_plan_bundle_rejects_stale_snapshot(tmp_path):
    journal, ledger, request = _stores(tmp_path)
    original = coordinate_startup_recovery(journal, ledger)
    payload = export_recovery_plan_bundle(original)
    journal.mark_submission_attempted(
        request.operation_id, request_digest=request.request_digest,
    )
    current = coordinate_startup_recovery(journal, ledger)

    assert not verify_recovery_plan_bundle_against_current(payload, current)
