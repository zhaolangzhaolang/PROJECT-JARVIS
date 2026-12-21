import base64
import json

import pytest

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.recovery_lifecycle_evidence_snapshot import (
    build_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.recovery_evidence_pipeline import (
    run_recovery_evidence_verification_pipeline,
)
from jarvis_core.sqlite_recovery_plan_lifecycle import SQLiteRecoveryPlanLifecycleStore
from test_sqlite_recovery_plan_lifecycle import _bundle


def _inputs(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    bundle = _bundle(tmp_path)
    from jarvis_core.sqlite_recovery_plan_lifecycle import (
        # The store accepts a bundle and retains its exact canonical bytes.
        RecoveryPlanLifecycleState,
    )
    record = store.register(bundle, registered_at="2026-12-21T12:01:00+00:00")
    snapshot = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    embedded = base64.b64decode(json.loads(snapshot)["recovery_plan_bundle_b64"])
    return embedded, snapshot


def test_pipeline_completes_all_stages_and_returns_reverified_report(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    result = run_recovery_evidence_verification_pipeline(bundle, snapshot)
    assert result.bundle_valid is True
    assert result.snapshot_valid is True
    assert result.verification_valid is True
    assert result.report_built is True
    assert result.report_reverified is True
    assert result.plan_digest
    assert result.snapshot_digest
    assert result.report_digest
    report = json.loads(result.report_payload)
    assert report["report_digest"] == result.report_digest
    assert report["verification"]["disposition"] == result.disposition


def test_pipeline_rejects_bundle_from_another_snapshot(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    other_store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "other.sqlite")
    other_bundle = _bundle(tmp_path, suffix="different")
    other_record = other_store.register(
        other_bundle, registered_at="2026-12-21T12:02:00+00:00",
    )
    other_snapshot = build_recovery_lifecycle_evidence_snapshot(
        other_store, other_record.plan_digest,
    )
    other_embedded = base64.b64decode(json.loads(other_snapshot)["recovery_plan_bundle_b64"])
    assert other_embedded != bundle
    with pytest.raises(ReferenceRejected):
        run_recovery_evidence_verification_pipeline(other_embedded, snapshot)


def test_pipeline_rejects_malformed_snapshot(tmp_path):
    bundle, _ = _inputs(tmp_path)
    with pytest.raises(ReferenceRejected):
        run_recovery_evidence_verification_pipeline(bundle, b'{"invalid":true}')


def test_pipeline_rejects_invalid_bundle(tmp_path):
    _, snapshot = _inputs(tmp_path)
    with pytest.raises(ReferenceRejected):
        run_recovery_evidence_verification_pipeline(b'{"invalid":true}', snapshot)
