import base64
import json

import pytest

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.provenance import canonical_json, sha256_digest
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
    record = store.register(bundle, registered_at="2026-12-21T12:01:00+00:00")
    snapshot = build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)
    embedded = base64.b64decode(json.loads(snapshot)["recovery_plan_bundle_b64"])
    return embedded, snapshot


def _different_valid_bundle(bundle):
    decoded = json.loads(bundle)
    item = decoded["plan"]["items"][0]
    new_operation_id = item["operation_id"] + "-other"
    new_request_digest = "sha256:" + "b" * 64
    item["operation_id"] = new_operation_id
    item["request_digest"] = new_request_digest
    item["recovery_plan"]["operation_id"] = new_operation_id
    item["recovery_plan"]["request_digest"] = new_request_digest
    body = {key: value for key, value in decoded.items() if key != "plan_digest"}
    decoded["plan_digest"] = sha256_digest(canonical_json(body).encode("utf-8"))
    return canonical_json(decoded).encode("utf-8")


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


def test_pipeline_rejects_valid_but_unrelated_bundle(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    unrelated = _different_valid_bundle(bundle)
    with pytest.raises(ReferenceRejected):
        run_recovery_evidence_verification_pipeline(unrelated, snapshot)


def test_pipeline_rejects_malformed_snapshot_and_invalid_bundle(tmp_path):
    bundle, snapshot = _inputs(tmp_path)
    with pytest.raises(ReferenceRejected):
        run_recovery_evidence_verification_pipeline(bundle, b'{"invalid":true}')
    with pytest.raises(ReferenceRejected):
        run_recovery_evidence_verification_pipeline(b'{"invalid":true}', snapshot)
