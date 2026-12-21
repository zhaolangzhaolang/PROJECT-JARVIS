import json

import pytest

from jarvis_core.monotonic_reference import ReferenceRejected
from jarvis_core.provenance import canonical_json, sha256_digest
from jarvis_core.recovery_lifecycle_evidence_snapshot import (
    build_recovery_lifecycle_evidence_snapshot,
)
from jarvis_core.recovery_lifecycle_verification_report import (
    build_recovery_lifecycle_verification_report,
    verify_recovery_lifecycle_verification_report,
)
from jarvis_core.sqlite_recovery_plan_lifecycle import SQLiteRecoveryPlanLifecycleStore
from test_sqlite_recovery_plan_lifecycle import _bundle


def _snapshot(tmp_path):
    store = SQLiteRecoveryPlanLifecycleStore(tmp_path / "lifecycle.sqlite")
    record = store.register(
        _bundle(tmp_path), registered_at="2026-12-21T12:01:00+00:00",
    )
    return build_recovery_lifecycle_evidence_snapshot(store, record.plan_digest)


def test_report_is_deterministic_and_revalidates_embedded_snapshot(tmp_path):
    snapshot = _snapshot(tmp_path)
    first = build_recovery_lifecycle_verification_report(snapshot)
    second = build_recovery_lifecycle_verification_report(snapshot)
    assert first == second
    assert verify_recovery_lifecycle_verification_report(first)

    report = json.loads(first)
    assert report["verification"]["evidence_valid"] is True
    assert [item["status"] for item in report["checks"][:5]] == ["passed"] * 5
    assert report["checks"][5]["status"] == "not_performed"
    assert report["checks"][6]["status"] == "not_performed"


def test_report_rejects_modified_check_even_when_outer_digest_recomputed(tmp_path):
    report = json.loads(build_recovery_lifecycle_verification_report(_snapshot(tmp_path)))
    report["checks"][0]["status"] = "failed"
    body = {key: value for key, value in report.items() if key != "report_digest"}
    report["report_digest"] = sha256_digest(canonical_json(body).encode())
    with pytest.raises(ReferenceRejected):
        verify_recovery_lifecycle_verification_report(canonical_json(report).encode())


def test_report_rejects_embedded_evidence_substitution(tmp_path):
    report = json.loads(build_recovery_lifecycle_verification_report(_snapshot(tmp_path)))
    report["evidence_snapshot_b64"] = "e30="
    body = {key: value for key, value in report.items() if key != "report_digest"}
    report["report_digest"] = sha256_digest(canonical_json(body).encode())
    with pytest.raises(ReferenceRejected):
        verify_recovery_lifecycle_verification_report(canonical_json(report).encode())


def test_report_rejects_duplicate_keys_and_noncanonical_json(tmp_path):
    payload = build_recovery_lifecycle_verification_report(_snapshot(tmp_path))
    with pytest.raises(ReferenceRejected):
        verify_recovery_lifecycle_verification_report(
            payload.replace(b'"format":', b'"format":"duplicate","format":', 1)
        )
    with pytest.raises(ReferenceRejected):
        verify_recovery_lifecycle_verification_report(b" " + payload)


def test_invalid_evidence_produces_a_reproducible_failure_report():
    report = build_recovery_lifecycle_verification_report(b'{"invalid":true}')
    assert verify_recovery_lifecycle_verification_report(report)
    decoded = json.loads(report)
    assert decoded["verification"]["evidence_valid"] is False
    assert decoded["checks"][0]["status"] == "failed"
    assert decoded["checks"][1]["status"] == "not_performed"


def test_report_rejects_wrong_digest_and_non_bytes():
    with pytest.raises(ReferenceRejected):
        build_recovery_lifecycle_verification_report("not bytes")
    report = json.loads(build_recovery_lifecycle_verification_report(b'{"invalid":true}'))
    report["report_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ReferenceRejected):
        verify_recovery_lifecycle_verification_report(canonical_json(report).encode())
