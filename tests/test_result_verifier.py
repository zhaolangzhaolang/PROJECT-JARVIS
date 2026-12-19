from dataclasses import replace
from types import MappingProxyType

import pytest

from jarvis_core.fake_worker import FakeDryRunWorker
from jarvis_core.result_verifier import (
    FakeWorkerResultVerifier, ResultVerificationError,
)
from jarvis_core.policy import sha256_digest
from jarvis_core.dispatcher import DispatchEnvelope


NOW = "2026-12-20T03:00:00Z"


def envelope():
    request = {
        "schema_version": "0.1", "invocation_id": "inv-verify",
        "task_id": "task-1", "step_id": "step-1",
        "skill_id": "sample.readonly", "skill_version": "1.0.0",
        "idempotency_key": "idem-1", "input": {"query": "fixture"},
        "input_digest": sha256_digest({"query": "fixture"}),
        "deadline": "2026-12-20T04:00:00Z", "correlation_id": "corr-1",
    }
    return DispatchEnvelope("out-1", "inv-verify", "claim-secret",
                            MappingProxyType(request))


def records(env=None, clock=lambda: NOW):
    env = env or envelope()
    return env, FakeDryRunWorker(clock=lambda: NOW).process(env)


def test_verifies_ack_and_dry_run_result_without_execution_success():
    env, (ack, result) = records()
    receipt = FakeWorkerResultVerifier(clock=lambda: NOW).verify(
        envelope=env, ack=ack, result=result
    )
    assert receipt.status == "dry_run_verified_not_executed"
    assert receipt.invocation_id == env.invocation_id


def test_rejects_invocation_mismatch():
    env, (ack, result) = records()
    with pytest.raises(ResultVerificationError, match="INVOCATION"):
        FakeWorkerResultVerifier(clock=lambda: NOW).verify(
            envelope=env, ack=replace(ack, invocation_id="other"), result=result
        )


def test_rejects_skill_version_mismatch():
    env, (ack, result) = records()
    with pytest.raises(ResultVerificationError, match="SKILL"):
        FakeWorkerResultVerifier(clock=lambda: NOW).verify(
            envelope=env, ack=ack, result=replace(result, skill_version="9.9")
        )


def test_rejects_forged_execution_success():
    env, (ack, result) = records()
    forged = replace(result, status="succeeded",
                     output={"mode": "execution", "executed": True})
    with pytest.raises(ResultVerificationError, match="EXECUTION_CLAIM"):
        FakeWorkerResultVerifier(clock=lambda: NOW).verify(
            envelope=env, ack=ack, result=forged
        )


def test_identical_receipt_pair_can_be_reverified_idempotently():
    env, (ack, result) = records()
    verifier = FakeWorkerResultVerifier(clock=lambda: NOW)
    first = verifier.verify(envelope=env, ack=ack, result=result)
    second = verifier.verify(envelope=env, ack=ack, result=result)
    assert second == first


def test_rejects_conflicting_duplicate_result_submission():
    env, (ack, result) = records()
    verifier = FakeWorkerResultVerifier(clock=lambda: NOW)
    verifier.verify(envelope=env, ack=ack, result=result)
    altered_ack = replace(ack, acknowledged_at="2026-12-20T02:59:00Z")
    with pytest.raises(ResultVerificationError, match="DUPLICATE"):
        verifier.verify(envelope=env, ack=altered_ack, result=result)


def test_rejects_result_after_deadline():
    env, (ack, result) = records()
    late = replace(result, completed_at="2026-12-20T04:00:01Z")
    with pytest.raises(ResultVerificationError, match="DEADLINE"):
        FakeWorkerResultVerifier(clock=lambda: NOW).verify(
            envelope=env, ack=ack, result=late
        )
