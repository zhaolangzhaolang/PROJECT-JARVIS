from dataclasses import dataclass
from unittest.mock import Mock

import pytest

from jarvis_core.dispatcher import DispatchEnvelope
from jarvis_core.fake_worker import DryRunResult, WorkerAck
from jarvis_core.receipt_bridge import CoreReceiptVerificationBridge, ReceiptBridgeError
from jarvis_core.result_verifier import FakeWorkerResultVerifier
from jarvis_core.policy import sha256_digest


NOW = "2026-12-20T12:00:00Z"


def exchange():
    request = {
        "schema_version": "0.1", "invocation_id": "inv-bridge",
        "task_id": "task-bridge", "step_id": "step-bridge",
        "skill_id": "demo", "skill_version": "1.0",
        "idempotency_key": "idem-bridge", "input": {},
        "input_digest": sha256_digest({}),
        "deadline": "2099-01-01T00:00:00Z",
        "correlation_id": "bridge-trace",
    }
    envelope = DispatchEnvelope("out-bridge", "inv-bridge", "claim-bridge", request)
    digest = sha256_digest(request)
    ack = WorkerAck("inv-bridge", digest, True, NOW)
    result = DryRunResult(
        "inv-bridge", "demo", "1.0", digest, sha256_digest({}),
        "dry_run_not_executed", {"mode": "dry_run", "executed": False}, NOW,
    )
    return envelope, ack, result


class FakeRepository:
    def __init__(self):
        self.rows = {}
        self.calls = []

    def persist_worker_receipt(self, **kwargs):
        self.calls.append(("persist", kwargs["receipt_kind"]))
        receipt_id = kwargs["receipt_kind"] + "-id"
        payload = dict(kwargs["payload"])
        self.rows[receipt_id] = {
            "receipt_id": receipt_id,
            "receipt_kind": kwargs["receipt_kind"],
            "verification_status": "received",
            "payload": payload,
        }
        return receipt_id

    def get_execution_receipt(self, *, receipt_id):
        self.calls.append(("read", receipt_id))
        return self.rows[receipt_id]

    def set_execution_receipt_verification(self, **kwargs):
        self.calls.append(("status", kwargs["receipt_id"], kwargs["verification_status"]))
        self.rows[kwargs["receipt_id"]]["verification_status"] = kwargs["verification_status"]

    def set_execution_receipts_verification(self, **kwargs):
        ids = kwargs["receipt_ids"]
        self.calls.append(("batch_status", ids, kwargs["verification_status"]))
        for receipt_id in ids:
            self.rows[receipt_id]["verification_status"] = kwargs["verification_status"]


def test_bridge_persists_reloads_verifies_and_marks_both_receipts():
    envelope, ack, result = exchange()
    repository = FakeRepository()
    verifier = FakeWorkerResultVerifier(clock=lambda: NOW)
    bridge = CoreReceiptVerificationBridge(
        repository, verifier, clock=lambda: NOW
    )
    verified = bridge.persist_and_verify(envelope=envelope, ack=ack, result=result)
    assert verified.status == "dry_run_verified_not_executed"
    assert repository.rows["ack-id"]["verification_status"] == "verified"
    assert repository.rows["result-id"]["verification_status"] == "verified"
    assert repository.calls[:2] == [("persist", "ack"), ("persist", "result")]


def test_bridge_rejects_forged_success_and_marks_receipts_rejected():
    envelope, ack, result = exchange()
    forged = DryRunResult(
        result.invocation_id, result.skill_id, result.skill_version,
        result.request_digest, result.input_digest, "succeeded",
        {"mode": "execution", "executed": True}, result.completed_at,
    )
    repository = FakeRepository()
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    with pytest.raises(ReceiptBridgeError, match="SEMANTIC_REJECTED"):
        bridge.persist_and_verify(envelope=envelope, ack=ack, result=forged)
    assert repository.rows["ack-id"]["verification_status"] == "rejected"
    assert repository.rows["result-id"]["verification_status"] == "rejected"


def test_bridge_rejects_wrong_invocation_before_persistence():
    envelope, ack, result = exchange()
    repository = FakeRepository()
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    with pytest.raises(ReceiptBridgeError, match="INVOCATION_MISMATCH"):
        bridge.persist_and_verify(
            envelope=envelope, ack=ack,
            result=DryRunResult(
                "other", result.skill_id, result.skill_version,
                result.request_digest, result.input_digest, result.status,
                result.output, result.completed_at,
            ),
        )
    assert repository.calls == []
