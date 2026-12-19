from dataclasses import asdict, dataclass
from unittest.mock import Mock

import pytest

from jarvis_core.dispatcher import DispatchEnvelope
from jarvis_core.fake_worker import DryRunResult, WorkerAck
from jarvis_core.receipt_bridge import CoreReceiptVerificationBridge, ReceiptBridgeError
from jarvis_core.result_verifier import FakeWorkerResultVerifier
from jarvis_core.policy import sha256_digest
from jarvis_core.sqlite_store import StorageError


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
        self.snapshot = None
        self.fail_next_batch = False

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
        if self.fail_next_batch:
            self.fail_next_batch = False
            raise StorageError("AUDIT_UNAVAILABLE", "simulated mandatory audit failure")
        for receipt_id in ids:
            if receipt_id in self.rows:
                self.rows[receipt_id]["verification_status"] = kwargs["verification_status"]
            if self.snapshot is not None:
                if receipt_id == self.snapshot.get("ack_receipt_id"):
                    self.snapshot["ack_verification_status"] = kwargs["verification_status"]
                if receipt_id == self.snapshot.get("result_receipt_id"):
                    self.snapshot["result_verification_status"] = kwargs["verification_status"]

    def list_execution_reconciliation(self, *, limit=256, invocation_id=None):
        if self.snapshot is None:
            return []
        if invocation_id != self.snapshot["invocation_id"]:
            return []
        return [dict(self.snapshot)]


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

def recovery_snapshot(envelope, ack, result, status="received"):
    return {
        "invocation_id": envelope.invocation_id,
        "outbox_id": envelope.outbox_id,
        "invocation_request": dict(envelope.request),
        "ack_receipt_id": "ack-id",
        "result_receipt_id": "result-id",
        "ack_verification_status": status,
        "result_verification_status": status,
        "ack_received_at": ack.acknowledged_at,
        "result_received_at": result.completed_at,
        "ack_payload": asdict(ack),
        "result_payload": asdict(result),
    }


def test_recovery_verifies_persisted_pair_without_persisting_or_dispatching():
    envelope, ack, result = exchange()
    repository = FakeRepository()
    repository.snapshot = recovery_snapshot(envelope, ack, result)
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    verified = bridge.resume_verification(invocation_id=envelope.invocation_id)
    assert verified.status == "dry_run_verified_not_executed"
    assert repository.calls == [
        ("batch_status", ("ack-id", "result-id"), "verified")
    ]


def test_recovery_is_idempotent_after_both_receipts_were_committed_verified():
    envelope, ack, result = exchange()
    repository = FakeRepository()
    repository.snapshot = recovery_snapshot(envelope, ack, result, status="verified")
    verifier = FakeWorkerResultVerifier(clock=lambda: NOW)
    bridge = CoreReceiptVerificationBridge(repository, verifier, clock=lambda: NOW)
    first = bridge.resume_verification(invocation_id=envelope.invocation_id)
    restarted_bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    second = restarted_bridge.resume_verification(invocation_id=envelope.invocation_id)
    assert first.status == second.status
    assert repository.calls == []


def test_recovery_never_repairs_partial_or_unknown_receipt_state():
    envelope, ack, result = exchange()
    repository = FakeRepository()
    repository.snapshot = recovery_snapshot(envelope, ack, result)
    repository.snapshot["result_verification_status"] = None
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    with pytest.raises(ReceiptBridgeError, match="RECOVERY_NOT_RESUMABLE"):
        bridge.resume_verification(invocation_id=envelope.invocation_id)
    assert repository.calls == []


def test_recovery_accepts_historic_receipt_completed_before_deadline():
    envelope, ack, result = exchange()
    request = dict(envelope.request)
    request["deadline"] = "2026-12-20T11:30:00Z"
    envelope = DispatchEnvelope(
        envelope.outbox_id, envelope.invocation_id, envelope.claim_token, request,
    )
    digest = sha256_digest(request)
    ack = WorkerAck(envelope.invocation_id, digest, True, "2026-12-20T11:00:00Z")
    result = DryRunResult(
        envelope.invocation_id, "demo", "1.0", digest,
        sha256_digest(request["input"]), "dry_run_not_executed",
        {"mode": "dry_run", "executed": False}, "2026-12-20T11:01:00Z",
    )
    repository = FakeRepository()
    repository.snapshot = recovery_snapshot(envelope, ack, result)
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    verified = bridge.resume_verification(invocation_id=envelope.invocation_id)
    assert verified.status == "dry_run_verified_not_executed"
    assert repository.calls == [
        ("batch_status", ("ack-id", "result-id"), "verified")
    ]


def test_recovery_retries_verification_commit_without_replaying_worker():
    envelope, ack, result = exchange()
    repository = FakeRepository()
    repository.snapshot = recovery_snapshot(envelope, ack, result)
    repository.fail_next_batch = True
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    with pytest.raises(ReceiptBridgeError, match="RECOVERY_DURABLE_OPERATION_FAILED"):
        bridge.resume_verification(invocation_id=envelope.invocation_id)
    verified = bridge.resume_verification(invocation_id=envelope.invocation_id)
    assert verified.status == "dry_run_verified_not_executed"
    assert repository.calls == [
        ("batch_status", ("ack-id", "result-id"), "verified"),
        ("batch_status", ("ack-id", "result-id"), "verified"),
    ]


def test_recovery_rejects_receipts_first_persisted_after_deadline():
    envelope, ack, result = exchange()
    request = dict(envelope.request)
    request["deadline"] = "2026-12-20T11:30:00Z"
    envelope = DispatchEnvelope(
        envelope.outbox_id, envelope.invocation_id, envelope.claim_token, request,
    )
    digest = sha256_digest(request)
    ack = WorkerAck(envelope.invocation_id, digest, True, "2026-12-20T11:00:00Z")
    result = DryRunResult(
        envelope.invocation_id, "demo", "1.0", digest,
        sha256_digest(request["input"]), "dry_run_not_executed",
        {"mode": "dry_run", "executed": False}, "2026-12-20T11:01:00Z",
    )
    repository = FakeRepository()
    repository.snapshot = recovery_snapshot(envelope, ack, result)
    repository.snapshot["ack_received_at"] = NOW
    repository.snapshot["result_received_at"] = NOW
    repository.rows = {
        "ack-id": {"verification_status": "received"},
        "result-id": {"verification_status": "received"},
    }
    bridge = CoreReceiptVerificationBridge(
        repository, FakeWorkerResultVerifier(clock=lambda: NOW),
        clock=lambda: NOW,
    )
    with pytest.raises(ReceiptBridgeError, match="RECOVERY_SEMANTIC_REJECTED"):
        bridge.resume_verification(invocation_id=envelope.invocation_id)
    assert repository.rows["ack-id"]["verification_status"] == "rejected"
    assert repository.rows["result-id"]["verification_status"] == "rejected"
