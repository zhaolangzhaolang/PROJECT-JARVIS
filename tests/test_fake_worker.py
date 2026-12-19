from dataclasses import replace
from types import MappingProxyType

import pytest

from jarvis_core.dispatcher import DispatchEnvelope
from jarvis_core.fake_worker import FakeDryRunWorker, FakeWorkerError
from jarvis_core.policy import sha256_digest


NOW = "2026-12-20T03:00:00Z"


def make_envelope():
    request = {
        "schema_version": "0.1",
        "invocation_id": "inv-1",
        "task_id": "task-1",
        "step_id": "step-1",
        "skill_id": "sample.readonly",
        "skill_version": "1.0.0",
        "idempotency_key": "idem-1",
        "input": {"query": "safe fixture"},
        "input_digest": sha256_digest({"query": "safe fixture"}),
        "deadline": "2026-12-20T04:00:00Z",
        "correlation_id": "corr-1",
    }
    return DispatchEnvelope(
        outbox_id="out-1", invocation_id="inv-1", claim_token="claim-secret",
        request=MappingProxyType(request),
    )


def test_fake_worker_ack_and_result_are_bound_and_non_executing():
    worker = FakeDryRunWorker(clock=lambda: NOW)
    ack, result = worker.process(make_envelope())
    assert ack.accepted is True
    assert ack.invocation_id == result.invocation_id == "inv-1"
    assert ack.request_digest == result.request_digest
    assert result.input_digest == make_envelope().request["input_digest"]
    assert result.status == "dry_run_not_executed"
    assert result.output == {"mode": "dry_run", "executed": False}


def test_fake_worker_rejects_duplicate_invocation():
    worker = FakeDryRunWorker(clock=lambda: NOW)
    envelope = make_envelope()
    worker.process(envelope)
    with pytest.raises(FakeWorkerError, match="DUPLICATE"):
        worker.process(envelope)


def test_fake_worker_rejects_input_digest_tampering():
    envelope = make_envelope()
    request = dict(envelope.request)
    request["input"] = {"query": "changed"}
    changed = replace(envelope, request=MappingProxyType(request))
    with pytest.raises(FakeWorkerError, match="DIGEST"):
        FakeDryRunWorker(clock=lambda: NOW).process(changed)


def test_fake_worker_rejects_expired_deadline():
    with pytest.raises(FakeWorkerError, match="DEADLINE"):
        FakeDryRunWorker(clock=lambda: "2026-12-20T05:00:00Z").process(make_envelope())


def test_fake_worker_rejects_non_dispatch_envelope():
    with pytest.raises(FakeWorkerError, match="ENVELOPE"):
        FakeDryRunWorker(clock=lambda: NOW).process({"invocation_id": "inv-1"})
