"""In-process dry-run worker with no operating-system or external capabilities.

This worker validates a DispatchEnvelope and emits deterministic protocol records.
It deliberately does not interpret or execute skill input.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Callable, Mapping

from jarvis_core.dispatcher import DispatchEnvelope
from jarvis_core.policy import sha256_digest


class FakeWorkerError(RuntimeError):
    """Stable fail-closed fake worker error."""


@dataclass(frozen=True)
class WorkerAck:
    invocation_id: str
    request_digest: str
    accepted: bool
    acknowledged_at: str


@dataclass(frozen=True)
class DryRunResult:
    invocation_id: str
    skill_id: str
    skill_version: str
    request_digest: str
    input_digest: str
    status: str
    output: Mapping[str, Any]
    completed_at: str


class FakeDryRunWorker:
    """Validate one dispatch envelope and return a non-executing dry-run result.

    The worker has no repository, capability token, filesystem, network, process,
    shell, model, or skill-runtime dependency. Invocation IDs are single-use for
    this worker instance; duplicate delivery is rejected rather than replayed.
    """

    _REQUEST_KEYS = frozenset({
        "schema_version", "invocation_id", "task_id", "step_id", "skill_id",
        "skill_version", "idempotency_key", "input", "input_digest",
        "deadline", "correlation_id",
    })

    def __init__(self, *, clock: Callable[[], str]) -> None:
        if not callable(clock):
            raise FakeWorkerError("FAKE_WORKER_CLOCK_INVALID")
        self._clock = clock
        self._lock = Lock()
        self._seen: set[str] = set()

    def process(self, envelope: DispatchEnvelope) -> tuple[WorkerAck, DryRunResult]:
        if not isinstance(envelope, DispatchEnvelope):
            raise FakeWorkerError("FAKE_WORKER_ENVELOPE_INVALID")
        if not all(isinstance(v, str) and v for v in (
            envelope.outbox_id, envelope.invocation_id, envelope.claim_token
        )):
            raise FakeWorkerError("FAKE_WORKER_ENVELOPE_INVALID")
        request = envelope.request
        if not isinstance(request, Mapping) or set(request) != self._REQUEST_KEYS:
            raise FakeWorkerError("FAKE_WORKER_REQUEST_SCHEMA_INVALID")
        if (request.get("schema_version") != "0.1"
                or request.get("invocation_id") != envelope.invocation_id):
            raise FakeWorkerError("FAKE_WORKER_REQUEST_BINDING_INVALID")
        for field in ("task_id", "step_id", "skill_id", "skill_version",
                      "idempotency_key", "correlation_id", "deadline", "input_digest"):
            if not isinstance(request.get(field), str) or not request[field]:
                raise FakeWorkerError("FAKE_WORKER_REQUEST_FIELD_INVALID")
        try:
            deadline = datetime.fromisoformat(request["deadline"].replace("Z", "+00:00"))
            now_text = self._clock()
            now = datetime.fromisoformat(now_text.replace("Z", "+00:00"))
            if (deadline.tzinfo is None or deadline.utcoffset() is None
                    or now.tzinfo is None or now.utcoffset() is None):
                raise ValueError("timezone required")
            if now.astimezone(timezone.utc) >= deadline.astimezone(timezone.utc):
                raise FakeWorkerError("FAKE_WORKER_DEADLINE_EXPIRED")
            input_digest = sha256_digest(request["input"])
            if input_digest != request["input_digest"]:
                raise FakeWorkerError("FAKE_WORKER_INPUT_DIGEST_MISMATCH")
            request_digest = sha256_digest(dict(request))
        except FakeWorkerError:
            raise
        except Exception as exc:
            raise FakeWorkerError("FAKE_WORKER_REQUEST_INVALID") from exc

        with self._lock:
            if envelope.invocation_id in self._seen:
                raise FakeWorkerError("FAKE_WORKER_DUPLICATE_INVOCATION")
            self._seen.add(envelope.invocation_id)

        ack = WorkerAck(
            invocation_id=envelope.invocation_id,
            request_digest=request_digest,
            accepted=True,
            acknowledged_at=now_text,
        )
        # This is a protocol exercise only: input is neither interpreted nor run.
        result = DryRunResult(
            invocation_id=envelope.invocation_id,
            skill_id=request["skill_id"],
            skill_version=request["skill_version"],
            request_digest=request_digest,
            input_digest=input_digest,
            status="dry_run_not_executed",
            output={"mode": "dry_run", "executed": False},
            completed_at=now_text,
        )
        return ack, result
