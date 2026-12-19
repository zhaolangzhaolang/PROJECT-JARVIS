"""Core-side verification for the non-executing Fake Worker protocol.

This verifier never marks a task successful and never writes durable state.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Callable

from jarvis_core.dispatcher import DispatchEnvelope
from jarvis_core.fake_worker import DryRunResult, WorkerAck
from jarvis_core.policy import sha256_digest


class ResultVerificationError(RuntimeError):
    """Stable fail-closed result verification error."""


@dataclass(frozen=True)
class VerifiedDryRunReceipt:
    invocation_id: str
    request_digest: str
    input_digest: str
    verified_at: str
    status: str = "dry_run_verified_not_executed"


class FakeWorkerResultVerifier:
    """Verify ACK/result binding without treating a dry-run as execution success.

    The verifier is deliberately in-memory and test-only. Identical receipt pairs are
    idempotent within one process; conflicting pairs for the same invocation fail.
    It has no repository,
    capability, worker-control, or task-state transition API.
    """

    def __init__(self, *, clock: Callable[[], str]) -> None:
        if not callable(clock):
            raise ResultVerificationError("RESULT_VERIFIER_CLOCK_INVALID")
        self._clock = clock
        self._lock = Lock()
        self._verified: dict[str, tuple[str, VerifiedDryRunReceipt]] = {}

    def verify(
        self, *, envelope: DispatchEnvelope, ack: WorkerAck, result: DryRunResult,
        allow_expired_deadline: bool = False,
        recovery_received_at: tuple[str, str] | None = None,
    ) -> VerifiedDryRunReceipt:
        if not isinstance(envelope, DispatchEnvelope):
            raise ResultVerificationError("RESULT_ENVELOPE_INVALID")
        if not isinstance(ack, WorkerAck) or not isinstance(result, DryRunResult):
            raise ResultVerificationError("RESULT_RECORD_TYPE_INVALID")
        request = envelope.request
        try:
            now_text = self._clock()
            now = self._parse_time(now_text)
            deadline = self._parse_time(request["deadline"])
            ack_time = self._parse_time(ack.acknowledged_at)
            result_time = self._parse_time(result.completed_at)
            if type(allow_expired_deadline) is not bool:
                raise ResultVerificationError("RESULT_RECOVERY_MODE_INVALID")
            if allow_expired_deadline:
                if (not isinstance(recovery_received_at, tuple)
                        or len(recovery_received_at) != 2):
                    raise ResultVerificationError("RESULT_RECOVERY_RECEIPT_TIME_REQUIRED")
                ack_received_time = self._parse_time(recovery_received_at[0])
                result_received_time = self._parse_time(recovery_received_at[1])
            elif recovery_received_at is not None:
                raise ResultVerificationError("RESULT_RECOVERY_MODE_INVALID")
            else:
                ack_received_time = result_received_time = None
            if ((now >= deadline and not allow_expired_deadline)
                    or ack_time >= deadline or result_time >= deadline
                    or (allow_expired_deadline and (
                        ack_received_time >= deadline or result_received_time >= deadline
                    ))):
                raise ResultVerificationError("RESULT_DEADLINE_EXPIRED")
            if (ack_time > now or result_time > now or result_time < ack_time
                    or (allow_expired_deadline and (
                        ack_received_time > now or result_received_time > now
                        or result_received_time < ack_received_time
                    ))):
                raise ResultVerificationError("RESULT_TIMESTAMP_ORDER_INVALID")
            expected_request_digest = sha256_digest(dict(request))
            expected_input_digest = sha256_digest(request["input"])
        except ResultVerificationError:
            raise
        except Exception as exc:
            raise ResultVerificationError("RESULT_PAYLOAD_INVALID") from exc

        if (ack.accepted is not True
                or ack.invocation_id != envelope.invocation_id
                or result.invocation_id != envelope.invocation_id
                or request.get("invocation_id") != envelope.invocation_id):
            raise ResultVerificationError("RESULT_INVOCATION_BINDING_MISMATCH")
        if (ack.request_digest != expected_request_digest
                or result.request_digest != expected_request_digest):
            raise ResultVerificationError("RESULT_REQUEST_DIGEST_MISMATCH")
        if (result.skill_id != request.get("skill_id")
                or result.skill_version != request.get("skill_version")):
            raise ResultVerificationError("RESULT_SKILL_BINDING_MISMATCH")
        if (request.get("input_digest") != expected_input_digest
                or result.input_digest != expected_input_digest):
            raise ResultVerificationError("RESULT_INPUT_DIGEST_MISMATCH")
        if (result.status != "dry_run_not_executed"
                or dict(result.output) != {"mode": "dry_run", "executed": False}):
            raise ResultVerificationError("RESULT_EXECUTION_CLAIM_REJECTED")

        fingerprint = sha256_digest({
            "ack": asdict(ack),
            "result": asdict(result),
        })
        with self._lock:
            previous = self._verified.get(envelope.invocation_id)
            if previous is not None:
                if previous[0] != fingerprint:
                    raise ResultVerificationError("RESULT_DUPLICATE_SUBMISSION")
                return previous[1]
            verified = VerifiedDryRunReceipt(
                invocation_id=envelope.invocation_id,
                request_digest=expected_request_digest,
                input_digest=expected_input_digest,
                verified_at=now_text,
            )
            self._verified[envelope.invocation_id] = (fingerprint, verified)
            return verified

    @staticmethod
    def _parse_time(value: str) -> datetime:
        if not isinstance(value, str) or not value:
            raise ValueError("timestamp required")
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timezone required")
        return parsed.astimezone(timezone.utc)
