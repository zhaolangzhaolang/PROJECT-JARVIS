"""Core bridge for durable Fake Worker receipts and semantic verification.

This module is test-only protocol plumbing. A verified dry-run is never task success.
"""
from __future__ import annotations

from dataclasses import asdict
from typing import Any, Callable, Mapping

from jarvis_core.dispatcher import DispatchEnvelope
from jarvis_core.fake_worker import DryRunResult, WorkerAck
from jarvis_core.result_verifier import (
    FakeWorkerResultVerifier,
    ResultVerificationError,
    VerifiedDryRunReceipt,
)
from jarvis_core.sqlite_store import SQLiteTaskRepository, StorageError, utc_now


class ReceiptBridgeError(RuntimeError):
    """Stable fail-closed durable receipt bridge error."""


class CoreReceiptVerificationBridge:
    """Persist, reload, type-check and verify one Fake Worker exchange.

    Only trusted Core code should construct this bridge. It accepts a dispatch
    envelope already issued by CoreDispatcher and never grants execution rights.
    """

    _ACK_FIELDS = frozenset({
        "invocation_id", "request_digest", "accepted", "acknowledged_at",
    })
    _RESULT_FIELDS = frozenset({
        "invocation_id", "skill_id", "skill_version", "request_digest",
        "input_digest", "status", "output", "completed_at",
    })

    def __init__(
        self,
        repository: SQLiteTaskRepository,
        verifier: FakeWorkerResultVerifier,
        *,
        clock: Callable[[], str] = utc_now,
    ) -> None:
        if not all(callable(getattr(repository, name, None)) for name in (
            "persist_worker_receipt", "get_execution_receipt",
            "set_execution_receipt_verification", "set_execution_receipts_verification",
            "list_execution_reconciliation",
        )):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_REPOSITORY_INVALID")
        if not isinstance(verifier, FakeWorkerResultVerifier):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_VERIFIER_INVALID")
        if not callable(clock):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_CLOCK_INVALID")
        self._repository = repository
        self._verifier = verifier
        self._clock = clock

    def persist_and_verify(
        self, *, envelope: DispatchEnvelope, ack: WorkerAck,
        result: DryRunResult,
    ) -> VerifiedDryRunReceipt:
        if not isinstance(envelope, DispatchEnvelope):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_ENVELOPE_INVALID")
        if not isinstance(ack, WorkerAck) or not isinstance(result, DryRunResult):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_RECORD_TYPE_INVALID")
        if envelope.invocation_id != ack.invocation_id or envelope.invocation_id != result.invocation_id:
            raise ReceiptBridgeError("RECEIPT_BRIDGE_INVOCATION_MISMATCH")

        try:
            ack_id = self._repository.persist_worker_receipt(
                invocation_id=envelope.invocation_id,
                claim_token=envelope.claim_token,
                receipt_kind="ack", payload=asdict(ack),
                request_digest=ack.request_digest, now=self._clock(),
            )
            if ack.accepted is not True:
                self._repository.set_execution_receipt_verification(
                    receipt_id=ack_id, verification_status="rejected",
                    verifier_ref="fake-worker-result-verifier-v0.1", now=self._clock(),
                )
                raise ReceiptBridgeError("RECEIPT_BRIDGE_ACK_REJECTED")
            result_id = self._repository.persist_worker_receipt(
                invocation_id=envelope.invocation_id,
                claim_token=envelope.claim_token,
                receipt_kind="result", payload=asdict(result),
                request_digest=result.request_digest, now=self._clock(),
            )
            ack_row = self._repository.get_execution_receipt(receipt_id=ack_id)
            result_row = self._repository.get_execution_receipt(receipt_id=result_id)
            durable_ack = self._restore_ack(ack_row)
            durable_result = self._restore_result(result_row)
            verified = self._verifier.verify(
                envelope=envelope, ack=durable_ack, result=durable_result,
            )
            self._repository.set_execution_receipts_verification(
                receipt_ids=(ack_id, result_id), verification_status="verified",
                verifier_ref="fake-worker-result-verifier-v0.1", now=self._clock(),
            )
            return verified
        except ResultVerificationError as exc:
            self._reject_if_pending(locals().get("ack_id"), locals().get("result_id"))
            raise ReceiptBridgeError("RECEIPT_BRIDGE_SEMANTIC_REJECTED") from exc
        except ReceiptBridgeError:
            self._reject_if_pending(locals().get("ack_id"), locals().get("result_id"))
            raise
        except StorageError as exc:
            raise ReceiptBridgeError("RECEIPT_BRIDGE_DURABLE_OPERATION_FAILED") from exc

    def resume_verification(self, *, invocation_id: str) -> VerifiedDryRunReceipt:
        """Resume verification from durable receipts without redispatching a worker.

        Only a complete ACK+Result pair in received or verified state is eligible.
        Missing, partial, rejected, or unknown evidence is left untouched.
        """
        if not isinstance(invocation_id, str) or not invocation_id:
            raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_INVOCATION_INVALID")
        try:
            snapshots = self._repository.list_execution_reconciliation(
                limit=2, invocation_id=invocation_id,
            )
            if not isinstance(snapshots, list) or len(snapshots) != 1:
                raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_INVOCATION_NOT_FOUND")
            row = snapshots[0]
            if (not isinstance(row, Mapping)
                    or row.get("invocation_id") != invocation_id):
                raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_ROW_INVALID")
            ack_id = row.get("ack_receipt_id")
            result_id = row.get("result_receipt_id")
            ack_status = row.get("ack_verification_status")
            result_status = row.get("result_verification_status")
            if not ack_id or not result_id:
                raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_INCOMPLETE")
            if (not isinstance(ack_id, str) or not isinstance(result_id, str)
                    or ack_id == result_id):
                raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_RECEIPT_ID_INVALID")
            if ack_status != result_status or ack_status not in {"received", "verified"}:
                raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_NOT_RESUMABLE")
            request = row.get("invocation_request")
            outbox_id = row.get("outbox_id")
            if not isinstance(request, Mapping) or not isinstance(outbox_id, str) or not outbox_id:
                raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_REQUEST_INVALID")

            envelope = DispatchEnvelope(
                outbox_id=outbox_id,
                invocation_id=invocation_id,
                claim_token="",
                request=dict(request),
            )
            ack = self._restore_ack({
                "receipt_kind": "ack",
                "verification_status": ack_status,
                "payload": row.get("ack_payload"),
            })
            result = self._restore_result({
                "receipt_kind": "result",
                "verification_status": result_status,
                "payload": row.get("result_payload"),
            })
            verified = self._verifier.verify(
                envelope=envelope, ack=ack, result=result,
                allow_expired_deadline=True,
                recovery_received_at=(
                    row.get("ack_received_at"), row.get("result_received_at"),
                ),
            )
            if ack_status == "received":
                self._repository.set_execution_receipts_verification(
                    receipt_ids=(ack_id, result_id),
                    verification_status="verified",
                    verifier_ref="fake-worker-result-verifier-v0.1",
                    now=self._clock(),
                )
            return verified
        except ResultVerificationError as exc:
            if "ack_id" in locals() and "result_id" in locals():
                self._reject_if_pending(ack_id, result_id)
            raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_SEMANTIC_REJECTED") from exc
        except StorageError as exc:
            raise ReceiptBridgeError("RECEIPT_BRIDGE_RECOVERY_DURABLE_OPERATION_FAILED") from exc

    def _reject_if_pending(self, ack_id: str | None, result_id: str | None) -> None:
        pending: list[str] = []
        for receipt_id in (ack_id, result_id):
            if not receipt_id:
                continue
            try:
                row = self._repository.get_execution_receipt(receipt_id=receipt_id)
                if row["verification_status"] == "received":
                    pending.append(receipt_id)
            except StorageError:
                continue
        if pending:
            try:
                self._repository.set_execution_receipts_verification(
                    receipt_ids=tuple(pending), verification_status="rejected",
                    verifier_ref="fake-worker-result-verifier-v0.1", now=self._clock(),
                )
            except StorageError:
                # Atomic rollback leaves every member received and visibly unresolved.
                pass

    @classmethod
    def _restore_ack(cls, row: Mapping[str, Any]) -> WorkerAck:
        if (row.get("receipt_kind") != "ack"
                or row.get("verification_status") not in {"received", "verified"}
                or not isinstance(row.get("payload"), Mapping)
                or set(row["payload"]) != cls._ACK_FIELDS):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_ACK_SCHEMA_INVALID")
        payload = row["payload"]
        if not isinstance(payload["accepted"], bool):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_ACK_SCHEMA_INVALID")
        return WorkerAck(**dict(payload))

    @classmethod
    def _restore_result(cls, row: Mapping[str, Any]) -> DryRunResult:
        if (row.get("receipt_kind") != "result"
                or row.get("verification_status") not in {"received", "verified"}
                or not isinstance(row.get("payload"), Mapping)
                or set(row["payload"]) != cls._RESULT_FIELDS
                or not isinstance(row["payload"].get("output"), Mapping)):
            raise ReceiptBridgeError("RECEIPT_BRIDGE_RESULT_SCHEMA_INVALID")
        return DryRunResult(**dict(row["payload"]))
